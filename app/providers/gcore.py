"""Adaptador Gcore CDN: verificación, grupos de origen, certificados y recursos.

Implements the backup CDN interface described in providers/backups.py.
Referencia: https://docs.gcore.com/api-reference/cdn
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx

from ..i18n import N_, tn, tr
from .backups import Provision, Provisioned, ProviderError

API = "https://api.gcore.com"


def _client(token: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=API, timeout=30, headers={"Authorization": f"APIKey {token}"})


class GcoreError(ProviderError):
    """Gcore answered with an HTTP error; status says which."""


def _check(r: httpx.Response, what: str) -> Any:
    """The JSON body (None when empty), or GcoreError with Gcore's answer."""
    if r.status_code >= 400:
        detail = r.text[:300].replace("\n", " ")
        raise GcoreError(tn("Gcore rejected {what} (HTTP {status}): {detail}", what=tn(what), status=r.status_code,
                              detail=detail), r.status_code)
    return r.json() if r.content else None


def _items(body) -> list[dict]:
    return body if isinstance(body, list) else (body or {}).get("results", [])


async def verify_token(token: str) -> tuple[bool, str]:
    async with _client(token) as c:
        r = await c.get("/cdn/clients/me")
    if r.status_code == 200:
        return True, tn("API key valid · account DNS target: {cname}", cname=r.json().get("cname"))
    if r.status_code in (401, 403):
        return False, tn("Gcore rejected the API key (HTTP {status})", status=r.status_code)
    return False, tn("Unexpected response from Gcore (HTTP {status})", status=r.status_code)


async def account_cname(token: str) -> str:
    async with _client(token) as c:
        body = _check(await c.get("/cdn/clients/me"), N_("the account query"))
    return body["cname"].rstrip(".")


async def ensure_origin_group(token: str, name: str, origin_ip: str) -> int:
    payload = {"name": name, "sources": [{"source": f"{origin_ip}:443", "enabled": True, "backup": False}]}
    async with _client(token) as c:
        groups = _items(_check(await c.get("/cdn/origin_groups"), N_("the origin list")))
        current = next((g for g in groups if g.get("name") == name), None)
        if current:
            _check(await c.put(f"/cdn/origin_groups/{current['id']}", json=payload), N_("the origin update"))
            return current["id"]
        return _check(await c.post("/cdn/origin_groups", json=payload), N_("the origin creation"))["id"]


async def upload_certificate(token: str, name: str, fullchain: str, privkey: str) -> int:
    async with _client(token) as c:
        existing = _items(_check(await c.get("/cdn/sslData"), N_("the certificate list")))
        same = next((s for s in existing if s.get("name") == name), None)
        if same:
            return same["id"]
        body = _check(await c.post("/cdn/sslData", json={
            "name": name, "sslCertificate": fullchain, "sslPrivateKey": privkey, "validate_root_ca": True,
        }), N_("the certificate upload"))
    return body["id"]


def resource_payload(primary: str, secondary: list[str], origin_group: int, ssl_id: int, secret_header: str) -> dict:
    return {
        "cname": primary,
        "secondaryHostnames": secondary,
        "originGroup": origin_group,
        "originProtocol": "HTTPS",
        "sslEnabled": True,
        "sslData": ssl_id,
        "active": True,
        "description": "multi-cdn: backup managed by the panel",
        "options": {
            # Sin cabeceras de caché del origen no se cachea nada (sitios dinámicos, sesiones).
            "edge_cache_settings": {"enabled": True, "default": "0s"},
            "ignore_cookie": {"enabled": True, "value": False},
            # Cada hostname llega al origen con su propio Host y SNI.
            "forward_host_header": {"enabled": True, "value": True},
            "sni": {"enabled": True, "sni_type": "dynamic", "custom_hostname": primary},
            "staticRequestHeaders": {"enabled": True, "value": {"X-Origin-Auth": secret_header}},
            "websockets": {"enabled": True, "value": True},
            "redirect_http_to_https": {"enabled": True, "value": True},
        },
    }


async def ensure_resource(token: str, payload: dict) -> int:
    async with _client(token) as c:
        resources = _items(_check(await c.get("/cdn/resources"), N_("the resource list")))
        current = next((r for r in resources if r.get("cname") == payload["cname"]), None)
        if current:
            body = dict(payload)
            body.pop("cname")  # el CNAME principal no se cambia en una actualización
            _check(await c.put(f"/cdn/resources/{current['id']}", json=body), N_("the resource update"))
            return current["id"]
        return _check(await c.post("/cdn/resources", json=payload), N_("the resource creation"))["id"]


async def provision(token: str, req: Provision) -> Provisioned:
    """Origin group, certificate and CDN resource for the domain's hostnames."""
    target = await account_cname(token)
    req.log(tr("Gcore account verified · DNS target: {target}", target=target))
    group_id = await ensure_origin_group(token, f"multicdn-{req.server}", req.origin_ip)
    req.log(tr("Origin group multicdn-{server} ready (id {id}, HTTPS :443)", server=req.server, id=group_id))
    ssl_id = await upload_certificate(token, req.cert_name, req.fullchain, req.privkey)
    req.log(tr("Certificate uploaded to Gcore as {name} (id {id})", name=req.cert_name, id=ssl_id))
    payload = resource_payload(req.primary, req.hostnames[1:], group_id, ssl_id, req.secret_header)
    resource_id = await ensure_resource(token, payload)
    req.log(tr("CDN resource ready (id {id}): {hosts} · cache only if the origin asks for it · WebSockets · "
               "X-Origin-Auth header", id=resource_id, hosts=", ".join(req.hostnames)))
    return Provisioned(resource_id=str(resource_id), ssl_id=str(ssl_id), target=target)


async def resource_status(token: str, resource_id: str) -> str:
    """«active» cuando el recurso ya está desplegado en todo el borde («processed» mientras se propaga)."""
    async with _client(token) as c:
        return _check(await c.get(f"/cdn/resources/{resource_id}"), N_("the resource read")).get("status", "?")


async def traffic(token: str, start: datetime, end: datetime) -> dict:
    """Bytes del periodo: total (lo que se cuenta frente a la cuota), servido a usuarios y traído del
    origen, y el total por recurso. La API no admite varias métricas en una sola llamada."""
    params = {"from": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"), "service": "CDN"}
    out: dict = {}
    async with _client(token) as c:
        for metric in ("total_bytes", "sent_bytes", "upstream_bytes"):
            r = await c.get("/cdn/statistics/aggregate/stats", params=params | {"metrics": metric})
            body = _check(r, N_("the statistics query")) or {}
            out[metric] = int((body.get("metrics") or {}).get(metric) or 0)
        r = await c.get("/cdn/statistics/aggregate/stats", params=params | {"metrics": "total_bytes", "group_by": "resource"})
        body = _check(r, N_("the per-resource statistics query")) or {}
        out["by_resource"] = {int(rid): int(v["metrics"]["total_bytes"]) for rid, v in (body.get("resource") or {}).items()}
    return out


async def traffic_series(token: str, start: datetime, end: datetime) -> dict[int, list[tuple[datetime, int]]]:
    """Bytes totales por día y recurso."""
    params = {"from": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
              "service": "CDN", "metrics": "total_bytes", "granularity": "1d", "group_by": "resource"}
    async with _client(token) as c:
        body = _check(await c.get("/cdn/statistics/series", params=params), N_("the traffic series")) or {}
    return {int(rid): [(datetime.fromtimestamp(ts, UTC), int(v or 0)) for ts, v in data["metrics"]["total_bytes"]]
            for rid, data in (body.get("resource") or {}).items()}


async def account_limits(token: str) -> dict:
    """Recursos CDN usados y máximo de la cuenta (30 en el plan gratuito)."""
    async with _client(token) as c:
        me = _check(await c.get("/cdn/clients/me"), N_("the account query"))
        resources = _items(_check(await c.get("/cdn/resources"), N_("the resource list")))
    return {"resources": len(resources), "max_resources": me.get("max_objects_count")}


async def usage(token: str, start: datetime, end: datetime) -> dict:
    """This month's usage for app/usage.py: traffic (served + fetched from the origin, what Gcore
    counts) and CDN resources against the account's maximum."""
    t = await traffic(token, start, end)
    limits = await account_limits(token)
    return {"total": t["total_bytes"], "sent": t["sent_bytes"], "upstream": t["upstream_bytes"],
            "by_resource": t["by_resource"], "resources": limits["resources"], "max_resources": limits["max_resources"]}


async def delete_resource(token: str, resource_id: str) -> None:
    """Gcore exige desactivar el recurso (PUT con active=false y su originGroup) antes de borrarlo."""
    async with _client(token) as c:
        r = await c.get(f"/cdn/resources/{resource_id}")
        if r.status_code == 404:
            return  # already gone (a retried deletion)
        res = _check(r, N_("the resource read"))
        if res.get("active", True):
            _check(await c.put(f"/cdn/resources/{resource_id}", json={"originGroup": res["originGroup"], "active": False}),
                   N_("the resource deactivation"))
        r = await c.delete(f"/cdn/resources/{resource_id}")
        if r.status_code not in (200, 204, 404):
            _check(r, N_("the resource deletion"))


async def delete_certificate(token: str, ssl_id: str) -> None:
    async with _client(token) as c:
        r = await c.delete(f"/cdn/sslData/{ssl_id}")
    if r.status_code not in (200, 204, 404):
        _check(r, N_("the old certificate deletion"))
