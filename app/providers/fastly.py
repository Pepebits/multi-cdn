"""Fastly adapter: a VCL service per domain, served with our own Let's Encrypt certificate.

Implements the backup CDN interface described in providers/backups.py.

- Domains are versionless (domain management API, required on accounts since September 2025):
  linked to the service, marked with DOMAIN_MARK, never taken from another service.
- Service "multicdn-<domain>": one HTTPS backend to the origin (certificate
  verified against the primary hostname), the X-Origin-Auth header, no caching unless the origin
  asks for it (default TTL 0), HTTP → HTTPS and the client IP appended to X-Forwarded-For.
  Active versions are locked: every change goes into a clone that is then activated.
- TLS: the same RSA certificate the panel issues for every backup, uploaded with its key
  (custom certificates), and one TLS activation per hostname. A renewal replaces the certificate
  in place (same id, same activations) when Fastly accepts it.
- DNS target: the CNAME of the TLS configuration the activations use.

API reference: https://www.fastly.com/documentation/reference/api/
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

import httpx

from ..i18n import N_, tn, tr
from .backups import Provision, Provisioned, ProviderError

API = "https://api.fastly.com"
JSONAPI = "application/vnd.api+json"
BACKEND = "origin"
HEADER = "multicdn-origin-auth"
REQUEST_SETTING = "multicdn"
PRIVATE_REQUEST = "multicdn-private"   # condition and request setting: pass requests with cookies
UNCACHEABLE = "multicdn-uncacheable"   # condition and cache setting: pass what must not be cached
SERVICE_PREFIX = "multicdn-"


def _client(token: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=API, timeout=30, headers={"Fastly-Key": token, "Accept": "application/json"})


class FastlyError(ProviderError):
    """Fastly answered with an HTTP error; status says which."""


def _check(r: httpx.Response, what: str) -> Any:
    """The JSON body (None when empty), or FastlyError with Fastly's answer."""
    if r.status_code >= 400:
        detail = r.text[:300].replace("\n", " ")
        raise FastlyError(tn("Fastly rejected {what} (HTTP {status}): {detail}", what=tn(what), status=r.status_code,
                             detail=detail), r.status_code)
    return r.json() if r.content else None


def _form(values: dict[str, Any]) -> dict[str, str]:
    """The classic configuration API takes form fields; booleans as 1/0."""
    return {k: str(int(v)) if isinstance(v, bool) else str(v) for k, v in values.items()}


def _jsonapi(c: httpx.AsyncClient, method: str, url: str, body: dict) -> Any:
    return c.request(method, url, json=body, headers={"Content-Type": JSONAPI, "Accept": JSONAPI})


async def verify_token(token: str) -> tuple[bool, str]:
    async with _client(token) as c:
        r = await c.get("/tokens/self")
    if r.status_code == 200:
        body = r.json()
        # "scope" is space-delimited ("global purge_all"); newer answers also carry "scopes".
        scopes = body.get("scopes") or (body.get("scope") or "").split() or ["?"]
        if "global" not in scopes:
            return False, tn("The Fastly token needs the global scope (it has: {scopes})", scopes=", ".join(scopes))
        if body.get("services"):
            return False, tn("The Fastly token is limited to some services: it must cover all of them, because "
                             "the panel creates one per domain")
        return True, tn("Token valid · scope {scopes}", scopes=", ".join(scopes))
    if r.status_code in (401, 403):
        return False, tn("Fastly rejected the token (HTTP {status})", status=r.status_code)
    return False, tn("Unexpected response from Fastly (HTTP {status})", status=r.status_code)


# ---------------------------------------------------------------- service (VCL)

async def _find_service(c: httpx.AsyncClient, name: str) -> dict | None:
    r = await c.get("/service/search", params={"name": name})
    if r.status_code == 404:
        return None
    return _check(r, N_("the service search"))


async def _editable_version(c: httpx.AsyncClient, service_id: str) -> int:
    """The latest version if it can still be edited, else a clone of it."""
    details = _check(await c.get(f"/service/{service_id}/details"), N_("the service read"))
    latest = max(details.get("versions") or [{"number": 1}], key=lambda v: v["number"])
    if not latest.get("active") and not latest.get("locked"):
        return latest["number"]
    clone = _check(await c.put(f"/service/{service_id}/version/{latest['number']}/clone"), N_("the version clone"))
    return clone["number"]


async def _upsert(c: httpx.AsyncClient, base: str, kind: str, name: str, fields: dict[str, Any], what: str) -> None:
    """Create the named object (backend, header, request setting) in a version, or update it."""
    r = await c.get(f"{base}/{kind}/{name}")
    if r.status_code == 404:
        _check(await c.post(f"{base}/{kind}", data=_form({"name": name, **fields})), what)
    else:
        _check(r, what)
        _check(await c.put(f"{base}/{kind}/{name}", data=_form(fields)), what)


_VCL_SAFE = re.compile(r"[A-Za-z0-9_-]+")


async def ensure_service(token: str, req: Provision) -> tuple[str, int, set[str]]:
    """Create or update the domain's service and activate the new version. Returns (id, version,
    hostnames that left it)."""
    if not _VCL_SAFE.fullmatch(req.secret_header):  # it goes inside a VCL string literal
        raise ValueError(tr("the origin secret has characters Fastly cannot take"))
    name = SERVICE_PREFIX + req.domain
    async with _client(token) as c:
        service = await _find_service(c, name)
        if service is None:
            service = _check(await c.post("/service", data=_form({
                "name": name, "type": "vcl", "comment": "multi-cdn: backup managed by the panel"})),
                N_("the service creation"))
        service_id = service["id"]
        version = await _editable_version(c, service_id)
        base = f"/service/{service_id}/version/{version}"

        # One HTTPS backend; each request keeps the Host the visitor asked for. The origin's
        # certificate is checked against the primary hostname, which is also the SNI.
        await _upsert(c, base, "backend", BACKEND, {
            "address": req.origin_ip, "port": 443, "use_ssl": True, "ssl_check_cert": True,
            "ssl_cert_hostname": req.primary, "ssl_sni_hostname": req.primary, "min_tls_version": "1.2",
            "auto_loadbalance": False,
        }, N_("the origin backend"))
        await _upsert(c, base, "header", HEADER, {
            "type": "request", "action": "set", "dst": "http.X-Origin-Auth", "src": f'"{req.secret_header}"',
            "priority": 10,
        }, N_("the secret header"))
        await _upsert(c, base, "request_settings", REQUEST_SETTING, {
            "force_ssl": True, "xff": "append",
        }, N_("the request settings"))
        # Nothing is cached unless the origin's Cache-Control says so (dynamic sites, sessions):
        # default TTL 0, and what is not cacheable is passed, not collapsed into one origin request
        # at a time. Requests with a cookie or credentials always go to the origin, so a page made
        # for one visitor is never served to another (Fastly does not key the cache on cookies).
        _check(await c.put(f"{base}/settings", data=_form({"general.default_ttl": 0})), N_("the cache settings"))
        await _upsert(c, base, "condition", PRIVATE_REQUEST, {
            "type": "REQUEST", "statement": "req.http.Cookie || req.http.Authorization", "priority": 10,
        }, N_("the cache settings"))
        await _upsert(c, base, "request_settings", PRIVATE_REQUEST, {
            "action": "pass", "request_condition": PRIVATE_REQUEST,
        }, N_("the cache settings"))
        await _upsert(c, base, "condition", UNCACHEABLE, {
            "type": "CACHE", "priority": 10,
            "statement": 'beresp.ttl <= 0s || beresp.http.Cache-Control ~ "(private|no-store|no-cache)" '
                         '|| beresp.http.Set-Cookie',
        }, N_("the cache settings"))
        await _upsert(c, base, "cache_settings", UNCACHEABLE, {
            "action": "pass", "cache_condition": UNCACHEABLE,
        }, N_("the cache settings"))

        valid = _check(await c.get(f"{base}/validate"), N_("the version validation")) or {}
        if valid.get("status") not in (None, "ok"):
            raise FastlyError(tn("Fastly rejected the configuration: {errors}",
                                 errors="; ".join(valid.get("errors") or [valid.get("msg") or "?"])), 400)
        _check(await c.put(f"{base}/activate"), N_("the version activation"))
        removed = await _sync_domains(c, service_id, req.hostnames)
    return service_id, version, removed


# Domains are versionless: linked to the service outside its versions. Accounts created since
# September 2025 refuse the classic per-version domain API.
DOMAINS = "/domain-management/v1/domains"
DOMAIN_MARK = "multi-cdn: backup managed by the panel"   # description of the domains it creates


async def _domains(c: httpx.AsyncClient, **filters: str) -> list[dict]:
    out: list[dict] = []
    cursor = ""
    while True:
        params: dict[str, Any] = filters | {"limit": 100} | ({"cursor": cursor} if cursor else {})
        body = _check(await c.get(DOMAINS, params=params), N_("the domain list")) or {}
        out += body.get("data") or []
        cursor = (body.get("meta") or {}).get("next_cursor")
        if not cursor:
            return out


async def _linked_domains(c: httpx.AsyncClient, service_id: str) -> dict[str, dict]:
    return {d["fqdn"]: d for d in await _domains(c, service_id=service_id)}


async def _delete_released_domains(c: httpx.AsyncClient, domain: str) -> None:
    """The panel's domains of this zone left unlinked because a certificate still named them: once
    that certificate is gone Fastly lets them go. Someone else's domains are never touched."""
    for d in await _domains(c):
        fqdn = d.get("fqdn") or ""
        if d.get("description") == DOMAIN_MARK and not d.get("service_id") \
                and (fqdn == domain or fqdn.endswith("." + domain)):
            await c.delete(f"{DOMAINS}/{d['id']}")  # still named by a certificate: refused, next time


async def _sync_domains(c: httpx.AsyncClient, service_id: str, hostnames: list[str]) -> set[str]:
    """Link every hostname to the service and drop the ones that left. Returns those."""
    linked = await _linked_domains(c, service_id)
    for host in hostnames:
        if host in linked:
            continue
        found = (_check(await c.get(DOMAINS, params={"fqdn": host}), N_("the domain list")) or {}).get("data") or []
        existing = next((d for d in found if d.get("fqdn") == host), None)
        if existing is None:
            _check(await c.post(DOMAINS, json={"fqdn": host, "service_id": service_id,
                                                        "description": DOMAIN_MARK}), N_("the domain creation"))
        elif not existing.get("service_id"):
            _check(await c.patch(f"{DOMAINS}/{existing['id']}", json={"service_id": service_id}),
                   N_("the domain link"))
        else:  # someone else's: never taken over
            raise FastlyError(tn("{host} is already linked to another Fastly service ({service}): unlink it there "
                                 "first", host=host, service=existing["service_id"]), 409)
    removed = set(linked) - set(hostnames)
    for host in removed:
        await _release_domain(c, linked[host])
    return removed


async def _release_domain(c: httpx.AsyncClient, domain: dict) -> None:
    """Delete a domain, or at least unlink it from the service: Fastly refuses to delete one that a
    certificate still names (until a renewal without it replaces ours). An unlinked domain serves
    nothing, and a later preparation that wants it links it again."""
    r = await c.delete(f"{DOMAINS}/{domain['id']}")
    if r.status_code in (200, 204, 404):
        return
    _check(await c.patch(f"{DOMAINS}/{domain['id']}", json={"service_id": None}), N_("the domain removal"))


# ---------------------------------------------------------------- TLS (own certificate)

async def _upload_key(c: httpx.AsyncClient, name: str, privkey: str) -> None:
    r = await _jsonapi(c, "POST", "/tls/private_keys",
                       {"data": {"type": "tls_private_key", "attributes": {"key": privkey, "name": name}}})
    if 400 <= r.status_code < 500 and re.search(r"already|exist|duplicate", r.text, re.I):
        return  # the same key was uploaded by an earlier attempt
    _check(r, N_("the private key upload"))


async def _certificates(c: httpx.AsyncClient) -> list[dict]:
    out, page = [], 1
    while True:
        body = _check(await c.get("/tls/certificates", params={"page[number]": page, "page[size]": 100},
                                  headers={"Accept": JSONAPI}), N_("the certificate list")) or {}
        out += body.get("data") or []
        if page >= ((body.get("meta") or {}).get("total_pages") or 1):
            return out
        page += 1


async def ensure_certificate(c: httpx.AsyncClient, req: Provision) -> str:
    """The certificate's id on Fastly: the one already uploaded with this name, the previous one
    replaced in place (renewal), or a new one."""
    same = next((x for x in await _certificates(c) if (x.get("attributes") or {}).get("name") == req.cert_name), None)
    if same:  # uploaded by an earlier attempt or update: its key is there too
        return same["id"]
    await _upload_key(c, req.cert_name, req.privkey)
    attributes = {"cert_blob": req.fullchain, "name": req.cert_name}
    if req.previous_ssl_id:
        r = await _jsonapi(c, "PATCH", f"/tls/certificates/{req.previous_ssl_id}",
                           {"data": {"type": "tls_certificate", "id": req.previous_ssl_id, "attributes": attributes}})
        if r.status_code < 400:
            return req.previous_ssl_id
        # Different hostnames (Fastly only replaces with the same names or more) or gone: upload a
        # new one; the activations move to it below and the old one is deleted after saving.
        req.log(tr("Fastly did not replace the previous certificate in place (HTTP {status}): uploading a new one",
                   status=r.status_code))
    body = _check(await _jsonapi(c, "POST", "/tls/certificates",
                                 {"data": {"type": "tls_certificate", "attributes": attributes}}),
                  N_("the certificate upload"))
    return body["data"]["id"]


async def _activation(c: httpx.AsyncClient, host: str) -> dict | None:
    body = _check(await c.get("/tls/activations", params={"filter[tls_domain.id]": host, "include": "tls_certificate"},
                              headers={"Accept": JSONAPI}), N_("the TLS activation list")) or {}
    return next(iter(body.get("data") or []), None)


def _rel(item: dict, name: str) -> str | None:
    return (((item.get("relationships") or {}).get(name) or {}).get("data") or {}).get("id")


async def ensure_activations(c: httpx.AsyncClient, hostnames: list[str], cert_id: str) -> str | None:
    """TLS on every hostname with this certificate. Returns the TLS configuration they use."""
    configuration = None
    for host in hostnames:
        current = await _activation(c, host)
        cert = {"tls_certificate": {"data": {"type": "tls_certificate", "id": cert_id}}}
        if current is None:
            current = _check(await _jsonapi(c, "POST", "/tls/activations", {"data": {
                "type": "tls_activation",
                "relationships": cert | {"tls_domain": {"data": {"type": "tls_domain", "id": host}}},
            }}), N_("the TLS activation"))["data"]
        elif _rel(current, "tls_certificate") != cert_id:
            current = _check(await _jsonapi(c, "PATCH", f"/tls/activations/{current['id']}", {"data": {
                "type": "tls_activation", "id": current["id"], "relationships": cert,
            }}), N_("the TLS activation update"))["data"]
        configuration = configuration or _rel(current, "tls_configuration")
    return configuration


async def dns_target(c: httpx.AsyncClient, configuration: str | None) -> str:
    """The CNAME of the TLS configuration (the default one if the activations did not say)."""
    if configuration:
        body = _check(await c.get(f"/tls/configurations/{configuration}", params={"include": "dns_records"},
                                  headers={"Accept": JSONAPI}), N_("the TLS configuration read")) or {}
        configs = [body.get("data") or {}]
    else:
        body = _check(await c.get("/tls/configurations", params={"include": "dns_records"},
                                  headers={"Accept": JSONAPI}), N_("the TLS configuration list")) or {}
        configs = [x for x in body.get("data") or [] if (x.get("attributes") or {}).get("default")]
    wanted = {r["id"] for cfg in configs for r in ((cfg.get("relationships") or {}).get("dns_records") or {}).get("data") or []}
    records = [r for r in body.get("included") or [] if r.get("type") == "dns_record" and (not wanted or r["id"] in wanted)]
    cname = next((r["id"] for r in records if (r.get("attributes") or {}).get("record_type") == "CNAME"
                  and (r.get("attributes") or {}).get("region") == "global"), None) \
        or next((r["id"] for r in records if (r.get("attributes") or {}).get("record_type") == "CNAME"), None)
    if not cname:
        raise FastlyError(tn("Fastly did not give the DNS target of the TLS configuration"), 502)
    return cname.rstrip(".").lower()


_KEY_NAME = r"multicdn-{domain}-\d{{8}}-[0-9a-f]{{8}}"


async def _delete_unused_keys(c: httpx.AsyncClient, domain: str) -> None:
    """Our keys for this domain that no certificate uses any more (Fastly refuses the others)."""
    pattern = re.compile(_KEY_NAME.format(domain=re.escape(domain)))
    body = _check(await c.get("/tls/private_keys", params={"page[size]": 100}, headers={"Accept": JSONAPI}),
                  N_("the private key list")) or {}
    for key in body.get("data") or []:
        if pattern.fullmatch((key.get("attributes") or {}).get("name") or ""):
            await c.delete(f"/tls/private_keys/{key['id']}")  # in use: refused, and that is fine


async def provision(token: str, req: Provision) -> Provisioned:
    service_id, version, removed = await ensure_service(token, req)
    req.log(tr("Fastly service multicdn-{domain} ready (id {id}, version {version} active): {hosts} · cache only if "
               "the origin asks for it · HTTPS to the origin · X-Origin-Auth header",
               domain=req.domain, id=service_id, version=version, hosts=", ".join(req.hostnames)))
    async with _client(token) as c:
        cert_id = await ensure_certificate(c, req)
        req.log(tr("Certificate on Fastly as {name} (id {id})", name=req.cert_name, id=cert_id))
        configuration = await ensure_activations(c, req.hostnames, cert_id)
        for host in removed:  # left the domain: its TLS would keep holding our certificate
            if (act := await _activation(c, host)) is not None:
                await c.delete(f"/tls/activations/{act['id']}")
        target = await dns_target(c, configuration)
        req.log(tr("TLS active on Fastly for {hosts} · DNS target: {target}", hosts=", ".join(req.hostnames),
                   target=target))
        try:
            await _delete_unused_keys(c, req.domain)
            await _delete_released_domains(c, req.domain)
        except (FastlyError, httpx.HTTPError):
            pass  # only tidiness
    req.log(tr("WebSockets are not enabled on Fastly (a separate product): connections that need them fail while "
               "the domain is served by Fastly"), "warn")
    return Provisioned(resource_id=service_id, ssl_id=cert_id, target=target)


async def find_resource(token: str, domain: str) -> str | None:
    """The domain's service, also when a preparation failed before its id was saved."""
    async with _client(token) as c:
        service = await _find_service(c, SERVICE_PREFIX + domain)
    return service["id"] if service else None


# ---------------------------------------------------------------- usage (app/usage.py)

async def tls_hostnames(token: str) -> set[str]:
    """Hostnames with TLS on the account: Fastly charges per TLS domain beyond the included ones."""
    hosts: set[str] = set()
    page = 1
    async with _client(token) as c:
        while True:
            body = _check(await c.get("/tls/activations", params={"page[number]": page, "page[size]": 100},
                                      headers={"Accept": JSONAPI}), N_("the TLS activation list")) or {}
            hosts |= {h for a in body.get("data") or [] if (h := _rel(a, "tls_domain"))}
            if page >= ((body.get("meta") or {}).get("total_pages") or 1):
                return hosts
            page += 1


async def usage(token: str, start: datetime, end: datetime) -> dict:
    """The account's bandwidth and requests in the period (all regions and services: what Fastly
    bills) and its TLS domains."""
    params = {"from": int(start.timestamp()), "to": int(end.timestamp())}
    async with _client(token) as c:
        body = _check(await c.get("/stats/usage", params=params), N_("the usage query")) or {}
    regions = [r for r in (body.get("data") or {}).values() if isinstance(r, dict)]
    total = sum(int(r.get("bandwidth") or 0) for r in regions)
    return {"total": total, "sent": total, "requests": sum(int(r.get("requests") or 0) for r in regions),
            "tls_domains": len(await tls_hostnames(token))}


async def traffic_series(token: str, start: datetime, end: datetime) -> dict[str, list[tuple[datetime, int]]]:
    """Bytes delivered per day and service."""
    params = {"from": int(start.timestamp()), "to": int(end.timestamp()), "by": "day"}
    async with _client(token) as c:
        body = _check(await c.get("/stats", params=params), N_("the traffic series")) or {}
    data = body.get("data") or {}
    return {sid: [(datetime.fromtimestamp(int(d["start_time"]), UTC), int(d.get("bandwidth") or 0)) for d in days]
            for sid, days in data.items() if isinstance(days, list)}


async def resource_status(token: str, resource_id: str) -> str:
    """«active» once the service has an active version (Fastly deploys it in seconds)."""
    async with _client(token) as c:
        details = _check(await c.get(f"/service/{resource_id}/details"), N_("the service read"))
    return "active" if details.get("active_version") else "inactive"


async def delete_resource(token: str, resource_id: str) -> None:
    """The service (deactivated first, as Fastly requires), its domains, TLS activations, certificate
    and keys."""
    async with _client(token) as c:
        r = await c.get(f"/service/{resource_id}/details")
        if r.status_code == 404:
            return
        details = _check(r, N_("the service read"))
        active = details.get("active_version") or {}
        domains = await _linked_domains(c, resource_id)
        hosts = list(domains)
        name = details.get("name") or ""
        domain = name[len(SERVICE_PREFIX):] if name.startswith(SERVICE_PREFIX) else None
        ours = {x["id"] for x in await _certificates(c)
                if domain and ((x.get("attributes") or {}).get("name") or "").startswith(f"multicdn-{domain}-")}
        certs = set()
        for host in hosts:
            # Only TLS the panel set up: a certificate of the user's own on this host stays.
            if (act := await _activation(c, host)) is not None and _rel(act, "tls_certificate") in ours:
                certs.add(_rel(act, "tls_certificate"))
                _check(await c.delete(f"/tls/activations/{act['id']}"), N_("the TLS activation removal"))
        for cert in filter(None, certs):
            # Before the domains: Fastly does not delete a domain a certificate names. Best effort:
            # a refused one only means the domains are unlinked instead of deleted.
            await c.delete(f"/tls/certificates/{cert}")
        for d in domains.values():
            await _release_domain(c, d)
        if active.get("number"):
            _check(await c.put(f"/service/{resource_id}/version/{active['number']}/deactivate"),
                   N_("the service deactivation"))
        _check(await c.delete(f"/service/{resource_id}"), N_("the service deletion"))
        if domain:
            await _delete_unused_keys(c, domain)
            await _delete_released_domains(c, domain)


async def delete_certificate(token: str, ssl_id: str) -> None:
    async with _client(token) as c:
        r = await c.delete(f"/tls/certificates/{ssl_id}")
    if r.status_code not in (200, 204, 404):
        _check(r, N_("the old certificate deletion"))
