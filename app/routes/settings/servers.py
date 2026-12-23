"""Settings → Servers: the origin servers and the state of their firewall."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from ...i18n import tn, tr, trn
from ...inventory_store import origin_key
from ...providers import backups
from ...state import State
from ..common import (
    _actor,
    _after_inventory_change,
    _card,
    _settings_page,
    _state,
)

router = APIRouter()


def _ip_hint(ip: str | None) -> str | None:
    """Only the last part of the origin IP, like any other secret: "···.10"."""
    if not ip:
        return None
    return "···." + ip.rsplit(".", 1)[-1] if "." in ip else "···:" + ip.rsplit(":", 1)[-1]


@router.get("/ajustes/servidores", response_class=HTMLResponse)
async def ajustes_servidores(request: Request):
    s = _state(request)
    servers = [{"id": sid, "private_address": srv.private_address, "ip_hint": _ip_hint(s.secrets.get(origin_key(sid))),
                "hostnames": sum(h.server == sid for d in s.inventory.domains.values() for h in d.hostnames)}
               for sid, srv in s.inventory.servers.items()]
    from ... import firewall_status
    fw = firewall_status.read()
    return _settings_page(request, "servidores", "ajustes_servidores.html", servers=servers, fw=fw,
                          fw_changes=firewall_status.changes(), fw_problem=fw.problem(datetime.now(UTC)) if fw else None)


@router.post("/ajustes/servidores")
async def servidor_guardar(request: Request, server_id: str = Form(...), origin_ipv4: str = Form(""),
                           private_address: str = Form("")):
    s = _state(request)
    url = request.url_for("ajustes_servidores")
    sid = server_id.strip().lower()
    try:
        s.store.upsert_server(sid, origin_ipv4.strip() or None, private_address.strip() or None)
    except ValueError as exc:
        return _card(url, "nuevo-servidor", error=tr("Server: {error}", error=exc))
    s.events.add(actor=_actor(request), kind="config", summary=tn("Server {server} saved", server=server_id))
    await _after_inventory_change(s)
    return _card(url, f"servidor-{sid}", ok=tr("Server {server} saved", server=sid))


@router.post("/ajustes/servidores/{server_id}/editar")
async def servidor_editar(request: Request, server_id: str, new_id: str = Form(...), origin_ipv4: str = Form(""),
                          private_address: str = Form("")):
    """An empty IP field keeps the current IP (it is never shown); "Remove IP" removes it."""
    s = _state(request)
    url = request.url_for("ajustes_servidores")
    if server_id not in s.inventory.servers:
        raise HTTPException(404)
    try:
        s.store.validate_server(origin_ipv4.strip() or None, private_address.strip() or None)  # before renaming
        s.store.rename_server(server_id, new_id)
        target = new_id.strip().lower()
        s.store.upsert_server(target, origin_ipv4.strip() or None, private_address.strip() or None)
    except ValueError as exc:
        return _card(url, f"servidor-{server_id}", error=tr("Server: {error}", error=exc))
    s.events.add(actor=_actor(request), kind="config",
                 summary=(tn("Server {server} updated (now {new})", server=server_id, new=target) if target != server_id
                          else tn("Server {server} updated", server=server_id)))
    await _after_inventory_change(s)
    return _card(url, f"servidor-{target}", ok=tr("Server {server} saved", server=target))


def hostnames_on_backup(s: State, server_id: str) -> list[str]:
    """Hostnames of this server that are on a backup CDN now (public DNS or the live Cloudflare record):
    returning them to Cloudflare needs the origin IP."""
    return sorted(h.name for d in s.inventory.domains.values() for h in d.hostnames
                  if h.server == server_id and (((r := s.resolutions.get(h.name)) and backups.is_backup(r.provider))
                                                or (s.cf_live.get(h.name) or {}).get("to_backup")))


@router.post("/ajustes/servidores/{server_id}/quitar-ip")
async def servidor_quitar_ip(request: Request, server_id: str):
    s = _state(request)
    if server_id not in s.inventory.servers:
        raise HTTPException(404)
    if on_backup := hostnames_on_backup(s, server_id):
        return _card(request.url_for("ajustes_servidores"), f"servidor-{server_id}", error=trn(
            "{hostnames} is served by a backup CDN now and needs this IP to go back to Cloudflare: switch it back first",
            "{hostnames} are served by a backup CDN now and need this IP to go back to Cloudflare: switch them back first",
            len(on_backup), hostnames=", ".join(on_backup)))
    s.secrets.delete(origin_key(server_id))
    s.events.add(actor=_actor(request), kind="config", summary=tn("Server {server}: origin IP removed", server=server_id))
    await _after_inventory_change(s)
    return _card(request.url_for("ajustes_servidores"), f"servidor-{server_id}",
                 ok=tr("Origin IP of {server} removed", server=server_id))


@router.post("/ajustes/servidores/{server_id}/eliminar")
async def servidor_eliminar(request: Request, server_id: str):
    s = _state(request)
    url = request.url_for("ajustes_servidores")
    try:
        s.store.delete_server(server_id)
    except ValueError as exc:
        return _card(url, f"servidor-{server_id}", error=str(exc))
    s.events.add(actor=_actor(request), kind="config", summary=tn("Server {server} deleted", server=server_id))
    await _after_inventory_change(s)
    return _card(url, "servidores-titulo", ok=tr("Server {server} deleted", server=server_id))
