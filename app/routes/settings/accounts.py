"""Settings → Provider accounts: the credentials of Cloudflare and the backup CDNs."""

from __future__ import annotations

import os

import httpx
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ... import envfile
from ...credentials import PROVIDERS
from ...managed_secrets import ENV_TOKENS
from ...i18n import tn, tr
from ...providers import backups
from ...providers import cloudflare as cf
from ...state import State
from ...cloudflare_sync import refresh_cloudflare
from ...tasks.loops import spawn
from ...usage import refresh_usage
from ..common import (
    _actor,
    _card,
    _env_view,
    _env_warning,
    _settings_page,
    _state,
    _with_env_warning,
)

router = APIRouter()


async def _check_credential(s: State, cred_id: int) -> tuple[bool, str]:
    cred, secret = s.creds.get(cred_id), s.creds.secret(cred_id)
    if not secret:
        ok, msg, scope = False, tn("Cannot decrypt it: has the master key changed?"), None
    elif cred.provider == "cloudflare":
        ok, msg = await cf.verify_token(secret)
        scope = None
        if ok:
            zones = await cf.list_zones(secret)
            scope = ", ".join(z["name"] for z in zones) or tn("no zone")
            msg = tn("Token active · access to {n} zone(s)", n=len(zones))
            assigned = [z["name"] for z in zones if z["name"] in s.inventory.domains and s.store.assign_zone(z["name"], z["id"], cred_id)]
            if assigned:
                msg = tn("Token active · access to {n} zone(s) · assigned to {domains}", n=len(zones), domains=", ".join(assigned))
                s.reload()
            # The ones it did not cover, and those that could not be read with the old token.
            unread = {n for n, d in s.inventory.domains.items() if d.cloudflare_credential == cred_id
                      and (n in assigned or n in s.cf_sync_errors)}
            if unread:
                await refresh_cloudflare(s, only=unread)
    else:
        ok, msg = await backups.adapter(cred.provider).verify_token(secret)
        scope = None
        if ok and os.environ.get("MULTICDN_OFFLINE") != "1":
            spawn(refresh_usage(s))
    s.creds.record_check(cred_id, ok, msg, scope)
    return ok, msg


@router.get("/ajustes/cuentas", response_class=HTMLResponse)
async def ajustes_cuentas(request: Request):
    s = _state(request)
    creds = []
    for c in s.creds.list():
        info = s.creds.env_status(c)
        creds.append((c, s.creds.usage(c.id),
                      _env_view(info["source"], info["at"], info["env"], info["state"], info["error"])))
    return _settings_page(request, "cuentas", "ajustes_cuentas.html", creds=creds, providers=PROVIDERS,
                          key_on_disk=s.secrets.key_on_disk, usage=s.usage, env_removed=s.creds.env_removed())


@router.post("/ajustes/cuentas")
async def cuenta_crear(request: Request, provider: str = Form(...), label: str = Form(""), secret: str = Form("")):
    s = _state(request)
    url = request.url_for("ajustes_cuentas")
    try:
        cred_id = s.creds.add(provider, label, secret)
    except ValueError as exc:
        return _card(url, "nueva-cuenta", error=str(exc))
    s.events.add(actor=_actor(request), kind="config", summary=tn("{provider} credential added: {label}", provider=PROVIDERS[provider], label=label.strip()))
    try:
        ok, msg = await _check_credential(s, cred_id)
    except (RuntimeError, ValueError, httpx.HTTPError) as exc:  # RuntimeError: the provider's API is down
        ok, msg = False, tr("Saved, but it could not be verified: {error}", error=str(exc) or type(exc).__name__)
    card = f"cuenta-{cred_id}"
    if ok:
        return _card(url, card, ok=tr('"{label}" saved. {msg}', label=label.strip(), msg=msg))
    return _card(url, card, error=tr('"{label}" saved, but the verification failed: {msg}', label=label.strip(), msg=msg))


@router.post("/ajustes/cuentas/{cred_id}/probar")
async def cuenta_probar(request: Request, cred_id: int):
    return await _probe_credential(request, cred_id)


async def _probe_credential(request: Request, cred_id: int, extra: str = "") -> RedirectResponse:
    s = _state(request)
    try:
        ok, msg = await _check_credential(s, cred_id)
    except (RuntimeError, ValueError, httpx.HTTPError) as exc:
        ok, msg = False, str(exc) or type(exc).__name__
    if extra:
        msg = f"{extra} · {msg}"
    return _card(request.url_for("ajustes_cuentas"), f"cuenta-{cred_id}", **({"ok": msg} if ok else {"error": msg}))


@router.post("/ajustes/cuentas/{cred_id}/rotar")
async def cuenta_rotar(request: Request, cred_id: int, secret: str = Form("")):
    s = _state(request)
    url = request.url_for("ajustes_cuentas")
    if not secret.strip():
        return _card(url, f"cuenta-{cred_id}", error=tr("Enter the new credential"))
    try:
        s.creds.rotate(cred_id, secret)
        cred = s.creds.get(cred_id)
    except ValueError as exc:
        return _card(url, f"cuenta-{cred_id}", error=str(exc))
    s.events.add(actor=_actor(request), kind="config", summary=tn("Credential rotated: {label}", label=cred.label))
    extra = ""
    if (linked := s.creds.env_credential(cred.provider)) and linked.id == cred_id:
        env = ENV_TOKENS[cred.provider]
        extra = _env_warning(envfile.write_back(s.secrets, env, secret), env)
    return await _probe_credential(request, cred_id, extra)


@router.post("/ajustes/cuentas/{cred_id}/eliminar")
async def cuenta_eliminar(request: Request, cred_id: int):
    s = _state(request)
    url = request.url_for("ajustes_cuentas")
    try:
        cred = s.creds.get(cred_id)
        linked = s.creds.env_credential(cred.provider)
        s.creds.delete(cred_id)
    except ValueError as exc:
        return _card(url, f"cuenta-{cred_id}", error=str(exc))
    s.events.add(actor=_actor(request), kind="config", summary=tn("Credential deleted: {label}", label=cred.label))
    msg = tr('"{label}" deleted', label=cred.label)
    if linked and linked.id == cred_id:
        env = ENV_TOKENS[cred.provider]
        msg = _with_env_warning(msg, envfile.write_back(s.secrets, env, None), env)
    return _card(url, "lista-cuentas", ok=msg)
