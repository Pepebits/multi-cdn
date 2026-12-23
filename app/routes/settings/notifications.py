"""Settings → Notifications: alert channels, weekly summary, external heartbeat and language."""

from __future__ import annotations

import os
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ... import alerts, envparse, heartbeat, i18n, notify, public_host
from ...i18n import tn, tr
from ...managed_secrets import CREDENTIALS
from ..common import (
    _actor,
    _card,
    _env_warning,
    _secret_save,
    _settings_page,
    _state,
    _with_env_warning,
)

router = APIRouter()


@router.get("/ajustes/notificaciones", response_class=HTMLResponse)
async def ajustes_notificaciones(request: Request):
    s = _state(request)
    failures, notes = heartbeat.checks(s)
    return _settings_page(request, "notificaciones", "ajustes_notificaciones.html",
                          fields={f.name: f for f in s.secrets.all_status()}, beat=s.last_beat,
                          beat_failures=[tr(x) for x in failures], beat_notes=[tr(x) for x in notes],
                          notify_lang=i18n.notify_lang(),
                          weekly_summary=bool(s.events.get_setting("weekly_summary")))


@router.post("/ajustes/notificaciones/resumen")
async def resumen_semanal(request: Request, enabled: str = Form("")):
    s = _state(request)
    on = enabled == "1"
    s.events.set_setting("weekly_summary", int(on))
    s.events.add(actor=_actor(request), kind="config",
                 summary=tn("Weekly summary enabled") if on else tn("Weekly summary disabled"))
    return _card(request.url_for("ajustes_notificaciones"), "resumen",
                 ok=tr("Weekly summary enabled") if on else tr("Weekly summary disabled"))


CHANNELS = {"telegram": ("telegram_token", "telegram_chat_id"), "email": ("smtp_url", "alert_email_to")}
NOTIFY_FIELDS = {name for names in CHANNELS.values() for name in names}


@router.post("/ajustes/notificaciones/canal/{canal}")
async def canal_guardar(request: Request, canal: str):
    """Guarda todos los campos rellenos del canal; los vacíos conservan su valor actual."""
    s = _state(request)
    if canal not in CHANNELS:
        raise HTTPException(404)
    form = await request.form()
    saved, failed, failed_keys = [], None, []
    values = {name: str(form.get(name, "")).strip() for name in CHANNELS[canal]}
    if any(envparse.bad_chars(v) for v in values.values()):
        return _card(request.url_for("ajustes_notificaciones"), f"canal-{canal}", error=tr("Enter a value"))
    for name, value in values.items():
        if value:
            if reason := _secret_save(s, name, value):
                failed, failed_keys = reason, [*failed_keys, CREDENTIALS[name][1]]
            saved.append(CREDENTIALS[name][0])  # translated at use: tr()/tn() below
    url = request.url_for("ajustes_notificaciones")
    if not saved:
        return _card(url, f"canal-{canal}", error=tr("You have not entered any new value"))
    alerts.clear(s, f"notify:{canal}")  # new settings: the next delivery says whether it works
    s.events.add(actor=_actor(request), kind="config",
                 summary=tn("Notifications: {fields} updated", fields=", ".join(tn(x) for x in saved)))
    msg = tr("Saved: {fields}", fields=", ".join(tr(x) for x in saved))
    return _card(url, f"canal-{canal}", ok=_with_env_warning(msg, failed, ", ".join(failed_keys)))


@router.post("/ajustes/notificaciones/latido")
async def latido_guardar(request: Request, heartbeat_url: str = Form("")):
    s = _state(request)
    url = request.url_for("ajustes_notificaciones")
    value = heartbeat_url.strip()
    if not public_host.valid_url(value):
        return _card(url, "latido", error=tr("Paste the full ping URL (https://hc-ping.com/…)"))
    host = urlparse(value).hostname or ""
    if os.environ.get("MULTICDN_OFFLINE") != "1" and not await public_host.host_is_public(host, s.inventory.origin_ips):
        return _card(url, "latido", error=tr("The ping URL must point to a public server: {host} does not resolve to a public address",
                                             host=host))
    reason = _secret_save(s, "heartbeat_url", value)
    s.events.add(actor=_actor(request), kind="config", summary=tn("External heartbeat: URL updated"))
    return await _beat_now(request, _env_warning(reason, "MULTICDN_HEARTBEAT_URL"))


@router.post("/ajustes/notificaciones/latido/probar")
async def latido_probar(request: Request):
    return await _beat_now(request)


async def _beat_now(request: Request, warning: str = "") -> RedirectResponse:
    """Sends a heartbeat now and says how it went (plus `warning`, when saving left one)."""
    s = _state(request)
    url = request.url_for("ajustes_notificaciones")
    b = await heartbeat.beat(s)
    if b is None:
        msg, ok = tr("The external heartbeat URL is missing"), False
    elif b.result != "ok":
        msg, ok = tr("Could not send the heartbeat: {result}", result=b.result), False
    elif b.ok:
        msg, ok = tr("Heartbeat sent: all good"), True
    else:
        msg, ok = tr("Heartbeat sent: failure reported ({detail})", detail=b.detail), True
    if warning:
        msg = f"{msg.rstrip('.')}. {warning}"
    return _card(url, "latido", **({"ok": msg} if ok else {"error": msg}))


# Fixed paths before /ajustes/notificaciones/{name}: the first matching route wins.
@router.post("/ajustes/notificaciones/idioma")
@router.post("/ajustes/operacion/idioma")  # before 0.3.1
async def idioma_guardar(request: Request, lang: str = Form("")):
    """Language of history, alerts and terminal output (what is stored or sent)."""
    s = _state(request)
    url = request.url_for("ajustes_notificaciones")
    code = i18n.normalize(lang)
    if code is None:
        return _card(url, "idioma", error=tr("Language not available"))
    s.events.set_value("notify_lang", code)
    i18n.set_notify(code)
    s.events.add(actor=_actor(request), kind="config",
                 summary=tn("Language of history and alerts: {language}", language=i18n.LANGS[code]))
    return _card(url, "idioma", ok=tr("Language of history and alerts saved: {language}", language=i18n.LANGS[code]))


def _field_card(name: str) -> str:
    return "latido" if name == "heartbeat_url" else ("canal-telegram" if name.startswith("telegram") else "canal-email")


@router.post("/ajustes/notificaciones/{name}")
async def notificacion_guardar(request: Request, name: str, value: str = Form("")):
    s = _state(request)
    if name not in NOTIFY_FIELDS:
        raise HTTPException(404)
    url = request.url_for("ajustes_notificaciones")
    if not value.strip() or envparse.bad_chars(value.strip()):
        return _card(url, _field_card(name), error=tr("Enter a value"))
    reason = _secret_save(s, name, value)
    alerts.clear(s, "notify:" + next(c for c, names in CHANNELS.items() if name in names))
    s.events.add(actor=_actor(request), kind="config", summary=tn("Notifications: {fields} updated", fields=tn(CREDENTIALS[name][0])))
    return _card(url, _field_card(name), ok=_with_env_warning(tr("{field} saved", field=tr(CREDENTIALS[name][0])),
                                                              reason, CREDENTIALS[name][1]))


@router.post("/ajustes/notificaciones/{name}/eliminar")
async def notificacion_eliminar(request: Request, name: str):
    s = _state(request)
    if name not in NOTIFY_FIELDS | {"heartbeat_url"}:
        raise HTTPException(404)
    reason = _secret_save(s, name, None)
    s.events.add(actor=_actor(request), kind="config", summary=tn("Notifications: {field} removed", field=tn(CREDENTIALS[name][0])))
    return _card(request.url_for("ajustes_notificaciones"), _field_card(name),
                 ok=_with_env_warning(tr("{field} removed", field=tr(CREDENTIALS[name][0])), reason, CREDENTIALS[name][1]))


@router.post("/ajustes/notificaciones/probar/{canal}")
async def notificacion_probar(request: Request, canal: str):
    s = _state(request)
    try:
        if canal == "telegram":
            token = s.secrets.get("telegram_token")
            ok, msg = await notify.verify_telegram(token, s.secrets.get("telegram_chat_id")) if token else (False, tr("The bot token is missing"))
        elif canal == "email":
            smtp = s.secrets.get("smtp_url")
            ok, msg = await notify.verify_smtp(smtp) if smtp else (False, tr("The SMTP server is missing"))
        else:
            raise HTTPException(404)
    except httpx.HTTPError as exc:
        ok, msg = False, tr("Network error: {error}", error=type(exc).__name__)
    if ok:
        alerts.clear(s, f"notify:{canal}", tn("Alerts can be delivered by {channel} again", channel=canal.capitalize()),
                     kind="verify")
    return _card(request.url_for("ajustes_notificaciones"), f"canal-{canal}", **({"ok": msg} if ok else {"error": msg}))
