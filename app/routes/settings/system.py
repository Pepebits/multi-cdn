"""Settings → System: error reporting, history retention, the secrets file and downloads."""

from __future__ import annotations

import asyncio
import os
from urllib.parse import urlparse

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse

from ... import envfile, error_reporting, public_host
from ...env_sync import env_mismatches
from ...i18n import N_, tn, tr, trn
from ..common import (
    _actor,
    _card,
    _secret_save,
    _settings_page,
    _state,
    _with_env_warning,
)

router = APIRouter()


@router.get("/ajustes/sistema", response_class=HTMLResponse)
async def ajustes_sistema(request: Request):
    s = _state(request)
    return _settings_page(
        request, "sistema", "ajustes_sistema.html", key_on_disk=s.secrets.key_on_disk,
        ev_stats=s.events.stats(), ev_days=s.events.get_setting("events_max_days"),
        ev_rows=s.events.get_setting("events_max_rows"), error_reporting=error_reporting.status(),
        dsn=s.secrets.status("sentry_dsn"), env_file=envfile.status(s.secrets), env_mismatches=env_mismatches(s),
        env_managed=sorted(envfile.MANAGED), secrets_display=envfile.DISPLAY)


DSN_PROBLEMS = {
    "shape": N_("That is not a DSN: copy it from the project's settings (https://key@host/project)"),
    "https": N_("The DSN must use https"),
    "host": N_("The DSN must point to a public server name, not an IP address or a local name"),
}


@router.post("/ajustes/sistema/errores")
async def errores_guardar(request: Request, dsn: str = Form("")):
    s = _state(request)
    url = request.url_for("ajustes_sistema")
    value = dsn.strip()
    if not value:
        return _card(url, "errores", error=tr("Paste the DSN"))
    if problem := error_reporting.dsn_problem(value):
        return _card(url, "errores", error=tr(DSN_PROBLEMS[problem]))
    host = urlparse(value).hostname or ""
    if os.environ.get("MULTICDN_OFFLINE") != "1" and not await public_host.host_is_public(host, s.inventory.origin_ips):
        return _card(url, "errores", error=tr("The DSN must point to a public server: {host} does not resolve to a public address",
                                              host=host))
    reason = _secret_save(s, "sentry_dsn", value)
    await asyncio.to_thread(error_reporting.reconfigure, value)  # closes the previous client: may wait
    s.events.add(actor=_actor(request), kind="config", summary=tn("Error reporting DSN updated"))
    return _card(url, "errores", ok=_with_env_warning(tr("Error reporting DSN saved"), reason, "MULTICDN_SENTRY_DSN"))


@router.post("/ajustes/sistema/errores/quitar")
async def errores_quitar(request: Request):
    s = _state(request)
    reason = _secret_save(s, "sentry_dsn", None)
    await asyncio.to_thread(error_reporting.reconfigure, None)
    s.events.add(actor=_actor(request), kind="config", summary=tn("Error reporting DSN removed"))
    return _card(request.url_for("ajustes_sistema"), "errores",
                 ok=_with_env_warning(tr("Error reporting is off: nothing is sent"), reason, "MULTICDN_SENTRY_DSN"))


@router.post("/ajustes/sistema/errores/probar")
async def errores_probar(request: Request):
    url = request.url_for("ajustes_sistema")
    event_id = await asyncio.to_thread(error_reporting.send_test)  # waits up to 5 s for it to leave
    if not event_id:
        return _card(url, "errores", error=tr("Error reporting is off: save a DSN first"))
    return _card(url, "errores", ok=tr("Test error sent · event {id}", id=event_id))


@router.post("/ajustes/sistema/retencion")
@router.post("/ajustes/operacion/retencion")  # before 0.3.1
async def retencion_guardar(request: Request, events_max_days: int = Form(...), events_max_rows: int = Form(...)):
    s = _state(request)
    url = request.url_for("ajustes_sistema")
    try:
        s.events.set_setting("events_max_days", events_max_days)
        s.events.set_setting("events_max_rows", events_max_rows)
    except ValueError as exc:
        return _card(url, "mantenimiento", error=tr("Retention: {error}", error=exc))
    deleted = s.events.prune()
    s.events.add(actor=_actor(request), kind="config",
                 summary=tn("History retention: {days} days, at most {rows} events", days=events_max_days, rows=events_max_rows))
    return _card(url, "mantenimiento", ok=trn("Retention saved · {n} old event deleted",
                                              "Retention saved · {n} old events deleted", deleted))


@router.get("/ajustes/ficha-emergencia.txt")
async def ficha_emergencia(request: Request):
    from ...emergency import sheet
    return PlainTextResponse(
        sheet(_state(request).inventory, tr), media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="multicdn-emergency-sheet.txt"'},
    )


@router.get("/ajustes/inventario.yaml")
async def exportar(request: Request):
    return PlainTextResponse(
        _state(request).store.export_yaml(), media_type="application/yaml",
        headers={"Content-Disposition": 'attachment; filename="inventory.yaml"'},
    )
