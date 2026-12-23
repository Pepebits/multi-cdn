"""Settings → Plans and usage: the allowance of each backup CDN."""

from __future__ import annotations

import os

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse

from ... import usage as usage_mod
from ...i18n import tn, tr
from ...providers import backups
from ...tasks import (
    spawn,
)
from ...usage import refresh_usage
from ..common import (
    _actor,
    _card,
    _settings_page,
    _state,
)

router = APIRouter()


def _plans(s) -> dict[str, dict]:
    out = {}
    for key, pub in usage_mod.PUBLISHED.items():
        g = s.events.get_setting
        out[key] = {"published": pub, "allowance": usage_mod.allowance(s.events, key),
                    "quota_gb": g(f"{key}_quota_gb"), "requests_m": g(f"{key}_requests_m"),
                    "tls_domains": g(f"{key}_tls_domains") if pub.tls_domains is not None else None}
    return out


@router.get("/ajustes/planes", response_class=HTMLResponse)
async def ajustes_planes(request: Request):
    s = _state(request)
    accounts = {key: [u for u in s.usage.values() if u.provider == key] for key in usage_mod.PUBLISHED}
    return _settings_page(request, "planes", "ajustes_planes.html", plans=_plans(s), accounts=accounts,
                          has_creds={key: bool(s.creds.list(key)) for key in usage_mod.PUBLISHED})


@router.post("/ajustes/planes/cuota")
@router.post("/ajustes/notificaciones/cuota")  # before the plans tab
@router.post("/ajustes/operacion/cuota")  # before 0.3.1
async def cuota_guardar(request: Request, cdn: str = Form("gcore"), plan: int = Form(1),
                        quota_gb: int | None = Form(None), requests_m: int | None = Form(None),
                        tls_domains: int | None = Form(None), gcore_quota_gb: int | None = Form(None)):
    s = _state(request)
    provider = cdn
    url = request.url_for("ajustes_planes")
    if provider not in usage_mod.PUBLISHED or plan not in (0, 1):
        return _card(url, "planes", error=tr("Invalid option"))
    card = f"plan-{provider}"
    if gcore_quota_gb is not None:  # the form before plans: only Gcore's traffic
        quota_gb = gcore_quota_gb
    values = {"plan": plan, "quota_gb": quota_gb, "requests_m": requests_m,
              "tls_domains": tls_domains if usage_mod.PUBLISHED[provider].tls_domains is not None else None}
    try:
        for name, value in values.items():
            if value is not None:
                s.events.set_setting(f"{provider}_{name}", value)
    except ValueError as exc:
        return _card(url, card, error=tr("Quota: {error}", error=exc))
    a = usage_mod.allowance(s.events, provider)
    cdn = backups.label(provider)
    s.events.add(actor=_actor(request), kind="config",
                 summary=tn("{cdn} plan: {gb} GB a month", cdn=cdn, gb=a.traffic_gb)
                 + (" (" + tn("custom") + ")" if a.custom else ""))
    if os.environ.get("MULTICDN_OFFLINE") != "1":
        spawn(refresh_usage(s))
    return _card(url, card, ok=tr("{cdn} plan saved: {gb} GB per month", cdn=cdn, gb=a.traffic_gb))
