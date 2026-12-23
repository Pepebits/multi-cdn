"""Settings → Automatic switching: times, reading intervals, Globalping and the match calendar."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse

from ... import alerts, block_check, envparse
from ...engine import failover
from ...i18n import N_, tn, tnn, tr, trn
from ...providers import backups
from ...signals import globalping
from ...state import State
from ...cloudflare_sync import CLOUDFLARE_INTERVAL_OPTIONS
from ...tasks.calendar import forget_calendar_read, refresh_calendar
from ...tasks.feed import FEED_INTERVAL_OPTIONS, feed_interval, feed_mode
from ..common import (
    _actor,
    _card,
    _secret_save,
    _settings_page,
    _state,
    _with_env_warning,
)

router = APIRouter()


FEED_REASONS = {
    "feed": N_("feed failing"),
    "calendar": N_("no match calendar"),
    "backup": N_("domain on a backup CDN"),
    "blocks": N_("blocks underway"),
}


def feed_reason_text(s: State, now: datetime | None = None) -> str:
    """Why the feed is read at its current pace, for the pill on Settings → Automatic switching."""
    now = now or datetime.now(UTC)
    _seconds, reason = feed_mode(s, now)
    if reason is None:
        return tr("nothing going on")
    if reason == "match":
        match = s.calendar.active(now, max(failover.match_lead(s, p) for p in failover.PRIORITIES)) if s.calendar else None
        if match is None or match.kickoff <= now:
            return tr("match in progress")
        minutes = int((match.kickoff - now).total_seconds() // 60)
        return tr("match in {time}", time=f"{minutes // 60} h" if minutes >= 120 else f"{minutes} min")
    return tr(FEED_REASONS[reason])


def feed_option_label(seconds: int) -> str:
    if seconds == FEED_INTERVAL_OPTIONS[-1]:
        return tr("{minutes} min (default)", minutes=seconds // 60)
    return tr("{minutes} min", minutes=seconds // 60) if seconds % 60 == 0 else tr("{seconds} s", seconds=seconds)


def hours_label(seconds: int) -> str:
    text = trn("{n} hour", "{n} hours", seconds // 3600)
    return tr("{time} (default)", time=text) if seconds == CLOUDFLARE_INTERVAL_OPTIONS[-1] else text


GLOBALPING_REASONS = {
    "feed": N_("the block feed is not available"),
    "match": N_("match window"),
    "blocks": N_("blocks underway"),
    "open": N_("following a block it found"),
}


def globalping_view(s: State) -> dict:
    """The card of the second source of block data (app/block_check.py)."""
    now, on = datetime.now(UTC), block_check.interval(s)
    why = block_check.reason(s, now) if on else None
    return {
        "interval": on, "domains": len(block_check.domain_ips(s)), "why": tr(GLOBALPING_REASONS[why]) if why else None,
        "last": block_check.last_round(s) if on else None, "error": s.block_check.error,
        "token": s.secrets.status(block_check.TOKEN), "ips": globalping.MAX_IPS, "ips_token": globalping.MAX_IPS_TOKEN,
        "options": [(v, tr("Off") if v == 0 else tr("{minutes} min", minutes=v // 60)) for v in block_check.INTERVAL_OPTIONS],
    }


@router.get("/ajustes/cambio", response_class=HTMLResponse)
async def ajustes_cambio(request: Request):
    s = _state(request)
    eligible = [n for n, d in s.inventory.domains.items() if failover.eligible(d)]
    on_gcore = {n for n, d in s.inventory.domains.items()
                if any((r := s.resolutions.get(h.name)) and backups.is_backup(r.provider) for h in d.hostnames)}
    return _settings_page(
        request, "cambio", "ajustes_cambio.html", dry_run_env=s.dry_run_env, auto_on=failover.auto_enabled(s),
        auto_count=len(eligible), auto_on_gcore=len(on_gcore & set(eligible)),
        calendar=s.calendar, calendar_error=s.calendar_error, fd=s.secrets.status("football_data_token"),
        now=datetime.now(UTC),
        timings={p: {"match_lead": int(failover.match_lead(s, p).total_seconds() // 60),
                     "return_after": int(failover.return_after(s, p).total_seconds() // 60),
                     "default_lead": failover.DEFAULT_MATCH_LEAD[p], "default_wait": failover.DEFAULT_RETURN_AFTER[p]}
                 for p in failover.PRIORITIES},
        limits=failover.TIMING_LIMITS, feed_options=[(v, feed_option_label(v)) for v in FEED_INTERVAL_OPTIONS],
        feed_idle=s.events.get_setting("feed_interval"), feed_now=feed_interval(s, quiet=True),
        feed_why=feed_reason_text(s),
        cf_options=[(v, hours_label(v)) for v in CLOUDFLARE_INTERVAL_OPTIONS], cf_interval=s.events.get_setting("cloudflare_interval"),
        cf_read=max(s.cf_ok_at.values(), default=None), gp=globalping_view(s))


@router.post("/ajustes/cambio/tiempos")
@router.post("/ajustes/operacion/tiempos")  # before 0.3.1
async def tiempos_guardar(request: Request):
    """Antelación antes de un partido y espera sin bloqueos para volver, por prioridad."""
    s = _state(request)
    url = request.url_for("ajustes_cambio")
    form = await request.form()
    values = {}
    for kind, (lo, hi) in failover.TIMING_LIMITS.items():
        for p in failover.PRIORITIES:
            if form.get("reset"):
                values[(kind, p)] = failover.TIMING_DEFAULTS[kind][p]
                continue
            try:
                minutes = int(str(form.get(failover.timing_key(kind, p), "")))
            except ValueError:
                return _card(url, "tiempos", error=tr("Enter whole minutes"))
            if not lo <= minutes <= hi:
                return _card(url, "tiempos", error=tr("Times must be between {lo} and {hi} min", lo=lo, hi=hi))
            values[(kind, p)] = minutes
    for (kind, p), minutes in values.items():
        s.events.set_value(failover.timing_key(kind, p), str(minutes))
    summary = "; ".join(tn("{priority}: {lead} min before a match, back after {wait} min without blocks",
                           priority=tn(PRIORITY_NAME[p]), lead=values[("match_lead", p)], wait=values[("return_after", p)])
                        for p in failover.PRIORITIES)
    s.events.add(actor=_actor(request), kind="config", summary=tn("Switching times: {summary}", summary=summary))
    return _card(url, "tiempos", ok=tr("Default switching times restored") if form.get("reset") else tr("Switching times saved"))


PRIORITY_NAME = {"critical": N_("Critical"), "medium": N_("Medium"), "low": N_("Low")}


@router.post("/ajustes/cambio/feed")
@router.post("/ajustes/operacion/feed")  # before 0.3.1
async def feed_guardar(request: Request, seconds: str = Form("")):
    """Idle interval between block feed reads (ADR-001); the fast one (90 s) is fixed."""
    s = _state(request)
    url = request.url_for("ajustes_cambio")
    try:
        value = int(seconds)
    except ValueError:
        value = 0
    if value not in FEED_INTERVAL_OPTIONS:
        return _card(url, "feed", error=tr("Choose one of the listed intervals"))
    s.events.set_setting("feed_interval", value)
    s.events.add(actor=_actor(request), kind="config",
                 summary=tn("Block feed read every {seconds} s when nothing is going on", seconds=value))
    return _card(url, "feed", ok=tr("Feed interval saved"))


@router.post("/ajustes/cambio/cloudflare")
async def cloudflare_guardar(request: Request, seconds: str = Form("")):
    """How often the DNS zones are read on Cloudflare (cloudflare_sync.cloudflare_due)."""
    s = _state(request)
    url = request.url_for("ajustes_cambio")
    if seconds not in {str(v) for v in CLOUDFLARE_INTERVAL_OPTIONS}:
        return _card(url, "cloudflare", error=tr("Choose one of the listed intervals"))
    s.events.set_setting("cloudflare_interval", int(seconds))
    s.events.add(actor=_actor(request), kind="config",
                 summary=tnn("Cloudflare zones read every {n} hour", "Cloudflare zones read every {n} hours", int(seconds) // 3600))
    return _card(url, "cloudflare", ok=tr("Interval saved"))


@router.post("/ajustes/cambio/globalping")
async def globalping_guardar(request: Request, seconds: str = Form("")):
    """Second source of block data: off, or how often it measures while there is something to look for."""
    s = _state(request)
    url = request.url_for("ajustes_cambio")
    if seconds not in {str(v) for v in block_check.INTERVAL_OPTIONS}:
        return _card(url, "globalping", error=tr("Choose one of the listed intervals"))
    value = int(seconds)
    s.events.set_setting(block_check.SETTING, value)
    s.events.add(actor=_actor(request), kind="config",
                 summary=tn("Blocks checked with Globalping every {minutes} min, when there is a reason to", minutes=value // 60)
                 if value else tn("Block checks with Globalping turned off"))
    return _card(url, "globalping", ok=tr("Interval saved") if value else tr("Globalping turned off"))


def _globalping_token_changed(s: State) -> None:
    """What the last token could not do says nothing about this one."""
    s.block_check.retry_at = s.block_check.error = None
    alerts.forget(s, block_check.ALERT_API)


@router.post("/ajustes/cambio/globalping/token")
async def globalping_token_guardar(request: Request, token: str = Form("")):
    s = _state(request)
    url, token = request.url_for("ajustes_cambio"), token.strip()
    if not token or envparse.bad_chars(token) or not token.isascii():
        return _card(url, "globalping", error=tr("Enter the token"))
    reason = _secret_save(s, block_check.TOKEN, token)
    _globalping_token_changed(s)
    s.events.add(actor=_actor(request), kind="config", summary=tn("Globalping token saved"))
    try:
        await globalping.verify_token(s.http, token)
    except globalping.GlobalpingError as exc:
        msg = tr("Token saved, but Globalping does not answer properly: {error}", error=exc)
        return _card(url, "globalping", error=_with_env_warning(msg, reason, "GLOBALPING_TOKEN"))
    return _card(url, "globalping", ok=_with_env_warning(tr("Token saved and verified"), reason, "GLOBALPING_TOKEN"))


@router.post("/ajustes/cambio/globalping/token/quitar")
async def globalping_token_quitar(request: Request):
    s = _state(request)
    reason = _secret_save(s, block_check.TOKEN, None)
    _globalping_token_changed(s)
    s.events.add(actor=_actor(request), kind="config", summary=tn("Globalping token removed"))
    return _card(request.url_for("ajustes_cambio"), "globalping",
                 ok=_with_env_warning(tr("Globalping token removed"), reason, "GLOBALPING_TOKEN"))


@router.post("/ajustes/cambio/automatico")
@router.post("/ajustes/operacion/automatico")  # before 0.3.1
async def automatico_global(request: Request, enabled: str = Form("")):
    s = _state(request)
    on = enabled == "1"
    s.events.set_setting("auto_switch", int(on))
    s.events.add(actor=_actor(request), kind="config",
                 summary=tn("Automatic CDN switching enabled") if on else tn("Automatic CDN switching disabled for all domains"))
    return _card(request.url_for("ajustes_cambio"), "automatico",
                 ok=tr("Automatic switching enabled") if on else tr("Automatic switching disabled"))


@router.post("/ajustes/cambio/football-data")
@router.post("/ajustes/operacion/football-data")  # before 0.3.1
async def football_data_guardar(request: Request, token: str = Form("")):
    s = _state(request)
    url = request.url_for("ajustes_cambio")
    if not token.strip() or envparse.bad_chars(token.strip()):
        return _card(url, "calendario", error=tr("Enter the key"))
    reason = _secret_save(s, "football_data_token", token)
    s.events.add(actor=_actor(request), kind="config", summary=tn("football-data.org key saved"))
    forget_calendar_read(s, "football-data.org")  # verify the new key now
    await refresh_calendar(s)
    # If the refresh failed, s.calendar is the previous one: its status says nothing about this key.
    result = s.calendar_error or (s.calendar.sources.get("football-data.org") if s.calendar else None)
    if result == "ok" and s.calendar is not None:
        msg = tr("Key saved and verified · {n} matches in the calendar", n=len(s.calendar.matches))
        return _card(url, "calendario", ok=_with_env_warning(msg, reason, "FOOTBALL_DATA_TOKEN"))
    msg = tr("Key saved, but football-data.org is not responding properly: {result}", result=result)
    return _card(url, "calendario", error=_with_env_warning(msg, reason, "FOOTBALL_DATA_TOKEN"))


@router.post("/ajustes/cambio/football-data/quitar")
@router.post("/ajustes/operacion/football-data/eliminar")  # before 0.3.1
async def football_data_eliminar(request: Request):
    s = _state(request)
    reason = _secret_save(s, "football_data_token", None)
    s.events.add(actor=_actor(request), kind="config", summary=tn("football-data.org key removed"))
    forget_calendar_read(s, "football-data.org")
    alerts.clear(s, "calendar_source:football-data.org")
    await refresh_calendar(s)
    return _card(request.url_for("ajustes_cambio"), "calendario",
                 ok=_with_env_warning(tr("football-data.org key removed"), reason, "FOOTBALL_DATA_TOKEN"))
