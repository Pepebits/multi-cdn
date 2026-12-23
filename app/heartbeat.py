"""Aviso externo si el panel deja de funcionar (plan §9.6), con healthchecks.io o compatible.

Cada 5 min el panel llama a la URL configurada si sus tareas siguen vivas; si alguna se ha
parado llama a <URL>/fail con el motivo. Si el panel se cuelga o el VPS cae, deja de llamar y
el servicio externo avisa al cumplirse el plazo. Configura allí: periodo 5 min, margen 10 min.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx

from .i18n import N_, tn

INTERVAL = 300
DNS_MAX = timedelta(minutes=5)
CF_MAX = timedelta(minutes=15)
FEED_WARN = timedelta(minutes=30)
STARTUP_GRACE = timedelta(minutes=3)  # /healthz answers 200 while the loops make their first round


@dataclass
class Beat:
    at: datetime
    ok: bool
    result: str      # "ok" o el error al llamar
    detail: str      # lo que se envió


ENGINE_MAX = timedelta(minutes=10)


def _engine_should_run(state) -> bool:
    from .engine import failover
    return failover.auto_enabled(state) and any(failover.eligible(d) for d in state.inventory.domains.values())


def _needs_cf(state) -> list[str]:
    return [n for n, d in state.inventory.domains.items() if d.cloudflare_credential and d.zone_id]


def liveness(state, now: datetime) -> list[str]:
    """The panel's own loops that have stopped: "dns", "cloudflare", "engine" (ADR-002)."""
    stale = []
    if state.dns_checked_at is None or now - state.dns_checked_at > DNS_MAX:
        stale.append("dns")
    if _needs_cf(state) and (state.cf_sync_at is None or now - state.cf_sync_at > CF_MAX):
        stale.append("cloudflare")
    # An engine that never completed a cycle (it fails from the start) counts from the start.
    ok_at = getattr(state, "engine_ok_at", None) or getattr(state, "started_at", None)
    if ok_at is not None and now - ok_at > ENGINE_MAX and _engine_should_run(state):
        stale.append("engine")
    return stale


STALE_TEXT = {
    "dns": N_("the DNS check has been stopped for more than 5 min"),
    "cloudflare": N_("reading Cloudflare has been stopped for more than 15 min"),
    "engine": N_("the switching engine has not completed a cycle for more than 10 min"),
}


CF_FAILING = N_("reading Cloudflare has been failing for more than 15 min")
FEED_OLD = N_("block feed without recent data")
FEED_STALE = N_("block feed answering with old data: automatic switching is not deciding")
CALENDAR_DOWN = N_("match calendar not available")
NOT_DELIVERED = {"telegram": N_("alerts are not being delivered by Telegram"),
                 "email": N_("alerts are not being delivered by email")}
NOT_DELIVERED_ANY = N_("alerts are not being delivered")
DRY_RUN = N_("dry run mode")
LIVE = N_("live mode")


def checks(state, now: datetime | None = None) -> tuple[list[str], list[str]]:
    """(failures, notes), untranslated (N_): only the panel's own tasks count as failures;
    what depends on third parties (feed, calendar) is a note. Translate with tr() to show them
    or tn() to send them."""
    now = now or datetime.now(UTC)
    stale = liveness(state, now)
    failures, notes = [STALE_TEXT[k] for k in stale], []
    if "cloudflare" not in stale:
        # The loop runs but its reads fail (token revoked, API down): a switch would fail too.
        since = getattr(state, "started_at", None)
        ok_at, failing = getattr(state, "cf_ok_at", {}), getattr(state, "cf_failing_since", {})
        # Never read: since the start. A good read, however old, is not a failure.
        first = {n: failing.get(n, now if n in ok_at else since) for n in _needs_cf(state)}
        if any(t is None or now - t > CF_MAX for t in first.values()):
            failures.append(CF_FAILING)
    from . import disk
    space = disk.level()
    if space == "critical":
        failures.append(disk.CRITICAL_TEXT)
    elif space == "low":
        notes.append(disk.LOW_TEXT)
    from .notifier import failing_channels
    for channel in failing_channels(state):  # this ping may be the only alert that gets out
        failures.append(NOT_DELIVERED.get(channel, NOT_DELIVERED_ANY))
    if state.feed is None or now - state.feed.fetched_at > FEED_WARN:
        notes.append(FEED_OLD)
    elif state.feed.is_stale(now):
        notes.append(FEED_STALE)
    if state.calendar_error:
        notes.append(CALENDAR_DOWN)
    notes.append(DRY_RUN if state.dry_run else LIVE)
    return failures, notes


def health(state, now: datetime | None = None) -> tuple[bool, list[str]]:
    """(¿funciona el panel?, mensajes en el idioma de los avisos) for the heartbeat."""
    failures, notes = checks(state, now)
    return not failures, [tn(x) for x in failures + notes]


async def beat(state, now: datetime | None = None) -> Beat | None:
    url = state.secrets.get("heartbeat_url")
    if not url:
        return None
    now = now or datetime.now(UTC)
    ok, messages = health(state, now)
    detail = "; ".join(messages)
    try:
        r = await state.client.post(url.rstrip("/") + ("" if ok else "/fail"), content=detail.encode(), timeout=15,
                                    follow_redirects=False)
        result = "ok" if r.status_code < 300 else f"HTTP {r.status_code}"  # a redirect is not followed: not delivered
    except httpx.HTTPError as exc:
        result = type(exc).__name__
    state.last_beat = Beat(now, ok, result, detail)
    return state.last_beat
