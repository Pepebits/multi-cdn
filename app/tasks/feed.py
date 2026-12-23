"""Reads the block feed: how often, and the alerts when it fails or its data is old."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from .. import alerts, i18n
from ..engine import failover
from ..i18n import tn
from ..providers import backups
from ..signals import hayahora
from ..state import State
from .blocks import check_block_transitions
from .dns import run_engine

log = logging.getLogger("multicdn")


FEED_FAST = 90          # seconds between feed reads while something is going on (ADR-001)
FEED_INTERVAL_OPTIONS = (90, 120, 180, 300)  # idle interval, Settings → Automatic switching; never above 300 (is_stale: 10 min)
FEED_FAST_MASS = 10     # Cloudflare IPs blocked at ≥3 ISPs that already count as "something going on" (not validated)
FEED_DOWN_AFTER = timedelta(seconds=90)    # second failure in a row


async def refresh_feed(state: State, now: datetime | None = None) -> None:
    try:
        snapshot, etag = await hayahora.fetch_feed(state.http, state.feed_etag if state.feed else None)
        if snapshot is not None:
            fresh = state.feed if state.feed is not None and not state.feed.is_stale(now) else None
            hayahora.check_feed(snapshot, fresh)  # a broken feed must not read as "no blocks"
            state.feed = snapshot
        elif state.feed is not None:  # 304: same data, read just now
            state.feed.fetched_at = datetime.now(UTC)
        state.feed_etag = etag
        state.feed_error = None
    except Exception as exc:  # el feed no es oficial: nunca debe tumbar el controlador
        state.feed_error = f"{type(exc).__name__}: {exc}"
        log.warning("hayahora feed unavailable: %s", state.feed_error)
        # An isolated failure is retried in 90 s; alert from the second one in a row.
        error = str(exc) if isinstance(exc, hayahora.FeedFormatError) else type(exc).__name__
        alerts.problem(state, "feed_down", tn("Block feed unavailable ({error})", error=error),
                       after=FEED_DOWN_AFTER, now=now)
        return
    alerts.clear(state, "feed_down", lambda lasted: tn("Block feed available again (down {minutes} min)",
                                                       minutes=alerts.minutes(lasted)), now=now)
    check_stale_feed(state)
    check_block_transitions(state)
    await run_engine(state)


FEED_LOG_REASON = {"feed": "feed failing or stale", "calendar": "no match calendar", "match": "match window",
                   "backup": "serving from a backup CDN", "blocks": "blocks underway"}


def feed_mode(state: State, now: datetime | None = None) -> tuple[int, str | None]:
    """(seconds until the next feed read, why it is fast: feed | calendar | match | backup |
    blocks, or None when idle). ADR-001: 90 s while something is going on, else the idle
    interval from Settings → Automatic switching (300 s by default)."""
    now = now or datetime.now(UTC)
    calendar = state.calendar
    feed = state.feed
    reason = None
    if feed is None or state.feed_error or feed.is_stale(now):
        reason = "feed"
    elif calendar is None or calendar.is_stale(now):
        reason = "calendar"
    elif calendar.active(now, max(failover.match_lead(state, p) for p in failover.PRIORITIES)):
        reason = "match"
    elif any(backups.is_backup(r.provider) for r in state.resolutions.values()) \
            or any(state.engine.get(n).sim_backup for n in state.inventory.domains):
        reason = "backup"
    elif state.blocked_domains or feed.blocked_ips() >= FEED_FAST_MASS:
        reason = "blocks"
    idle = state.events.get_setting("feed_interval")
    return (FEED_FAST if reason else (idle if idle in FEED_INTERVAL_OPTIONS else FEED_INTERVAL_OPTIONS[-1])), reason


def feed_interval(state: State, now: datetime | None = None, *, quiet: bool = False) -> int:
    """Seconds until the next feed read (see feed_mode). Logs each change of mode."""
    seconds, reason = feed_mode(state, now)
    mode = "fast" if reason else "idle"
    if not quiet and mode != state.feed_mode:
        log.info("feed polling: every %s s (%s)", seconds, FEED_LOG_REASON.get(reason or "", "idle"))
        state.feed_mode = mode
    return seconds


def check_stale_feed(state: State, now: datetime | None = None) -> None:
    """El feed puede responder bien con datos viejos: entonces el motor no decide (ni va ni vuelve).
    Avisar al empezar y al terminar. Guardado como alerta (settings), así un reinicio no repite el aviso."""
    if state.feed is None:
        return
    if state.feed.is_stale(now):
        alerts.problem(state, "feed_stale", tn(
            "Block feed is answering with old data (last update {time}): automatic switching is not deciding",
            time=i18n.format_when(state.feed.last_update, i18n.notify_lang())), now=now)
    else:
        alerts.clear(state, "feed_stale", tn("Block feed up to date again"), now=now)
