"""The panel's periodic tasks: what runs, how often and how long after the start."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import NamedTuple

from .. import block_check, disk, firewall_status, heartbeat, origin_health, summary
from ..backup_setup import renew_and_check
from ..cloudflare_sync import sync_cloudflare
from ..state import State
from ..usage import refresh_usage
from .backup_checks import backup_ready_interval, check_backup_readiness, watch_backups
from .calendar import refresh_calendar
from .dns import refresh_dns
from .feed import feed_interval, refresh_feed
from .loops import _delayed_loop, _loop
from .maintenance import check_firewall, daily_backup, prune_events, recheck_channels

HOUR = 3600


class Periodic(NamedTuple):
    run: Callable[[State], Awaitable[object]]
    every: float | Callable[[State], float]  # seconds, or what returns them after each run
    delay: int = 0                           # seconds after the start, not to compete with it


PERIODIC = (
    Periodic(refresh_calendar, HOUR),  # only checks: each source is asked when its own period is due
    Periodic(refresh_feed, feed_interval),
    Periodic(refresh_dns, 60),
    Periodic(sync_cloudflare, 60),     # only checks which zones are due: most rounds do not call Cloudflare
    Periodic(prune_events, 6 * HOUR),
    Periodic(renew_and_check, 24 * HOUR, delay=300),
    Periodic(refresh_usage, HOUR, delay=20),
    Periodic(daily_backup, 24 * HOUR, delay=600),
    Periodic(check_firewall, firewall_status.CHECK_INTERVAL.total_seconds()),
    Periodic(heartbeat.beat, 300, delay=120),
    Periodic(origin_health.check, 120, delay=15),
    Periodic(watch_backups, 300, delay=60),
    Periodic(check_backup_readiness, backup_ready_interval, delay=180),
    Periodic(summary.weekly_summary, summary.CHECK_INTERVAL, delay=240),
    Periodic(disk.check, disk.INTERVAL, delay=30),
    Periodic(recheck_channels, 600, delay=90),
    Periodic(block_check.check, block_check.CHECK_INTERVAL, delay=75),
)


def start(state: State) -> list[asyncio.Task]:
    """Starts every periodic task; the caller keeps them and cancels them at shutdown."""
    return [asyncio.create_task(_start(p, state)) for p in PERIODIC]


async def _start(p: Periodic, state: State) -> None:
    every = p.every
    interval = (lambda: every(state)) if callable(every) else every
    if p.delay:
        await _delayed_loop(p.delay, interval, p.run, state)
    else:
        await _loop(interval, p.run, state)
