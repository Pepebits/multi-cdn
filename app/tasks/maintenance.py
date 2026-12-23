"""Housekeeping: the daily database copy, history retention, the firewall and failing alert channels."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime

from .. import alerts
from ..i18n import tn
from ..state import State

log = logging.getLogger("multicdn")


async def recheck_channels(state: State) -> None:
    """While a channel's last delivery failed, try it every 10 min: with no new alert to send,
    its open problem (and the heartbeat failure) would otherwise last until the next one."""
    from .. import notify
    from ..notifier import failing_channels
    for channel in failing_channels(state):
        try:
            if channel == "telegram":
                ok, _ = await notify.verify_telegram(state.secrets.get("telegram_token") or "",
                                                     state.secrets.get("telegram_chat_id"))
            else:
                ok, _ = await notify.verify_smtp(state.secrets.get("smtp_url") or "")
        except Exception as exc:
            log.info("%s still failing: %s", channel, type(exc).__name__)
            continue
        if ok:
            alerts.clear(state, f"notify:{channel}", tn("Alerts can be delivered by {channel} again",
                                                         channel=channel.capitalize()), kind="verify")


async def check_firewall(state: State) -> None:
    from .. import firewall_status
    firewall_status.check(state)


async def daily_backup(state: State, now: datetime | None = None) -> None:
    """The daily copy of the database, checked right after: a copy nobody can restore is no copy."""
    from ..backup import backup, verify
    try:
        path = await asyncio.to_thread(backup)
        problem = await asyncio.to_thread(verify, path)
    except Exception as exc:  # disk full, permissions…: alert instead of only logging
        path, problem = None, f"{type(exc).__name__}: {exc}"
    if problem:
        log.error("backup failed: %s", problem)
        alerts.problem(state, "backup", tn("The daily database backup failed: {problem}", problem=problem[:200]),
                       kind="error", now=now)
        return
    log.info("backup: %s (verified)", path)
    alerts.clear(state, "backup", tn("The daily database backup works again"), kind="alert", now=now)


async def prune_events(state: State) -> None:
    deleted = state.events.prune()
    if deleted:
        log.info("retention: %s old events deleted", deleted)
