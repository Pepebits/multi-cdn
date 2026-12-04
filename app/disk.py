"""Free space where the database lives: with a full disk SQLite cannot commit, so nothing is
recorded and no alert goes out. Alert well before that (10 % free) and again near the end (5 %)."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import alerts
from .backup import db_path
from .i18n import N_, tn

INTERVAL = 600
LOW, CRITICAL = 0.10, 0.05
MARGIN = 0.02  # hysteresis: once alerted, back to normal only above 12 % (no alert on every crossing)
LOW_TEXT = N_("little free disk space")
CRITICAL_TEXT = N_("almost no free disk space: the database may stop saving")

Usage = Callable[[Path], Any]


def free(usage: Usage = shutil.disk_usage) -> tuple[int, int] | None:
    """(free bytes, total bytes) of the disk that holds the database; None if it cannot be read."""
    try:
        u = usage(db_path().resolve().parent)
    except OSError:
        return None
    return u.free, u.total


def level(usage: Usage = shutil.disk_usage) -> str | None:
    """None, "low" or "critical"."""
    space = free(usage)
    if space is None or not space[1]:
        return None
    ratio = space[0] / space[1]
    return "critical" if ratio < CRITICAL else "low" if ratio < LOW else None


async def check(state, now: datetime | None = None, usage: Usage = shutil.disk_usage) -> None:
    now = now or datetime.now(UTC)
    space = free(usage)
    if space is None or not space[1]:
        return  # cannot read it: neither a problem nor a recovery
    ratio = space[0] / space[1]
    previous = alerts.active(state, "disk").get("disk")
    if ratio >= LOW + (MARGIN if previous else 0):
        alerts.clear(state, "disk", tn("Free disk space is back to normal"), kind="config", now=now)
        return
    # It only gets worse: from "critical" back to "low" is not a new alert.
    current = "critical" if ratio < CRITICAL or (previous and previous.get("fp") == "critical") else "low"
    gb, pct = space[0] / 1e9, 100 * ratio
    alerts.problem(state, "disk", tn("Disk almost full: {gb:.1f} GB free ({pct:.0f} %). With a full disk the panel "
                                     "cannot record anything or send alerts. Free space on the server "
                                     "(docker image prune, old backups)", gb=gb, pct=pct),
                   fingerprint=current, now=now)
