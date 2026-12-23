"""Keeps Cloudflare's published IP ranges, which tell who serves a hostname in public DNS."""

from __future__ import annotations

import ipaddress
import json
import logging
from datetime import UTC, datetime, timedelta

from .. import alerts
from ..i18n import tn
from ..signals import dnscheck
from ..state import State

log = logging.getLogger("multicdn")


CF_RANGES_KEY = "cf_ranges"
CF_RANGES_EVERY = timedelta(hours=24)
CF_RANGES_RETRY = timedelta(hours=1)
CF_RANGES_ALERT = timedelta(days=3)  # the saved or embedded list still works: only say so if it lasts


def _saved_cf_ranges(state: State):
    raw = state.events.get_value(CF_RANGES_KEY)
    if not raw:
        return None
    try:
        data = json.loads(raw)
        nets = dnscheck.parse_ranges(data["ranges"])
        at = datetime.fromisoformat(data["at"])
        if sum(isinstance(n, ipaddress.IPv4Network) for n in nets) < dnscheck.MIN_IPV4_RANGES or at.tzinfo is None:
            return None
        return nets, at
    except (ValueError, KeyError, TypeError):
        return None


async def ensure_cf_ranges(state: State, now: datetime | None = None, alert: bool = True) -> None:
    """Cloudflare's IP ranges: the last good list (saved) or the embedded one at once, then a
    download every 24 h (every hour while it fails). Never leaves the list empty."""
    now = now or datetime.now(UTC)
    if not state.cf_ranges:
        saved = _saved_cf_ranges(state)
        state.cf_ranges, state.cf_ranges_at = saved if saved else (dnscheck.fallback_ranges(), None)
    if state.cf_ranges_tried_at is not None:
        ok = state.cf_ranges_at is not None and state.cf_ranges_at >= state.cf_ranges_tried_at
        if now - state.cf_ranges_tried_at < (CF_RANGES_EVERY if ok else CF_RANGES_RETRY):
            return
    state.cf_ranges_tried_at = now
    try:
        nets = await dnscheck.fetch_cloudflare_ranges(state.http)
    except Exception as exc:
        log.warning("Cloudflare IP ranges not downloaded (keeping %d known ranges): %s: %s",
                    len(state.cf_ranges), type(exc).__name__, exc)
        if alert:
            alerts.problem(state, "cf_ranges", tn("Cloudflare's IP ranges have not been downloaded for days: the panel "
                                                  "keeps using the last known list"), after=CF_RANGES_ALERT, now=now)
        return
    state.cf_ranges, state.cf_ranges_at = nets, now
    state.events.set_value(CF_RANGES_KEY, json.dumps({"at": now.isoformat(), "ranges": [str(n) for n in nets]}))
    if alert:
        alerts.clear(state, "cf_ranges", now=now)
