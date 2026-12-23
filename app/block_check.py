"""A second opinion on ISP blocks: tests from real home connections (signals/globalping.py).

Off by default (Settings → Automatic switching). It only observes: it alerts about a block that the
hayahora feed does not show and says on the domain page whether both agree. The engine never reads
any of this, so it cannot switch a domain.

It measures only when there is something to look for (`reason`), and only the Cloudflare IPs of the
domains with automatic switching.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import UTC, datetime, timedelta
from typing import NamedTuple

from . import alerts
from .engine import failover
from .i18n import tn
from .providers import backups, edge
from .signals import globalping as gp
from .signals.hayahora import ISPS
from .tasks.feed import FEED_FAST_MASS

log = logging.getLogger("multicdn")

CHECK_INTERVAL = 60  # only looks whether a round is due
INTERVAL_OPTIONS = (0, 600, 900, 1800, 3600)  # 0: off
SETTING = "globalping_interval"
TOKEN = "globalping_token"  # optional (secrets_store.CREDENTIALS)
LAST_ROUND = "globalping_last"  # settings key: a restart does not measure again before time
ALERT_API = "globalping_api"
ALERT_BLOCK = "globalping_block:"  # + domain
API_DOWN_AFTER = timedelta(minutes=45)
KEEP_BLOCKED = timedelta(hours=1)  # a round without enough data does not undo a block just seen
ROUNDS = 2  # in a row, to say that a block is over or that the feed is wrong


def interval(state) -> int:
    value = state.events.get_setting(SETTING)
    return value if value in INTERVAL_OPTIONS else 0


def per_round(state) -> int:
    return gp.ips_per_round(interval(state), bool(state.secrets.get(TOKEN)))


def _feed_ok(state, now: datetime) -> bool:
    return state.feed is not None and not state.feed.is_stale(now)


def domain_ips(state) -> dict[str, list[str]]:
    """The Cloudflare IPv4s of each domain with automatic switching. Whatever the DNS said, an address
    outside Cloudflare's ranges, or the origin's, never leaves the panel."""
    known = state.engine.known_ips()
    out = {}
    for name, cfg in state.inventory.domains.items():
        if not failover.eligible(cfg) or not any(h.failover for h in cfg.hostnames):
            continue
        ips = [ip for ip in known.get(name, []) if ip not in state.inventory.origin_ips
               and (addr := ipaddress.ip_address(ip)).version == 4 and any(addr in net for net in state.cf_ranges)]
        if ips:
            out[name] = ips
    return out


def reason(state, now: datetime) -> str | None:
    """Why it is worth measuring now: feed | match | blocks | open (a block it found itself)."""
    if state.feed_error if state.feed is None else state.feed.is_stale(now):
        return "feed"
    calendar = state.calendar
    if calendar is not None and not calendar.is_stale(now) \
            and calendar.active(now, max(failover.match_lead(state, p) for p in failover.PRIORITIES)):
        return "match"
    if state.blocked_domains or (state.feed is not None and state.feed.blocked_ips() >= FEED_FAST_MASS):
        return "blocks"
    return "open" if alerts.active(state, ALERT_BLOCK) else None


def last_round(state) -> datetime | None:
    try:
        return datetime.fromisoformat(state.events.get_value(LAST_ROUND) or "")
    except ValueError:
        return None


def _due(state, now: datetime) -> bool:
    if state.block_check.retry_at is not None and now < state.block_check.retry_at:
        return False
    last = last_round(state)
    return last is None or now - last >= timedelta(seconds=interval(state))


async def check(state, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    watch = state.block_check
    if not interval(state):
        alerts.forget(state, ALERT_API)
        alerts.forget(state, ALERT_BLOCK)
        state.block_check = gp.Watch()
        return
    domains = domain_ips(state)
    _forget_unused(state, domains)
    if not domains or reason(state, now) is None:
        alerts.forget(state, ALERT_API)  # nothing to measure: whether the API works does not matter now
        watch.error = None
        return
    if not _due(state, now):
        return
    state.events.set_value(LAST_ROUND, now.isoformat())  # before asking: a failure is not repeated every minute
    every = {ip for ips in domains.values() for ip in ips}
    never = datetime.min.replace(tzinfo=UTC)
    turn = sorted(every, key=lambda ip: (watch.measured_at.get(ip, never), ip))[:per_round(state)]
    measured, error = await _round(state, turn, now)
    if error is None:
        watch.error = watch.retry_at = None
        alerts.clear(state, ALERT_API, lambda lasted: tn("Globalping is answering again (failing for {minutes} min)",
                                                         minutes=alerts.minutes(lasted)), now=now)
    else:
        log.warning("Globalping: %s", error)
        watch.error = str(error)
        watch.retry_at = now + timedelta(seconds=min(error.retry_after, 3600)) if error.retry_after else None
        alerts.problem(state, ALERT_API, tn("Globalping is not answering ({error}): there is no second source of block data. "
                                            "Automatic switching is not affected", error=str(error)),
                       after=API_DOWN_AFTER, now=now)
    _review(state, domains, measured, now)


def _forget_unused(state, domains: dict[str, list[str]]) -> None:
    """Domains that no longer have automatic switching and IPs that Cloudflare no longer gives them."""
    for key in alerts.active(state, ALERT_BLOCK):
        if key.removeprefix(ALERT_BLOCK) not in domains:
            alerts.clear(state, key)
    watch, used = state.block_check, {ip for ips in domains.values() for ip in ips}
    watch.readings = {ip: r for ip, r in watch.readings.items() if ip in used}
    watch.measured_at = {ip: at for ip, at in watch.measured_at.items() if ip in used}
    watch.disputed = {key: n for key, n in watch.disputed.items() if key[0] in used}


async def _server_reaches(ip: str) -> bool:
    """The same test from the panel's server, which is not on a home connection: free, and it tells
    a block from Cloudflare failing for everyone."""
    try:
        return (await edge.probe_edge(ip, gp.SNI, 8, cdn="Cloudflare"))[0]
    except Exception:
        return False


async def _round(state, ips: list[str], now: datetime) -> tuple[set[str], gp.GlobalpingError | None]:
    """Measures the IPs from the same probes and stores the verdicts. The control target is only
    measured if some test failed. Returns the IPs measured and the error that cut the round short."""
    seen: list[tuple[str, gp.Measurement]] = []
    token = state.secrets.get(TOKEN)
    error = None
    healthy: list[bool] | None = None
    suspicious: set[str] = set()
    try:
        for ip in ips:
            seen.append((ip, await gp.measure(state.http, ip, seen[0][1].id if seen else None, token)))
        suspicious = {ip for ip, m in seen if any(p.outcome in (gp.FAILED, gp.INTERCEPTED) for p in m.probes)}
        if suspicious:
            control = await gp.measure(state.http, gp.CONTROL, seen[0][1].id, token)
            healthy = [p.outcome == gp.OK for p in control.probes]
    except gp.GlobalpingError as exc:
        error = exc
    for ip, m in seen:
        control_ok = healthy if healthy is not None and len(healthy) == len(m.probes) else None
        found = gp.verdicts(m.probes, control_ok, control_ok is not None and ip in suspicious and await _server_reaches(ip))
        _store(state, ip, found, now)
    return {ip for ip, _m in seen}, error


def _store(state, ip: str, found: dict[str, str], now: datetime) -> None:
    watch = state.block_check
    before = watch.readings.get(ip, {})
    watch.measured_at[ip] = now
    readings = {}
    for isp, verdict in found.items():
        old = before.get(isp)
        if verdict == gp.UNKNOWN and old and old[0] == gp.BLOCKED and now - old[1] < KEEP_BLOCKED:
            readings[isp] = old
        else:
            readings[isp] = (verdict, now)
        in_feed = state.feed.state(ip, isp) if _feed_ok(state, now) else None
        if in_feed and in_feed.blocked and verdict == gp.CLEAR:
            watch.disputed[(ip, isp)] = watch.disputed.get((ip, isp), 0) + 1
        elif verdict != gp.UNKNOWN or not (in_feed and in_feed.blocked):
            watch.disputed.pop((ip, isp), None)
    watch.readings[ip] = readings


def _review(state, domains: dict[str, list[str]], measured: set[str], now: datetime) -> None:
    """Alerts once when it sees a block that the feed does not show for the domain, and once when it is over."""
    watch, feed_ok = state.block_check, _feed_ok(state, now)
    status = {view.name: view.status for view in state.views()}
    for name, ips in domains.items():
        key = ALERT_BLOCK + name
        readings = {ip: watch.readings.get(ip, {}) for ip in ips}
        isps = [label for isp, label in ISPS.items()
                if any(r.get(isp, (None,))[0] == gp.BLOCKED for r in readings.values())]
        if isps:
            watch.clear_rounds.pop(name, None)
            if feed_ok and any((s := state.feed.state(ip, isp)) and s.blocked for ip in ips for isp in ISPS):
                alerts.clear(state, key, now=now)  # the feed has it: its own alert is enough
                continue
            if not feed_ok:
                why = tn("the block feed is not available")
            elif not any(state.feed.monitored(ip) for ip in ips):
                why = tn("the block feed does not cover its Cloudflare IPs")
            else:
                why = tn("the block feed shows no block")
            where = (tn("It is already served by {cdn}", cdn=backups.label(status[name]))
                     if backups.is_backup(status.get(name)) else
                     tn("Automatic switching does not act on this source: consider switching it by hand"))
            alerts.problem(state, key, tn("Globalping sees the Cloudflare IPs of {domain} blocked at {isps}, and {why}. {where}",
                                          domain=name, isps=", ".join(isps), why=why, where=where), domain=name, now=now)
        elif alerts.active(state, key) and any(v == gp.CLEAR for ip in measured & set(ips)
                                               for v, _at in readings[ip].values()):
            watch.clear_rounds[name] = watch.clear_rounds.get(name, 0) + 1
            if watch.clear_rounds[name] >= ROUNDS:
                del watch.clear_rounds[name]
                alerts.clear(state, key, tn("Globalping no longer sees the Cloudflare IPs of {domain} blocked", domain=name),
                             domain=name, now=now)


class Cell(NamedTuple):
    pill: str  # blocked | free | nodata (_macros.isp_pill)
    note: str | None  # agrees | disputed | missing (the feed does not show it)


class Table(NamedTuple):
    ips: list[str]
    rows: list[tuple[str, list[Cell]]]  # ISP -> one cell per IP
    at: datetime


def table(state, name: str, now: datetime | None = None) -> Table | None:
    """The last tests of a domain's IPs next to the feed, for its page. None if there are none."""
    now = now or datetime.now(UTC)
    watch = state.block_check
    ips = [ip for ip in state.engine.get(name).cf_ips if ip in watch.readings]
    if not interval(state) or not ips:
        return None

    def cell(ip: str, isp: str) -> Cell:
        verdict = watch.readings[ip].get(isp, (gp.UNKNOWN, now))[0]
        in_feed = state.feed.state(ip, isp) if _feed_ok(state, now) else None
        if verdict == gp.BLOCKED:
            return Cell("blocked", None if not _feed_ok(state, now) else "agrees" if in_feed and in_feed.blocked else "missing")
        if verdict == gp.CLEAR:
            return Cell("free", "disputed" if watch.disputed.get((ip, isp), 0) >= ROUNDS else None)
        return Cell("nodata", None)

    return Table(ips, [(label, [cell(ip, isp) for ip in ips]) for isp, label in ISPS.items()],
                 max(watch.measured_at[ip] for ip in ips))
