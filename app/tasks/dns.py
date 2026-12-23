"""Checks public DNS, runs the engine with what it shows and follows each switch until DNS shows it."""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import UTC, datetime, timedelta

from .. import alerts
from ..cloudflare_sync import apply_cf_live, note_dns_moves, refresh_cloudflare
from ..engine import failover
from ..i18n import tn
from ..providers import backups
from ..signals import dnscheck
from ..state import State
from .blocks import check_block_transitions
from .cf_ranges import ensure_cf_ranges
from .loops import spawn

log = logging.getLogger("multicdn")


async def run_engine(state: State) -> None:
    """Un ciclo de la conmutación automática (no se solapan dos ciclos)."""
    if state.engine_lock.locked():
        return
    async with state.engine_lock:
        def recheck(domain: str, target: str, hostnames: list[str]):
            expect_dns(state, domain, target, hostnames)
            if os.environ.get("MULTICDN_OFFLINE") != "1":
                spawn(recheck_dns_soon(state, domain))
        await failover.evaluate(state, on_switched=recheck)


async def refresh_dns(state: State) -> None:
    await ensure_cf_ranges(state)
    hostnames = [h.name for d in state.inventory.domains.values() for h in d.hostnames]
    state.resolutions = await dnscheck.resolve_all(hostnames, state.cf_ranges, state.inventory.origin_ips)
    note_dns_moves(state)
    apply_cf_live(state)
    state.dns_checked_at = datetime.now(UTC)
    for name, domain in state.inventory.domains.items():
        ips = {ip for h in domain.hostnames if (r := state.resolutions.get(h.name)) and r.provider == "cloudflare" for ip in r.ips}
        state.engine.remember_ips(name, sorted(ips))
    check_block_transitions(state)
    check_propagation(state)
    await run_engine(state)
    check_exposure(state)


def check_exposure(state: State, now: datetime | None = None) -> None:
    """One alert while a hostname resolves to the origin IP (kept across restarts), and one
    when it no longer does."""
    now = now or datetime.now(UTC)
    for key in alerts.active(state, "exposed:"):
        hostname = key.removeprefix("exposed:")
        res = state.resolutions.get(hostname)
        if res is None:  # no longer in the inventory: nothing to recover from
            alerts.clear(state, key, now=now)
        elif res.provider != "origin" and res.provider != "unresolved":
            alerts.clear(state, key, tn("{hostname} no longer resolves to the origin IP", hostname=hostname),
                         domain=state.inventory.domain_of(hostname), now=now)
    for res in state.resolutions.values():
        if res.provider == "origin":
            alerts.problem(state, f"exposed:{res.hostname}", tn(
                "{hostname} resolves to the origin IP (Cloudflare proxy disabled)", hostname=res.hostname),
                domain=state.inventory.domain_of(res.hostname), now=now)


async def recheck_dns_soon(state: State, name: str) -> None:
    """Tras un cambio de CDN, comprobar el DNS público enseguida y unas cuantas veces más. Its zone
    on Cloudflare is read once: the record is already the new one."""
    for n, delay in enumerate((10, 20, 30, 60)):
        await asyncio.sleep(delay)
        try:
            if n == 0:
                await refresh_cloudflare(state, only={name})
            await refresh_dns(state)
        except Exception:
            log.exception("DNS re-check after a switch failed")


DNS_PROPAGATION_LIMIT = timedelta(minutes=30)


def expect_dns(state: State, domain: str, target: str, hostnames: list[str], now: datetime | None = None) -> None:
    """After a real switch: note where the public DNS should end up, to measure how long it takes."""
    if hostnames:
        state.pending_dns[domain] = (target, hostnames, now or datetime.now(UTC))


def _seconds(delta: timedelta) -> str:
    total = max(0, round(delta.total_seconds()))
    return f"{total} s" if total < 60 else f"{total // 60} min {total % 60:02d} s"


def check_propagation(state: State, now: datetime | None = None) -> None:
    """Records in the history how long public DNS took to show each switch, and alerts if it still
    does not after DNS_PROPAGATION_LIMIT (a record that did not change, a resolver stuck on it)."""
    now = now or datetime.now(UTC)
    for domain, (target, hostnames, since) in list(state.pending_dns.items()):
        seen = {(r.provider if (r := state.resolutions.get(h)) else None) for h in hostnames}
        cdn = backups.label(target)
        if seen == {target}:
            del state.pending_dns[domain]
            state.events.add(actor="auto", kind="verify", domain=domain, summary=tn(
                "Public DNS shows {domain} on {cdn} {time} after the switch", domain=domain, cdn=cdn,
                time=_seconds(now - since)))
        elif now - since > DNS_PROPAGATION_LIMIT:
            del state.pending_dns[domain]
            state.events.add(actor="auto", kind="alert", domain=domain, summary=tn(
                "Public DNS still does not show {domain} on {cdn} {minutes} min after the switch: check its "
                "records in Cloudflare", domain=domain, cdn=cdn, minutes=int(DNS_PROPAGATION_LIMIT.total_seconds() // 60)))
