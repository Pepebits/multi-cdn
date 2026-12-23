"""Checks the backup CDNs: the one serving a domain, and whether the others could."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from .. import alerts
from ..engine import rules, switching
from ..i18n import tn
from ..providers import backups
from ..state import State

BACKUP_READY_INTERVAL = 6 * 3600  # check prepared backups of domains still on Cloudflare
BACKUP_READY_RETRY = 600          # after a failure, look again soon; alert if it still fails
BACKUP_WATCH_AFTER = timedelta(minutes=4)  # alert on the second failed check in a row (5 min apart)


async def watch_backups(state: State, now: datetime | None = None) -> None:
    """While a domain is served by a backup CDN (public DNS), check every 5 min that it still serves
    it: the same checks as before a switch (resource active, edge resolves and answers HTTPS for each
    hostname). From the VPS this cannot see blocks inside Spanish ISPs, only the CDN failing for everyone."""
    for view in state.views():
        for provider in backups.BACKUPS:
            key = f"{provider}_serving:{view.name}"
            if view.status != provider:
                alerts.clear(state, key, now=now)  # not on this CDN: nothing to report
                continue
            cdn = backups.label(provider)
            problem = await switching.check_backup(state, view.name, provider)
            if problem:
                alerts.problem(state, key, tn("{cdn} is not serving {domain}: {problem}", cdn=cdn, domain=view.name,
                                              problem=problem),
                               domain=view.name, kind="error", after=BACKUP_WATCH_AFTER, now=now)
            else:
                alerts.clear(state, key, lambda lasted, name=view.name, cdn=cdn: tn(
                    "{cdn} serves {domain} again (it failed for {minutes} min)", cdn=cdn, domain=name,
                    minutes=alerts.minutes(lasted)), domain=view.name, now=now)


def backup_ready_interval(state: State) -> int:
    """Every 6 h; every 10 min while some domain failed its last check."""
    failing = any(problem for _, problem in state.backup_ready.values())
    return BACKUP_READY_RETRY if failing else BACKUP_READY_INTERVAL


async def check_backup_ready(state: State, name: str, provider: str, now: datetime | None = None) -> str | None:
    """Could this backup CDN serve the domain right now? The pre-switch checks (resource active,
    edge resolves, HTTPS answers with the real hostname, edge not blocked), without touching DNS."""
    problem = await switching.check_backup(state, name, provider)
    state.backup_ready[(name, provider)] = (now or datetime.now(UTC), problem)
    return problem


async def check_backup_readiness(state: State, now: datetime | None = None) -> None:
    """A drill without DNS changes: for each backup CDN a domain is prepared on and not served by,
    check that it would work, so a broken token, certificate or origin shows up before a match."""
    now = now or datetime.now(UTC)
    for view in state.views():
        cfg = state.inventory.domains[view.name]
        ready = rules.ready_backups(cfg)
        for provider in backups.BACKUPS:
            key = f"{provider}_ready:{view.name}"
            if provider not in ready or view.status == provider:
                alerts.clear(state, key, now=now)  # not prepared, or serving it (watch_backups covers it)
                state.backup_ready.pop((view.name, provider), None)
                continue
            cdn = backups.label(provider)
            problem = await check_backup_ready(state, view.name, provider, now)
            if problem:
                alerts.problem(state, key, tn("{cdn} could not serve {domain} if it had to switch now: {problem}",
                                              cdn=cdn, domain=view.name, problem=problem),
                               domain=view.name, after=timedelta(seconds=BACKUP_READY_RETRY - 60), now=now)
            else:
                alerts.clear(state, key, lambda lasted, name=view.name, cdn=cdn: tn(
                    "{cdn} is ready to serve {domain} again (it was failing for {minutes} min)", cdn=cdn, domain=name,
                    minutes=alerts.minutes(lasted)), domain=view.name, now=now)
