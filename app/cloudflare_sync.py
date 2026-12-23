"""Reads the DNS zones on Cloudflare: when each one is due, what is kept of it and the alerts
when it cannot be read. The background tasks use it, and the engine right before a switch."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx

from . import alerts, scrub, zone_watch
from .engine import failover
from .i18n import tn
from .providers import backups
from .providers import cloudflare as cf
from .state import State

CF_READ_AFTER = timedelta(minutes=8)
CLOUDFLARE_INTERVAL_OPTIONS = (3600, 6 * 3600, 12 * 3600, 24 * 3600)  # Settings → Automatic switching
CF_RETRY = timedelta(minutes=5)       # after a failed read, until it alerts
CF_RETRY_SLOW = timedelta(hours=1)    # once alerted
CF_BEFORE_MATCH = timedelta(hours=3)  # before the switch for a match: time to replace a token that fails
CF_RECENT = timedelta(hours=6)        # a read this recent is enough for the match


def note_dns_moves(state: State) -> None:
    """Public DNS is checked every minute without calling Cloudflare: when it changes to something
    the last read of the zone does not explain (a change made by hand), that zone is read again."""
    for name, domain in state.inventory.domains.items():
        now = {h.name: r.provider for h in domain.hostnames
               if (r := state.resolutions.get(h.name)) and r.provider != "unresolved"}
        before = dict(state.cf_dns.get(name, ()))
        state.cf_dns[name] = tuple((before | now).items())
        for host, provider in now.items():
            live = state.cf_live.get(host)
            if live is None or before.get(host, provider) == provider:
                continue
            explained = {"cloudflare": not live["to_backup"], "other": live["to_backup"]}  # other: a flattened apex
            if not explained.get(provider, live.get("backup") == provider):
                state.cf_moved.add(name)


def _read_for(state: State, name: str) -> tuple:
    """What a read of the zone depends on: if any of it changes, the last one no longer counts."""
    d = state.inventory.domains[name]
    return (d.cloudflare_credential, d.zone_id, tuple(sorted((h.name, h.failover) for h in d.hostnames)),
            tuple(sorted(state.inventory.origin_ips)))


def _match_check_due(state: State, name: str, now: datetime) -> bool:
    """A match is close and the zone was not read lately: with a daily read, a token that stopped
    working would only show when the switch fails."""
    calendar, cfg, tried = state.calendar, state.inventory.domains[name], state.cf_tried_at.get(name)
    if calendar is None or calendar.is_stale(now) or tried is None or now - tried < CF_RECENT:
        return False
    if not failover.eligible(cfg) or not failover.ready_backups(cfg):
        return False
    ahead = failover.match_lead(state, cfg.priority) + CF_BEFORE_MATCH
    return any(m.kickoff - ahead <= now < m.kickoff for m in calendar.matches)


def cloudflare_due(state: State, now: datetime | None = None) -> set[str]:
    """The domains whose zone has to be read now: on the interval of Settings, or before it if its
    configuration changed, public DNS shows an unknown change, the last read failed or a match is close."""
    now = now or datetime.now(UTC)
    interval = timedelta(seconds=state.events.get_setting("cloudflare_interval"))
    alerted = {key for key, data in alerts.active(state, "cf_read:").items() if data["alerted"]}
    due = set()
    for name, domain in state.inventory.domains.items():
        if not domain.zone_id or not state.creds.secret(domain.cloudflare_credential):
            continue
        wait = interval
        if name in state.cf_sync_errors:
            wait = CF_RETRY_SLOW if f"cf_read:{domain.cloudflare_credential}" in alerted else CF_RETRY
        elif name in state.cf_moved:
            wait = CF_RETRY
        elif _match_check_due(state, name, now):
            wait = CF_RECENT
        tried = state.cf_tried_at.get(name)
        if tried is None or now - tried >= wait or state.cf_read_for.get(name) != _read_for(state, name):
            due.add(name)
    return due


async def sync_cloudflare(state: State) -> None:
    """Every minute: reads only the zones that are due (cloudflare_due), usually none."""
    if due := cloudflare_due(state):
        await refresh_cloudflare(state, only=due)
        return
    state.cf_sync_at = datetime.now(UTC)  # the loop is alive (heartbeat.liveness)
    if state.cf_sync_errors or alerts.active(state, "cf_read:"):
        check_cloudflare_read(state)


async def refresh_cloudflare(state: State, alert: bool = True, only: set[str] | None = None) -> None:
    """Lee los registros reales en Cloudflare (tipo, proxy, túnel) de los dominios con credencial.
    One request per zone (per 100 records) serves both this and the zone watch.
    alert=False: no alerts (the terminal, app.cli, reads too; only the panel alerts)."""
    changed = False
    zones: dict[tuple, list[dict]] = {}
    for name, domain in list(state.inventory.domains.items()):
        token = state.creds.secret(domain.cloudflare_credential)
        if not token or not domain.zone_id or (only is not None and name not in only):
            continue
        # Before asking, so that another task does not ask for the same.
        state.cf_tried_at[name], state.cf_read_for[name] = datetime.now(UTC), _read_for(state, name)
        zone_key = (domain.cloudflare_credential, domain.zone_id)
        try:
            if zone_key not in zones:
                zones[zone_key] = await cf.list_records(token, domain.zone_id)
            listed = cf.web_records(zones[zone_key])
            records = {r["name"]: r for r in listed}
            state.cf_sync_errors.pop(name, None)
            state.cf_outage.discard(name)
            state.cf_failing_since.pop(name, None)
            state.cf_moved.discard(name)
            # A + AAAA (o varios A) en un hostname que conmuta: Cloudflare no deja convertir uno en
            # CNAME mientras existan los otros, así que el cambio a un respaldo fallaría en pleno bloqueo.
            counts = Counter(r["name"] for r in listed)
            multi = sorted(h.name for h in domain.hostnames if h.failover and counts[h.name] > 1)
            state.cf_multi_records[name] = multi
            state.cf_ok_at[name] = datetime.now(UTC)
        except (RuntimeError, ValueError, httpx.HTTPError) as exc:  # ValueError: a 5xx HTML page, not JSON
            state.cf_sync_errors[name] = scrub.scrub_origin(str(exc) or type(exc).__name__)[:200]
            state.cf_failing_since.setdefault(name, datetime.now(UTC))
            if isinstance(exc, (cf.CloudflareUnavailable, httpx.TransportError)):
                state.cf_outage.add(name)
            else:
                state.cf_outage.discard(name)
            continue
        for h in domain.hostnames:
            r = records.get(h.name)
            if r:
                state.cf_live[h.name] = {"to_backup": bool(r.get("backup")), "backup": r.get("backup"),
                                         "target": r.get("cname_target")}
            # Solo mientras sigue en Cloudflare: si ya apunta a un respaldo, el registro actual no es el original.
            if r and r["proxied"] and (r["id"], r["origin_kind"], r["tunnel_target"], r["cname_target"]) != (
                    h.cloudflare_record_id, h.origin_kind, h.tunnel_target, h.cname_target):
                changed |= state.store.set_cloudflare_record(h.name, r["id"], r["origin_kind"], r["tunnel_target"], r["cname_target"])
        if alert:
            zone_watch.review(state, name, zones[zone_key])
    state.cf_sync_at = datetime.now(UTC)
    apply_cf_live(state)
    if changed:
        state.reload()
    if alert:
        check_cloudflare_read(state)


def check_cloudflare_read(state: State, now: datetime | None = None) -> None:
    """One alert per Cloudflare credential whose reads keep failing (after 8 min), and one when
    they work again: until then a switch to a backup CDN would fail too."""
    by_cred: dict[int, list[str]] = {}
    for name, domain in state.inventory.domains.items():
        if domain.cloudflare_credential and domain.zone_id and state.creds.secret(domain.cloudflare_credential):
            by_cred.setdefault(domain.cloudflare_credential, []).append(name)
    for cred_id, names in by_cred.items():
        try:
            label = state.creds.get(cred_id).label
        except ValueError:
            label = str(cred_id)
        failing = [n for n in names if n in state.cf_sync_errors]
        key = f"cf_read:{cred_id}"
        if failing and all(n in state.cf_outage for n in failing):
            # Their API is down (5xx page, timeout): the token is fine, nothing to fix on our side.
            alerts.problem(state, key, tn(
                'Cloudflare API is not answering for the credential "{label}" ({error}): {n} domain(s) affected. '
                "Switching would fail until it recovers; the sites keep working through Cloudflare",
                label=label, error=state.cf_sync_errors[failing[0]], n=len(failing)), after=CF_READ_AFTER,
                fingerprint="outage", now=now)
        elif failing:
            alerts.problem(state, key, tn(
                'Cloudflare cannot be read with the credential "{label}" ({error}): {n} domain(s) affected. '
                "Switching would fail; check the token in Settings",
                label=label, error=state.cf_sync_errors[failing[0]], n=len(failing)), after=CF_READ_AFTER,
                fingerprint="token", now=now)
        else:
            alerts.clear(state, key, lambda lasted, label=label: tn(
                'Cloudflare can be read again with the credential "{label}" (failing for {minutes} min)',
                label=label, minutes=alerts.minutes(lasted)), now=now)
    for key in alerts.active(state, "cf_read:"):  # credential no longer used by any domain: drop it
        if key.removeprefix("cf_read:") not in {str(c) for c in by_cred}:
            alerts.clear(state, key, now=now)


def apply_cf_live(state: State) -> None:
    """Cloudflare aplana el CNAME del dominio raíz: el DNS público solo muestra las IPs del respaldo.
    Si el registro real (API) es un CNAME sin proxy hacia un CDN de respaldo, ese hostname está en él."""
    for name, res in list(state.resolutions.items()):
        live = state.cf_live.get(name)
        if live and live["to_backup"] and res.provider == "other":
            provider = live.get("backup") or backups.by_target(live["target"])
            if provider:
                state.resolutions[name] = replace(res, provider=provider, cname=(live["target"] or "") + ".")
