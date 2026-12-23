"""Tareas periódicas del controlador: leer el feed, el DNS, Cloudflare y el calendario, avisar
de bloqueos y lanzar el motor de conmutación. `main.lifespan` las arranca con `_loop`."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
from collections import Counter
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx

from . import alerts, error_reporting, event_codes, i18n, zone_watch
from .engine import failover
from .i18n import tn, tnn
from .providers import backups
from .providers import cloudflare as cf
from .signals import calendar as match_calendar
from .signals import dnscheck, hayahora
from .state import State

log = logging.getLogger("multicdn")
_background: set[asyncio.Task] = set()


def spawn(coro) -> asyncio.Task:
    """create_task that keeps a reference until it ends: the event loop holds only a weak one,
    so an unreferenced task can be collected before it finishes."""
    task = asyncio.create_task(coro)
    _background.add(task)
    task.add_done_callback(_background.discard)
    return task
FEED_FAST = 90          # seconds between feed reads while something is going on (ADR-001)
FEED_INTERVAL_OPTIONS = (90, 120, 180, 300)  # idle interval, Settings → Automatic switching; never above 300 (is_stale: 10 min)
FEED_FAST_MASS = 10     # Cloudflare IPs blocked at ≥3 ISPs that already count as "something going on" (not validated)
FEED_DOWN_AFTER = timedelta(seconds=90)    # second failure in a row
CF_READ_AFTER = timedelta(minutes=8)
DNS_INTERVAL = 60
CF_SYNC_INTERVAL = 60   # only checks which zones are due: most rounds do not call Cloudflare
CLOUDFLARE_INTERVAL_OPTIONS = (3600, 6 * 3600, 12 * 3600, 24 * 3600)  # Settings → Automatic switching
CF_RETRY = timedelta(minutes=5)       # after a failed read, until it alerts
CF_RETRY_SLOW = timedelta(hours=1)    # once alerted
CF_BEFORE_MATCH = timedelta(hours=3)  # before the switch for a match: time to replace a token that fails
CF_RECENT = timedelta(hours=6)        # a read this recent is enough for the match
PRUNE_INTERVAL = 6 * 3600
RENEW_INTERVAL = 24 * 3600
CALENDAR_INTERVAL = 3600  # only checks: each source is asked when its own period is due
USAGE_INTERVAL = 3600
BACKUP_INTERVAL = 24 * 3600
HEARTBEAT_INTERVAL = 300
ORIGIN_HEALTH_INTERVAL = 120
BACKUP_WATCH_INTERVAL = 300
BACKUP_READY_INTERVAL = 6 * 3600  # check prepared backups of domains still on Cloudflare
BACKUP_READY_RETRY = 600          # after a failure, look again soon; alert if it still fails
BACKUP_WATCH_AFTER = timedelta(minutes=4)  # alert on the second failed check in a row (5 min apart)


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


CALENDAR_READS = {"ESPN": ("calendar_read:espn", match_calendar.ESPN_EVERY),
                  "football-data.org": ("calendar_read:football_data", match_calendar.FD_EVERY)}


def calendar_read(state: State, source: str) -> match_calendar.SourceCache:
    """The last read of a source survives restarts, so a restart does not ask it again."""
    if source not in state.calendar_reads:
        key, every = CALENDAR_READS[source]
        raw = state.events.get_value(key)
        try:
            cache = match_calendar.SourceCache.from_json(every, json.loads(raw)) if raw else None
        except Exception:  # a damaged row: start again rather than stop the calendar
            log.warning("calendar: ignoring a damaged %s row", key)
            cache = None
        state.calendar_reads[source] = cache or match_calendar.SourceCache(every)
    return state.calendar_reads[source]


def forget_calendar_read(state: State, source: str) -> None:
    """Next refresh asks the source again (e.g. a new football-data.org key)."""
    state.calendar_reads.pop(source, None)
    key, _every = CALENDAR_READS[source]
    state.events.set_value(key, "")


def save_calendar_reads(state: State) -> None:
    for source, cache in state.calendar_reads.items():
        state.events.set_value(CALENDAR_READS[source][0], json.dumps(cache.to_json()))


async def refresh_calendar(state: State) -> None:
    """One at a time: the hourly loop and the settings routes never ask a source twice."""
    async with state.calendar_lock:
        await _refresh_calendar(state)


async def _refresh_calendar(state: State) -> None:
    try:
        espn, fd = calendar_read(state, "ESPN"), calendar_read(state, "football-data.org")
        try:
            # Each attempt is saved before its request (before=): if saving fails, nothing is asked.
            state.calendar = await match_calendar.fetch_calendar(
                state.http, football_data_token=state.secrets.get("football_data_token"), espn=espn,
                football_data=fd, before=lambda: save_calendar_reads(state))
        finally:
            with suppress(Exception):
                save_calendar_reads(state)
        state.calendar_error = None
        alerts.clear(state, "calendar", tn("Match calendar available again"))
        for source, result in state.calendar.sources.items():
            key = f"calendar_source:{source}"
            if result == "ok":
                alerts.clear(state, key, lambda lasted, source=source: tn(
                    "Calendar: {source} is responding again (failing for {minutes} min)",
                    source=source, minutes=alerts.minutes(lasted)))
            elif calendar_read(state, source).failures < 2:
                continue  # alert once the retry has failed too
            elif source == "ESPN":  # the only source with LaLiga Hypermotion
                alerts.problem(state, key, tn(
                    "Calendar: ESPN is not responding ({result}); LaLiga Hypermotion matches are not covered "
                    "(football-data.org only has LaLiga)", result=result[:120]))
            else:
                alerts.problem(state, key, tn("Calendar: {source} is not responding ({result}); using the other source",
                                              source=source, result=result[:120]))
    except Exception as exc:  # fuente no oficial: si cae se sigue con el feed de bloqueos
        state.calendar_error = f"{type(exc).__name__}: {exc}"
        log.warning("match calendar unavailable: %s", state.calendar_error)
        alerts.problem(state, "calendar", tn("Match calendar unavailable ({error}): the preventive policy only uses "
                                             "the feed", error=type(exc).__name__))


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


# Sin bloqueo durante este tiempo antes de avisar de que ha terminado: el feed puede ir y venir.
BLOCK_END_GRACE = timedelta(minutes=10)


# Avisos de bloqueo guardados antes de 0.3.4, sin código: se reconocen por el texto en cada idioma.
LEGACY_BLOCK_START = ("Cloudflare IPs blocked", "IPs de Cloudflare bloqueadas")
LEGACY_BLOCK_END = ("Block ended", "Fin del bloqueo")


def restore_block_state(state: State) -> None:
    """Tras un reinicio, recupera del historial qué dominios ya tienen el aviso de bloqueo enviado."""
    codes = (event_codes.BLOCK_START, event_codes.BLOCK_END)
    for name in state.inventory.domains:
        last = state.events.last_with_code(name, codes)
        if last is None:  # historial anterior a los códigos
            legacy = next((e for e in state.events.list(domain=name, limit=200) if e.kind == "alert"
                           and e.summary.startswith(LEGACY_BLOCK_START + LEGACY_BLOCK_END)), None)
            if legacy and legacy.summary.startswith(LEGACY_BLOCK_START):
                state.blocked_domains.add(name)
        elif last.code == event_codes.BLOCK_START:
            state.blocked_domains.add(name)


def check_block_transitions(state: State, now: datetime | None = None) -> None:
    """Avisa cuando las IPs de Cloudflare de un dominio empiezan o dejan de estar bloqueadas.
    El fin solo se avisa tras BLOCK_END_GRACE seguido sin bloqueo."""
    now = now or datetime.now(UTC)
    if state.feed is None or state.dns_checked_at is None:
        return  # sin DNS comprobado el estado del dominio aún no es fiable
    pending_cf = any(d.cloudflare_credential and d.zone_id for d in state.inventory.domains.values())
    if pending_cf and state.cf_sync_at is None:
        return  # esperar a leer los registros reales (p. ej. un apex aplanado hacia un respaldo)
    auto = failover.auto_enabled(state)
    for d in state.views():
        blocked = d.blocked_count > 0
        cfg = state.inventory.domains[d.name]
        ready = failover.ready_backups(cfg)
        is_auto = auto and failover.eligible(cfg) and bool(ready)
        first = backups.label(ready[0]) if ready else tn("a backup CDN")
        if blocked:
            state.block_clear_since.pop(d.name, None)
        if blocked and d.name not in state.blocked_domains:
            state.blocked_domains.add(d.name)
            if d.status == "cloudflare":
                where = (tn("still on Cloudflare: automatic switching will switch it to {cdn}", cdn=first) if is_auto
                         else tn("still on Cloudflare: consider switching to {cdn}", cdn=first))
            elif backups.is_backup(d.status):
                where = tn("already served by {cdn}", cdn=backups.label(d.status))
            else:
                from .views import STATUS
                where = tn("current status: {status}", status=tn(STATUS[d.status][0]).lower())
            state.events.add(actor="auto", kind="alert", domain=d.name, code=event_codes.BLOCK_START,
                             summary=tnn("Cloudflare IPs blocked at {n} ISP; {where}", "Cloudflare IPs blocked at {n} ISPs; {where}",
                                         d.blocked_count, where=where),
                             signals=[tn("{isp}: blocked", isp=r.name) for r in d.isp_rows if r.state == "blocked"])
        elif not blocked and d.name in state.blocked_domains:
            clear_since = state.block_clear_since.setdefault(d.name, now)
            if now - clear_since < BLOCK_END_GRACE:
                continue
            state.block_clear_since.pop(d.name, None)
            state.blocked_domains.discard(d.name)
            if d.status in ("cloudflare", "unknown"):
                summary = tn("Block ended on its Cloudflare IPs")
            elif is_auto:
                mins = int(failover.return_after(state, cfg.priority).total_seconds() // 60)
                calendar = state.calendar
                match = (calendar.active(now, failover.match_lead(state, cfg.priority))
                         if calendar and not calendar.is_stale(now) and cfg.policy == "preventive" else None)
                if match:  # the match window keeps it on the backup: say so instead of promising a return
                    summary = tn("Block ended on its Cloudflare IPs; it stays on {cdn} during the {match} match, "
                                 "then returns to Cloudflare after {mins} min without blocks",
                                 cdn=backups.label(d.status) if backups.is_backup(d.status) else first,
                                 match=f"{match.competition} ({match.name}, {match.kickoff:%H:%M} UTC)", mins=mins)
                else:
                    summary = tn("Block ended on its Cloudflare IPs; automatic return to Cloudflare after {mins} min without blocks",
                                 mins=mins)
            else:
                summary = tn("Block ended on its Cloudflare IPs; it can now return to Cloudflare")
            state.events.add(actor="auto", kind="alert", domain=d.name, summary=summary, code=event_codes.BLOCK_END)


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
            state.cf_sync_errors[name] = error_reporting.scrub_origin(str(exc) or type(exc).__name__)[:200]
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


CHANNEL_RECHECK_INTERVAL = 600


async def recheck_channels(state: State) -> None:
    """While a channel's last delivery failed, try it every 10 min: with no new alert to send,
    its open problem (and the heartbeat failure) would otherwise last until the next one."""
    from . import notify
    from .notifier import failing_channels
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
    from . import firewall_status
    firewall_status.check(state)


async def daily_backup(state: State, now: datetime | None = None) -> None:
    """The daily copy of the database, checked right after: a copy nobody can restore is no copy."""
    from .backup import backup, verify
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


async def _delayed_loop(delay: int, interval: float | Callable[[], float], fn, *args) -> None:
    await asyncio.sleep(delay)  # no competir con el arranque
    await _loop(interval, fn, *args)


async def _loop(interval: float | Callable[[], float], fn: Callable[..., Awaitable[object]], *args: object) -> None:
    """interval: seconds, or a callable that returns them after each run (adaptive interval)."""
    while True:
        try:
            await fn(*args)
        except Exception:
            log.exception("background task %s failed", getattr(fn, "__name__", fn))
        try:
            wait = interval() if callable(interval) else interval
        except Exception:
            log.exception("interval of background task %s failed", getattr(fn, "__name__", fn))
            wait = FEED_FAST
        await asyncio.sleep(wait)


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
            problem = await failover.check_backup(state, view.name, provider)
            if problem:
                alerts.problem(state, key, tn("{cdn} is not serving {domain}: {problem}", cdn=cdn, domain=view.name,
                                              problem=problem),
                               domain=view.name, kind="error", after=BACKUP_WATCH_AFTER, now=now)
            else:
                alerts.clear(state, key, lambda lasted, name=view.name, cdn=cdn: tn(
                    "{cdn} serves {domain} again (it failed for {minutes} min)", cdn=cdn, domain=name,
                    minutes=alerts.minutes(lasted)), domain=view.name, now=now)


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


def backup_ready_interval(state: State) -> int:
    """Every 6 h; every 10 min while some domain failed its last check."""
    failing = any(problem for _, problem in state.backup_ready.values())
    return BACKUP_READY_RETRY if failing else BACKUP_READY_INTERVAL


async def check_backup_ready(state: State, name: str, provider: str, now: datetime | None = None) -> str | None:
    """Could this backup CDN serve the domain right now? The pre-switch checks (resource active,
    edge resolves, HTTPS answers with the real hostname, edge not blocked), without touching DNS."""
    problem = await failover.check_backup(state, name, provider)
    state.backup_ready[(name, provider)] = (now or datetime.now(UTC), problem)
    return problem


async def check_backup_readiness(state: State, now: datetime | None = None) -> None:
    """A drill without DNS changes: for each backup CDN a domain is prepared on and not served by,
    check that it would work, so a broken token, certificate or origin shows up before a match."""
    now = now or datetime.now(UTC)
    for view in state.views():
        cfg = state.inventory.domains[view.name]
        ready = failover.ready_backups(cfg)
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
