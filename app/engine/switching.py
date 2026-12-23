"""Moves a domain between Cloudflare and its backup CDNs, and checks first that a backup can
serve it. The engine, the panel and the terminal all switch through here."""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import UTC, datetime, timedelta

import httpx

from .. import cloudflare_sync, firewall_status, origin_health
from ..i18n import N_, tn
from ..origin_auth import origin_secret
from ..providers import backups, edge
from ..providers import cloudflare as cf
from ..providers.cloudflare import OriginExposureError, plan_to_backup
from ..signals.hayahora import ISPS
from . import rules

log = logging.getLogger("multicdn.engine")


DNS_BEFORE = {
    "cloudflare": "Cloudflare proxied", "origin": N_("A → origin IP (not proxied)"),
    "other": N_("other target"), "unresolved": N_("unresolved"),
    **{key: f"CNAME → {b.label}" for key, b in backups.BACKUPS.items()},
}


def dns_before(provider: str) -> str:
    """Texto del estado DNS anterior para el diff del historial (idioma de las notificaciones)."""
    return tn(DNS_BEFORE[provider]) if provider in DNS_BEFORE else provider


class SwitchFailed(Exception):
    def __init__(self, message: str, diff: list):
        super().__init__(message)
        self.diff = diff


def current_backup(state, cfg) -> str | None:
    """The backup CDN the domain's switchable hostnames are on (public DNS, else the record on
    Cloudflare), or None."""
    cf_live = getattr(state, "cf_live", {})
    for h in (h for h in cfg.hostnames if h.failover):
        if (r := state.resolutions.get(h.name)) and backups.is_backup(r.provider):
            return r.provider
        if (live := cf_live.get(h.name)) and live.get("backup"):
            return live["backup"]
    return None


SIM_KEY = "sim_backup_provider:{}"
JUST_READ = timedelta(minutes=1)  # app.cli reads the zones before it switches


def remember_simulated(state, name: str, provider: str | None) -> None:
    """Dry run: the backup a simulated switch went to (the real DNS never shows it)."""
    state.events.set_value(SIM_KEY.format(name), provider or "")


def simulated_backup(state, name: str) -> str | None:
    if not state.dry_run or not state.engine.get(name).sim_backup:
        return None
    value = state.events.get_value(SIM_KEY.format(name))
    return value if backups.is_backup(value) else None


def backup_in_use(state, cfg, name: str | None = None) -> str:
    """The backup CDN to name for a domain that is (or, simulated, is believed to be) on a backup:
    the one a simulated switch went to, where its DNS points, else the first one it would use."""
    return ((name and simulated_backup(state, name)) or current_backup(state, cfg)
            or next(iter(rules.switch_targets(cfg)), None) or next(iter(backups.BACKUPS)))


async def _read_before_switch(state, name: str) -> None:
    """The zone may have been read a day ago: the record to change, and what to restore on the way
    back, are read again right before leaving Cloudflare. If it cannot be read, the last known data
    is used: the switch itself says whether Cloudflare accepts it."""
    if state.dry_run or os.environ.get("MULTICDN_OFFLINE") == "1":
        return
    last = state.cf_tried_at.get(name)
    if last is None or datetime.now(UTC) - last > JUST_READ:
        await cloudflare_sync.refresh_cloudflare(state, alert=False, only={name})


async def switch_to_backup(state, name: str, provider: str) -> tuple[list, bool]:
    """Pasa al CDN de respaldo `provider` los hostnames que conmutan. Devuelve (diff DNS, simulado)."""
    await _read_before_switch(state, name)
    domain = state.inventory.domains[name]
    cdn = backups.label(provider)
    switchable = [h for h in domain.hostnames if h.failover]
    if not switchable:
        raise SwitchFailed(tn("No hostname is marked to switch"), [])
    missing = [h.name for h in switchable if not h.targets.get(provider)]
    if missing:
        raise SwitchFailed(tn("{cdn} not configured for: {hosts}", cdn=cdn, hosts=", ".join(missing)), [])
    firewall_status.request_refresh()  # que el firewall tenga los rangos del CDN al día cuando llegue el tráfico
    client = state.cloudflare_for(domain)
    diff: list = []
    try:
        for h in switchable:
            before = state.resolutions.get(h.name)
            if before and before.provider == provider and not client.dry_run:
                continue
            change = plan_to_backup(h.name, h.targets[provider])
            await client.apply(domain.zone_id, h.cloudflare_record_id, change)
            diff.append([h.name, dns_before(before.provider) if before else tn("unknown"),
                         change.describe()])
    except (OriginExposureError, ValueError, RuntimeError, httpx.HTTPError) as exc:
        raise SwitchFailed(str(exc) or type(exc).__name__, diff) from exc
    return diff, client.dry_run


async def return_to_cloudflare(state, name: str, *, force_all: bool = False,
                               only_switchable: bool = False) -> tuple[list, bool]:
    """Restaura con proxy en Cloudflare los hostnames que se movieron a un respaldo (DNS público en
    el respaldo o registro real en Cloudflare hacia él). Uno que resuelve al origen sin proxy solo
    se restaura en la vuelta manual; el resto (otro destino, sin resolver) no se toca.
    force_all: en simulación el DNS no ha cambiado; se simula la vuelta de los que conmutan.
    only_switchable: solo los hostnames que conmutan (el motor automático)."""
    domain = state.inventory.domains[name]
    client = state.cloudflare_for(domain)
    cf_live = getattr(state, "cf_live", {})
    simulated_on = backup_in_use(state, domain, name) if force_all else None
    diff: list = []
    try:
        for h in domain.hostnames:
            if only_switchable and not h.failover:
                continue
            current = state.resolutions.get(h.name)
            provider = current.provider if current else "unresolved"
            moved = backups.is_backup(provider) or bool((cf_live.get(h.name) or {}).get("to_backup"))
            exposed = provider == "origin" and not only_switchable
            if not ((force_all and h.failover) or moved or exposed):
                continue
            server = state.inventory.servers.get(h.server)
            origin = server.origin_ipv4 if server else None
            change = cf.plan_restore(h, str(origin) if origin else None)
            await client.apply(domain.zone_id, h.cloudflare_record_id, change)
            before = dns_before(simulated_on) if force_all and simulated_on else dns_before(provider)
            diff.append([h.name, before, change.describe()])
    except (OriginExposureError, ValueError, RuntimeError, httpx.HTTPError) as exc:
        raise SwitchFailed(str(exc) or type(exc).__name__, diff) from exc
    return diff, client.dry_run


async def origin_rejects(state, cfg, provider: str) -> str | None:
    """Whether the origin refuses this CDN's secret header (403 from Caddy's origin_auth): the CDN
    would then answer every visitor with 403, which its edge probes count as serving. Asked
    straight to the origin, like origin_health; None if it accepts it or cannot be asked."""
    if os.environ.get("MULTICDN_OFFLINE") == "1":
        return None
    for h in cfg.hostnames:
        server = state.inventory.servers.get(h.server)
        if h.failover and h.origin_kind != "tunnel" and server and server.origin_ipv4:
            _ok, detail = await origin_health.probe(str(server.origin_ipv4), h.name, {"X-Origin-Auth": origin_secret(state.secrets, provider)})
            if detail == "HTTP 403":
                return tn("the origin rejects the {cdn} secret header (HTTP 403): regenerate the Caddy file with "
                          "origin-secrets --caddy and reload Caddy", cdn=backups.label(provider))
            return None
    return None


async def check_backup(state, name: str, provider: str, *, edge_only: bool = False) -> str | None:
    """None si el CDN de respaldo `provider` puede servir el dominio; si no, el motivo.

    Una sola IP del borde que falle veta el cambio a propósito: cualquier usuario puede recibir
    cualquiera de ellas, y mandarlo a un borde roto es peor que seguir en Cloudflare.

    edge_only: skip what the CDN's API says of the resource. For the backup already serving the
    domain, one that is still propagating an update is not a failure while its edge answers."""
    domain = state.inventory.domains[name]
    cdn = backups.label(provider)
    entry = domain.backup(provider)
    token = state.creds.secret(entry.credential if entry else None)
    if token and entry and entry.resource_id and not edge_only:
        try:
            status = await backups.adapter(provider).resource_status(token, entry.resource_id)
        except backups.ProviderError as exc:
            if exc.status == 404:
                return tn("the resource no longer exists on {cdn} (prepare the domain again)", cdn=cdn)
            log.warning("engine: %s API unavailable for %s, deciding by the edge probes: %s", cdn, name, exc)
            status = "active"
        except (RuntimeError, ValueError, AttributeError, KeyError, TypeError, httpx.HTTPError) as exc:
            # The CDN's control API down or answering nonsense says nothing about its edge: the probes decide.
            log.warning("engine: %s API unavailable for %s, deciding by the edge probes: %s", cdn, name, exc)
            status = "active"
        if status != "active":
            return tn("the {cdn} resource is not active on the whole edge yet (status «{status}»)", cdn=cdn, status=status)
    if problem := await origin_rejects(state, domain, provider):
        return problem
    for h in (h for h in domain.hostnames if h.failover):
        target = h.targets.get(provider)
        if not target:
            return tn("{host} has no {cdn} target (prepare the domain on {cdn})", host=h.name, cdn=cdn)
        ips = await edge.edge_ipv4s(target)
        if not ips:
            return tn("the {cdn} edge {target} does not resolve", cdn=cdn, target=target)
        blocked = [tn("{ip} on {isp}", ip=ip, isp=ISPS[isp]) for ip in ips for isp in ISPS
                   if state.feed and (s := state.feed.state(ip, isp)) and s.blocked]
        if blocked:
            return tn("the {cdn} edge is blocked too ({blocked})", cdn=cdn, blocked=", ".join(blocked[:3]))
        try:
            ok, detail = await edge.probe_all_edges(target, h.name, cdn=cdn)
        except (OSError, asyncio.TimeoutError) as exc:
            ok, detail = False, tn("{host}: no response from the {cdn} edge ({error})", host=h.name, cdn=cdn,
                                   error=type(exc).__name__)
        if not ok:
            return detail
    return None


def serving_backup(state, cfg) -> str | None:
    """The backup CDN public DNS shows, or None while its record on Cloudflare already says
    otherwise (a switch still propagating: there is nothing to judge yet)."""
    for h in (h for h in cfg.hostnames if h.failover):
        if (r := state.resolutions.get(h.name)) and backups.is_backup(r.provider):
            live = state.cf_live.get(h.name)
            return None if live and live.get("backup") != r.provider else r.provider
    return None
