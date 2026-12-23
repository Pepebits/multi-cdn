"""Conmutación automática Cloudflare ⇄ CDN de respaldo (Gcore, Fastly).

Cada ciclo (tras leer el feed de bloqueos o comprobar el DNS) decide por dominio:

  - Pasar a un CDN de respaldo si sus IPs de Cloudflare están bloqueadas en alguna operadora
    (política reactiva o preventiva) o si hay un bloqueo masivo de IPs de Cloudflare
    (solo preventiva). Los respaldos preparados se prueban en el orden del dominio: el primero
    que sirve cada hostname (HTTPS contra su borde con el SNI real) y cuyo borde no figura como
    bloqueado es el elegido.
  - Volver a Cloudflare cuando lleva un tiempo sin ninguna de esas señales (configurable
    por prioridad en Ajustes → Cambio automático; ver DEFAULT_RETURN_AFTER).

  - Pasar de un respaldo a otro si el que sirve el dominio falla (dos comprobaciones seguidas de
    tasks.backup_checks.watch_backups) o su borde figura como bloqueado, y otro preparado sí puede servirlo.

Salvaguardas:
  - Política «manual»: nunca cambia nada, solo avisa.
  - Feed caído o desactualizado: no decide nada (ni ir ni volver).
  - Como mínimo 15 min entre cambios de un mismo dominio. Con 4 cambios en 6 h aplaza la
    vuelta a Cloudflare (se queda en el respaldo) y avisa; ir al respaldo nunca se frena por este tope.
  - Un cambio hecho a mano desde el panel pausa el automático de ese dominio 1 h.
  - Si la comprobación previa de todos los respaldos falla, no cambia: sigue en Cloudflare y avisa
    (nunca se recurre a exponer el origen).
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx

from ..providers import cloudflare as cf
from ..providers import backups, edge
from ..providers.cloudflare import OriginExposureError, plan_to_backup
from .. import alerts
from ..i18n import N_, format_when, notify_lang, tn, tnn, tr
from ..signals.hayahora import ISPS

log = logging.getLogger("multicdn.engine")

# Tiempos por prioridad, en minutos; se cambian en Ajustes → Cambio automático. Valores por defecto
# sacados del historial del feed (15/09–08/11/2026, 6.103 fines de bloqueo y 95 partidos):
#  - una IP liberada se volvió a bloquear en menos de 15 min el 0,05 % de las veces y en menos
#    de 30 el 0,3 %: esperar más apenas protege y alarga el tiempo en el respaldo;
#  - los bloqueos empiezan una mediana de 68 min antes del saque, y el 90 % dentro de las 2 h
#    previas: con 45 min de antelación el cambio preventivo llegaba tarde la mayoría de veces.
DEFAULT_RETURN_AFTER = {"critical": 20, "medium": 15, "low": 15}
DEFAULT_MATCH_LEAD = {"critical": 120, "medium": 90, "low": 90}
TIMING_LIMITS = {"return_after": (10, 180), "match_lead": (15, 240)}
TIMING_DEFAULTS = {"return_after": DEFAULT_RETURN_AFTER, "match_lead": DEFAULT_MATCH_LEAD}
PRIORITIES = ("critical", "medium", "low")
MIN_GAP = timedelta(minutes=15)
FLAP_WINDOW, FLAP_MAX = timedelta(hours=6), 4
MANUAL_HOLD = timedelta(hours=1)
MASS_BLOCK = 50  # IPs de Cloudflare bloqueadas en ≥3 operadoras
# Cloudflare reparte un par distinto de su bloque anycast (p. ej. 188.114.96.x/97.x) en cada
# consulta, y un usuario puede recibir cualquiera: se vigilan todas las IPs vistas en este periodo.
# Con solo las de la última consulta el estado de bloqueo cambiaba cada minuto (22/11/2026).
CF_IP_MEMORY = timedelta(hours=24)
CF_IP_TOUCH = timedelta(hours=1)  # no reescribir la base de datos en cada consulta


def timing_key(kind: str, priority: str) -> str:
    return f"{kind}_{priority}"


def timing(state, kind: str, priority: str) -> timedelta:
    """Espera para volver (return_after) o antelación antes de un partido (match_lead)."""
    default = TIMING_DEFAULTS[kind][priority]
    raw = state.events.get_value(timing_key(kind, priority)) if state is not None else None
    lo, hi = TIMING_LIMITS[kind]
    try:
        minutes = int(raw) if raw is not None else default
    except ValueError:
        minutes = default
    return timedelta(minutes=minutes if lo <= minutes <= hi else default)


def return_after(state, priority: str) -> timedelta:
    return timing(state, "return_after", priority)


def match_lead(state, priority: str) -> timedelta:
    return timing(state, "match_lead", priority)

DNS_BEFORE = {
    "cloudflare": "Cloudflare proxied", "origin": N_("A → origin IP (not proxied)"),
    "other": N_("other target"), "unresolved": N_("unresolved"),
    **{key: f"CNAME → {b.label}" for key, b in backups.BACKUPS.items()},
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS failover_state (
    domain TEXT PRIMARY KEY,
    cf_ips TEXT NOT NULL DEFAULT '[]',     -- IPs de Cloudflare vistas en CF_IP_MEMORY: {ip: última vez} (antes, lista)
    sim_backup INTEGER,                    -- modo simulación: 1/0 = el motor «cree» que está en el respaldo/Cloudflare; NULL = el DNS real
    hold_until TEXT,                       -- pausa tras un cambio manual
    paused INTEGER NOT NULL DEFAULT 0,     -- pausa por demasiados cambios: hasta reanudar a mano
    clear_since TEXT,                      -- desde cuándo no hay señales de bloqueo
    switches TEXT NOT NULL DEFAULT '[]',   -- marcas de tiempo de los cambios automáticos recientes
    last_error TEXT,                       -- último fallo avisado (texto, para el panel)
    hold_reason TEXT,                      -- motivo de la pausa: manual | mantenimiento | demasiados cambios
    error_code TEXT                        -- tipo del último fallo avisado (para no repetirlo cada ciclo)
);
"""


@dataclass
class DomainState:
    domain: str
    cf_seen: dict[str, datetime] = field(default_factory=dict)  # IP de Cloudflare → última vez vista
    sim_backup: bool | None = None  # solo en simulación; None = seguir el DNS real
    hold_until: datetime | None = None
    paused: bool = False
    clear_since: datetime | None = None
    switches: list[datetime] = field(default_factory=list)
    last_error: str | None = None
    hold_reason: str | None = None
    error_code: str | None = None

    @property
    def cf_ips(self) -> list[str]:
        return sorted(self.cf_seen)

    def held(self, now: datetime) -> bool:
        return self.paused or (self.hold_until is not None and now < self.hold_until)


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _load_seen(raw: str) -> dict[str, datetime]:
    data = json.loads(raw)
    if isinstance(data, list):  # formato antiguo: solo las IPs, sin fecha
        now = datetime.now(UTC)
        return {ip: now for ip in data}
    return {ip: datetime.fromisoformat(ts) for ip, ts in data.items()}


class EngineStore:
    """Estado del motor por dominio, en la misma base de datos que el inventario."""

    def __init__(self, conn):
        self.conn = conn
        cols = {r[1]: r[3] for r in self.conn.execute("PRAGMA table_info(failover_state)")}
        if cols.get("sim_backup") == 1:  # primera versión: sim_backup NOT NULL; el estado se puede regenerar
            self.conn.execute("DROP TABLE failover_state")
        self.conn.executescript(SCHEMA)
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(failover_state)")}
        for col in ("hold_reason", "error_code"):
            if col not in cols:
                self.conn.execute(f"ALTER TABLE failover_state ADD COLUMN {col} TEXT")
        self._cache: dict[str, DomainState] = {}
        self.reload()

    def reload(self) -> None:
        """Vuelve a leer el estado de la base de datos: la terminal (app.cli switch) escribe en
        ella desde otro proceso, y su pausa de 1 h tiene que verla el panel."""
        cache = {}
        for row in self.conn.execute("SELECT domain, cf_ips, sim_backup, hold_until, paused, clear_since, switches,"
                                     " last_error, hold_reason, error_code FROM failover_state"):
            cache[row[0]] = DomainState(
                domain=row[0], cf_seen=_load_seen(row[1]), sim_backup=None if row[2] is None else bool(row[2]), hold_until=_dt(row[3]),
                paused=bool(row[4]), clear_since=_dt(row[5]), switches=[datetime.fromisoformat(t) for t in json.loads(row[6])],
                last_error=row[7], hold_reason=row[8], error_code=row[9])
        self._cache = cache

    def held_now(self, domain: str, now: datetime) -> bool:
        """¿Está en pausa según la base de datos? Justo antes de tocar el DNS (otro proceso o una
        acción del panel ha podido pausarlo mientras se comprobaba el respaldo)."""
        row = self.conn.execute("SELECT paused, hold_until FROM failover_state WHERE domain = ?", (domain,)).fetchone()
        if row is None:
            return False
        until = _dt(row[1])
        return bool(row[0]) or (until is not None and now < until)

    def get(self, domain: str) -> DomainState:
        return self._cache.get(domain) or DomainState(domain)

    def _write(self, st: DomainState, *columns: str) -> None:
        """Writes only these columns: another process (app.cli switch) may have changed the rest
        since the cache was read, and writing it back would undo its 1 h pause."""
        self._cache[st.domain] = st
        values = {
            "cf_ips": json.dumps({ip: ts.isoformat() for ip, ts in sorted(st.cf_seen.items())}),
            "sim_backup": None if st.sim_backup is None else int(st.sim_backup),
            "hold_until": st.hold_until and st.hold_until.isoformat(),
            "paused": int(st.paused),
            "clear_since": st.clear_since and st.clear_since.isoformat(),
            "switches": json.dumps([t.isoformat() for t in st.switches]),
            "last_error": st.last_error, "hold_reason": st.hold_reason, "error_code": st.error_code,
        }
        self.conn.execute(
            f"INSERT INTO failover_state (domain, {', '.join(columns)}) VALUES (?{', ?' * len(columns)})"
            f" ON CONFLICT(domain) DO UPDATE SET {', '.join(f'{c}=excluded.{c}' for c in columns)}",
            (st.domain, *(values[c] for c in columns)))
        self.conn.commit()

    def save(self, st: DomainState) -> None:
        self._write(st, "cf_ips", "sim_backup", "hold_until", "paused", "clear_since", "switches", "last_error",
                    "hold_reason", "error_code")

    def save_cycle(self, st: DomainState, *, switched: bool) -> None:
        """End of an engine cycle. The pause is never written: it belongs to the panel's actions and
        the terminal. If another process changed it during the cycle, its state replaces this
        one, except for a switch the engine did make, which is always recorded."""
        row = self.conn.execute("SELECT paused, hold_until, hold_reason FROM failover_state WHERE domain = ?",
                                (st.domain,)).fetchone()
        if row and (bool(row[0]), _dt(row[1])) != (st.paused, st.hold_until):
            if not switched:
                self.reload()
                return
            st.paused, st.hold_until, st.hold_reason = bool(row[0]), _dt(row[1]), row[2]
        self._write(st, "sim_backup", "clear_since", "switches", "last_error", "error_code")

    def forget(self, domain: str) -> None:
        self._cache.pop(domain, None)
        self.conn.execute("DELETE FROM failover_state WHERE domain = ?", (domain,))
        self.conn.commit()

    def known_ips(self) -> dict[str, list[str]]:
        return {d: st.cf_ips for d, st in self._cache.items() if st.cf_ips}

    def remember_ips(self, domain: str, ips: list[str], now: datetime | None = None) -> None:
        """Suma las IPs de Cloudflare vistas ahora y olvida las que llevan CF_IP_MEMORY sin aparecer.
        Sin IPs (dominio en un respaldo) no olvida nada: hacen falta para saber cuándo volver."""
        if not ips:
            return
        now = now or datetime.now(UTC)
        st = self.get(domain)
        seen = {ip: ts for ip, ts in st.cf_seen.items() if now - ts < CF_IP_MEMORY}
        stale = any(ip not in seen or now - seen[ip] >= CF_IP_TOUCH for ip in ips)
        seen |= {ip: now for ip in ips}
        if stale or seen.keys() != st.cf_seen.keys():
            st.cf_seen = seen
            self._write(st, "cf_ips")

    def manual_change(self, domain: str, *, to_backup: bool, simulated: bool, now: datetime | None = None) -> None:
        """Un cambio hecho a mano manda: el automático de ese dominio espera 1 h."""
        st = self.get(domain)
        st.hold_until = (now or datetime.now(UTC)) + MANUAL_HOLD
        st.hold_reason = "manual"
        st.sim_backup = to_backup if simulated else None
        st.clear_since = None
        self._write(st, "hold_until", "hold_reason", "sim_backup", "clear_since")

    def maintenance(self, domain: str, until: datetime | None) -> None:
        """Pausa el automático de un dominio hasta `until` (None: hasta reanudar a mano)."""
        st = self.get(domain)
        if until is None:
            st.paused, st.hold_until = True, None
        else:
            st.paused, st.hold_until = False, until
        st.hold_reason = "mantenimiento"
        self._write(st, "paused", "hold_until", "hold_reason")

    def clear_error(self, domain: str) -> None:
        """Descartar el último fallo avisado (sin tocar pausas ni el contador de cambios)."""
        st = self.get(domain)
        st.last_error = st.error_code = None
        self._write(st, "last_error", "error_code")

    def resume(self, domain: str) -> None:
        """Reanudar a mano: también olvida los cambios recientes, o la protección contra cambios
        en bucle volvería a pausarlo en el siguiente ciclo."""
        st = self.get(domain)
        st.hold_until, st.paused, st.hold_reason = None, False, None
        st.last_error = st.error_code = None
        st.switches = []
        self._write(st, "hold_until", "paused", "hold_reason", "last_error", "error_code", "switches")


# ---------------------------------------------------------------- acciones DNS

def dns_before(provider: str) -> str:
    """Texto del estado DNS anterior para el diff del historial (idioma de las notificaciones)."""
    return tn(DNS_BEFORE[provider]) if provider in DNS_BEFORE else provider

class SwitchFailed(Exception):
    def __init__(self, message: str, diff: list):
        super().__init__(message)
        self.diff = diff


def switch_targets(cfg) -> list[str]:
    """Backup CDNs with a target for every switchable hostname, in the domain's order (then the
    registry's, for targets entered by hand without a preparation): a manual switch can use them."""
    switchable = [h for h in cfg.hostnames if h.failover]
    if not switchable:
        return []
    order = [b.provider for b in cfg.backups]
    order += [k for k in backups.BACKUPS if k not in order]
    return [p for p in order if all(h.targets.get(p) for h in switchable)]


def ready_backups(cfg) -> list[str]:
    """The backup CDNs automatic switching can use, in the order they are tried: a target for every
    switchable hostname and prepared by the panel (a resource it can check on the CDN)."""
    return [p for p in switch_targets(cfg) if (b := cfg.backup(p)) and b.resource_id]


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


def _simulated(state, name: str) -> str | None:
    if not state.dry_run or not state.engine.get(name).sim_backup:
        return None
    value = state.events.get_value(SIM_KEY.format(name))
    return value if backups.is_backup(value) else None


def backup_in_use(state, cfg, name: str | None = None) -> str:
    """The backup CDN to name for a domain that is (or, simulated, is believed to be) on a backup:
    the one a simulated switch went to, where its DNS points, else the first one it would use."""
    return ((name and _simulated(state, name)) or current_backup(state, cfg)
            or next(iter(switch_targets(cfg)), None) or next(iter(backups.BACKUPS)))


async def _read_before_switch(state, name: str) -> None:
    """The zone may have been read a day ago: the record to change, and what to restore on the way
    back, are read again right before leaving Cloudflare. If it cannot be read, the last known data
    is used: the switch itself says whether Cloudflare accepts it."""
    import os
    from .. import cloudflare_sync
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
    from ..firewall_status import request_refresh
    request_refresh()  # que el firewall tenga los rangos del CDN al día cuando llegue el tráfico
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


# ---------------------------------------------------------------- comprobaciones previas

async def origin_rejects(state, cfg, provider: str) -> str | None:
    """Whether the origin refuses this CDN's secret header (403 from Caddy's origin_auth): the CDN
    would then answer every visitor with 403, which its edge probes count as serving. Asked
    straight to the origin, like origin_health; None if it accepts it or cannot be asked."""
    import os
    from ..origin_auth import origin_secret
    from ..origin_health import probe
    if os.environ.get("MULTICDN_OFFLINE") == "1":
        return None
    for h in cfg.hostnames:
        server = state.inventory.servers.get(h.server)
        if h.failover and h.origin_kind != "tunnel" and server and server.origin_ipv4:
            _ok, detail = await probe(str(server.origin_ipv4), h.name, {"X-Origin-Auth": origin_secret(state.secrets, provider)})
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


# ---------------------------------------------------------------- motor

def auto_enabled(state) -> bool:
    return state.events.get_setting("auto_switch") == 1


def eligible(domain) -> bool:
    return domain.policy != "manual" and bool(domain.cloudflare_credential and domain.zone_id)


READINESS = {
    "no_cf_credential": N_("no Cloudflare credential"),
    "cf_token_unreadable": N_("the Cloudflare token cannot be read"),
    "no_zone": N_("no Cloudflare zone"),
    "no_switchable_host": N_("no hostname is marked to switch"),
    "not_prepared": N_("not prepared on any backup CDN"),
}
NOT_READY_AFTER = timedelta(minutes=30)


def readiness(state, cfg) -> list[str]:
    """Why automatic switching could not act on this domain during a block (codes of READINESS);
    empty if it can. The policy is not looked at: the caller decides whether it matters."""
    codes = []
    if not cfg.cloudflare_credential:
        codes.append("no_cf_credential")
    elif not state.creds.secret(cfg.cloudflare_credential):
        codes.append("cf_token_unreadable")
    if not cfg.zone_id:
        codes.append("no_zone")
    switchable = [h for h in cfg.hostnames if h.failover]
    if not switchable:
        codes.append("no_switchable_host")
    elif not ready_backups(cfg):
        codes.append("not_prepared")
    return codes


def reasons_text(codes: list[str], t=tr) -> str:
    return ", ".join(t(READINESS[c]) for c in codes)


def check_readiness(state, now: datetime) -> None:
    """One alert per automatic domain that could not switch (after 30 min, again if the reasons
    change), and a config entry once it can."""
    for name, cfg in state.inventory.domains.items():
        key = f"auto_not_ready:{name}"
        if cfg.policy == "manual":
            alerts.clear(state, key, now=now)  # never switches: nothing to report
            continue
        codes = readiness(state, cfg)
        if codes:
            alerts.problem(state, key, tn("Automatic switching cannot act on this domain: {reasons}. During a block it "
                                          "would stay on Cloudflare", reasons=reasons_text(codes, tn)),
                           domain=name, after=NOT_READY_AFTER, fingerprint=",".join(codes), now=now)
        else:
            alerts.clear(state, key, tn("Automatic switching can act on this domain again"), domain=name,
                         kind="config", now=now)


NOT_IN_FEED_AFTER = timedelta(hours=6)


def check_feed_coverage(state, views, now: datetime) -> None:
    """A reactive domain switches only on a block the feed reports on its own Cloudflare IPs: if
    none of them is in the feed it can never switch. Alert after 6 h (Cloudflare rotates IPs)."""
    for view in views:
        cfg = state.inventory.domains.get(view.name)
        key = f"not_in_feed:{view.name}"
        if cfg is None or cfg.policy != "reactive":
            alerts.clear(state, key, now=now)  # another policy: it does not depend on the feed
        elif view.monitored_ips:
            alerts.clear(state, key, tn("Its Cloudflare IPs are in the block feed again"), domain=view.name,
                         kind="config", now=now)
        elif view.cf_ips and any(h.failover for h in cfg.hostnames):
            alerts.problem(state, key, tn("None of its Cloudflare IPs is in the block feed: with the reactive policy "
                                          "it would never switch to its backup CDN. Use the preventive policy or check its "
                                          "DNS"), domain=view.name, after=NOT_IN_FEED_AFTER, now=now)


def _fmt(t: datetime, now: datetime | None = None, lang: str | None = None) -> str:
    """Hour in UTC, with the day only when it is not today (the panel's one date format)."""
    return format_when(t, lang, now=now, compact=True)


def _on_backup(view, st, dry_run: bool) -> bool:
    if dry_run and st.sim_backup is not None:
        return st.sim_backup
    return any(backups.is_backup(h.provider) for h in view.hosts if h.failover)


def serving_backup(state, cfg) -> str | None:
    """The backup CDN public DNS shows, or None while its record on Cloudflare already says
    otherwise (a switch still propagating: there is nothing to judge yet)."""
    for h in (h for h in cfg.hostnames if h.failover):
        if (r := state.resolutions.get(h.name)) and backups.is_backup(r.provider):
            live = state.cf_live.get(h.name)
            return None if live and live.get("backup") != r.provider else r.provider
    return None


def backup_trouble(state, cfg, name: str, *, feed_ok: bool) -> tuple[str, str] | None:
    """(backup serving the domain, why it should leave it), or None while there is no reason to.
    Only the real DNS counts: a simulated switch is served by nobody."""
    from ..origin_health import down_note
    provider = serving_backup(state, cfg)
    if provider is None or _simulated(state, name) or not [p for p in ready_backups(cfg) if p != provider]:
        return None
    if down_note(state, name):
        return None  # the origin is down: no CDN could serve it
    cdn = backups.label(provider)
    if feed_ok and state.feed is not None:
        ips = {ip for h in cfg.hostnames if h.failover and (r := state.resolutions.get(h.name))
               and r.provider == provider for ip in r.ips}
        isps = [label for isp, label in ISPS.items()
                if any((s := state.feed.state(ip, isp)) and s.blocked for ip in ips)]
        if isps:
            return provider, tn("the {cdn} edge is blocked too ({blocked})", cdn=cdn, blocked=", ".join(isps))
    # Confirmed by tasks.backup_checks.watch_backups: two failed checks in a row, already alerted.
    key = f"{provider}_serving:{name}"
    if (alerts.active(state, key).get(key) or {}).get("alerted"):
        return provider, tn("{cdn} stopped serving it", cdn=cdn)
    return None


@dataclass
class Decision:
    action: str  # switch | move (to another backup) | return | none
    reasons: list[str]


def decide(view, cfg, st: DomainState, *, dry_run: bool, mass: int, now: datetime,
           match=None, feed_ok: bool = True, wait: timedelta | None = None) -> Decision:
    """Decisión pura (sin efectos) a partir del estado del dominio. Actualiza st.clear_since.

    match: partido en cuya ventana estamos (solo cuenta con política preventiva).
    feed_ok: con el feed caído o desactualizado no se sabe si hay bloqueo: se puede ir al
    respaldo por el calendario, pero nunca volver.
    wait: tiempo sin bloqueos antes de volver (por defecto, el de su prioridad)."""
    wait = wait if wait is not None else timedelta(minutes=DEFAULT_RETURN_AFTER[cfg.priority])
    reasons = []
    if feed_ok and view.blocked_count:
        reasons.append(tnn("Cloudflare IPs blocked at {n} ISP", "Cloudflare IPs blocked at {n} ISPs", view.blocked_count))
    elif feed_ok and cfg.policy == "preventive" and mass >= MASS_BLOCK:
        reasons.append(tn("mass block underway ({count} Cloudflare IPs blocked)", count=mass))
    if cfg.policy == "preventive" and match is not None:
        reasons.append(tn("{competition} match ({match}, {time})", competition=match.competition, match=match.name,
                          time=_fmt(match.kickoff, now, notify_lang())))
    if reasons or not feed_ok:
        st.clear_since = None
    elif st.clear_since is None:
        st.clear_since = now
    hosts = [h for h in view.hosts if h.failover]
    on_backup = any(backups.is_backup(h.provider) for h in hosts)
    on_cf = any(h.provider == "cloudflare" for h in hosts)
    if dry_run and st.sim_backup is not None:  # cambios simulados: el DNS real no se movió
        on_backup, on_cf = st.sim_backup, not st.sim_backup
    if reasons and on_cf:
        return Decision("switch", reasons)
    if not reasons and feed_ok and on_backup and st.clear_since is not None and now - st.clear_since >= wait:
        return Decision("return", [tn("no blocks since {time}", time=_fmt(st.clear_since, now, notify_lang()))])
    return Decision("none", reasons)


async def evaluate(state, now: datetime | None = None, on_switched=None) -> None:
    """Un ciclo del motor. on_switched(domain, target, hostnames): tras un cambio real (p. ej.
    recomprobar el DNS); target es la clave del CDN de respaldo o "cloudflare"."""

    now = now or datetime.now(UTC)
    if not auto_enabled(state):
        state.engine_ok_at = now  # nothing to do is a completed cycle: turning it on is not "stopped"
        alerts.forget(state, "flapping:")  # switched off: no return is postponed any more
        return
    try:
        check_readiness(state, now)
    except Exception:
        log.exception("engine: readiness check failed")
    if state.dns_checked_at is None:
        return
    if any(eligible(d) for d in state.inventory.domains.values()) and state.cf_sync_at is None:
        return  # sin leer los registros reales de Cloudflare el estado no es fiable
    feed_ok = state.feed is not None and not state.feed.is_stale(now)
    calendar = getattr(state, "calendar", None)
    if calendar is not None and calendar.is_stale(now):
        calendar = None
    mass = state.feed.blocked_ips() if feed_ok and state.feed is not None else 0
    state.engine.reload()
    views = state.views()
    if feed_ok:  # with no fresh feed "not in the feed" means nothing
        try:
            check_feed_coverage(state, views, now)
        except Exception:
            log.exception("engine: feed coverage check failed")
    async def one(view, cfg) -> bool:
        # Un fallo inesperado en un dominio no debe dejar sin motor a los demás.
        try:
            st = state.engine.get(view.name)
            match = calendar.active(now, match_lead(state, cfg.priority)) if calendar else None
            decision = decide(view, cfg, st, dry_run=state.dry_run, mass=mass, now=now, match=match, feed_ok=feed_ok,
                              wait=return_after(state, cfg.priority))
            if decision.action == "none" and (trouble := backup_trouble(state, cfg, view.name, feed_ok=feed_ok)):
                decision = Decision("move", [trouble[1]])
            if decision.action == "none" and st.error_code:
                st.last_error = st.error_code = None  # ya no hace falta cambiar: el próximo fallo vuelve a avisar
            if decision.action == "none" and not _on_backup(view, st, state.dry_run):
                # Back on Cloudflare (by hand, say) or never left: no return is waiting.
                alerts.clear(state, f"flapping:{view.name}", now=now)
            if decision.action != "none" and not st.held(now):
                await _act(state, view, cfg, st, decision, now, on_switched)
            if view.name in state.inventory.domains:  # no resucitar un dominio eliminado mientras tanto
                state.engine.save_cycle(st, switched=now in st.switches)
            return True
        except Exception:
            log.exception("engine: unexpected error on %s", view.name)
            return False

    # Every domain at once: the backup checks before a switch (DNS, HTTPS to each edge IP) take
    # seconds, and in a mass block the last domain must not wait for all the others.
    todo = [(view, cfg) for view in views if (cfg := state.inventory.domains.get(view.name)) is not None
            and eligible(cfg) and any(h.failover for h in view.hosts)]
    for name in set(state.inventory.domains) - {view.name for view, _ in todo}:
        alerts.clear(state, f"flapping:{name}", now=now)  # manual policy now: nothing is postponed
    results = await asyncio.gather(*(one(view, cfg) for view, cfg in todo))
    healthy = all(results)
    if healthy:
        state.engine_ok_at = now  # el latido externo avisa si deja de avanzar


async def _act(state, view, cfg, st: DomainState, decision: Decision, now: datetime, on_switched) -> None:
    name = view.name
    st.switches = [t for t in st.switches if now - t < FLAP_WINDOW]
    if st.switches and now - max(st.switches) < MIN_GAP:
        return
    flap_key = f"flapping:{name}"
    if decision.action == "return" and len(st.switches) >= FLAP_MAX:
        # Too many switches: it stays on the backup until the window has room again. Going to a backup is
        # never held back by this limit: a third block in 6 h must not find the domain on Cloudflare.
        # The return fits once all but FLAP_MAX - 1 of the recent switches have left the window.
        room_at = sorted(st.switches)[len(st.switches) - FLAP_MAX] + FLAP_WINDOW
        alerts.problem(state, flap_key, tn("Return to Cloudflare postponed: {count} switches in 6 h. It stays on "
                                           "{cdn} until {time}", count=len(st.switches),
                                           cdn=backups.label(backup_in_use(state, cfg, name)),
                                           time=_fmt(room_at, now, notify_lang())),
                       domain=name, now=now)
        return
    if decision.action == "return":
        alerts.clear(state, flap_key, now=now)
    signals = [tn("{isp}: blocked", isp=r.name) for r in view.isp_rows if r.state == "blocked"]

    def fail(code: str, msg: str, diff=None) -> None:
        """Avisa una vez por tipo de fallo mientras dure la necesidad de cambiar (el detalle puede
        variar de un ciclo a otro); el texto del panel se mantiene al día."""
        from ..scrub import scrub_origin
        msg = scrub_origin(msg)  # provider errors may carry the origin IP (ADR-003)
        if code != st.error_code:
            log.error("engine: switch failed on %s (%s): %s", name, code, msg)
            state.events.add(actor="auto", kind="error", domain=name, summary=msg, dns_diff=diff or [], signals=signals)
        st.error_code, st.last_error = code, msg

    def still_wanted() -> bool:
        """Tras la comprobación del respaldo (segundos): ¿sigue el dominio y no lo han pausado?"""
        return name in state.inventory.domains and not state.engine.held_now(name, now)

    source = "cloudflare"
    if decision.action == "move":
        source = serving_backup(state, cfg) or backup_in_use(state, cfg, name)
        if await check_backup(state, name, source, edge_only=True) is None:
            return  # it recovered since its last watch
    stays = backups.label(source)
    if decision.action in ("switch", "move"):
        candidates = [p for p in ready_backups(cfg) if p != source]
        if not candidates:
            return fail("not_prepared", tn("Automatic switch not possible: the domain is not prepared on any backup CDN. "
                                           "Stays on Cloudflare"))
        # In the domain's order: the first backup that passes its checks takes it.
        problems, target = [], None
        for provider in candidates:
            problem = await check_backup(state, name, provider)
            if not problem:
                target = provider
                break
            problems.append(f"{backups.label(provider)}: {problem}" if len(candidates) > 1 else problem)
        if target is None:
            from ..origin_health import down_note
            return fail("backup_check", tn("Automatic switch cancelled: {problem}{note}. Stays on {cdn}",
                                           problem="; ".join(problems), note=down_note(state, name), cdn=stays))
        if not still_wanted():
            return
        cdn = backups.label(target)
        try:
            diff, simulated = await switch_to_backup(state, name, target)
        except SwitchFailed as exc:
            return fail("switch_failed", tn("Automatic switch to {cdn} failed: {error}", cdn=cdn, error=exc), exc.diff)
        st.sim_backup = True if simulated else None
        if simulated:
            remember_simulated(state, name, target)
        reasons = "; ".join(decision.reasons)
        if problems:  # an earlier backup failed its check: say why this one was used
            reasons = tn("{reasons} (not {skipped})", reasons=reasons, skipped="; ".join(problems))
        transition, summary = (backups.transition_between(source, target),
                               tn("Automatic switch to {cdn}: {reasons}", cdn=cdn, reasons=reasons))
    else:
        target = "cloudflare"
        source = backup_in_use(state, cfg, name)
        try:
            diff, simulated = await return_to_cloudflare(state, name, force_all=state.dry_run and st.sim_backup is True,
                                                         only_switchable=True)
        except SwitchFailed as exc:
            return fail("return_failed", tn("Automatic return to Cloudflare failed: {error}", error=exc), exc.diff)
        st.sim_backup = False if simulated else None
        transition, summary = (backups.transition_between(source, "cloudflare"),
                               tn("Automatic return to Cloudflare: {reasons}", reasons="; ".join(decision.reasons)))
    st.switches.append(now)
    st.last_error = st.error_code = None
    state.events.add(actor="auto", kind="switch", domain=name, transition=transition, summary=summary,
                     dns_diff=diff, signals=signals, simulated=simulated)
    if on_switched and not simulated:
        on_switched(name, target, [row[0] for row in diff])


def describe(state, name: str, now: datetime | None = None) -> dict:
    """Estado del automático para el panel.

    tone: ok | warn | error | neutral; text: frase completa (ficha del dominio); short: aviso de
    una línea para el resumen y la lista (solo si hay algo que mirar); action: botón de la ficha,
    "resume" (quitar la pausa) o "clear" (descartar el último fallo)."""
    now = now or datetime.now(UTC)
    cfg = state.inventory.domains[name]
    st = state.engine.get(name)
    if not auto_enabled(state):
        return {"tone": "neutral", "text": tr("Automatic switching off in Settings → Automatic switching"), "resumable": False, "action": None}
    if cfg.policy == "manual":
        return {"tone": "neutral", "text": tr("Manual policy: only alerts, never changes anything"), "resumable": False, "action": None}
    if codes := readiness(state, cfg):
        text = tr("Cannot switch automatically: {reasons}", reasons=reasons_text(codes))
        return {"tone": "warn", "text": text, "short": text, "resumable": False, "action": None}
    if st.paused:
        text = tr("In maintenance until you resume it") if st.hold_reason == "mantenimiento" \
            else tr("Paused after too many switches in a row")
        return {"tone": "warn", "text": text, "short": text, "resumable": True, "action": "resume"}
    if st.hold_until and now < st.hold_until:
        maintenance = st.hold_reason == "mantenimiento"
        time = _fmt(st.hold_until, now)
        text = tr("Paused until {time} for maintenance", time=time) if maintenance \
            else tr("Paused until {time} after a manual change", time=time)
        return {"tone": "warn", "text": text, "short": text, "resumable": True, "action": "resume"}
    calendar = getattr(state, "calendar", None)
    cdns = " → ".join(backups.label(p) for p in ready_backups(cfg))
    if cfg.policy == "preventive":
        text = tr("Active: switches to {cdns} if its Cloudflare IPs get blocked, a mass block is underway or a match "
                  "starts ({minutes} min before)", cdns=cdns, minutes=int(match_lead(state, cfg.priority).total_seconds() // 60))
        nxt = calendar.upcoming(now) if calendar else None
        if nxt:
            text = tr("{text}. Next match: {match}, {when}", text=text, match=nxt.name,
                      when=format_when(nxt.kickoff, now=now))
    else:
        text = tr("Active: switches to {cdns} if its Cloudflare IPs get blocked", cdns=cdns)
    on = next((r.provider for h in cfg.hostnames if h.failover
               and (r := state.resolutions.get(h.name)) and backups.is_backup(r.provider)), None)
    on_backup = on is not None
    if state.dry_run and st.sim_backup is not None:
        on_backup = st.sim_backup
    cdn = backups.label(on or backup_in_use(state, cfg, name))
    match = calendar.active(now, match_lead(state, cfg.priority)) if calendar and cfg.policy == "preventive" else None
    wait = int(return_after(state, cfg.priority).total_seconds() // 60)
    if on_backup and match:
        text = tr("On {cdn} during the {match} match; then waits {minutes} min without blocks", cdn=cdn,
                  match=match.name, minutes=wait)
    elif on_backup and st.clear_since:
        text = tr("On {cdn}. No blocks since {since}: return to Cloudflare around {eta}", cdn=cdn,
                  since=_fmt(st.clear_since, now), eta=_fmt(st.clear_since + return_after(state, cfg.priority), now))
    elif on_backup:
        text = tr("On {cdn} while the block lasts; returns to Cloudflare after {minutes} min without blocks", cdn=cdn,
                  minutes=wait)
    if st.last_error:
        # El fallo primero: es lo que hay que leer. No hay pausa que quitar: el botón lo descarta.
        return {"tone": "error", "text": tr("Last automatic switch failed: {error}. It retries while the need to switch "
                                            "lasts. {text}", error=st.last_error, text=text),
                "short": tr("Last automatic switch failed"), "resumable": True, "action": "clear"}
    return {"tone": "ok", "text": text, "resumable": False, "action": None}


PROPAGATION_WINDOW = timedelta(minutes=30)
UPCOMING_WINDOW = timedelta(hours=6)


def change_indicator(state, name: str, now: datetime | None = None) -> dict | None:
    """Cambio en curso o previsto, para la lista de dominios y el resumen.

    - «propagating»: hubo un cambio real hace menos de 30 min y el DNS público de algún hostname
      que conmuta aún no apunta al destino.
    - «pending»: está en un respaldo esperando el plazo sin bloqueos, o (preventiva) hay un partido en
      las próximas 6 h. No se muestra si el automático está en pausa o desactivado."""
    now = now or datetime.now(UTC)
    cfg = state.inventory.domains[name]
    hosts = [h for h in cfg.hostnames if h.failover]
    last = next((e for e in state.events.list(domain=name, limit=30) if e.is_real_switch), None)
    target = backups.transition_target(last.transition) if last else None
    if last and now - last.ts < PROPAGATION_WINDOW and target:
        waiting = [h.name for h in hosts if (r := state.resolutions.get(h.name)) is None or r.provider != target]
        if waiting:
            return {"kind": "propagating", "target": target,
                    "text": tr("Switching to {cdn}… propagating DNS", cdn=backups.label(target))}
    if not auto_enabled(state) or not eligible(cfg):
        return None
    st = state.engine.get(name)
    if st.held(now):
        return None
    on_backup = any((r := state.resolutions.get(h.name)) and backups.is_backup(r.provider) for h in hosts)
    if state.dry_run and st.sim_backup is not None:
        on_backup = st.sim_backup
    calendar = getattr(state, "calendar", None)
    lead = match_lead(state, cfg.priority)
    in_match = bool(calendar and cfg.policy == "preventive" and calendar.active(now, lead))
    if on_backup and st.clear_since and not in_match:
        eta = st.clear_since + return_after(state, cfg.priority)
        if eta > now:
            return {"kind": "pending", "target": "cloudflare", "when": eta,
                    "text": tr("Return to Cloudflare around {time}", time=_fmt(eta, now))}
    if not on_backup and cfg.policy == "preventive" and calendar:
        nxt = calendar.upcoming(now)
        if nxt and nxt.kickoff - lead - now < UPCOMING_WINDOW:
            when = max(now, nxt.kickoff - lead)
            first = next(iter(ready_backups(cfg)), None)
            if first is None:
                return None
            return {"kind": "pending", "target": first, "when": when,
                    "text": tr("Switch to {cdn} at {time} ({match})", cdn=backups.label(first), time=_fmt(when, now),
                               match=nxt.name)}
    return None
