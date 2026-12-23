"""The engine's state of each domain, in the same database as the inventory."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

MANUAL_HOLD = timedelta(hours=1)
# Cloudflare reparte un par distinto de su bloque anycast (p. ej. 188.114.96.x/97.x) en cada
# consulta, y un usuario puede recibir cualquiera: se vigilan todas las IPs vistas en este periodo.
# Con solo las de la última consulta el estado de bloqueo cambiaba cada minuto (22/11/2026).
CF_IP_MEMORY = timedelta(hours=24)
CF_IP_TOUCH = timedelta(hours=1)  # no reescribir la base de datos en cada consulta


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
