"""The switching rules: times, which domains and backup CDNs take part, and the decision itself.

Nothing here changes anything or calls anyone: it answers from the inventory and the settings."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from ..i18n import N_, format_when, notify_lang, tn, tnn, tr
from ..providers import backups
from .store import DomainState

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
MASS_BLOCK = 50  # IPs de Cloudflare bloqueadas en ≥3 operadoras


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


def fmt_time(t: datetime, now: datetime | None = None, lang: str | None = None) -> str:
    """Hour in UTC, with the day only when it is not today (the panel's one date format)."""
    return format_when(t, lang, now=now, compact=True)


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
                          time=fmt_time(match.kickoff, now, notify_lang())))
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
        return Decision("return", [tn("no blocks since {time}", time=fmt_time(st.clear_since, now, notify_lang()))])
    return Decision("none", reasons)
