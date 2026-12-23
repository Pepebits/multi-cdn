"""Tells when the Cloudflare IPs of a domain start or stop being blocked."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from .. import event_codes
from ..engine import failover
from ..i18n import tn, tnn
from ..providers import backups
from ..state import State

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
                from ..views import STATUS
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
