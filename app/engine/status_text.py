"""What the panel says about automatic switching: its state in each domain and the next change."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from ..i18n import format_when, tr
from ..providers import backups
from . import rules, switching


def describe(state, name: str, now: datetime | None = None) -> dict:
    """Estado del automático para el panel.

    tone: ok | warn | error | neutral; text: frase completa (ficha del dominio); short: aviso de
    una línea para el resumen y la lista (solo si hay algo que mirar); action: botón de la ficha,
    "resume" (quitar la pausa) o "clear" (descartar el último fallo)."""
    now = now or datetime.now(UTC)
    cfg = state.inventory.domains[name]
    st = state.engine.get(name)
    if not rules.auto_enabled(state):
        return {"tone": "neutral", "text": tr("Automatic switching off in Settings → Automatic switching"), "resumable": False, "action": None}
    if cfg.policy == "manual":
        return {"tone": "neutral", "text": tr("Manual policy: only alerts, never changes anything"), "resumable": False, "action": None}
    if codes := rules.readiness(state, cfg):
        text = tr("Cannot switch automatically: {reasons}", reasons=rules.reasons_text(codes))
        return {"tone": "warn", "text": text, "short": text, "resumable": False, "action": None}
    if st.paused:
        text = tr("In maintenance until you resume it") if st.hold_reason == "mantenimiento" \
            else tr("Paused after too many switches in a row")
        return {"tone": "warn", "text": text, "short": text, "resumable": True, "action": "resume"}
    if st.hold_until and now < st.hold_until:
        maintenance = st.hold_reason == "mantenimiento"
        time = rules.fmt_time(st.hold_until, now)
        text = tr("Paused until {time} for maintenance", time=time) if maintenance \
            else tr("Paused until {time} after a manual change", time=time)
        return {"tone": "warn", "text": text, "short": text, "resumable": True, "action": "resume"}
    calendar = getattr(state, "calendar", None)
    cdns = " → ".join(backups.label(p) for p in rules.ready_backups(cfg))
    if cfg.policy == "preventive":
        text = tr("Active: switches to {cdns} if its Cloudflare IPs get blocked, a mass block is underway or a match "
                  "starts ({minutes} min before)", cdns=cdns, minutes=int(rules.match_lead(state, cfg.priority).total_seconds() // 60))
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
    cdn = backups.label(on or switching.backup_in_use(state, cfg, name))
    match = calendar.active(now, rules.match_lead(state, cfg.priority)) if calendar and cfg.policy == "preventive" else None
    wait = int(rules.return_after(state, cfg.priority).total_seconds() // 60)
    if on_backup and match:
        text = tr("On {cdn} during the {match} match; then waits {minutes} min without blocks", cdn=cdn,
                  match=match.name, minutes=wait)
    elif on_backup and st.clear_since:
        text = tr("On {cdn}. No blocks since {since}: return to Cloudflare around {eta}", cdn=cdn,
                  since=rules.fmt_time(st.clear_since, now), eta=rules.fmt_time(st.clear_since + rules.return_after(state, cfg.priority), now))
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
    if not rules.auto_enabled(state) or not rules.eligible(cfg):
        return None
    st = state.engine.get(name)
    if st.held(now):
        return None
    on_backup = any((r := state.resolutions.get(h.name)) and backups.is_backup(r.provider) for h in hosts)
    if state.dry_run and st.sim_backup is not None:
        on_backup = st.sim_backup
    calendar = getattr(state, "calendar", None)
    lead = rules.match_lead(state, cfg.priority)
    in_match = bool(calendar and cfg.policy == "preventive" and calendar.active(now, lead))
    if on_backup and st.clear_since and not in_match:
        eta = st.clear_since + rules.return_after(state, cfg.priority)
        if eta > now:
            return {"kind": "pending", "target": "cloudflare", "when": eta,
                    "text": tr("Return to Cloudflare around {time}", time=rules.fmt_time(eta, now))}
    if not on_backup and cfg.policy == "preventive" and calendar:
        nxt = calendar.upcoming(now)
        if nxt and nxt.kickoff - lead - now < UPCOMING_WINDOW:
            when = max(now, nxt.kickoff - lead)
            first = next(iter(rules.ready_backups(cfg)), None)
            if first is None:
                return None
            return {"kind": "pending", "target": first, "when": when,
                    "text": tr("Switch to {cdn} at {time} ({match})", cdn=backups.label(first), time=rules.fmt_time(when, now),
                               match=nxt.name)}
    return None
