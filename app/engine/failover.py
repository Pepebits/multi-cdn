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
import logging
from datetime import UTC, datetime, timedelta

from .. import alerts
from ..i18n import notify_lang, tn
from ..origin_health import down_note
from ..providers import backups
from ..scrub import scrub_origin
from ..signals.hayahora import ISPS
from . import rules, switching
from .store import DomainState

log = logging.getLogger("multicdn.engine")


MIN_GAP = timedelta(minutes=15)
FLAP_WINDOW, FLAP_MAX = timedelta(hours=6), 4
NOT_READY_AFTER = timedelta(minutes=30)


def check_readiness(state, now: datetime) -> None:
    """One alert per automatic domain that could not switch (after 30 min, again if the reasons
    change), and a config entry once it can."""
    for name, cfg in state.inventory.domains.items():
        key = f"auto_not_ready:{name}"
        if cfg.policy == "manual":
            alerts.clear(state, key, now=now)  # never switches: nothing to report
            continue
        codes = rules.readiness(state, cfg)
        if codes:
            alerts.problem(state, key, tn("Automatic switching cannot act on this domain: {reasons}. During a block it "
                                          "would stay on Cloudflare", reasons=rules.reasons_text(codes, tn)),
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


def _on_backup(view, st, dry_run: bool) -> bool:
    if dry_run and st.sim_backup is not None:
        return st.sim_backup
    return any(backups.is_backup(h.provider) for h in view.hosts if h.failover)


def backup_trouble(state, cfg, name: str, *, feed_ok: bool) -> tuple[str, str] | None:
    """(backup serving the domain, why it should leave it), or None while there is no reason to.
    Only the real DNS counts: a simulated switch is served by nobody."""
    provider = switching.serving_backup(state, cfg)
    if provider is None or switching.simulated_backup(state, name) or not [p for p in rules.ready_backups(cfg) if p != provider]:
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


async def evaluate(state, now: datetime | None = None, on_switched=None) -> None:
    """Un ciclo del motor. on_switched(domain, target, hostnames): tras un cambio real (p. ej.
    recomprobar el DNS); target es la clave del CDN de respaldo o "cloudflare"."""

    now = now or datetime.now(UTC)
    if not rules.auto_enabled(state):
        state.engine_ok_at = now  # nothing to do is a completed cycle: turning it on is not "stopped"
        alerts.forget(state, "flapping:")  # switched off: no return is postponed any more
        return
    try:
        check_readiness(state, now)
    except Exception:
        log.exception("engine: readiness check failed")
    if state.dns_checked_at is None:
        return
    if any(rules.eligible(d) for d in state.inventory.domains.values()) and state.cf_sync_at is None:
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
            match = calendar.active(now, rules.match_lead(state, cfg.priority)) if calendar else None
            decision = rules.decide(view, cfg, st, dry_run=state.dry_run, mass=mass, now=now, match=match, feed_ok=feed_ok,
                              wait=rules.return_after(state, cfg.priority))
            if decision.action == "none" and (trouble := backup_trouble(state, cfg, view.name, feed_ok=feed_ok)):
                decision = rules.Decision("move", [trouble[1]])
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
            and rules.eligible(cfg) and any(h.failover for h in view.hosts)]
    for name in set(state.inventory.domains) - {view.name for view, _ in todo}:
        alerts.clear(state, f"flapping:{name}", now=now)  # manual policy now: nothing is postponed
    results = await asyncio.gather(*(one(view, cfg) for view, cfg in todo))
    healthy = all(results)
    if healthy:
        state.engine_ok_at = now  # el latido externo avisa si deja de avanzar


async def _act(state, view, cfg, st: DomainState, decision: rules.Decision, now: datetime, on_switched) -> None:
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
                                           cdn=backups.label(switching.backup_in_use(state, cfg, name)),
                                           time=rules.fmt_time(room_at, now, notify_lang())),
                       domain=name, now=now)
        return
    if decision.action == "return":
        alerts.clear(state, flap_key, now=now)
    signals = [tn("{isp}: blocked", isp=r.name) for r in view.isp_rows if r.state == "blocked"]

    def fail(code: str, msg: str, diff=None) -> None:
        """Avisa una vez por tipo de fallo mientras dure la necesidad de cambiar (el detalle puede
        variar de un ciclo a otro); el texto del panel se mantiene al día."""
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
        source = switching.serving_backup(state, cfg) or switching.backup_in_use(state, cfg, name)
        if await switching.check_backup(state, name, source, edge_only=True) is None:
            return  # it recovered since its last watch
    stays = backups.label(source)
    if decision.action in ("switch", "move"):
        candidates = [p for p in rules.ready_backups(cfg) if p != source]
        if not candidates:
            return fail("not_prepared", tn("Automatic switch not possible: the domain is not prepared on any backup CDN. "
                                           "Stays on Cloudflare"))
        # In the domain's order: the first backup that passes its checks takes it.
        problems, target = [], None
        for provider in candidates:
            problem = await switching.check_backup(state, name, provider)
            if not problem:
                target = provider
                break
            problems.append(f"{backups.label(provider)}: {problem}" if len(candidates) > 1 else problem)
        if target is None:
            return fail("backup_check", tn("Automatic switch cancelled: {problem}{note}. Stays on {cdn}",
                                           problem="; ".join(problems), note=down_note(state, name), cdn=stays))
        if not still_wanted():
            return
        cdn = backups.label(target)
        try:
            diff, simulated = await switching.switch_to_backup(state, name, target)
        except switching.SwitchFailed as exc:
            return fail("switch_failed", tn("Automatic switch to {cdn} failed: {error}", cdn=cdn, error=exc), exc.diff)
        st.sim_backup = True if simulated else None
        if simulated:
            switching.remember_simulated(state, name, target)
        reasons = "; ".join(decision.reasons)
        if problems:  # an earlier backup failed its check: say why this one was used
            reasons = tn("{reasons} (not {skipped})", reasons=reasons, skipped="; ".join(problems))
        transition, summary = (backups.transition_between(source, target),
                               tn("Automatic switch to {cdn}: {reasons}", cdn=cdn, reasons=reasons))
    else:
        target = "cloudflare"
        source = switching.backup_in_use(state, cfg, name)
        try:
            diff, simulated = await switching.return_to_cloudflare(state, name, force_all=state.dry_run and st.sim_backup is True,
                                                         only_switchable=True)
        except switching.SwitchFailed as exc:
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
