"""Domains: list, import from Cloudflare, domain page, hostnames, backup CDN preparation, manual
switches and the automatic-switching controls."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import httpx
from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import alerts, block_check, zone_watch
from ..engine import rules, status_text, switching
from ..engine.switching import SwitchFailed
from ..backup_setup import RENEW_BEFORE, Job, prepare_domain
from ..i18n import N_, tn, tr
from ..origin_auth import fingerprint, origin_cdns, origin_secret
from ..providers import cloudflare as cf
from ..providers import backups
from ..providers.cloudflare import OriginExposureError, plan_to_backup
from ..signals import calendar as match_calendar
from ..state import State
from ..cloudflare_sync import refresh_cloudflare
from ..tasks.backup_checks import check_backup_ready
from ..tasks.dns import expect_dns, recheck_dns_soon, run_engine
from ..tasks.loops import spawn
from ..views import build_domain
from .common import (
    _actor,
    _after_inventory_change,
    _back,
    _card,
    _common,
    _require_domain,
    _state,
    templates,
)

router = APIRouter()


# ---------------------------------------------------------------- Dominios

@router.get("/dominios", response_class=HTMLResponse)
async def dominios(request: Request):
    s = _state(request)
    return templates.TemplateResponse(request, "dominios.html", _common(
        request, "dominios",
        domains=s.views(),
        changes={n: status_text.change_indicator(s, n) for n in s.inventory.domains},
        autos={n: status_text.describe(s, n) for n in s.inventory.domains},
        servers=list(s.inventory.servers),
        cf_creds=s.creds.list("cloudflare"),
    ))


@router.post("/dominios")
async def crear_dominio(
    request: Request, name: str = Form(...), priority: str = Form("medium"), policy: str = Form("reactive"),
    server: str = Form(...), hostnames: str = Form(""),
):
    s = _state(request)
    url = request.url_for("dominios")
    try:
        domain = s.store.upsert_domain(name, policy=policy, priority=priority)
        hosts = [h for h in hostnames.split() if h] or [domain, f"www.{domain}"]
        for h in hosts:
            s.store.upsert_hostname(domain, h, server=server)
    except ValueError as exc:
        return _back(url, error=str(exc))
    s.events.add(actor=_actor(request), kind="config", domain=domain, summary=tn("Domain added with {n} hostnames", n=len(hosts)))
    await _after_inventory_change(s)
    return _back(request.url_for("dominio", name=domain), ok=tr("Domain added"))


@router.get("/dominios/importar", response_class=HTMLResponse)
async def importar(request: Request, cuenta: int | None = None, zone: str | None = None):
    s = _state(request)
    cf_creds = s.creds.list("cloudflare")
    if not cf_creds:
        return _back(request.url_for("ajustes_cuentas"), error=tr("Add a Cloudflare credential first"))
    if cuenta is None or cuenta not in {c.id for c in cf_creds}:
        cuenta = cf_creds[0].id
    token = s.creds.secret(cuenta) or ""  # undecryptable: Cloudflare rejects it and the page says so
    ctx = {"zones": [], "records": [], "zone": None, "servers": list(s.inventory.servers), "load_error": None,
           "cf_creds": cf_creds, "cuenta": cuenta}
    try:
        ctx["zones"] = await cf.list_zones(token)
        if zone:
            ctx["zone"] = next((z for z in ctx["zones"] if z["id"] == zone), None)
            if ctx["zone"]:
                ctx["records"] = await cf.list_web_records(token, zone)
    except (RuntimeError, httpx.HTTPError) as exc:
        ctx["load_error"] = str(exc) or type(exc).__name__
    existing = {h.name for d in s.inventory.domains.values() for h in d.hostnames}
    return templates.TemplateResponse(request, "importar.html", _common(request, "dominios", existing=existing, **ctx))


@router.post("/dominios/importar")
async def importar_guardar(request: Request):
    s = _state(request)
    form = await request.form()
    try:
        cuenta = int(str(form.get("cuenta", "")))
        s.creds.get(cuenta)
    except ValueError:
        return _back(request.url_for("dominios"), error=tr("Invalid Cloudflare credential"))
    token = s.creds.secret(cuenta)
    zone_id = str(form.get("zone_id", ""))
    if not token or not zone_id:
        return _back(request.url_for("dominios"), error=tr("The credential or the zone is missing"))
    try:
        zones = {z["id"]: z for z in await cf.list_zones(token)}
        if zone_id not in zones:
            return _back(request.url_for("importar"), error=tr("Zone not found in the account"))
        records = {r["id"]: r for r in await cf.list_web_records(token, zone_id)}
    except (RuntimeError, httpx.HTTPError) as exc:
        return _back(request.url_for("importar"), cuenta=cuenta, error=str(exc) or type(exc).__name__)
    chosen = [records[rid] for rid in form.getlist("record") if rid in records]
    if not chosen:
        return _back(request.url_for("importar"), cuenta=cuenta, zone=zone_id, error=tr("Select at least one record"))
    domain = zones[zone_id]["name"]
    try:
        s.store.upsert_domain(domain, policy=str(form.get("policy", "reactive")),
                              priority=str(form.get("priority", "medium")), zone_id=zone_id)
        s.store.set_credentials(domain, cuenta)
        for r in chosen:
            s.store.upsert_hostname(domain, r["name"], server=str(form.get("server", "")), cloudflare_record_id=r["id"])
            s.store.set_cloudflare_record(r["name"], r["id"], r["origin_kind"], r["tunnel_target"], r["cname_target"])
    except ValueError as exc:
        return _back(request.url_for("importar"), cuenta=cuenta, zone=zone_id, error=str(exc))
    s.events.add(actor=_actor(request), kind="config", domain=domain,
                 summary=tn("Imported {n} hostnames from Cloudflare", n=len(chosen)))
    await _after_inventory_change(s)
    return _back(request.url_for("dominio", name=domain), ok=tr("Imported {n} hostnames from Cloudflare", n=len(chosen)))


@router.get("/dominios/{name}", response_class=HTMLResponse)
async def dominio(request: Request, name: str):
    s = _state(request)
    _require_domain(s, name)
    view = build_domain(name, s.inventory.domains[name], s.resolutions, s.feed, s.engine.get(name).cf_ips)
    if name in s.cf_sync_errors:
        view.alerts.append(tr("Could not read its records on Cloudflare: {error}", error=s.cf_sync_errors[name]))
    if multi := s.cf_multi_records.get(name):
        view.alerts.append(tr("{hosts}: more than one A/AAAA record on Cloudflare. The switch to a backup CDN turns the "
                              "record into a CNAME, which Cloudflare rejects while the others exist: keep a single "
                              "record per hostname", hosts=", ".join(multi)))
    cfg = s.inventory.domains[name]
    return templates.TemplateResponse(request, "dominio.html", _common(
        request, "dominios", d=view, cfg=cfg,
        servers=list(s.inventory.servers), events=s.events.list(domain=name, limit=10),
        cf_creds=s.creds.list("cloudflare"), job=s.jobs.get(name),
        backup_cards=backup_cards(s, name),
        auto=status_text.describe(s, name), maintenance_options={k: tr(v) for k, v in MAINTENANCE_OPTIONS.items()},
        origin_header=origin_header_view(s, name),
        inventory_servers={sid: bool(srv.origin_ipv4) for sid, srv in s.inventory.servers.items()},
        tl=domain_timeline_view(s, name),
        gp=block_check.table(s, name),
        zone_leaks=s.zone_leaks.get(name, []), zone_accepted=zone_watch.accepted(s, name),
    ))


def backup_cards(s: State, name: str) -> list[dict]:
    """One card per backup CDN on the domain page: the domain's backups in their order, then the
    others it could use."""
    cfg = s.inventory.domains[name]
    order = [b.provider for b in cfg.backups] + [k for k in backups.BACKUPS if not cfg.backup(k)]
    ready = rules.ready_backups(cfg)
    cards = []
    for position, provider in enumerate(order):
        entry = cfg.backup(provider)
        until = datetime.fromisoformat(entry.cert_not_after) if entry and entry.cert_not_after else None
        targets = [t for h in cfg.hostnames if (t := h.targets.get(provider))]
        cards.append({
            "key": provider, "label": backups.label(provider), "entry": entry,
            "prepared": bool(entry and entry.resource_id), "position": position + 1,
            "auto": provider in ready, "credentials": s.creds.list(provider),
            "target": targets[0] if targets else None, "cert_until": until,
            "renew_from": until - RENEW_BEFORE if until else None,
            "ready_check": s.backup_ready.get((name, provider)),
        })
    return cards


TIMELINE_DAYS = 7


def domain_timeline_view(s: State, name: str, days: int = TIMELINE_DAYS, now: datetime | None = None) -> dict:
    """Domain page: the last `days` UTC days on a backup CDN, blocked and with matches (stats + charts)."""
    from .. import charts, stats
    now = now or datetime.now(UTC)
    cfg = s.inventory.domains[name]
    start, end = stats.timeline_window(days, now)
    hosts = [h.name for h in cfg.hostnames if h.failover] or [h.name for h in cfg.hostnames]
    current = {h: r.provider for h in hosts if (r := s.resolutions.get(h))}
    tl = stats.domain_timeline(s.events.list(domain=name, limit=5000), hosts, current, start, end, now,
                               feed=s.feed, ips=s.engine.get(name).cf_ips,
                               matches=s.calendar.matches if s.calendar else (),
                               match_length=match_calendar.MATCH_LENGTH)
    on_backup = [p for p in tl["periods"] if backups.is_backup(p.kind)]
    return tl | {"days": days, "lanes": charts.domain_lanes(tl), "fmt_duration": stats.fmt_duration,
                 "backup_count": len(on_backup), "blocked_count": sum(p.kind == "blocked" for p in tl["periods"]),
                 "match_count": sum(p.kind == "match" for p in tl["periods"]),
                 "backup_total": stats.fmt_duration(sum((p.duration(now) for p in on_backup), timedelta(0))),
                 "has_feed": s.feed is not None, "has_ips": bool(s.engine.get(name).cf_ips)}


@router.post("/dominios/{name}/hostnames/{host}/quitar")
async def hostname_quitar(request: Request, name: str, host: str):
    s = _state(request)
    url = request.url_for("dominio", name=name)
    domain = s.inventory.domains.get(name)
    if domain is None or host not in {h.name for h in domain.hostnames}:
        raise HTTPException(404)
    if len(domain.hostnames) == 1:
        return _back(url, error=tr("It is the last hostname: delete the whole domain if you no longer want to monitor it"))
    if ((r := s.resolutions.get(host)) and backups.is_backup(r.provider)) or (s.cf_live.get(host) or {}).get("to_backup"):
        # Removed while on a backup CDN, nothing would ever bring it back to Cloudflare.
        return _back(url, error=tr("{host} is served by a backup CDN now: switch it back to Cloudflare before removing it",
                                   host=host))
    s.store.delete_hostname(host)
    s.events.add(actor=_actor(request), kind="config", domain=name, summary=tn("{host} removed from the inventory (DNS unchanged)", host=host))
    await _after_inventory_change(s)
    return _back(url, ok=tr("{host} removed from the inventory. Its DNS has not been changed.", host=host))


@router.post("/dominios/{name}/configuracion")
async def dominio_config(
    request: Request, name: str, priority: str = Form(...), policy: str = Form(...), zone_id: str = Form(""),
    cloudflare_credential: str = Form(""),
):
    """Priority, policy, zone and credentials. A backup CDN's credential comes as
    credential:<provider>; one not in the form keeps its value."""
    s = _state(request)
    url = request.url_for("dominio", name=name)
    _require_domain(s, name)
    form = await request.form()
    try:
        ids: dict[str, int | None] = {}
        raws = {"cloudflare": cloudflare_credential} | {
            p: str(form[f"credential:{p}"]) for p in backups.BACKUPS if f"credential:{p}" in form}
        for provider, raw in raws.items():
            cred_id = ids[provider] = int(raw) if raw else None
            if cred_id is not None and s.creds.get(cred_id).provider != provider:
                raise ValueError(tr("credential of the wrong provider"))
        s.store.upsert_domain(name, policy=policy, priority=priority, zone_id=zone_id.strip() or None)
        s.store.set_credentials(name, ids.pop("cloudflare"), ids)
    except ValueError as exc:
        return _back(url, error=str(exc))
    s.events.add(actor=_actor(request), kind="config", domain=name, summary=tn("Priority {priority}, policy {policy}", priority=priority, policy=policy))
    await _after_inventory_change(s)
    return _back(url, ok=tr("Settings saved"))


@router.post("/dominios/{name}/hostnames")
async def hostnames_guardar(request: Request, name: str):
    """Guarda la tabla de hostnames (servidor y destino en cada CDN de respaldo) y añade los nuevos."""
    s = _state(request)
    url = request.url_for("dominio", name=name)
    _require_domain(s, name)
    form = await request.form()
    try:
        for h in s.inventory.domains[name].hostnames:
            targets = {p: str(form[f"target:{p}:{h.name}"]).strip() or None
                       for p in backups.BACKUPS if f"target:{p}:{h.name}" in form}
            s.store.upsert_hostname(name, h.name, server=str(form.get(f"server:{h.name}", h.server)), targets=targets)
            s.store.set_failover(h.name, bool(form.get(f"failover:{h.name}")))
        for new in str(form.get("new_hostnames", "")).split():
            s.store.upsert_hostname(name, new, server=str(form.get("new_server")))
    except ValueError as exc:
        return _back(url, error=str(exc))
    s.events.add(actor=_actor(request), kind="config", domain=name, summary=tn("Hostnames updated"))
    await _after_inventory_change(s)
    return _back(url, ok=tr("Hostnames saved"))


def origin_header_view(s: State, name: str) -> dict:
    """Si cada CDN tiene aplicado el secreto actual (por huella), para la ficha del dominio."""
    domain = s.inventory.domains[name]
    out = {}
    for cdn in origin_cdns():
        applied = s.events.get_value(f"origin_header_{cdn}:{name}")
        current = fingerprint(origin_secret(s.secrets, cdn))
        if backups.is_backup(cdn) and not ((b := domain.backup(cdn)) and b.resource_id):
            out[cdn] = ("nodata", tr("Not prepared"))
        elif not applied:
            out[cdn] = ("blocked", tr("Not applied"))
        elif applied != current:
            out[cdn] = ("blocked", tr("Old secret"))
        else:
            out[cdn] = ("free", tr("Up to date"))
    return out


@router.post("/dominios/{name}/origen/cloudflare")
async def origen_cloudflare(request: Request, name: str):
    s = _state(request)
    domain = s.inventory.domains.get(name)
    if domain is None:
        raise HTTPException(404)
    url = request.url_for("dominio", name=name)
    token = s.creds.secret(domain.cloudflare_credential)
    if not token or not domain.zone_id:
        return _card(url, "cabecera", error=tr("Assign a Cloudflare credential and zone to the domain"))
    secret = origin_secret(s.secrets, "cloudflare")
    try:
        outcome = await cf.ensure_origin_header(token, domain.zone_id, secret)
    except (RuntimeError, httpx.HTTPError) as exc:
        s.events.add(actor=_actor(request), kind="error", domain=name, summary=tn("Secret header on Cloudflare: {error}", error=exc))
        return _card(url, "cabecera", error=tr("Could not apply it on Cloudflare: {error}", error=exc))
    s.events.set_value(f"origin_header_cloudflare:{name}", fingerprint(secret))
    if outcome in ORIGIN_RULE_EVENT:  # cloudflare.py returns Spanish codes
        summary, msg = tn(ORIGIN_RULE_EVENT[outcome]), tr(ORIGIN_RULE_FLASH[outcome])
    else:
        summary = tn("Secret header on Cloudflare: rule {outcome}", outcome=outcome)
        msg = tr("Cloudflare rule {outcome}: requests to the origin carry the secret header", outcome=outcome)
    s.events.add(actor=_actor(request), kind="config", domain=name, summary=summary)
    return _card(url, "cabecera", ok=msg)


ORIGIN_RULE_EVENT = {
    "creada": N_("Secret header on Cloudflare: rule created"),
    "actualizada": N_("Secret header on Cloudflare: rule updated"),
    "sin cambios": N_("Secret header on Cloudflare: rule unchanged"),
}
ORIGIN_RULE_FLASH = {
    "creada": N_("Cloudflare rule created: requests to the origin carry the secret header"),
    "actualizada": N_("Cloudflare rule updated: requests to the origin carry the secret header"),
    "sin cambios": N_("Cloudflare rule unchanged: requests to the origin carry the secret header"),
}


def _backup_provider(provider: str) -> str:
    if not backups.is_backup(provider):
        raise HTTPException(404)
    return provider


@router.post("/dominios/{name}/respaldo/{provider}/comprobar")
async def respaldo_comprobar(request: Request, name: str, provider: str):
    """Runs now the check the panel makes every 6 h: could this backup CDN serve the domain? No DNS change."""
    s = _state(request)
    _require_domain(s, name)
    _backup_provider(provider)
    cdn = backups.label(provider)
    url = str(request.url_for("dominio", name=name))
    if not ((b := s.inventory.domains[name].backup(provider)) and b.resource_id):
        return _back(url, provider, error=tr("Prepare the domain on {cdn} first", cdn=cdn))
    problem = await check_backup_ready(s, name, provider)
    if problem:
        return _back(url, provider, error=tr("{cdn} could not serve it now: {problem}", cdn=cdn, problem=problem))
    return _back(url, provider, ok=tr("{cdn} is ready: it would serve {domain} if it had to switch now", cdn=cdn,
                                      domain=name))


@router.post("/dominios/{name}/zona/leer")
async def zona_leer(request: Request, name: str):
    """Reads the zone now: after fixing a record there is no need to wait for the next read."""
    s = _state(request)
    _require_domain(s, name)
    url = request.url_for("dominio", name=name)
    await refresh_cloudflare(s, only={name})
    if name in s.cf_sync_errors:
        return _back(url, error=tr("Could not read its records on Cloudflare: {error}", error=s.cf_sync_errors[name]))
    if not s.zone_leaks.get(name):
        return _back(url, ok=tr("Zone read: no other record publishes the server's IP"))
    return _card(url, "zona", ok=tr("Zone read again"))


@router.post("/dominios/{name}/zona/aceptar")
async def zona_aceptar(request: Request, name: str, record: str = Form(...), accept: bool = Form(...)):
    """A record that publishes the server's IP on purpose: stop warning about it, or warn again."""
    s = _state(request)
    _require_domain(s, name)
    url = request.url_for("dominio", name=name)
    if record not in {leak.key for leak in s.zone_leaks.get(name, [])}:
        return _back(url, error=tr("That record no longer publishes the server's IP"))
    keys = zone_watch.accepted(s, name)
    zone_watch.set_accepted(s, name, keys | {record} if accept else keys - {record})
    shown = zone_watch.names([record])
    s.events.add(actor=_actor(request), kind="config", domain=name, summary=tn("{record}: accepted that it publishes the server's IP", record=shown)
                 if accept else tn("{record}: watched again", record=shown))
    zone_watch.evaluate(s, name)
    return _card(url, "zona", ok=tr("{record}: accepted, there will be no more warnings", record=shown) if accept
                 else tr("{record}: watched again", record=shown))


@router.post("/dominios/{name}/respaldo/{provider}/primero")
async def respaldo_primero(request: Request, name: str, provider: str):
    """This backup CDN is tried first from now on. Where the domain is served does not change."""
    s = _state(request)
    _require_domain(s, name)
    _backup_provider(provider)
    cdn = backups.label(provider)
    url = request.url_for("dominio", name=name)
    if not s.inventory.domains[name].backup(provider):
        return _back(url, provider, error=tr("Prepare the domain on {cdn} first", cdn=cdn))
    s.store.set_first_backup(name, provider)
    s.reload()
    s.events.add(actor=_actor(request), kind="config", domain=name, summary=tn("{cdn} is now the first backup CDN", cdn=cdn))
    return _card(url, "respaldo", ok=tr("{cdn} is now the first backup CDN", cdn=cdn))


@router.post("/dominios/{name}/respaldo/{provider}/preparar")
async def respaldo_preparar(request: Request, name: str, provider: str):
    s = _state(request)
    _require_domain(s, name)
    _backup_provider(provider)
    job = s.jobs.get(name)
    if job and not job.done:
        return _back(request.url_for("dominio", name=name), error=tr("A preparation is already in progress"))
    job = s.jobs[name] = Job(domain=name, provider=provider)
    s.events.add(actor=_actor(request), kind="config", domain=name,
                 summary=tn("{cdn} preparation started", cdn=backups.label(provider)))
    spawn(prepare_domain(s, name, job))
    return RedirectResponse(str(request.url_for("dominio", name=name)) + f"#{provider}", status_code=303)


@router.post("/dominios/{name}/eliminar")
async def dominio_eliminar(request: Request, name: str, confirm: str = Form(""), dns_action: str = Form("cloudflare"),
                           delete_backups: str = Form("")):
    """Antes de dejar de vigilar el dominio, decide dónde queda servido. Si algo falla, no se elimina."""
    s = _state(request)
    domain = s.inventory.domains.get(name)
    if domain is None:
        raise HTTPException(404)
    back = request.url_for("dominio", name=name)
    if confirm.strip().lower() != name.lower():
        return _back(back, error=tr("Type the domain name to delete it"))
    if dns_action not in ("cloudflare", "none", *backups.BACKUPS):
        return _back(back, error=tr("Invalid option"))
    prepared = [b for b in domain.backups if b.resource_id]
    if backups.is_backup(dns_action) and delete_backups:
        return _back(back, error=tr("You cannot leave it on {cdn} and delete its backup CDN resources at the same time",
                                    cdn=backups.label(dns_action)))
    if delete_backups and prepared and any(
            (r := s.resolutions.get(h.name)) is None or r.provider not in ("cloudflare",) for h in domain.hostnames if h.failover):
        # El DNS tarda en propagar (y en simulación ni siquiera cambia): borrar ahora el recurso
        # dejaría la web apuntando a nada.
        return _back(back, error=tr("Its DNS is not on Cloudflare yet. Return it to Cloudflare first, wait until the "
                                    "public DNS shows it there, then delete the domain and its backup CDN resources"))
    async with s.engine_lock:
        return await _delete_domain(request, s, name, domain, back, dns_action, bool(delete_backups))


async def _delete_domain(request, s, name, domain, back, dns_action, delete_backups: bool):
    client = s.cloudflare_for(domain)
    diff, changes = [], []
    try:
        for h in domain.hostnames:
            current = s.resolutions.get(h.name)
            provider = current.provider if current else "unresolved"
            if dns_action == "cloudflare" and provider not in ("cloudflare",):
                origin = s.inventory.servers[h.server].origin_ipv4 if h.server in s.inventory.servers else None
                changes.append((h, cf.plan_restore(h, str(origin) if origin else None), provider))
            elif backups.is_backup(dns_action) and provider != dns_action and h.failover:
                if not (target := h.targets.get(dns_action)):
                    raise ValueError(tn("{hostname} has no {cdn} target", hostname=h.name, cdn=backups.label(dns_action)))
                changes.append((h, plan_to_backup(h.name, target), provider))
        for h, change, provider in changes:
            await client.apply(domain.zone_id, h.cloudflare_record_id, change)
            diff.append([h.name, switching.dns_before(provider), change.describe()])
        deleted = []
        for b in domain.backups if delete_backups else ():
            adapter = backups.adapter(b.provider)
            token = s.creds.secret(b.credential)
            resource_id = b.resource_id
            if not resource_id and token and hasattr(adapter, "find_resource"):
                # A preparation that failed half-way created it without saving its id.
                resource_id = await adapter.find_resource(token, name)
            if not resource_id:
                continue
            if not token:
                raise ValueError(tn("There is no {cdn} credential to delete the resource", cdn=backups.label(b.provider)))
            await adapter.delete_resource(token, resource_id)
            # Recorded at once: if the next one fails, a retry does not try this one again.
            s.store.set_backup(name, b.provider, resource_id=None, ssl_id=None, cert_not_after=None)
            deleted.append(backups.label(b.provider))
    except (OriginExposureError, ValueError, RuntimeError, httpx.HTTPError) as exc:
        s.events.add(actor=_actor(request), kind="error", domain=name, summary=tn("Not deleted: {error}", error=exc))
        return _back(back, error=tr("It has not been deleted: {error}", error=exc))

    s.store.delete_domain(name)
    s.engine.forget(name)
    zone_watch.forget(s, name)
    for seen in (s.cf_tried_at, s.cf_sync_errors, s.cf_failing_since):
        seen.pop(name, None)  # added again, its zone is read again
    prefixes = ["auto_not_ready", "flapping", "not_in_feed", "globalping_block"]
    prefixes += [f"{p}_{what}" for p in backups.BACKUPS for what in ("ready", "serving")]
    for prefix in prefixes:
        alerts.forget(s, f"{prefix}:{name}")

    def outcome(t):
        where = t(DELETE_WHERE[dns_action]) if dns_action in DELETE_WHERE \
            else t(STAYS_ON, cdn=backups.label(dns_action))
        return where + (" · " + t(BACKUPS_DELETED, cdns=", ".join(deleted)) if deleted else "")

    s.events.add(actor=_actor(request), kind="config", domain=name, transition=None,
                 summary=tn("Domain deleted; {outcome}", outcome=outcome(tn)),
                 dns_diff=diff, simulated=client.dry_run and bool(diff))
    await _after_inventory_change(s)
    if client.dry_run and diff:
        msg = tr("{domain} deleted; {outcome} (simulated DNS changes)", domain=name, outcome=outcome(tr))
    else:
        msg = tr("{domain} deleted; {outcome}", domain=name, outcome=outcome(tr))
    return _back(request.url_for("dominios"), ok=msg)


BACKUPS_DELETED = N_("resources deleted on {cdns}")
STAYS_ON = N_("it stays on {cdn}")
DELETE_WHERE = {"cloudflare": N_("it stays on Cloudflare"), "none": N_("its DNS stays unchanged")}


@router.post("/dominios/{name}/volver")
async def volver_cloudflare(request: Request, name: str, confirm: str = Form("")):
    """Restaura en Cloudflare (con proxy) los hostnames que no estén ya en Cloudflare."""
    s = _state(request)
    _require_domain(s, name)
    url = request.url_for("dominio", name=name)
    if confirm.strip().lower() != name.lower():
        return _back(url, error=tr("Type the domain name to confirm"))
    async with s.engine_lock:  # no cruzarse con un ciclo del motor
        source = switching.backup_in_use(s, s.inventory.domains[name], name)
        try:
            diff, simulated = await switching.return_to_cloudflare(s, name, force_all=s.dry_run and s.engine.get(name).sim_backup is True)
        except SwitchFailed as exc:
            s.events.add(actor=_actor(request), kind="error", domain=name, summary=tn("Return to Cloudflare failed: {error}", error=exc), dns_diff=exc.diff)
            return _back(url, error=tr("Could not return to Cloudflare: {error}", error=exc))
        if not diff:
            return _back(url, ok=tr("All hostnames were already on Cloudflare"))
        s.engine.manual_change(name, to_backup=False, simulated=simulated)
    s.events.add(actor=_actor(request), kind="switch", domain=name,
                 transition=backups.transition_between(source, "cloudflare"),
                 summary=tn("Manual return to Cloudflare from the panel"), dns_diff=diff, simulated=simulated)
    await _after_inventory_change(s)
    if not simulated:
        expect_dns(s, name, "cloudflare", [row[0] for row in diff])
    if not simulated and os.environ.get("MULTICDN_OFFLINE") != "1":
        spawn(recheck_dns_soon(s, name))
    if simulated:
        msg = tr("Simulated return (dry run): DNS was not touched. Automatic switching for this domain is paused for 1 h")
    else:
        msg = tr("Return to Cloudflare applied; it may take a few minutes to propagate. "
                 "Automatic switching for this domain is paused for 1 h")
    return _back(url, ok=msg)


@router.post("/dominios/{name}/cambiar")
async def cambiar(request: Request, name: str, target: str = Form(...), confirm: str = Form("")):
    s = _state(request)
    _require_domain(s, name)
    url = request.url_for("dominio", name=name)
    if confirm.strip().lower() != name.lower():
        return _back(url, error=tr("Type the domain name to confirm"))
    if not backups.is_backup(target):
        return _back(url, error=tr("Target not available yet"))
    cdn = backups.label(target)
    async with s.engine_lock:  # no cruzarse con un ciclo del motor
        cfg = s.inventory.domains[name]
        # From another backup (Gcore → Fastly, say) the history says so, not "CF → ...".
        source = (switching.backup_in_use(s, cfg, name)
                  if switching.current_backup(s, cfg) or (s.dry_run and s.engine.get(name).sim_backup) else "cloudflare")
        try:
            diff, simulated = await switching.switch_to_backup(s, name, target)
        except SwitchFailed as exc:
            if exc.diff:
                s.events.add(actor=_actor(request), kind="error", domain=name, summary=str(exc), dns_diff=exc.diff)
            return _back(url, error=str(exc))
        s.engine.manual_change(name, to_backup=True, simulated=simulated)
        if simulated:
            switching.remember_simulated(s, name, target)
    s.events.add(actor=_actor(request), kind="switch", domain=name,
                 transition=backups.transition_between(source, target),
                 summary=tn("Manual switch to {cdn} from the panel", cdn=cdn), dns_diff=diff, simulated=simulated)
    await _after_inventory_change(s)
    if not simulated:
        expect_dns(s, name, target, [row[0] for row in diff])
    if not simulated and os.environ.get("MULTICDN_OFFLINE") != "1":
        spawn(recheck_dns_soon(s, name))
    if simulated:
        msg = tr("Simulated switch (dry run): DNS was not touched. Automatic switching for this domain is paused for 1 h")
    else:
        msg = tr("Switch to {cdn} applied; it may take a few minutes to propagate. "
                 "Automatic switching for this domain is paused for 1 h", cdn=cdn)
    return _back(url, ok=msg)


MAINTENANCE_OPTIONS = {1: "1 h", 6: "6 h", 24: "24 h", 168: N_("7 days"), 0: N_("until resumed")}


@router.post("/dominios/{name}/automatico/mantenimiento")
async def automatico_mantenimiento(request: Request, name: str, horas: int = Form(...)):
    s = _state(request)
    _require_domain(s, name)
    url = request.url_for("dominio", name=name)
    if horas not in MAINTENANCE_OPTIONS:
        return _back(url, error=tr("Invalid duration"))
    until = datetime.now(UTC) + timedelta(hours=horas) if horas else None
    # Sin esperar al ciclo en curso: _act vuelve a mirar la pausa en la base de datos justo antes
    # de tocar el DNS, así que la pausa también frena un cambio que ya estaba comprobando un respaldo.
    s.engine.maintenance(name, until)
    s.events.add(actor=_actor(request), kind="config", domain=name,
                 summary=tn("Maintenance: automatic switching paused ({duration})", duration=tn(MAINTENANCE_OPTIONS[horas])))
    return _back(url, ok=tr("Automatic switching paused ({duration}). Alerts keep coming.", duration=tr(MAINTENANCE_OPTIONS[horas])))


@router.post("/dominios/{name}/automatico/reanudar")
async def automatico_reanudar(request: Request, name: str):
    s = _state(request)
    _require_domain(s, name)
    s.engine.resume(name)
    alerts.clear(s, f"flapping:{name}")  # resuming forgets the recent switches: the return is not held back
    s.events.add(actor=_actor(request), kind="config", domain=name, summary=tn("Automatic switching resumed"))
    spawn(run_engine(s))
    return _back(request.url_for("dominio", name=name), ok=tr("Automatic switching resumed"))


@router.post("/dominios/{name}/automatico/descartar")
async def automatico_descartar(request: Request, name: str):
    s = _state(request)
    _require_domain(s, name)
    s.engine.clear_error(name)
    return _back(request.url_for("dominio", name=name), ok=tr("Last failure dismissed"))
