"""Prepares a domain on a backup CDN: certificate (DNS-01), then the CDN's own steps (origin,
certificate upload, secret header, resource or service) and a first check of its edge.

Public DNS is not touched: the domain stays on Cloudflare until it is switched. Every backup CDN
gets the same Let's Encrypt certificate (certbot reuses it while it has more than 30 days left).
"""

from __future__ import annotations

import hashlib
import logging
import secrets as pysecrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from . import certs, event_codes
from .error_reporting import scrub_origin
from .i18n import format_when, notify_lang, tn, tnn, tr
from .providers import backups, edge

log = logging.getLogger("multicdn")


@dataclass
class Job:
    domain: str
    provider: str = "gcore"
    started: datetime = field(default_factory=lambda: datetime.now(UTC))
    lines: list[tuple[str, str]] = field(default_factory=list)  # (nivel, texto)
    done: bool = False
    ok: bool = False

    def log(self, text: str, level: str = "info") -> None:
        self.lines.append((level, scrub_origin(str(text))))  # shown in the panel: never the origin IP


def fingerprint(secret: str) -> str:
    """Huella corta para saber qué versión del secreto tiene aplicada cada CDN, sin guardarlo dos veces."""
    return hashlib.sha256(secret.encode()).hexdigest()[:12]


def origin_cdns() -> tuple[str, ...]:
    """Every CDN that sends X-Origin-Auth to the origin, each with its own secret."""
    return (backups.PRIMARY, *backups.BACKUPS)


def rotate_origin_secret(secret_store, cdn: str) -> str:
    """Nuevo secreto para un CDN. El anterior se conserva para que Caddy acepte los dos mientras
    se aplica el nuevo; se retira con retire_previous_secret()."""
    current = secret_store.get(f"origin_auth:{cdn}")
    if current:
        secret_store.set(f"origin_auth:{cdn}:anterior", current)
    value = pysecrets.token_urlsafe(32)
    secret_store.set(f"origin_auth:{cdn}", value)
    return value


def retire_previous_secret(secret_store, cdn: str) -> bool:
    if secret_store.get(f"origin_auth:{cdn}:anterior"):
        secret_store.delete(f"origin_auth:{cdn}:anterior")
        return True
    return False


def caddy_origin_snippet(secret_store) -> str:
    """Snippet (origin_auth) con los valores aceptados: actual y, si hay rotación en curso, anterior."""
    values = []
    for cdn in origin_cdns():
        values.append(origin_secret(secret_store, cdn))
        previous = secret_store.get(f"origin_auth:{cdn}:anterior")
        if previous:
            values.append(previous)
    lines = "\n".join(f"\t\theader X-Origin-Auth {v}" for v in values)
    return ("# Generado por `python -m app.cli secretos-origen --caddy`: no editar a mano (contiene secretos).\n"
            "(origin_auth) {\n\t@sin_cdn not {\n" + lines + "\n\t}\n"
            "\trespond @sin_cdn \"Forbidden\" 403 {\n\t\tclose\n\t}\n"
            "\t# No se quita aquí con request_header: Caddy lo ejecutaría antes que respond y no quedaría\n"
            "\t# cabecera que comprobar. La quita header_up en el snippet (real_ip) del reverse_proxy.\n}\n")


def origin_secret(secret_store, cdn: str) -> str:
    key = f"origin_auth:{cdn}"
    value = secret_store.get(key)
    if not value:
        value = pysecrets.token_urlsafe(32)
        secret_store.set(key, value)
    return value


RENEW_BEFORE = timedelta(days=30)


def certificate_name(name: str, cert) -> str:
    """Name of the certificate on the CDN. The adapters reuse one with the same name, so the name
    includes a hash of the chain: a re-issue on the same day is uploaded, not mistaken for the
    previous one; the same certificate (a retried preparation) is reused."""
    digest = hashlib.sha256(cert.fullchain.encode()).hexdigest()[:8]
    return f"multicdn-{name}-{cert.not_after:%Y%m%d}-{digest}"


async def prepare_domain(state, name: str, job: Job, renewal: bool = False) -> None:
    cdn = backups.label(job.provider)
    try:
        await _prepare(state, name, job, renewal)
        job.ok = True
    except NotRenewedYet:
        job.log(tr("certbot kept the current certificate: {cdn} was not touched; it is tried again tomorrow", cdn=cdn))
        job.ok = True
    except Exception as exc:  # se muestra en el panel y queda en el historial
        job.log(str(exc), "error")
        summary = tn("Certificate renewal on {cdn} failed: {error}", cdn=cdn, error=exc) if renewal \
            else tn("Preparation on {cdn} failed: {error}", cdn=cdn, error=exc)
        state.events.add(actor="auto", kind="error", domain=name, summary=summary[:500])
    finally:
        job.done = True


class NotRenewedYet(Exception):
    """certbot kept the current certificate: nothing to upload (tried again tomorrow)."""


async def _prepare(state, name: str, job: Job, renewal: bool = False) -> None:
    provider = job.provider
    cdn = backups.label(provider)
    adapter = backups.adapter(provider)
    inv = state.inventory
    domain = inv.domains[name]
    current = domain.backup(provider)
    existed = bool(current and current.resource_id)
    token = state.creds.secret(current.credential if current else None)
    cf_token = state.creds.secret(domain.cloudflare_credential)
    if not token:
        raise RuntimeError(tn("Assign a {cdn} credential to the domain (Configuration)", cdn=cdn))
    if not cf_token:
        raise RuntimeError(tn("Assign a Cloudflare credential to the domain: it is needed to issue the certificate via DNS-01"))

    hosts = [h for h in domain.hostnames if h.origin_kind != "tunnel"]
    skipped = [h.name for h in domain.hostnames if h.origin_kind == "tunnel"]
    if skipped:
        job.log(tr("Skipped because they use Cloudflare Tunnel (no origin IP): {hosts}", hosts=", ".join(skipped)), "warn")
    if not hosts:
        raise RuntimeError(tn("No hostname has an IP origin: {cdn} cannot serve this domain", cdn=cdn))
    servers = {h.server for h in hosts}
    if len(servers) > 1:
        raise RuntimeError(tn("The hostnames are on several servers ({servers}); a backup CDN resource uses a single "
                              "origin", servers=", ".join(sorted(servers))))
    server_id = servers.pop()
    origin_ip = inv.servers[server_id].origin_ipv4
    if not origin_ip:
        raise RuntimeError(tn("Server {server} has no origin IP registered (Settings → Servers)", server=server_id))

    names = [h.name for h in hosts]
    primary = name if name in names else names[0]
    names = [primary, *(n for n in names if n != primary)]

    # A wrong token fails here in a second, not after a minute of certbot.
    ok, detail = await adapter.verify_token(token)
    if not ok:
        raise RuntimeError(detail)
    job.log(tr("{cdn}: {detail}", cdn=cdn, detail=detail))
    if not renewal:
        await _warn_tls_domains(state, provider, token, names, job)

    cert = await certs.issue(name, names, cf_token, job.log)
    if renewal and current and current.cert_not_after and cert.not_after <= datetime.fromisoformat(current.cert_not_after):
        # Same certificate as on the CDN (certbot decided it is not due yet): uploading it again and
        # touching the resource would repeat the work and the "renewed" alert every day.
        raise NotRenewedYet

    secret = origin_secret(state.secrets, provider)
    previous_ssl = current.ssl_id if current else None
    done = await adapter.provision(token, backups.Provision(
        domain=name, primary=primary, hostnames=names, server=server_id, origin_ip=str(origin_ip),
        fullchain=cert.fullchain, privkey=cert.privkey, cert_name=certificate_name(name, cert),
        secret_header=secret, previous_ssl_id=previous_ssl, log=job.log))
    state.events.set_value(f"origin_header_{provider}:{name}", fingerprint(secret))

    state.store.set_backup(name, provider, resource_id=done.resource_id, ssl_id=done.ssl_id,
                           cert_not_after=cert.not_after.isoformat(), target=done.target, hostnames=names)
    state.reload()
    if previous_ssl and previous_ssl != done.ssl_id:
        try:
            await adapter.delete_certificate(token, previous_ssl)
            job.log(tr("Previous certificate (id {id}) deleted from {cdn}", id=previous_ssl, cdn=cdn))
        except Exception as exc:  # no es crítico: queda huérfano pero sin uso
            job.log(tr("Could not delete the previous certificate (id {id}): {error}", id=previous_ssl, error=exc), "warn")

    job.log(tr("Checking the {cdn} edge (it may take a few minutes to propagate)…", cdn=cdn))
    for n in names:
        try:
            ok, msg = await edge.probe_edge(done.target, n, cdn=cdn)
        except Exception as exc:  # la propagación puede tardar: no invalida la preparación
            ok, msg = False, f"{n}: {type(exc).__name__}"
        job.log(msg, "ok" if ok else "warn")

    from .engine.failover import origin_rejects
    if problem := await origin_rejects(state, state.inventory.domains[name], provider):
        job.log(problem, "error")  # prepared, but every visitor would get 403 through it

    code = None
    date = format_when(cert.not_after, notify_lang(), time=False)
    if renewal:
        code = event_codes.CERT_RENEWED
        summary = tn("Certificate renewed on {cdn}, valid until {date}", cdn=cdn, date=date)
    elif existed:  # recurso ya existente: configuración y cabecera secreta al día, mismo DNS
        summary = tn("Updated on {cdn}: resource {id}, certificate until {date}", cdn=cdn, id=done.resource_id, date=date)
    else:
        code = event_codes.BACKUP_PREPARED
        summary = tn("Prepared on {cdn}: resource {id}, certificate until {date}", cdn=cdn, id=done.resource_id, date=date)
    state.events.add(actor="auto", kind="config", domain=name, summary=summary, code=code,
                     signals=[tn("target {target}", target=done.target), tn("origin multicdn-{server}", server=server_id)])
    job.log(tr("Done. Public DNS was not touched: the domain is still served through Cloudflare."), "ok")


async def _warn_tls_domains(state, provider: str, token: str, names: list[str], job: Job) -> None:
    """A CDN that charges per TLS domain (Fastly): say so before adding more than the plan includes.
    Only a warning: the user decides whether a backup is worth it."""
    from . import usage

    adapter = backups.adapter(provider)
    plan = usage.allowance(state.events, provider) if provider in usage.PUBLISHED else None
    if plan is None or plan.tls_domains is None or not hasattr(adapter, "tls_hostnames"):
        return
    try:
        current = await adapter.tls_hostnames(token)
    except Exception as exc:  # noqa: BLE001 (only a warning: the preparation goes on)
        log.warning("%s: TLS domains not counted: %s", provider, exc)
        return
    after = current | set(names)
    if len(after) > plan.tls_domains and len(after) > len(current):
        text = tr("{cdn} will have {n} TLS domains and the plan includes {included}", cdn=backups.label(provider),
                  n=len(after), included=plan.tls_domains)
        if plan.prices and plan.prices.per_tls_domain:
            text += " · " + tr("each extra one costs about {price} a month, with or without traffic",
                               price=usage.money(plan.prices.per_tls_domain, plan.prices.currency, notify_lang()))
        job.log(text, "warn")


def due_for_renewal(backup, now: datetime | None = None) -> bool:
    """Whether a domain's backup (config.DomainBackup) needs its certificate renewed."""
    if backup is None or not backup.resource_id or not backup.cert_not_after:
        return False
    return datetime.fromisoformat(backup.cert_not_after) - (now or datetime.now(UTC)) < RENEW_BEFORE


CERT_ALERT_DAYS = (21, 7)  # la renovación empieza a 30 días: si llega aquí, algo falla


def cert_alert_key(provider: str, name: str) -> str:
    return f"cert_alert:{name}" if provider == "gcore" else f"cert_alert:{provider}:{name}"  # gcore: older key


def cert_expiry_alerts(state, now: datetime | None = None) -> list[str]:
    """Avisa (una vez por nivel y certificado) si un certificado de un CDN de respaldo sigue sin
    renovar a 21 o 7 días de caducar, o ya ha caducado. Devuelve los dominios avisados."""
    now = now or datetime.now(UTC)
    warned = []
    for name, domain in state.inventory.domains.items():
        for b in domain.backups:
            if not (b.resource_id and b.cert_not_after):
                continue
            not_after = datetime.fromisoformat(b.cert_not_after)
            days = (not_after - now).days
            level = 0 if days < 0 else next((d for d in sorted(CERT_ALERT_DAYS) if days <= d), None)
            if level is None:
                continue
            key, mark = cert_alert_key(b.provider, name), f"{b.cert_not_after}:{level}"
            if state.events.get_value(key) == mark:
                continue
            date = format_when(not_after, notify_lang(), now=now, time=False)
            when = tn("expired on {date}", date=date) if level == 0 \
                else tnn("expires on {date} (in {n} day)", "expires on {date} (in {n} days)", days, date=date)
            cdn = backups.label(b.provider)
            state.events.add(actor="auto", kind="alert", domain=name,
                             summary=tn("{cdn} certificate not renewed: {when}. Check the renewal on the domain page "
                                        "({cdn} backup); without it, switching to {cdn} would fail", cdn=cdn, when=when))
            state.events.set_value(key, mark)
            warned.append(name)
    return warned


async def renew_and_check(state) -> None:
    """Tarea diaria: renovar lo que toque y avisar de lo que siga sin renovar."""
    await renew_due_certificates(state)
    state.reload()
    cert_expiry_alerts(state)


# Renewal starts 30 days ahead; while the domain is busy it waits, but not past this margin.
RENEW_DEFER_UNTIL = timedelta(days=7)


def renewal_busy(state, name: str, provider: str, now: datetime | None = None) -> str | None:
    """Why renewing this domain on this CDN should wait (it updates the resource, which then
    propagates for a few minutes and would make a switch fail its check), or None."""
    from .engine import failover
    now = now or datetime.now(UTC)
    cfg = state.inventory.domains[name]
    if name in state.blocked_domains:
        return tn("its Cloudflare IPs are blocked")
    view = next((v for v in state.views() if v.name == name), None)
    if view is not None and view.status == provider:
        return tn("it is being served by {cdn}", cdn=backups.label(provider))
    calendar = state.calendar
    if calendar is not None and not calendar.is_stale(now) and calendar.active(now, failover.match_lead(state, cfg.priority)):
        return tn("a match is on or about to start")
    return None


async def renew_due_certificates(state, now: datetime | None = None) -> list[str]:
    """Renueva los certificados de los CDN de respaldo que caducan en menos de 30 días. Devuelve
    los dominios tratados (uno por CDN renovado)."""
    now = now or datetime.now(UTC)
    renewed = []
    for name, domain in list(state.inventory.domains.items()):
        for b in list(domain.backups):
            if not due_for_renewal(b, now):
                continue
            assert b.cert_not_after is not None  # due_for_renewal checked it
            left = datetime.fromisoformat(b.cert_not_after) - now
            if left > RENEW_DEFER_UNTIL and (busy := renewal_busy(state, name, b.provider, now)):
                log.info("certificate renewal of %s on %s deferred: %s", name, b.provider, busy)
                continue
            job = state.jobs[name] = Job(domain=name, provider=b.provider)
            job.log(tr("Automatic renewal: the certificate expires in less than 30 days"))
            await prepare_domain(state, name, job, renewal=True)
            state.reload()
            renewed.append(name)
    return renewed
