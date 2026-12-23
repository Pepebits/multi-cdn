"""Certificados Let's Encrypt por DNS-01 en Cloudflare (certbot --manual + app.acme_hook).

Se usa DNS-01 porque el certificado tiene que existir ANTES de que el dominio apunte a
Gcore: la validación HTTP llegaría a Cloudflare, no al CDN de respaldo.
Los ficheros quedan en data/certbot (ignorado por git); la clave privada nunca sale
de ahí salvo para subirla a Gcore.
"""

from __future__ import annotations

import asyncio
import os
import signal
import sys
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509

from .i18n import format_when, tn, tr

CERTBOT = Path(sys.executable).parent / "certbot"
# Seconds: the DNS hook waits up to 2 min for each host (acme_hook.PROPAGATION_TIMEOUT).
CERTBOT_BASE, CERTBOT_PER_HOST = 300, 240
STOP_GRACE = 30


@dataclass
class IssuedCert:
    fullchain: str
    privkey: str
    not_after: datetime
    names: list[str]


def _base_dir() -> Path:
    db = Path(os.environ.get("MULTICDN_DB", "data/multicdn.db"))
    return db.parent / "certbot"


def read_cert(cert_name: str) -> IssuedCert | None:
    live = _base_dir() / "config" / "live" / cert_name
    if not (live / "fullchain.pem").exists():
        return None
    fullchain = (live / "fullchain.pem").read_text()
    cert = x509.load_pem_x509_certificate(fullchain.encode())
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    return IssuedCert(fullchain, (live / "privkey.pem").read_text(), cert.not_valid_after_utc, sorted(names))


async def _stop(proc: asyncio.subprocess.Process) -> None:
    """Ends certbot if it is still running (a timeout, or the panel is stopping), with its hooks: it
    first gets the chance to remove its challenge record."""
    if proc.returncode is not None:
        return
    with suppress(ProcessLookupError):
        proc.terminate()
    try:
        await asyncio.wait_for(proc.wait(), STOP_GRACE)
    except TimeoutError:
        pass
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)
    await proc.wait()


async def issue(cert_name: str, hostnames: list[str], cloudflare_token: str, log) -> IssuedCert:
    """Emite (o renueva si hace falta) un certificado que cubre `hostnames`."""
    existing = read_cert(cert_name)
    if existing and sorted(hostnames) == existing.names and (existing.not_after - datetime.now(UTC)).days > 30:
        log(tr("Certificate valid until {date}: reused", date=format_when(existing.not_after, time=False)))
        return existing
    base = _base_dir()
    for sub in ("config", "work", "logs"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    hook = f"{sys.executable} -m app.acme_hook"
    args = [
        str(CERTBOT), "certonly", "--non-interactive", "--agree-tos",
        "--manual", "--preferred-challenges", "dns",
        "--manual-auth-hook", f"{hook} auth", "--manual-cleanup-hook", f"{hook} cleanup",
        "--config-dir", str(base / "config"), "--work-dir", str(base / "work"), "--logs-dir", str(base / "logs"),
        "--cert-name", cert_name, "--max-log-backups", "10", "--key-type", "rsa", "--rsa-key-size", "2048", "--expand", "--keep-until-expiring",
    ]
    email = os.environ.get("MULTICDN_ACME_EMAIL")
    args += ["-m", email] if email else ["--register-unsafely-without-email"]
    if os.environ.get("MULTICDN_ACME_STAGING") == "1":
        args.append("--staging")
    for h in hostnames:
        args += ["-d", h]
    # El token va a los hooks por el entorno de este proceso: nunca a disco.
    env = os.environ | {"MULTICDN_ACME_CF_TOKEN": cloudflare_token,
                        "PYTHONPATH": str(Path(__file__).resolve().parent.parent)}
    log(tr("Requesting a certificate for {hosts} (DNS-01 on Cloudflare, ~1 min)", hosts=", ".join(hostnames)))
    proc = await asyncio.create_subprocess_exec(*args, env=env, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.STDOUT, start_new_session=True)
    limit = CERTBOT_BASE + CERTBOT_PER_HOST * len(hostnames)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), limit)
    except TimeoutError:
        raise RuntimeError(tn("certbot did not finish in {minutes} min and was stopped", minutes=limit // 60)) from None
    finally:
        await _stop(proc)
    if proc.returncode != 0:
        tail = "\n".join(out.decode(errors="replace").strip().splitlines()[-6:])
        raise RuntimeError(tn("certbot failed:\n{output}", output=tail))
    cert = read_cert(cert_name)
    if cert is None:
        raise RuntimeError(tn("certbot finished but the certificate cannot be found"))
    log(tr("Certificate issued, valid until {date}", date=format_when(cert.not_after, time=False)))
    return cert
