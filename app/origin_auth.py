"""The secret header (X-Origin-Auth) each CDN sends, so that the origin accepts only them."""

from __future__ import annotations

import hashlib
import secrets as pysecrets

from .providers import backups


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
