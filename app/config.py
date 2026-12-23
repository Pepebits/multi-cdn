"""Carga y validación del inventario declarativo (YAML + variables de entorno)."""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import AliasChoices, BaseModel, Field, field_validator, model_validator

from .i18n import tr
from .providers import backups as backup_cdns

_ENV_REF = re.compile(r"\$\{([A-Z0-9_]+)\}")

Policy = Literal["preventive", "reactive", "manual"]
Priority = Literal["critical", "medium", "low"]


def _expand(value: Any) -> Any:
    """Sustituye ${VAR} por su valor. Una referencia completa a una variable
    vacía o inexistente se convierte en None (dato aún no configurado)."""
    if isinstance(value, dict):
        return {k: _expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand(v) for v in value]
    if not isinstance(value, str):
        return value
    whole = _ENV_REF.fullmatch(value.strip())
    if whole:
        return os.environ.get(whole.group(1)) or None
    return _ENV_REF.sub(lambda m: os.environ.get(m.group(1), ""), value)


_HOST = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")


def normalize_private_address(value: str | None) -> str | None:
    """Nombre de host o IP (v4/v6); vacío -> None."""
    if value is None or not value.strip():
        return None
    value = value.strip().lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if _HOST.match(value):
            return value
    raise ValueError(tr("invalid private address: {value} (hostname or IP)", value=repr(value)))


class Server(BaseModel):
    origin_ipv4: ipaddress.IPv4Address | None = None
    origin_ipv6: ipaddress.IPv6Address | None = None
    # Cómo llega el panel a este servidor por una red privada (Tailscale, WireGuard, NetBird o LAN):
    # nombre o IP. Solo hace falta si el panel corre en otro servidor (salud del origen y estado
    # de su firewall).
    private_address: str | None = Field(default=None, validation_alias=AliasChoices("private_address", "tailscale"))

    @field_validator("private_address")
    @classmethod
    def _check_private_address(cls, value: str | None) -> str | None:
        return normalize_private_address(value)

    @property
    def origin_ips(self) -> set[str]:
        return {str(ip) for ip in (self.origin_ipv4, self.origin_ipv6) if ip}


class Hostname(BaseModel):
    name: str
    server: str
    # backup CDN key -> the CNAME target this hostname points to on that CDN (its edge)
    targets: dict[str, str] = Field(default_factory=dict)
    cloudflare_record_id: str | None = None
    origin_kind: str | None = None      # ip | tunnel | cname (según la API de Cloudflare)
    tunnel_target: str | None = None    # <uuid>.cfargotunnel.com, para restaurar el túnel
    cname_target: str | None = None     # destino original de un CNAME, para restaurarlo
    failover: bool = True               # False: se queda siempre en Cloudflare (p. ej. un www que solo redirige)

    @model_validator(mode="before")
    @classmethod
    def _legacy_fields(cls, data: Any) -> Any:
        """Inventory files from before several backups: `gcore_target` is targets["gcore"];
        the old per-hostname `backups` list is not used any more."""
        if isinstance(data, dict) and ("gcore_target" in data or "backups" in data):
            data = dict(data)
            data.pop("backups", None)
            if target := data.pop("gcore_target", None):
                data["targets"] = {"gcore": target, **(data.get("targets") or {})}
        return data

    @field_validator("targets")
    @classmethod
    def _known_backups(cls, value: dict[str, str]) -> dict[str, str]:
        unknown = set(value) - set(backup_cdns.BACKUPS)
        if unknown:
            raise ValueError(tr("unknown backup CDN: {name}", name=", ".join(sorted(unknown))))
        return value


class DomainBackup(BaseModel):
    """One backup CDN prepared (or being prepared) for a domain."""
    provider: str  # a key of providers.backups.BACKUPS
    credential: int | None = None       # provider_credentials id
    resource_id: str | None = None      # the CDN's own id for the domain's resource / service
    ssl_id: str | None = None           # the certificate uploaded to it
    cert_not_after: str | None = None   # ISO, end of validity of that certificate

    @field_validator("provider")
    @classmethod
    def _known_backup(cls, value: str) -> str:
        if value not in backup_cdns.BACKUPS:
            raise ValueError(tr("unknown backup CDN: {name}", name=value))
        return value


class Domain(BaseModel):
    zone_id: str | None = None
    cloudflare_credential: int | None = None
    # Backup CDNs in the order they are tried. Each has its own credential, resource and certificate.
    backups: list[DomainBackup] = Field(default_factory=list)
    policy: Policy = "reactive"
    priority: Priority = "medium"
    hostnames: list[Hostname]

    def backup(self, provider: str) -> DomainBackup | None:
        return next((b for b in self.backups if b.provider == provider), None)


class Inventory(BaseModel):
    servers: dict[str, Server]
    domains: dict[str, Domain]

    @model_validator(mode="after")
    def _check_references(self) -> Inventory:
        for domain_name, domain in self.domains.items():
            for host in domain.hostnames:
                if host.server not in self.servers:
                    raise ValueError(tr("{host}: unknown server '{server}'", host=host.name, server=host.server))
                if host.name != domain_name and not host.name.endswith("." + domain_name):
                    raise ValueError(tr("{host} does not belong to the zone {zone}", host=host.name, zone=domain_name))
        return self

    @property
    def origin_ips(self) -> set[str]:
        return {ip for s in self.servers.values() for ip in s.origin_ips}

    def domain_of(self, hostname: str) -> str | None:
        return next((n for n, d in self.domains.items() if any(h.name == hostname for h in d.hostnames)), None)

    def ordered_domains(self) -> list[tuple[str, Domain]]:
        rank = {"critical": 0, "medium": 1, "low": 2}
        return sorted(self.domains.items(), key=lambda kv: (rank[kv[1].priority], kv[0]))


def load_inventory(path: str | Path | None = None) -> Inventory:
    if path is None:
        path = os.environ.get("MULTICDN_INVENTORY", "inventory.yaml")
        if not Path(path).exists():
            path = "inventory.example.yaml"
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return Inventory.model_validate(_expand(raw))


def load_dotenv(path: str | Path | None = None) -> None:
    """Reads a .env (development, outside Docker) the way Docker Compose would (envparse); does
    not overwrite variables already set. MULTICDN_DOTENV changes the file; the tests point it to
    a missing one so the developer's .env is never read."""
    p = Path(path or os.environ.get("MULTICDN_DOTENV", ".env"))
    if not p.exists():
        return
    for key, value in read_dotenv(p).items():
        os.environ.setdefault(key, value)


def read_dotenv(path: str | Path) -> dict[str, str]:
    """KEY=VALUE pairs of an env file as Docker Compose reads them (the last one wins; values
    with control characters are left out)."""
    from .envparse import read
    return read(path).values
