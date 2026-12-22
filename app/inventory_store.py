"""Inventario editable desde el panel (SQLite). El YAML queda para importar/exportar.

Las IPs de origen no se guardan aquí sino en el SecretStore (cifradas) bajo
el nombre "origin_ipv4:<servidor>".
"""

from __future__ import annotations

import ipaddress
import re
import yaml

from .config import Domain, DomainBackup, Hostname, Inventory, Server, normalize_private_address
from .i18n import tr, trn
from .providers import backups as backup_cdns
from .secrets_store import SecretStore

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    id TEXT PRIMARY KEY,
    private_address TEXT
);
CREATE TABLE IF NOT EXISTS domains (
    name TEXT PRIMARY KEY,
    zone_id TEXT,
    policy TEXT NOT NULL,
    priority TEXT NOT NULL,
    cloudflare_credential INTEGER,
    gcore_credential INTEGER              -- legacy: mirrors domain_backups (gcore) so 0.4.x can still run on it
);
CREATE TABLE IF NOT EXISTS hostnames (
    name TEXT PRIMARY KEY,
    domain TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE,
    server TEXT NOT NULL,
    backups TEXT NOT NULL,                -- unused since hostname_backups
    gcore_target TEXT,                    -- legacy: mirrors hostname_backups (gcore)
    cloudflare_record_id TEXT
);
"""

# One row per backup CDN of a domain (position = the order they are tried) and per hostname.
# Created and filled in one transaction (see _migrate_backups): run statement by statement.
BACKUP_SCHEMA = ("""
CREATE TABLE domain_backups (
    domain TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE ON UPDATE CASCADE,
    provider TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0,
    credential INTEGER,
    resource_id TEXT,
    ssl_id TEXT,
    cert_not_after TEXT,
    PRIMARY KEY (domain, provider)
)""", """
CREATE TABLE hostname_backups (
    hostname TEXT NOT NULL REFERENCES hostnames(name) ON DELETE CASCADE ON UPDATE CASCADE,
    provider TEXT NOT NULL,
    target TEXT NOT NULL,
    PRIMARY KEY (hostname, provider)
)""")

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize_hostname(value: str) -> str:
    name = value.strip().lower().rstrip(".")
    labels = name.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise ValueError(tr("invalid name: {value}", value=repr(value)))
    return name


def origin_key(server_id: str) -> str:
    return f"origin_ipv4:{server_id}"


class InventoryStore:
    def __init__(self, secrets: SecretStore):
        # Misma conexión que los secretos: los cambios que tocan ambos son atómicos y no se bloquean.
        self.conn = secrets.conn
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)
        # migraciones de bases creadas con versiones anteriores
        server_cols = {r[1] for r in self.conn.execute("PRAGMA table_info(servers)")}
        if "tailscale" in server_cols and "private_address" not in server_cols:
            self.conn.execute("ALTER TABLE servers RENAME COLUMN tailscale TO private_address")
        for table, col, kind in (("domains", "cloudflare_credential", "INTEGER"), ("domains", "gcore_credential", "INTEGER"),
                                 ("hostnames", "origin_kind", "TEXT"), ("hostnames", "tunnel_target", "TEXT"),
                                 ("domains", "gcore_resource_id", "INTEGER"), ("domains", "gcore_ssl_id", "INTEGER"),
                                 ("domains", "cert_not_after", "TEXT"), ("hostnames", "cname_target", "TEXT"),
                                 ("hostnames", "failover", "INTEGER NOT NULL DEFAULT 1")):
            if col not in {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")}:
                self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {kind}")
        self.conn.commit()
        self._migrate_backups()
        self.secrets = secrets

    def _migrate_backups(self) -> None:
        """Before several backups, Gcore's credential, resource and certificate were on the domain
        row and its target on the hostname row. The new tables are created and filled in one
        transaction: a process stopped half-way leaves neither, and the next start does it again.
        BEGIN IMMEDIATE also keeps a second process (the CLI) from copying at the same time."""
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            if self.conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='domain_backups'").fetchone():
                self.conn.rollback()
                return
            for statement in BACKUP_SCHEMA:
                self.conn.execute(statement)
            self.conn.execute(
                "INSERT INTO domain_backups (domain, provider, position, credential, resource_id, ssl_id, cert_not_after)"
                " SELECT name, 'gcore', 0, gcore_credential, CAST(gcore_resource_id AS TEXT), CAST(gcore_ssl_id AS TEXT),"
                " cert_not_after FROM domains WHERE gcore_credential IS NOT NULL OR gcore_resource_id IS NOT NULL")
            self.conn.execute(
                "INSERT INTO hostname_backups (hostname, provider, target) SELECT name, 'gcore', gcore_target"
                " FROM hostnames WHERE gcore_target IS NOT NULL AND gcore_target != ''")
        except BaseException:
            self.conn.rollback()
            raise
        self.conn.commit()

    # ---------- lectura ----------
    def is_empty(self) -> bool:
        return self.conn.execute("SELECT COUNT(*) FROM domains").fetchone()[0] == 0 and \
            self.conn.execute("SELECT COUNT(*) FROM servers").fetchone()[0] == 0

    def load(self) -> Inventory:
        servers = {}
        for sid, private in self.conn.execute("SELECT id, private_address FROM servers ORDER BY id"):
            servers[sid] = Server.model_validate({"origin_ipv4": self.secrets.get(origin_key(sid)), "private_address": private})
        targets: dict[str, dict[str, str]] = {}
        for host, provider, target in self.conn.execute("SELECT hostname, provider, target FROM hostname_backups"):
            targets.setdefault(host, {})[provider] = target
        domain_backups: dict[str, list[DomainBackup]] = {}
        for domain, provider, cred, res, ssl, cert_na in self.conn.execute(
                "SELECT domain, provider, credential, resource_id, ssl_id, cert_not_after FROM domain_backups"
                " ORDER BY domain, position, provider"):
            domain_backups.setdefault(domain, []).append(DomainBackup(
                provider=provider, credential=cred, resource_id=res, ssl_id=ssl, cert_not_after=cert_na))
        domains = {}
        for name, zone_id, policy, priority, cf_cred in self.conn.execute(
                "SELECT name, zone_id, policy, priority, cloudflare_credential FROM domains"):
            hosts = [
                Hostname(name=h, server=s, targets=targets.get(h, {}), cloudflare_record_id=r,
                         origin_kind=ok, tunnel_target=tt, cname_target=ct, failover=bool(fo))
                for h, s, r, ok, tt, ct, fo in self.conn.execute(
                    "SELECT name, server, cloudflare_record_id, origin_kind, tunnel_target, cname_target,"
                    " failover FROM hostnames"
                    " WHERE domain = ? ORDER BY length(name), name", (name,))
            ]
            domains[name] = Domain(zone_id=zone_id, policy=policy, priority=priority, hostnames=hosts,
                                   cloudflare_credential=cf_cred, backups=domain_backups.get(name, []))
        return Inventory(servers=servers, domains=domains)

    # ---------- servidores ----------
    @staticmethod
    def validate_server(origin_ipv4: str | None, private_address: str | None) -> str | None:
        """Raises ValueError for an origin IP or private address that cannot be saved; returns the
        normalised private address. Nothing is saved."""
        if origin_ipv4:
            ipaddress.IPv4Address(origin_ipv4.strip())
        return normalize_private_address(private_address)

    def upsert_server(self, server_id: str, origin_ipv4: str | None, private_address: str | None) -> None:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", server_id):
            raise ValueError(tr("invalid server identifier (lowercase letters, numbers and hyphens)"))
        private_address = self.validate_server(origin_ipv4, private_address)  # valida antes de guardar nada
        if origin_ipv4:
            self.secrets.set(origin_key(server_id), origin_ipv4.strip())
        self.conn.execute(
            "INSERT INTO servers (id, private_address) VALUES (?, ?)"
            " ON CONFLICT(id) DO UPDATE SET private_address=excluded.private_address",
            (server_id, private_address),
        )
        self.conn.commit()

    def rename_server(self, old: str, new: str) -> None:
        new = new.strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", new):
            raise ValueError(tr("invalid server identifier (lowercase letters, numbers and hyphens)"))
        if new == old:
            return
        if self.conn.execute("SELECT 1 FROM servers WHERE id = ?", (new,)).fetchone():
            raise ValueError(tr("a server named {server} already exists", server=new))
        ip = self.secrets.get(origin_key(old))
        with self.conn:
            self.conn.execute("UPDATE servers SET id = ? WHERE id = ?", (new, old))
            self.conn.execute("UPDATE hostnames SET server = ? WHERE server = ?", (new, old))
        if ip:
            self.secrets.set(origin_key(new), ip)
            self.secrets.delete(origin_key(old))

    def delete_server(self, server_id: str) -> None:
        used = self.conn.execute("SELECT COUNT(*) FROM hostnames WHERE server = ?", (server_id,)).fetchone()[0]
        if used:
            raise ValueError(trn("the server {server} has {n} hostname assigned", "the server {server} has {n} hostnames assigned",
                                 used, server=server_id))
        self.conn.execute("DELETE FROM servers WHERE id = ?", (server_id,))
        self.secrets.delete(origin_key(server_id))
        self.conn.commit()

    # ---------- dominios ----------
    def upsert_domain(self, name: str, *, policy: str, priority: str, zone_id: str | None = None) -> str:
        name = normalize_hostname(name)
        Domain.model_validate({"policy": policy, "priority": priority, "hostnames": []})  # valida valores
        self.conn.execute(
            "INSERT INTO domains (name, zone_id, policy, priority) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(name) DO UPDATE SET zone_id=COALESCE(excluded.zone_id, domains.zone_id),"
            " policy=excluded.policy, priority=excluded.priority",
            (name, zone_id or None, policy, priority),
        )
        self.conn.commit()
        return name

    def set_credentials(self, name: str, cloudflare: int | None, backups: dict[str, int | None] | None = None) -> None:
        """The domain's Cloudflare credential and, for the backup CDNs named, theirs (the others keep
        theirs)."""
        with self.conn:
            self.conn.execute("UPDATE domains SET cloudflare_credential=? WHERE name=?", (cloudflare, name))
            for provider, credential in (backups or {}).items():
                self._set_backup_credential(name, provider, credential)

    def _set_backup_credential(self, domain: str, provider: str, credential: int | None) -> None:
        if provider == "gcore":
            self.conn.execute("UPDATE domains SET gcore_credential=? WHERE name=?", (credential, domain))  # legacy
        if credential is None and not self.conn.execute(
                "SELECT 1 FROM domain_backups WHERE domain=? AND provider=?", (domain, provider)).fetchone():
            return  # nothing to clear: no row is created for a backup the domain does not use
        # A domain deleted meanwhile is skipped, as the UPDATE it replaces did.
        self.conn.execute(
            "INSERT INTO domain_backups (domain, provider, position, credential)"
            " SELECT ?, ?, (SELECT COUNT(*) FROM domain_backups WHERE domain = ?), ?"
            " WHERE EXISTS (SELECT 1 FROM domains WHERE name = ?)"
            " ON CONFLICT(domain, provider) DO UPDATE SET credential=excluded.credential",
            (domain, provider, domain, credential, domain))

    def set_backup(self, domain: str, provider: str, *, resource_id, ssl_id, cert_not_after: str | None,
                   target: str | None = None, hostnames: list[str] | tuple[str, ...] = ()) -> None:
        """A backup CDN prepared for a domain: its resource, certificate and (for these hostnames)
        the target to point them to."""
        with self.conn:
            # A domain or hostname removed while the preparation ran (minutes) is skipped, not an
            # error: what the CDN already has must still be recorded for the rest.
            self.conn.execute(
                "INSERT INTO domain_backups (domain, provider, position, resource_id, ssl_id, cert_not_after)"
                " SELECT ?, ?, (SELECT COUNT(*) FROM domain_backups WHERE domain = ?), ?, ?, ?"
                " WHERE EXISTS (SELECT 1 FROM domains WHERE name = ?)"
                " ON CONFLICT(domain, provider) DO UPDATE SET resource_id=excluded.resource_id, ssl_id=excluded.ssl_id,"
                " cert_not_after=excluded.cert_not_after",
                (domain, provider, domain, None if resource_id is None else str(resource_id),
                 None if ssl_id is None else str(ssl_id), cert_not_after, domain))
            if provider == "gcore":  # legacy columns, so a rollback to 0.4.x reads current values
                self.conn.execute("UPDATE domains SET gcore_resource_id=?, gcore_ssl_id=?, cert_not_after=? WHERE name=?",
                                  (resource_id, ssl_id, cert_not_after, domain))
            for h in hostnames:
                self._set_target(h, provider, target)

    def set_first_backup(self, domain: str, provider: str) -> None:
        """Try this backup CDN before the domain's others, which keep their order."""
        rows = self.conn.execute("SELECT provider FROM domain_backups WHERE domain=? ORDER BY position, provider", (domain,))
        order = sorted((r[0] for r in rows), key=lambda p: p != provider)
        with self.conn:
            self.conn.executemany("UPDATE domain_backups SET position=? WHERE domain=? AND provider=?",
                                  [(i, domain, p) for i, p in enumerate(order)])

    def _set_target(self, hostname: str, provider: str, target: str | None) -> None:
        if provider == "gcore":
            self.conn.execute("UPDATE hostnames SET gcore_target=? WHERE name=?", (target, hostname))  # legacy
        if target:
            self.conn.execute("INSERT INTO hostname_backups (hostname, provider, target)"
                              " SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM hostnames WHERE name = ?)"
                              " ON CONFLICT(hostname, provider) DO UPDATE SET target=excluded.target",
                              (hostname, provider, target, hostname))
        else:
            self.conn.execute("DELETE FROM hostname_backups WHERE hostname=? AND provider=?", (hostname, provider))

    def assign_zone(self, name: str, zone_id: str, cloudflare: int) -> bool:
        """Asigna credencial y zone ID si el dominio aún no tiene credencial de Cloudflare."""
        cur = self.conn.execute(
            "UPDATE domains SET cloudflare_credential=?, zone_id=? WHERE name=? AND cloudflare_credential IS NULL",
            (cloudflare, zone_id, name))
        self.conn.commit()
        return cur.rowcount > 0

    def delete_domain(self, name: str) -> None:
        self.conn.execute("DELETE FROM domains WHERE name = ?", (name,))
        self.conn.commit()

    def upsert_hostname(
        self, domain: str, hostname: str, *, server: str, cloudflare_record_id: str | None = None,
        targets: dict[str, str | None] | None = None,
    ) -> None:
        """targets: backup CDN key -> CNAME target (None or empty clears it). Backups not named
        keep their target, so adding or re-importing a hostname does not lose them."""
        hostname = normalize_hostname(hostname)
        if hostname != domain and not hostname.endswith("." + domain):
            raise ValueError(tr("{host} does not belong to {domain}", host=hostname, domain=domain))
        if not self.conn.execute("SELECT 1 FROM servers WHERE id = ?", (server,)).fetchone():
            raise ValueError(tr("unknown server: {server}", server=server))
        unknown = set(targets or {}) - set(backup_cdns.BACKUPS)
        if unknown:
            raise ValueError(tr("unknown backup CDN: {name}", name=", ".join(sorted(unknown))))
        normalized = {p: normalize_hostname(t) if t else None for p, t in (targets or {}).items()}
        for provider, target in normalized.items():
            if target and not backup_cdns.BACKUPS[provider].owns(target):
                raise ValueError(tr("{target} is not a {cdn} target", target=target, cdn=backup_cdns.label(provider)))
        with self.conn:
            self.conn.execute(
                "INSERT INTO hostnames (name, domain, server, backups, cloudflare_record_id)"
                " VALUES (?, ?, ?, '[]', ?) ON CONFLICT(name) DO UPDATE SET server=excluded.server,"
                " cloudflare_record_id=COALESCE(excluded.cloudflare_record_id, hostnames.cloudflare_record_id)",
                (hostname, domain, server, cloudflare_record_id),
            )
            for provider, target in normalized.items():
                self._set_target(hostname, provider, target)

    def set_cloudflare_record(self, hostname: str, record_id: str, origin_kind: str, tunnel_target: str | None,
                              cname_target: str | None = None) -> bool:
        cur = self.conn.execute(
            "UPDATE hostnames SET cloudflare_record_id=?, origin_kind=?, tunnel_target=?, cname_target=? WHERE name=?",
            (record_id, origin_kind, tunnel_target, cname_target, hostname))
        self.conn.commit()
        return cur.rowcount > 0

    def set_gcore(self, domain: str, resource_id: int, ssl_id: int, cert_not_after: str | None, target: str,
                  hostnames: list[str]) -> None:
        """Shortcut for set_backup("gcore", ...)."""
        self.set_backup(domain, "gcore", resource_id=resource_id, ssl_id=ssl_id, cert_not_after=cert_not_after,
                        target=target, hostnames=hostnames)

    def set_failover(self, hostname: str, enabled: bool) -> None:
        self.conn.execute("UPDATE hostnames SET failover=? WHERE name=?", (int(enabled), hostname))
        self.conn.commit()

    def delete_hostname(self, hostname: str) -> None:
        self.conn.execute("DELETE FROM hostnames WHERE name = ?", (hostname,))
        self.conn.commit()

    # ---------- importar / exportar ----------
    def import_inventory(self, inv: Inventory) -> None:
        for sid, server in inv.servers.items():
            self.upsert_server(sid, str(server.origin_ipv4) if server.origin_ipv4 else None, server.private_address)
        for name, d in inv.domains.items():
            self.upsert_domain(name, policy=d.policy, priority=d.priority, zone_id=d.zone_id)
            for h in d.hostnames:
                self.upsert_hostname(name, h.name, server=h.server, targets=dict(h.targets),
                                     cloudflare_record_id=h.cloudflare_record_id)

    def export_yaml(self) -> str:
        """Copia sin secretos: la IP de origen sale como referencia a variable de entorno."""
        inv = self.load()
        data = {
            "servers": {
                sid: {"origin_ipv4": "${ORIGIN_%s_IPV4}" % sid.upper().replace("-", "_"), "private_address": s.private_address}
                for sid, s in inv.servers.items()
            },
            "domains": {
                name: {
                    "zone_id": d.zone_id, "policy": d.policy, "priority": d.priority,
                    "hostnames": [h.model_dump(exclude_none=True) for h in d.hostnames],
                }
                for name, d in inv.domains.items()
            },
        }
        return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
