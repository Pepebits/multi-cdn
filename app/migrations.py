"""The database: its tables and the numbered migrations that bring an older one up to date.

`PRAGMA user_version` holds the number of the last migration applied. Every store calls migrate()
when it opens the database, so the panel and the terminal commands update it the same way, and it
only does something the first time.

To change the database, add a function at the end of MIGRATIONS and never edit one already
released: some databases have run it. Before that, keep a database of the current release
(tests/databases/make.py), for tests/test_migrations.py to update.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable

from .i18n import tn

log = logging.getLogger("multicdn")

# The tables as of 0.10.0, the last release without numbers.
_TABLES = ("""
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    domain TEXT,
    actor TEXT NOT NULL,          -- auto | cli | <user>
    kind TEXT NOT NULL,           -- switch | alert | verify | error | config | auth
    summary TEXT NOT NULL,
    transition TEXT,              -- e.g. "CF → GCORE"
    dns_diff TEXT,                -- JSON [[hostname, before, after], ...]
    signals TEXT,                 -- JSON [str, ...]
    simulated INTEGER NOT NULL DEFAULT 0,
    code TEXT                     -- stable code for the logic (see event_codes); NULL if none is needed
)""", """
CREATE INDEX IF NOT EXISTS events_ts ON events(ts DESC)""", """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)""", """
CREATE TABLE IF NOT EXISTS secrets (
    name TEXT PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    hint TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'panel'    -- panel | env
)""", """
CREATE TABLE IF NOT EXISTS secret_meta (
    key TEXT PRIMARY KEY,     -- env_error:<VAR>, env_cred:<provider>, env_seen:<VAR>, env_written_at
    value TEXT NOT NULL
)""", """
CREATE TABLE IF NOT EXISTS provider_credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    label TEXT NOT NULL,
    hint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    checked_at TEXT,
    check_ok INTEGER,
    check_msg TEXT,
    scope TEXT,               -- e.g. the zones the token can see
    UNIQUE(provider, label)
)""", """
CREATE TABLE IF NOT EXISTS servers (
    id TEXT PRIMARY KEY,
    private_address TEXT
)""", """
CREATE TABLE IF NOT EXISTS domains (
    name TEXT PRIMARY KEY,
    zone_id TEXT,
    policy TEXT NOT NULL,
    priority TEXT NOT NULL,
    cloudflare_credential INTEGER,
    gcore_credential INTEGER,             -- this and the next three: dropped by migration 2
    gcore_resource_id INTEGER,
    gcore_ssl_id INTEGER,
    cert_not_after TEXT
)""", """
CREATE TABLE IF NOT EXISTS hostnames (
    name TEXT PRIMARY KEY,
    domain TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE,
    server TEXT NOT NULL,
    backups TEXT NOT NULL,                -- unused; kept because releases up to 0.10.0 write it
    gcore_target TEXT,                    -- unused, kept for the same reason
    cloudflare_record_id TEXT,
    origin_kind TEXT,
    tunnel_target TEXT,
    cname_target TEXT,
    failover INTEGER NOT NULL DEFAULT 1
)""", """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    pw_hash TEXT NOT NULL,
    totp_secret BLOB,             -- encrypted with the master key
    totp_enabled INTEGER NOT NULL DEFAULT 0,
    last_totp_step INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
)""", """
CREATE TABLE IF NOT EXISTS sessions (
    id_hash TEXT PRIMARY KEY,     -- sha256 of the cookie's id
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,          -- pending | enroll | full
    csrf TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    ip TEXT,
    user_agent TEXT
)""", """
CREATE TABLE IF NOT EXISTS login_attempts (
    key TEXT PRIMARY KEY,         -- u:<user> | ip:<ip>
    failures INTEGER NOT NULL,
    locked_until TEXT,
    lock_count INTEGER NOT NULL DEFAULT 0
)""", """
CREATE TABLE IF NOT EXISTS recovery_codes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TEXT
)""", """
CREATE TABLE IF NOT EXISTS failover_state (
    domain TEXT PRIMARY KEY,
    cf_ips TEXT NOT NULL DEFAULT '[]',     -- Cloudflare IPs seen in CF_IP_MEMORY: {ip: last time} (before, a list)
    sim_backup INTEGER,                    -- dry run: 1/0 = the engine believes it is on the backup/Cloudflare; NULL = the real DNS
    hold_until TEXT,                       -- pause after a manual switch
    paused INTEGER NOT NULL DEFAULT 0,     -- paused until resumed by hand
    clear_since TEXT,                      -- since when there is no sign of a block
    switches TEXT NOT NULL DEFAULT '[]',   -- times of the recent automatic switches
    last_error TEXT,                       -- last failure alerted (text, for the panel)
    hold_reason TEXT,                      -- manual | mantenimiento
    error_code TEXT                        -- kind of the last failure alerted (not to repeat it each cycle)
)""")

# One row per backup CDN of a domain (position = the order they are tried) and per hostname.
_BACKUP_TABLES = ("""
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

# Columns added over time to tables that already existed.
_ADDED_COLUMNS = (
    ("domains", "cloudflare_credential", "INTEGER"), ("domains", "gcore_credential", "INTEGER"),
    ("domains", "gcore_resource_id", "INTEGER"), ("domains", "gcore_ssl_id", "INTEGER"),
    ("domains", "cert_not_after", "TEXT"),
    ("hostnames", "origin_kind", "TEXT"), ("hostnames", "tunnel_target", "TEXT"),
    ("hostnames", "cname_target", "TEXT"), ("hostnames", "failover", "INTEGER NOT NULL DEFAULT 1"),
    ("failover_state", "hold_reason", "TEXT"), ("failover_state", "error_code", "TEXT"),
    ("secrets", "source", "TEXT NOT NULL DEFAULT 'panel'"),  # before 0.3.1 all had been saved from the panel
    ("events", "code", "TEXT"),                              # before 0.3.4
)


def _columns(conn: sqlite3.Connection, table: str) -> dict[str, bool]:
    """Column -> whether it is NOT NULL; empty if there is no such table."""
    return {r[1]: bool(r[3]) for r in conn.execute(f"PRAGMA table_info({table})")}


def _baseline(conn: sqlite3.Connection) -> None:
    """1. A new database, or one of any release up to 0.10.0: they had no number, so each piece is
    added only if it is missing."""
    if _columns(conn, "failover_state").get("sim_backup"):  # the first version of it: the state is worked out again
        conn.execute("DROP TABLE failover_state")
    servers = _columns(conn, "servers")
    if "tailscale" in servers and "private_address" not in servers:
        conn.execute("ALTER TABLE servers RENAME COLUMN tailscale TO private_address")
    for statement in _TABLES:
        conn.execute(statement)
    for table, column, kind in _ADDED_COLUMNS:
        if column not in _columns(conn, table):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
    if _columns(conn, "domain_backups"):
        return
    # Before several backups (0.5.0), Gcore's credential, resource and certificate were on the
    # domain row and its target on the hostname row.
    for statement in _BACKUP_TABLES:
        conn.execute(statement)
    conn.execute(
        "INSERT INTO domain_backups (domain, provider, position, credential, resource_id, ssl_id, cert_not_after)"
        " SELECT name, 'gcore', 0, gcore_credential, CAST(gcore_resource_id AS TEXT), CAST(gcore_ssl_id AS TEXT),"
        " cert_not_after FROM domains WHERE gcore_credential IS NOT NULL OR gcore_resource_id IS NOT NULL")
    conn.execute(
        "INSERT INTO hostname_backups (hostname, provider, target) SELECT name, 'gcore', gcore_target"
        " FROM hostnames WHERE gcore_target IS NOT NULL AND gcore_target != ''")


def _drop_gcore_columns(conn: sqlite3.Connection) -> None:
    """2. The columns that mirrored domain_backups for 0.4.x. Releases 0.5.0 to 0.10.0 add them again
    if one of them opens the database, so going back needs no restore. They do not add
    hostnames.gcore_target, which they write: that one stays."""
    for column in ("gcore_credential", "gcore_resource_id", "gcore_ssl_id", "cert_not_after"):
        conn.execute(f"ALTER TABLE domains DROP COLUMN {column}")


MIGRATIONS: tuple[Callable[[sqlite3.Connection], None], ...] = (_baseline, _drop_gcore_columns)  # number = position, from 1


class DatabaseTooNew(RuntimeError):
    """A later release changed this database: this one could misread it or damage it."""


def version(conn: sqlite3.Connection) -> int:
    return conn.execute("PRAGMA user_version").fetchone()[0]


def _pending(conn: sqlite3.Connection) -> int:
    """The version found, after checking that this release knows it."""
    found = version(conn)
    if found > len(MIGRATIONS):
        raise DatabaseTooNew(tn("The database is from a later version of the panel (database {found}, this version knows "
                                "up to {known}): update the panel, or restore the copy made before updating",
                                found=found, known=len(MIGRATIONS)))
    return found


def migrate(conn: sqlite3.Connection) -> None:
    """Applies the pending migrations in one transaction: if one fails or the process stops half-way,
    the database stays as it was and the next start tries again."""
    if _pending(conn) == len(MIGRATIONS):
        return
    conn.execute("BEGIN IMMEDIATE")  # a second process (the terminal) waits here, then finds nothing to do
    try:
        found = _pending(conn)
        for number, step in enumerate(MIGRATIONS[found:], start=found + 1):
            step(conn)
            conn.execute(f"PRAGMA user_version = {number}")
    except BaseException:
        conn.rollback()
        raise
    conn.commit()
    if found < len(MIGRATIONS):
        log.info("database: updated from version %s to %s", found, len(MIGRATIONS))
