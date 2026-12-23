"""Copia de seguridad de la base de datos (consistente aunque el panel esté escribiendo).

Las credenciales van cifradas dentro: sin MULTICDN_SECRET_KEY la copia no las expone.
Guarda las copias en data/backups y conserva las últimas KEEP.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from .migrations import MIGRATIONS, version

KEEP = 14


def db_path() -> Path:
    return Path(os.environ.get("MULTICDN_DB", "data/multicdn.db"))


SIDECARS = ("-wal", "-shm", "-journal")


def backup(dest: Path | None = None, keep: int = KEEP) -> Path:
    src = db_path()
    folder = src.parent / "backups"
    dest = dest or folder / f"multicdn-{datetime.now(UTC):%Y%m%d-%H%M%S}.db"
    dest.parent.mkdir(parents=True, exist_ok=True)
    # El fichero nace con 0600 antes de que SQLite escriba nada (los ficheros auxiliares que
    # crea SQLite heredan los permisos de la base de datos).
    os.close(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600))
    os.chmod(dest, 0o600)  # si ya existía con otros permisos
    with closing(sqlite3.connect(src)) as source, closing(sqlite3.connect(dest)) as target:
        source.backup(target)
        # La copia hereda el modo WAL del original: una copia autónoma, sin -wal ni -shm.
        target.execute("PRAGMA journal_mode=DELETE")
    if dest.parent == folder:
        prune(folder, keep)
    return dest


def _ro_uri(path: Path) -> str:
    """Read-only and immutable: nothing is written, not even -wal/-shm next to a raw copy. The path
    is escaped, so a # or ? in it cannot turn the query into a fragment (and open it read-write)."""
    return Path(path).resolve().as_uri() + "?mode=ro&immutable=1"


REQUIRED_TABLES = ("events", "settings", "secrets", "servers", "domains", "hostnames", "users")


def verify(path: Path) -> str | None:
    """None if the copy can be restored: SQLite's integrity check passes and the panel's tables are
    there. Otherwise, what is wrong. Opens it read-only: checking never changes the copy."""
    try:
        with closing(sqlite3.connect(_ro_uri(path), uri=True)) as conn:
            result = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if result != "ok":
                return f"integrity_check: {result}"
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if missing := [t for t in REQUIRED_TABLES if t not in tables]:
                return "missing tables: " + ", ".join(missing)
            if (found := version(conn)) > len(MIGRATIONS):
                return f"it is from a later version of the panel (database {found}, this one knows up to {len(MIGRATIONS)})"
            conn.execute("SELECT COUNT(*) FROM events").fetchone()
    except sqlite3.Error as exc:
        return f"{type(exc).__name__}: {exc}"
    return None


def prune(folder: Path, keep: int = KEEP) -> None:
    """Conserva las últimas `keep` copias y borra sus ficheros auxiliares y los huérfanos."""
    copies = sorted(folder.glob("multicdn-*.db"))
    for old in copies[:-keep] if keep > 0 else copies:
        for f in (old, *(old.with_name(old.name + s) for s in SIDECARS)):
            f.unlink(missing_ok=True)
    for suffix in SIDECARS:
        for side in folder.glob(f"multicdn-*.db{suffix}"):
            if not side.with_name(side.name.removesuffix(suffix)).exists():
                side.unlink(missing_ok=True)


@dataclass
class RestoreCheck:
    problem: str | None = None       # the copy itself is broken (verify)
    key: str = "env"                 # where the master key came from: env | file | missing | invalid
    secrets: int = 0
    undecryptable: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    events: int = 0
    last_event: str | None = None

    @property
    def ok(self) -> bool:
        return self.problem is None and self.key in ("env", "file") and not self.undecryptable


def _master_key() -> tuple[bytes | None, str]:
    """The key the panel would use, without creating one (SecretStore creates it if missing)."""
    if env := os.environ.get("MULTICDN_SECRET_KEY"):
        return env.encode(), "env"
    key_file = db_path().parent / ".secret_key"
    return (key_file.read_bytes().strip(), "file") if key_file.exists() else (None, "missing")


def restore_check(path: Path) -> RestoreCheck:
    """Whether this copy would bring the panel back: a sound database, and every secret in it
    readable with this server's master key. Read-only: the copy is never changed."""
    from cryptography.fernet import Fernet, InvalidToken

    out = RestoreCheck(problem=verify(path))
    if out.problem:
        return out
    key, out.key = _master_key()
    try:
        fernet = Fernet(key) if key else None
    except ValueError:
        fernet, out.key = None, "invalid"
    with closing(sqlite3.connect(_ro_uri(path), uri=True)) as conn:
        for name, ciphertext in conn.execute("SELECT name, ciphertext FROM secrets ORDER BY name"):
            out.secrets += 1
            try:
                if fernet is None:
                    raise InvalidToken
                fernet.decrypt(ciphertext)
            except InvalidToken:
                out.undecryptable.append(name)
        out.domains = [r[0] for r in conn.execute("SELECT name FROM domains ORDER BY name")]
        out.events, out.last_event = conn.execute("SELECT COUNT(*), MAX(ts) FROM events").fetchone()
    return out
