"""Updating the database: from the ones each release left (tests/databases, see make.py there)."""

import os
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from app import backup, migrations
from app.auth import AuthStore
from app.credentials import CredentialStore
from app.db import EventStore
from app.engine.store import EngineStore
from app.inventory_store import InventoryStore
from app.migrations import MIGRATIONS, DatabaseTooNew, migrate, version
from app.secrets_store import SecretStore
from tests.databases.make import IP, KEY

ROOT = Path(__file__).resolve().parent.parent
RELEASES = sorted((ROOT / "tests" / "databases").glob("*.sql"), key=lambda f: [int(n) for n in f.stem.split(".")])


@pytest.fixture(params=RELEASES, ids=lambda f: f.stem)
def old(request, tmp_path, monkeypatch):
    """The path of a database made by that release."""
    monkeypatch.setenv("MULTICDN_SECRET_KEY", KEY)
    path = tmp_path / "multicdn.db"
    conn = sqlite3.connect(path)
    conn.executescript(request.param.read_text(encoding="utf-8"))
    conn.close()
    return path


def _schema(conn) -> dict[str, dict]:
    """Table -> column -> (type, NOT NULL, default, primary key)."""
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
    return {t: {c[1]: tuple(c[2:]) for c in conn.execute(f"PRAGMA table_info({t})")} for t in tables}


def test_there_is_a_database_of_each_kind():
    assert [f.stem for f in RELEASES] == ["0.1.0", "0.2.1", "0.3.1", "0.3.4", "0.5.0", "0.10.0"]


def test_an_old_database_ends_like_a_new_one(old):
    conn, new = sqlite3.connect(old), sqlite3.connect(":memory:")
    migrate(conn)
    migrate(new)
    assert _schema(conn) == _schema(new)
    assert version(conn) == version(new) == len(MIGRATIONS)
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == [] and conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def test_an_old_database_keeps_everything(old):
    secrets = SecretStore(old)
    d = InventoryStore(secrets).load().domains["example.com"]
    assert (d.policy, d.priority, d.zone_id) == ("preventive", "critical", "0" * 32)
    b = d.backup("gcore")
    assert (b.resource_id, b.ssl_id, b.cert_not_after) == ("777", "55", "2027-02-01T00:00:00+00:00")
    assert [(h.name, h.failover, h.targets) for h in d.hostnames] == [
        ("example.com", True, {"gcore": "cl-1.gcorecdn.com"}), ("www.example.com", False, {"gcore": "cl-1.gcorecdn.com"})]
    assert secrets.get("origin_ipv4:vps-1") == IP and secrets.source("telegram_chat_id")[0] == "panel"
    creds = CredentialStore(secrets)
    assert (creds.secret(d.cloudflare_credential), creds.secret(b.credential)) == ("cf-example", "gcore-example")

    auth = AuthStore(secrets)
    user = auth.check_password("admin", "example-password")
    assert user and user.totp_enabled and auth.totp_secret(user.id) and auth.recovery_left(user.id) == 10
    events = EventStore(old)
    e = events.list()[0]
    assert (e.kind, e.transition, e.dns_diff[0][0], e.code) == ("switch", "CF → GCORE", "example.com", None)
    assert events.get_setting("events_max_days") == 90
    st = EngineStore(secrets.conn).get("example.com")
    assert st.cf_ips == ["188.114.96.3"] and st.hold_reason == "manual" and st.hold_until.isoformat() == "2026-11-01T13:00:00+00:00"


def test_the_release_before_still_runs_on_it():
    """Going back from the first numbered release to 0.10.0 needs no restore: only the number was added."""
    sql = (ROOT / "tests" / "databases" / "0.10.0.sql").read_text(encoding="utf-8")
    before, after = sqlite3.connect(":memory:"), sqlite3.connect(":memory:")
    before.executescript(sql)
    after.executescript(sql)
    migrations._baseline(after)
    after.commit()
    assert list(before.iterdump()) == list(after.iterdump())


def test_each_step_runs_once_and_in_order(tmp_path, monkeypatch):
    conn = sqlite3.connect(tmp_path / "m.db")
    migrate(conn)
    ran = []
    monkeypatch.setattr(migrations, "MIGRATIONS", (*MIGRATIONS, lambda c: ran.append(2), lambda c: ran.append(3)))
    migrate(conn)
    migrate(conn)
    assert ran == [2, 3] and version(conn) == 3


def test_a_failed_step_leaves_the_database_as_it_was(tmp_path, monkeypatch):
    conn = sqlite3.connect(tmp_path / "m.db")
    migrate(conn)

    def add(c):
        c.execute("CREATE TABLE half (a)")

    def broken(c):
        c.execute("INSERT INTO half VALUES (1)")
        raise RuntimeError("stopped")
    monkeypatch.setattr(migrations, "MIGRATIONS", (*MIGRATIONS, add, broken))
    with pytest.raises(RuntimeError):
        migrate(conn)
    assert version(conn) == 1 and "half" not in _schema(conn) and not conn.in_transaction


def test_two_processes_at_once(tmp_path, monkeypatch):
    """The panel starting while a terminal command runs: the second waits and finds it done."""
    path, runs, errors = tmp_path / "m.db", [], []
    sqlite3.connect(path).execute("PRAGMA journal_mode=WAL")
    monkeypatch.setattr(migrations, "MIGRATIONS", (*MIGRATIONS, lambda c: runs.append(1)))
    ready = threading.Barrier(4)

    def start():
        conn = sqlite3.connect(path, timeout=10)
        ready.wait()
        try:
            migrate(conn)
        except Exception as exc:
            errors.append(exc)
    threads = [threading.Thread(target=start) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors and runs == [1]


@pytest.fixture
def newer(tmp_path, monkeypatch):
    path = tmp_path / "multicdn.db"
    monkeypatch.setenv("MULTICDN_SECRET_KEY", KEY)
    monkeypatch.setenv("MULTICDN_DB", str(path))
    SecretStore(path)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 99")
    conn.close()
    return path


def test_a_database_from_a_later_release_is_refused(newer):
    with pytest.raises(DatabaseTooNew):
        SecretStore(newer)
    assert version(sqlite3.connect(newer)) == 99
    assert "later version" in backup.verify(backup.backup())


def test_the_terminal_says_so_without_a_traceback(newer):
    r = subprocess.run([sys.executable, "-m", "app.cli", "list-users"], cwd=ROOT, env=os.environ | {"MULTICDN_LANG": "en"},
                       capture_output=True, text=True)
    assert r.returncode == 1 and "from a later version of the panel" in r.stderr and "Traceback" not in r.stderr
