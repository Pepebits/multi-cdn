"""Backup CDNs per domain (domain_backups) and their targets per hostname (hostname_backups)."""

import sqlite3

import pytest
import yaml

from app import migrations
from app.config import Domain, Hostname, Inventory
from app.credentials import CredentialStore
from app.inventory_store import InventoryStore
from app.providers import backups
from app.secrets_store import SecretStore


@pytest.fixture
def secrets(tmp_path, monkeypatch):
    monkeypatch.delenv("MULTICDN_SECRET_KEY", raising=False)
    return SecretStore(tmp_path / "t.db")


@pytest.fixture
def inv(secrets):
    store = InventoryStore(secrets)
    store.upsert_server("vps", "192.0.2.10", None)
    store.upsert_domain("example.com", policy="preventive", priority="critical")
    store.upsert_hostname("example.com", "example.com", server="vps")
    store.upsert_hostname("example.com", "www.example.com", server="vps")
    return store


def _legacy_db(path) -> None:
    """The tables as 0.4.x left them: Gcore on the domain and hostname rows, no domain_backups."""
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE servers (id TEXT PRIMARY KEY, private_address TEXT);
        CREATE TABLE domains (name TEXT PRIMARY KEY, zone_id TEXT, policy TEXT NOT NULL, priority TEXT NOT NULL,
            cloudflare_credential INTEGER, gcore_credential INTEGER, gcore_resource_id INTEGER, gcore_ssl_id INTEGER,
            cert_not_after TEXT);
        CREATE TABLE hostnames (name TEXT PRIMARY KEY, domain TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE,
            server TEXT NOT NULL, backups TEXT NOT NULL, gcore_target TEXT, cloudflare_record_id TEXT, origin_kind TEXT,
            tunnel_target TEXT, cname_target TEXT, failover INTEGER NOT NULL DEFAULT 1);
        INSERT INTO servers VALUES ('vps', NULL);
        INSERT INTO domains VALUES ('example.com', 'z1', 'preventive', 'critical', 1, 2, 777, 55, '2027-02-01T00:00:00+00:00');
        INSERT INTO domains VALUES ('other.com', 'z2', 'reactive', 'low', 1, NULL, NULL, NULL, NULL);
        INSERT INTO hostnames VALUES ('example.com', 'example.com', 'vps', '["gcore"]', 'cl-1.gcorecdn.com', 'r1', 'ip',
            NULL, NULL, 1);
        INSERT INTO hostnames VALUES ('www.example.com', 'example.com', 'vps', '["gcore"]', '', 'r2', 'ip', NULL, NULL, 0);
        INSERT INTO hostnames VALUES ('other.com', 'other.com', 'vps', '["gcore"]', NULL, 'r3', 'ip', NULL, NULL, 1);
    """)
    conn.close()


def test_migrates_gcore_columns_once(tmp_path, monkeypatch):
    monkeypatch.delenv("MULTICDN_SECRET_KEY", raising=False)
    _legacy_db(tmp_path / "t.db")
    secrets = SecretStore(tmp_path / "t.db")
    loaded = InventoryStore(secrets).load()
    d = loaded.domains["example.com"]
    assert [b.provider for b in d.backups] == ["gcore"]
    assert (d.gcore_credential, d.gcore_resource_id, d.gcore_ssl_id) == (2, 777, 55)
    assert d.cert_not_after == "2027-02-01T00:00:00+00:00"
    assert d.hostnames[0].gcore_target == "cl-1.gcorecdn.com" and d.hostnames[1].gcore_target is None
    assert loaded.domains["other.com"].backups == []  # never used Gcore: no row
    # Opening it again does not copy the old columns over newer data.
    store = InventoryStore(secrets)
    store.set_gcore("example.com", 888, 66, "2027-05-01T00:00:00+00:00", "cl-2.gcorecdn.com", ["example.com"])
    again = InventoryStore(secrets).load().domains["example.com"]
    assert (again.gcore_resource_id, again.hostnames[0].gcore_target) == (888, "cl-2.gcorecdn.com")


def test_credentials_and_preparation(inv):
    inv.set_credentials("example.com", 1, {"gcore": None})
    assert inv.load().domains["example.com"].backups == []  # no Gcore credential: no row
    inv.set_credentials("example.com", 1, {"gcore": 2})
    inv.set_gcore("example.com", 10, 20, "2027-01-01T00:00:00+00:00", "cl-x.gcorecdn.com", ["example.com"])
    d = inv.load().domains["example.com"]
    assert (d.cloudflare_credential, d.gcore_credential, d.gcore_resource_id, d.gcore_ssl_id) == (1, 2, 10, 20)
    assert {h.name: h.gcore_target for h in d.hostnames} == {"example.com": "cl-x.gcorecdn.com", "www.example.com": None}
    inv.set_credentials("example.com", 1, {"fastly": 3})  # another backup's credential leaves Gcore's alone
    assert inv.load().domains["example.com"].gcore_credential == 2
    inv.set_credentials("example.com", 1, {"gcore": None})  # unassigning the credential keeps what was prepared
    d = inv.load().domains["example.com"]
    assert d.gcore_credential is None and d.gcore_resource_id == 10


def test_backups_keep_their_order(inv, monkeypatch):
    monkeypatch.setitem(backups.BACKUPS, "fastly", backups.BackupCDN("fastly", "Fastly", (".fastly.net",), "x"))
    inv.set_backup("example.com", "gcore", resource_id=1, ssl_id=None, cert_not_after=None)
    inv.set_backup("example.com", "fastly", resource_id="svc-abc", ssl_id=None, cert_not_after=None,
                   target="t.sni.global.fastly.net", hostnames=["www.example.com"])
    d = inv.load().domains["example.com"]
    assert [b.provider for b in d.backups] == ["gcore", "fastly"]
    assert d.backup("fastly").resource_id == "svc-abc" and d.gcore_resource_id == 1
    assert d.hostnames[1].targets == {"fastly": "t.sni.global.fastly.net"}


def test_credential_usage_counts_backups(secrets, inv):
    creds = CredentialStore(secrets)
    cf = creds.add("cloudflare", "cf", "cf-token-value-1234")
    gc = creds.add("gcore", "gc", "gcore-token-value-1234")
    inv.set_credentials("example.com", cf, {"gcore": gc})
    assert creds.usage(gc) == ["example.com"] and creds.usage(cf) == ["example.com"]
    with pytest.raises(ValueError):
        creds.delete(gc)


def test_deleting_a_domain_or_hostname_removes_its_backups(secrets, inv):
    inv.set_gcore("example.com", 10, 20, None, "cl-x.gcorecdn.com", ["example.com", "www.example.com"])
    inv.delete_hostname("www.example.com")
    rows = secrets.conn.execute("SELECT hostname FROM hostname_backups").fetchall()
    assert rows == [("example.com",)]
    inv.delete_domain("example.com")
    for table in ("domain_backups", "hostname_backups"):
        assert secrets.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


def test_yaml_export_and_import_keep_targets(secrets, inv, tmp_path):
    inv.set_gcore("example.com", 10, 20, None, "cl-x.gcorecdn.com", ["example.com"])
    exported = yaml.safe_load(inv.export_yaml())
    assert exported["domains"]["example.com"]["hostnames"][0]["targets"] == {"gcore": "cl-x.gcorecdn.com"}
    other = InventoryStore(SecretStore(tmp_path / "other.db"))
    other.import_inventory(Inventory.model_validate(exported | {"servers": {"vps": {"origin_ipv4": "192.0.2.10"}}}))
    assert other.load().domains["example.com"].hostnames[0].gcore_target == "cl-x.gcorecdn.com"


def test_old_inventory_files_still_load():
    host = Hostname.model_validate({"name": "a.example.com", "server": "vps", "backups": ["gcore"],
                                    "gcore_target": "cl-1.gcorecdn.com"})
    assert host.targets == {"gcore": "cl-1.gcorecdn.com"} and host.gcore_target == "cl-1.gcorecdn.com"
    domain = Domain(hostnames=[], gcore_credential=3, gcore_resource_id=9, cert_not_after="2027-01-01")
    assert [b.provider for b in domain.backups] == ["gcore"] and domain.gcore_resource_id == 9
    assert Domain(hostnames=[], gcore_credential=None).backups == []


def test_raw_tables_hold_no_origin_ip(secrets, inv):
    inv.set_gcore("example.com", 10, 20, None, "cl-x.gcorecdn.com", ["example.com"])
    dump = "\n".join(secrets.conn.iterdump())
    assert "192.0.2.10" not in dump


def test_targets_only_for_known_backups():
    with pytest.raises(ValueError):
        Hostname(name="a.example.com", server="vps", targets={"nope": "x.example.net"})


def test_preparation_saved_even_if_a_hostname_was_removed_meanwhile(inv):
    # A preparation takes minutes (certbot, uploads): a hostname deleted in the meantime is skipped.
    inv.delete_hostname("www.example.com")
    inv.set_gcore("example.com", 10, 20, None, "cl-x.gcorecdn.com", ["example.com", "www.example.com"])
    d = inv.load().domains["example.com"]
    assert d.gcore_resource_id == 10 and d.hostnames[0].gcore_target == "cl-x.gcorecdn.com"
    inv.delete_domain("example.com")
    inv.set_gcore("example.com", 11, 21, None, "cl-x.gcorecdn.com", ["example.com"])  # nor a deleted domain
    inv.set_credentials("example.com", 1, {"gcore": 2})
    assert "example.com" not in inv.load().domains


def test_migration_is_all_or_nothing(tmp_path, monkeypatch):
    monkeypatch.delenv("MULTICDN_SECRET_KEY", raising=False)
    db = tmp_path / "t.db"
    _legacy_db(db)
    monkeypatch.setattr(migrations, "_BACKUP_TABLES", (*migrations._BACKUP_TABLES, "CREATE TABLE broken ("))
    with pytest.raises(sqlite3.OperationalError):
        SecretStore(db)  # stopped half-way: nothing is left behind ...
    raw = sqlite3.connect(db)
    assert {r[0] for r in raw.execute("SELECT name FROM sqlite_master WHERE type='table'")} == {"servers", "domains", "hostnames"}
    assert migrations.version(raw) == 0
    monkeypatch.undo()
    monkeypatch.delenv("MULTICDN_SECRET_KEY", raising=False)
    d = InventoryStore(SecretStore(db)).load().domains["example.com"]  # ... and the next start copies everything
    assert d.gcore_resource_id == 777 and d.hostnames[0].gcore_target == "cl-1.gcorecdn.com"


def test_legacy_columns_follow_gcore_changes(secrets, inv):
    # So a rollback to 0.4.x reads the current Gcore resource, certificate, credential and targets.
    inv.set_credentials("example.com", 1, {"gcore": 2})
    inv.set_gcore("example.com", 10, 20, "2027-01-01T00:00:00+00:00", "cl-x.gcorecdn.com", ["example.com"])
    row = secrets.conn.execute("SELECT gcore_credential, gcore_resource_id, gcore_ssl_id, cert_not_after FROM domains"
                               " WHERE name='example.com'").fetchone()
    assert row == (2, 10, 20, "2027-01-01T00:00:00+00:00")
    assert secrets.conn.execute("SELECT gcore_target FROM hostnames WHERE name='example.com'").fetchone() == (
        "cl-x.gcorecdn.com",)


def test_unknown_backup_rows_are_refused():
    with pytest.raises(ValueError):
        Domain(hostnames=[], backups=[{"provider": "nope"}])
