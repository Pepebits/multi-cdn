"""Writes tests/databases/<version>.sql: the database a release of the panel leaves, made by that
release's own code, for tests/test_migrations.py to update. Add one before a release changes the database:

    git worktree add /tmp/old v0.10.0
    cd /tmp/old && uv run python <repository>/tests/databases/make.py 0.10.0

Only example names, documentation IPs and a public key: nothing here is secret.
"""

import os
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

KEY = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="  # 32 digits in base64, only for these files
IP = "192.0.2.10"

if __name__ == "__main__":
    out = Path(__file__).resolve().parent / f"{sys.argv[1]}.sql"
    sys.path.insert(0, os.getcwd())
    db = os.path.join(tempfile.mkdtemp(), "old.db")
    os.environ.update(MULTICDN_DB=db, MULTICDN_SECRET_KEY=KEY, MULTICDN_DOTENV="/nonexistent/.env",
                      ORIGIN_VPS1_IPV4=IP, MULTICDN_LANG="en")

    from app.auth import AuthStore
    from app.config import load_inventory
    from app.credentials import CredentialStore
    from app.db import EventStore
    from app.inventory_store import InventoryStore
    from app.secrets_store import SecretStore
    try:
        from app.engine.store import EngineStore
    except ImportError:  # before 0.10.0
        from app.engine.failover import EngineStore

    secrets = SecretStore(db)
    store, creds = InventoryStore(secrets), CredentialStore(secrets)
    auth, events, engine = AuthStore(secrets), EventStore(db), EngineStore(store.conn)

    store.import_inventory(load_inventory("inventory.example.yaml"))
    secrets.set("origin_ipv4:vps-1", IP)
    secrets.set("telegram_chat_id", "12345")
    cloudflare, gcore = creds.add("cloudflare", "Main", "cf-example"), creds.add("gcore", "Backup", "gcore-example")
    # As its column stood in each release: the methods changed their arguments along the way.
    store.conn.execute("UPDATE domains SET cloudflare_credential=?, gcore_credential=? WHERE name='example.com'",
                       (cloudflare, gcore))
    store.conn.commit()
    if store.conn.execute("SELECT 1 FROM sqlite_master WHERE name='domain_backups'").fetchone():
        store.set_credentials("example.com", cloudflare, {"gcore": gcore})
    store.set_gcore("example.com", 777, 55, "2027-02-01T00:00:00+00:00", "cl-1.gcorecdn.com", ["example.com", "www.example.com"])
    store.set_failover("www.example.com", False)
    user = auth.create_user("admin", "example-password")
    auth.start_totp_enrollment(user)
    auth.enable_totp(user)
    auth.new_recovery_codes(user)
    events.add(actor="admin", kind="switch", domain="example.com", summary="Manual switch to Gcore", transition="CF → GCORE",
               dns_diff=[["example.com", "Cloudflare proxied", "CNAME → cl-1.gcorecdn.com"]])
    events.set_setting("events_max_days", 90)
    engine.remember_ips("example.com", ["188.114.96.3"])
    engine.manual_change("example.com", to_backup=True, simulated=False, now=datetime(2026, 11, 1, 12, tzinfo=UTC))
    for conn in (store.conn, events.conn):
        conn.commit()
    out.write_text("\n".join(store.conn.iterdump()) + "\n", encoding="utf-8")
    print(out.name, "written")
