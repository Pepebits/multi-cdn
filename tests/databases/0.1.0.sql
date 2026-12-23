BEGIN TRANSACTION;
CREATE TABLE domains (
    name TEXT PRIMARY KEY,
    zone_id TEXT,
    policy TEXT NOT NULL,
    priority TEXT NOT NULL,
    cloudflare_credential INTEGER,
    gcore_credential INTEGER
, gcore_resource_id INTEGER, gcore_ssl_id INTEGER, cert_not_after TEXT);
INSERT INTO "domains" VALUES('example.com','00000000000000000000000000000000','preventive','critical',1,2,777,55,'2027-02-01T00:00:00+00:00');
INSERT INTO "domains" VALUES('example.net',NULL,'reactive','low',NULL,NULL,NULL,NULL,NULL);
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    domain TEXT,
    actor TEXT NOT NULL,          -- auto | <usuario>
    kind TEXT NOT NULL,           -- switch | alert | verify | error
    summary TEXT NOT NULL,
    transition TEXT,              -- p. ej. "CF → GCORE"
    dns_diff TEXT,                -- JSON [[hostname, antes, después], ...]
    signals TEXT,                 -- JSON [str, ...]
    simulated INTEGER NOT NULL DEFAULT 0
);
INSERT INTO "events" VALUES(1,'2026-12-23T10:22:51+00:00','example.com','admin','switch','Manual switch to Gcore','CF → GCORE','[["example.com", "Cloudflare proxied", "CNAME \u2192 cl-1.gcorecdn.com"]]','[]',0);
CREATE TABLE failover_state (
    domain TEXT PRIMARY KEY,
    cf_ips TEXT NOT NULL DEFAULT '[]',     -- últimas IPs de Cloudflare vistas (para seguir el bloqueo estando en Gcore)
    sim_backup INTEGER,                    -- modo simulación: 1/0 = el motor «cree» que está en Gcore/Cloudflare; NULL = el DNS real
    hold_until TEXT,                       -- pausa tras un cambio manual
    paused INTEGER NOT NULL DEFAULT 0,     -- pausa por demasiados cambios: hasta reanudar a mano
    clear_since TEXT,                      -- desde cuándo no hay señales de bloqueo
    switches TEXT NOT NULL DEFAULT '[]',   -- marcas de tiempo de los cambios automáticos recientes
    last_error TEXT,                       -- último fallo avisado (para no repetirlo cada ciclo)
    hold_reason TEXT                       -- motivo de la pausa: manual | mantenimiento | demasiados cambios
);
INSERT INTO "failover_state" VALUES('example.com','["188.114.96.3"]',NULL,'2026-11-01T13:00:00+00:00',0,NULL,'[]',NULL,'manual');
CREATE TABLE hostnames (
    name TEXT PRIMARY KEY,
    domain TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE,
    server TEXT NOT NULL,
    backups TEXT NOT NULL,
    gcore_target TEXT,
    cloudflare_record_id TEXT
, origin_kind TEXT, tunnel_target TEXT, cname_target TEXT, failover INTEGER NOT NULL DEFAULT 1);
INSERT INTO "hostnames" VALUES('example.com','example.com','vps-1','["gcore"]','cl-1.gcorecdn.com',NULL,NULL,NULL,NULL,1);
INSERT INTO "hostnames" VALUES('www.example.com','example.com','vps-1','["gcore"]','cl-1.gcorecdn.com',NULL,NULL,NULL,NULL,0);
INSERT INTO "hostnames" VALUES('example.net','example.net','vps-1','["gcore"]',NULL,NULL,NULL,NULL,NULL,1);
CREATE TABLE login_attempts (
    key TEXT PRIMARY KEY,         -- u:<usuario> | ip:<ip>
    failures INTEGER NOT NULL,
    locked_until TEXT,
    lock_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE provider_credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    label TEXT NOT NULL,
    hint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    checked_at TEXT,
    check_ok INTEGER,
    check_msg TEXT,
    scope TEXT,               -- p. ej. zonas visibles con el token
    UNIQUE(provider, label)
);
INSERT INTO "provider_credentials" VALUES(1,'cloudflare','Main','····mple','2026-12-23T10:22:51+00:00',NULL,NULL,NULL,NULL);
INSERT INTO "provider_credentials" VALUES(2,'gcore','Backup','····mple','2026-12-23T10:22:51+00:00',NULL,NULL,NULL,NULL);
CREATE TABLE recovery_codes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TEXT
);
INSERT INTO "recovery_codes" VALUES(1,'5c4cc685504a3d19c522ef7539a5a276e9209869e5a654641707efd936fcc7d5',NULL);
INSERT INTO "recovery_codes" VALUES(1,'dd9816885c4422f427944bf89e9462a50ab9dbcca6207354b3e46a7e8766cc4e',NULL);
INSERT INTO "recovery_codes" VALUES(1,'a2545a27ac815a480678ee74d18bb51a4d526ffcb5fc287ec94cd650cdafe2e9',NULL);
INSERT INTO "recovery_codes" VALUES(1,'3153ba47b9f8c2f989d5d2c92cca2d74c656492a764ac0cb4fa568086e87469b',NULL);
INSERT INTO "recovery_codes" VALUES(1,'8881fe2e31a50fa760d0c42bd0f0c9acfcfdec7d04fd5ce3d6e129fcb0041346',NULL);
INSERT INTO "recovery_codes" VALUES(1,'46d50ce05022ccbeaf6b43a5f6905f849f7e8103f53b926d1fdaf3489e43af6d',NULL);
INSERT INTO "recovery_codes" VALUES(1,'3b28936b7ab968e0bf3bed955949c258f74163c49b816bb55082b4b9d8a505a4',NULL);
INSERT INTO "recovery_codes" VALUES(1,'2402f4499b4a4cfdd1893c25a2ef0c64f48eb12e79669feac4459258ae0486c7',NULL);
INSERT INTO "recovery_codes" VALUES(1,'bd946b653cf42f42a2bececff5bea787a32c46ebd08f87d7b203f8e8bf5f4516',NULL);
INSERT INTO "recovery_codes" VALUES(1,'658f25c956fd4449464e1399fe9bd333926369c4b0f4e5cb4b19a7a5221044c6',NULL);
CREATE TABLE secrets (
    name TEXT PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    hint TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
INSERT INTO "secrets" VALUES('origin_ipv4:vps-1',X'67414141414142724B36443758464C41757767705843377233537476765276734C6438593656555957694D44736F4847625A4F5A4836466D6562636C4E304954626A46504A33744C5652334537675F6F485A4343315A6750394247573541592D6A673D3D','····2.10','2026-12-23T10:22:51+00:00');
INSERT INTO "secrets" VALUES('telegram_chat_id',X'67414141414142724B3644373655384A4C687830767866736D4E48715769745237584562655842697A7465514E526A4E6239305F627279305F5F4E3841792D6673686B42386D4F6E6A3664736D504171634F763771386F7459684E6D2D47395369513D3D','12345','2026-12-23T10:22:51+00:00');
INSERT INTO "secrets" VALUES('cred:1',X'67414141414142724B3644374A6E6A5965596C3538674C723949466C7179375F792D4C30686C616D4F7A585A47475557697A374763715974424D6A2D463847534E51786C4F524E624566474944724D59303935473465712D6B3233667633775443413D3D','····mple','2026-12-23T10:22:51+00:00');
INSERT INTO "secrets" VALUES('cred:2',X'67414141414142724B3644373365696A434B66726D753773486574504F754A614C3256375F665962426A5658544D3137535379644861745764484C666E39796D6732345759395A68684E43546449576B464C5F6E4B413559313854745268712D34773D3D','····mple','2026-12-23T10:22:51+00:00');
CREATE TABLE servers (
    id TEXT PRIMARY KEY,
    private_address TEXT
);
INSERT INTO "servers" VALUES('vps-1','vps-1.example-tailnet.ts.net');
CREATE TABLE sessions (
    id_hash TEXT PRIMARY KEY,     -- sha256 del identificador de la cookie
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,          -- pending | enroll | full
    csrf TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    ip TEXT,
    user_agent TEXT
);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO "settings" VALUES('events_max_days','90');
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    pw_hash TEXT NOT NULL,
    totp_secret BLOB,             -- cifrado con la clave maestra
    totp_enabled INTEGER NOT NULL DEFAULT 0,
    last_totp_step INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
INSERT INTO "users" VALUES(1,'admin','scrypt$32768$8$1$nlFINjejjpYPenqgneEHxQ==$OGTQ9qHdJyKs/MaUWlq5/o3oNT5GwSRqSZct8kMEhdw=',X'67414141414142724B3644374F3361476C6370486D586747566F70786B635A6843416F714D623065645F67784F6A353878484455483255614E54595630666A75494A364661426746337536584574455658786E4D686E376841794B38526A7A63586C47372D4232657A4676385F6C796F35373253456B4261445A444D614346376E76323048754F633165374D',1,0,'2026-12-23T10:22:51+00:00');
CREATE INDEX events_ts ON events(ts DESC);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('provider_credentials',2);
INSERT INTO "sqlite_sequence" VALUES('users',1);
INSERT INTO "sqlite_sequence" VALUES('events',1);
COMMIT;
