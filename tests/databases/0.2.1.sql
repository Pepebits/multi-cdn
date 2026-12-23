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
    last_error TEXT,                       -- último fallo avisado (texto, para el panel)
    hold_reason TEXT,                      -- motivo de la pausa: manual | mantenimiento | demasiados cambios
    error_code TEXT                        -- tipo del último fallo avisado (para no repetirlo cada ciclo)
);
INSERT INTO "failover_state" VALUES('example.com','["188.114.96.3"]',NULL,'2026-11-01T13:00:00+00:00',0,NULL,'[]',NULL,'manual',NULL);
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
INSERT INTO "recovery_codes" VALUES(1,'62823ef1311e7285cb05e04633d75e6cee72ebe5731f8a72b92f69fc5135ab17',NULL);
INSERT INTO "recovery_codes" VALUES(1,'20adfff6a8e6f1e81a25ad6af2fa14f8fe43a8f3e0ed249af9e750d74ea0faa9',NULL);
INSERT INTO "recovery_codes" VALUES(1,'b5c3253354ca581abb86136c79f06c20afe81789e35c03ba6c13e679fb3d0cb1',NULL);
INSERT INTO "recovery_codes" VALUES(1,'80c082d5ed5a649463657b5b961eb7408e5e8710990b3dc35bca9850bb2c7dac',NULL);
INSERT INTO "recovery_codes" VALUES(1,'07383d192822bd284c247dfc5b6e0a9ad0396d1dfa5e19e7552d7e35e47fcc91',NULL);
INSERT INTO "recovery_codes" VALUES(1,'02bd9618609f58a8d98a47cf27aad30c1db5ab4327144f5683601d2c0c026945',NULL);
INSERT INTO "recovery_codes" VALUES(1,'88770478a93e64af49b58f6dced0ede04d4dfcbd93c2aabfcd593248887db30b',NULL);
INSERT INTO "recovery_codes" VALUES(1,'3ab37b3b20d40029615b846e15d27115c61db991cad9da514bb8d4d74503400e',NULL);
INSERT INTO "recovery_codes" VALUES(1,'f3cd6e187c001a76fdfed82d37b45b4ee50ffd2ad4cca61b3367830e20699736',NULL);
INSERT INTO "recovery_codes" VALUES(1,'34fe4dae8026b85f02c6a40225fc58d31bdd849ac4303ee014d0b996cef75eab',NULL);
CREATE TABLE secrets (
    name TEXT PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    hint TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
INSERT INTO "secrets" VALUES('origin_ipv4:vps-1',X'67414141414142724B3644374A697943706F61726B725364314B5F5F334B747835364F4150386850497673785349646E5072334155784755456145393452326C6E7A4934433563794378506637654E593178615F725459626951574B4D6C2D554D513D3D','····2.10','2026-12-23T10:22:51+00:00');
INSERT INTO "secrets" VALUES('telegram_chat_id',X'67414141414142724B3644377273764B395872593336644D7345316A6F7035795A572D6E3968705135316252417A75564A546C73613436434A2D4D6E376C6B72356C5F467253634736494D58535263684D384B53656E303632486F464C6A4C3558773D3D','12345','2026-12-23T10:22:51+00:00');
INSERT INTO "secrets" VALUES('cred:1',X'67414141414142724B3644376A64556362444256675733416661426352725F642D576B617669634158503670356B527563476E5443725F754B45545338665A434F785139707537363272685758585765464E566235584F707177446F3150536779513D3D','····mple','2026-12-23T10:22:51+00:00');
INSERT INTO "secrets" VALUES('cred:2',X'67414141414142724B36443759616B51596B4B58544C7676436878536662696E6433345575454C7954457852614E3138762D37364478576A737A2D464B74396E735464745F6F62797A4E634E3370386550685A4C5F644441334B6C4D4976517756773D3D','····mple','2026-12-23T10:22:51+00:00');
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
INSERT INTO "users" VALUES(1,'admin','scrypt$32768$8$1$OpbCjIodi+cq5/bmY+7nBg==$Rw1kCriazrSM2Pa1IMpR/VEOVb44Q2+eaDrB317Xmvo=',X'67414141414142724B36443741564E79423463564C4E4763675239384333325631486544764B6157416C526D667A494932474642577147484377564F722D4A526572456D59324B32394A4C75314A314C31694775433378526570636C6D6D444C526F786B71744E476D79337A425178625A6B713249564F4853464F57356738696C783934705A53564B717046',1,0,'2026-12-23T10:22:51+00:00');
CREATE INDEX events_ts ON events(ts DESC);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('provider_credentials',2);
INSERT INTO "sqlite_sequence" VALUES('users',1);
INSERT INTO "sqlite_sequence" VALUES('events',1);
COMMIT;
