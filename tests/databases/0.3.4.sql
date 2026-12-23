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
    simulated INTEGER NOT NULL DEFAULT 0,
    code TEXT                     -- código estable para la lógica (ver event_codes); NULL si no hace falta
);
INSERT INTO "events" VALUES(1,'2026-12-23T10:22:52+00:00','example.com','admin','switch','Manual switch to Gcore','CF → GCORE','[["example.com", "Cloudflare proxied", "CNAME \u2192 cl-1.gcorecdn.com"]]','[]',0,NULL);
CREATE TABLE failover_state (
    domain TEXT PRIMARY KEY,
    cf_ips TEXT NOT NULL DEFAULT '[]',     -- IPs de Cloudflare vistas en CF_IP_MEMORY: {ip: última vez} (antes, lista)
    sim_backup INTEGER,                    -- modo simulación: 1/0 = el motor «cree» que está en Gcore/Cloudflare; NULL = el DNS real
    hold_until TEXT,                       -- pausa tras un cambio manual
    paused INTEGER NOT NULL DEFAULT 0,     -- pausa por demasiados cambios: hasta reanudar a mano
    clear_since TEXT,                      -- desde cuándo no hay señales de bloqueo
    switches TEXT NOT NULL DEFAULT '[]',   -- marcas de tiempo de los cambios automáticos recientes
    last_error TEXT,                       -- último fallo avisado (texto, para el panel)
    hold_reason TEXT,                      -- motivo de la pausa: manual | mantenimiento | demasiados cambios
    error_code TEXT                        -- tipo del último fallo avisado (para no repetirlo cada ciclo)
);
INSERT INTO "failover_state" VALUES('example.com','{"188.114.96.3": "2026-12-23T10:22:52.428696+00:00"}',NULL,'2026-11-01T13:00:00+00:00',0,NULL,'[]',NULL,'manual',NULL);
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
INSERT INTO "provider_credentials" VALUES(1,'cloudflare','Main','····mple','2026-12-23T10:22:52+00:00',NULL,NULL,NULL,NULL);
INSERT INTO "provider_credentials" VALUES(2,'gcore','Backup','····mple','2026-12-23T10:22:52+00:00',NULL,NULL,NULL,NULL);
CREATE TABLE recovery_codes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TEXT
);
INSERT INTO "recovery_codes" VALUES(1,'aa18f66975049577c8cea57ec2a989dee49a6576f677cfb08c93777453a1fcde',NULL);
INSERT INTO "recovery_codes" VALUES(1,'63b560b271ba1d47043f5b21ec3fe351c486c7a63b715dae38a97887998d2e85',NULL);
INSERT INTO "recovery_codes" VALUES(1,'e282a1c8618d91efbdd61ba9f448bb8b11457bc458a5c43af1ae27f2bde4b247',NULL);
INSERT INTO "recovery_codes" VALUES(1,'ad8d51fd2dba77a8eb4369e788f3671db91abb221cfd9cece5cca8d357a62ea0',NULL);
INSERT INTO "recovery_codes" VALUES(1,'8fbe4bbd32d2b0690d7678cff27428e55215a38f12686c39becaefe4f1798d8f',NULL);
INSERT INTO "recovery_codes" VALUES(1,'b5040220830a00e47104003a148f606a65fdf553618a87d3792df6b10c6bebb2',NULL);
INSERT INTO "recovery_codes" VALUES(1,'832378fa49b0c0f466545e39c5493e9d885653f6661dbc6fe6cb128e8546cc74',NULL);
INSERT INTO "recovery_codes" VALUES(1,'200748291270371241ba02d79cd8e04cd37efef71bd07b8f18f9e2d36ffe0f27',NULL);
INSERT INTO "recovery_codes" VALUES(1,'20da261377abf722821622e30c6b0cf3a35bd0c93c2fd8bf7f255508b2b5c403',NULL);
INSERT INTO "recovery_codes" VALUES(1,'83f8554fff6af9861881312afb4467bab841cf23301ceaccf7ba8bfb32b8b4ff',NULL);
CREATE TABLE secret_meta (
    key TEXT PRIMARY KEY,     -- env_error:<VAR>, env_cred:<provider>, env_seen:<VAR>, env_written_at
    value TEXT NOT NULL
);
CREATE TABLE secrets (
    name TEXT PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    hint TEXT NOT NULL,
    updated_at TEXT NOT NULL
, source TEXT NOT NULL DEFAULT 'panel');
INSERT INTO "secrets" VALUES('origin_ipv4:vps-1',X'67414141414142724B36443834566E6442416A4A6961374E50313959566378485F434E5249723448585A5834384C3532364F48633077557178483468566277384B50635637485657635755505465537578535346444479434B64546334476E764F673D3D','····2.10','2026-12-23T10:22:52+00:00','panel');
INSERT INTO "secrets" VALUES('telegram_chat_id',X'67414141414142724B364438476C7A364E366A714F6E3355646179776773734C4174647630445F37327A5F38444D423970487A776976534B577A71307146676E6A6C4D4A477659317A38437461636E7A66483332436A4D333562724A6B33344669773D3D','12345','2026-12-23T10:22:52+00:00','panel');
INSERT INTO "secrets" VALUES('cred:1',X'67414141414142724B3644384B795333676B31664A4565464D6B7A55764D4A455035336347512D2D516B5570325352483550665A73395A41506E6A716E2D56414E663179306D57534D6A67586A4A614C5072456C6B715450616778796870595F66773D3D','····mple','2026-12-23T10:22:52+00:00','panel');
INSERT INTO "secrets" VALUES('cred:2',X'67414141414142724B3644386C447849705F4D564D5A6C5A4135715A443862776930473056635F755753597673785031535931326644306B636C307152506B5F717678734536546A4A545A634672413941677133596F526835595F36367A6D4533673D3D','····mple','2026-12-23T10:22:52+00:00','panel');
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
INSERT INTO "users" VALUES(1,'admin','scrypt$32768$8$1$BPPsu/6JtrAnHYkV0Ri3JQ==$X5w0W7UJddkMGkGgheF3C9yJEtFs0MXIdQWo7AfPvCc=',X'67414141414142724B3644385F616B3767496462786471682D3873457369326776784B4E5A44684D57454A4571614537326D3332346559557543616F4436455F4F49745130536B4A6D354F3943726A6170494F536E7445414846306342354779466C3070506C7036574C3158444B55774841456E30645958505A4A645A505932706D394D6A2D4B61664B6747',1,0,'2026-12-23T10:22:52+00:00');
CREATE INDEX events_ts ON events(ts DESC);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('provider_credentials',2);
INSERT INTO "sqlite_sequence" VALUES('users',1);
INSERT INTO "sqlite_sequence" VALUES('events',1);
COMMIT;
