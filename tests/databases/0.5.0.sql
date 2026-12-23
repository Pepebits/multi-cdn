BEGIN TRANSACTION;
CREATE TABLE domain_backups (
    domain TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE ON UPDATE CASCADE,
    provider TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0,
    credential INTEGER,
    resource_id TEXT,
    ssl_id TEXT,
    cert_not_after TEXT,
    PRIMARY KEY (domain, provider)
);
INSERT INTO "domain_backups" VALUES('example.com','gcore',0,2,'777','55','2027-02-01T00:00:00+00:00');
CREATE TABLE domains (
    name TEXT PRIMARY KEY,
    zone_id TEXT,
    policy TEXT NOT NULL,
    priority TEXT NOT NULL,
    cloudflare_credential INTEGER,
    gcore_credential INTEGER              -- legacy: mirrors domain_backups (gcore) so 0.4.x can still run on it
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
    sim_backup INTEGER,                    -- modo simulación: 1/0 = el motor «cree» que está en el respaldo/Cloudflare; NULL = el DNS real
    hold_until TEXT,                       -- pausa tras un cambio manual
    paused INTEGER NOT NULL DEFAULT 0,     -- pausa por demasiados cambios: hasta reanudar a mano
    clear_since TEXT,                      -- desde cuándo no hay señales de bloqueo
    switches TEXT NOT NULL DEFAULT '[]',   -- marcas de tiempo de los cambios automáticos recientes
    last_error TEXT,                       -- último fallo avisado (texto, para el panel)
    hold_reason TEXT,                      -- motivo de la pausa: manual | mantenimiento | demasiados cambios
    error_code TEXT                        -- tipo del último fallo avisado (para no repetirlo cada ciclo)
);
INSERT INTO "failover_state" VALUES('example.com','{"188.114.96.3": "2026-12-23T10:22:52.810669+00:00"}',NULL,'2026-11-01T13:00:00+00:00',0,NULL,'[]',NULL,'manual',NULL);
CREATE TABLE hostname_backups (
    hostname TEXT NOT NULL REFERENCES hostnames(name) ON DELETE CASCADE ON UPDATE CASCADE,
    provider TEXT NOT NULL,
    target TEXT NOT NULL,
    PRIMARY KEY (hostname, provider)
);
INSERT INTO "hostname_backups" VALUES('example.com','gcore','cl-1.gcorecdn.com');
INSERT INTO "hostname_backups" VALUES('www.example.com','gcore','cl-1.gcorecdn.com');
CREATE TABLE hostnames (
    name TEXT PRIMARY KEY,
    domain TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE,
    server TEXT NOT NULL,
    backups TEXT NOT NULL,                -- unused since hostname_backups
    gcore_target TEXT,                    -- legacy: mirrors hostname_backups (gcore)
    cloudflare_record_id TEXT
, origin_kind TEXT, tunnel_target TEXT, cname_target TEXT, failover INTEGER NOT NULL DEFAULT 1);
INSERT INTO "hostnames" VALUES('example.com','example.com','vps-1','[]','cl-1.gcorecdn.com',NULL,NULL,NULL,NULL,1);
INSERT INTO "hostnames" VALUES('www.example.com','example.com','vps-1','[]','cl-1.gcorecdn.com',NULL,NULL,NULL,NULL,0);
INSERT INTO "hostnames" VALUES('example.net','example.net','vps-1','[]',NULL,NULL,NULL,NULL,NULL,1);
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
INSERT INTO "recovery_codes" VALUES(1,'e9f27bab308c8bc25ea508c8094dd7b36e3349d7d4ad80e8a42917aa1ff87585',NULL);
INSERT INTO "recovery_codes" VALUES(1,'6c7a150229f84618c5566ece9d5cc5330f4f3ab48c210655c8f9c2a0ddd25553',NULL);
INSERT INTO "recovery_codes" VALUES(1,'c1ac9a38b722bba027b1d0bf057459bb0fcf88c9e321c26808b2a532a6ceceae',NULL);
INSERT INTO "recovery_codes" VALUES(1,'1e3e8602425cf2d9d8851b7a614f7ab160734ce7a31bc3ce0baea1763fef1074',NULL);
INSERT INTO "recovery_codes" VALUES(1,'48cc241e2068c1bece89a2d4899119e5ecaa1b0ebdf267644aa57e32c55b79db',NULL);
INSERT INTO "recovery_codes" VALUES(1,'7d3941900f57458829fd05ed591f13559a37a96447b6e2473fec3ec943b2720a',NULL);
INSERT INTO "recovery_codes" VALUES(1,'6f9971ee05a76fa3427ebf9918b8e2c7e052146ead2c7ea015bc05223103d1f0',NULL);
INSERT INTO "recovery_codes" VALUES(1,'1c153a0c1ffd36dcbda722c70131afddf5f793e8e0ef0384e128e1b989abeb7c',NULL);
INSERT INTO "recovery_codes" VALUES(1,'84738dd11e32bf2d3ab0c393d0e2b28364dc40321b20de96a2bf2b49f4470f7d',NULL);
INSERT INTO "recovery_codes" VALUES(1,'fb53b43f3ce33a6d5d9c8779bba1e5859abd1a623cd553abf661ca876efc2e8f',NULL);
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
INSERT INTO "secrets" VALUES('origin_ipv4:vps-1',X'67414141414142724B3644385066356E5F476443384C42766F4B394867766F326B694D52367741662D4B484363647A6F6B564D496C5A71382D755A514F7174586565456E3658435F6274754B5752684452516674524F566D464856483779464767673D3D','····2.10','2026-12-23T10:22:52+00:00','panel');
INSERT INTO "secrets" VALUES('telegram_chat_id',X'67414141414142724B36443864336D69614D327752617133717A644839774746485871717A39444E775A696B4B51556B75394856304F564265784B6F30526262307959614E2D764255777135734A687750634A32495A4863642D6E7947764B734E513D3D','12345','2026-12-23T10:22:52+00:00','panel');
INSERT INTO "secrets" VALUES('cred:1',X'67414141414142724B36443866584564337A636572737344744E48586432527455686B61506E70555A6167306E36696C57436A7045524454355A30613156754B725362493647546864362D396274687A3131635A4D6644645F4B78394C4657794F413D3D','····mple','2026-12-23T10:22:52+00:00','panel');
INSERT INTO "secrets" VALUES('cred:2',X'67414141414142724B364438673249415570527143396E32617A6D4D426168626A6153596F6641484B6638773272634B5A325A4B2D674D5233574E736A3176623353465A7A4964363545334872365A68435157526B644139776467385474465876413D3D','····mple','2026-12-23T10:22:52+00:00','panel');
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
INSERT INTO "users" VALUES(1,'admin','scrypt$32768$8$1$B0mDwDqKq2E4s+yqbDWXnA==$EVlp2bLm1saU33Bhy/SIV0fYrUKVLqd08NPGhZ1XPbQ=',X'67414141414142724B3644384F52364D4F6736726F745F626C45366A36424536687257417A61495265435332575A346B6F31762D41466A3867776F5A3532396A69765F41325632746C56796257654C7549324C735A766E52314C426E7A686330654C6737675F556C742D4D373075476E3375716F72337A634D5F556F5545504343356D39445A414444306178',1,0,'2026-12-23T10:22:52+00:00');
CREATE INDEX events_ts ON events(ts DESC);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('provider_credentials',2);
INSERT INTO "sqlite_sequence" VALUES('users',1);
INSERT INTO "sqlite_sequence" VALUES('events',1);
COMMIT;
