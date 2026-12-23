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
INSERT INTO "events" VALUES(1,'2026-12-23T10:22:53+00:00','example.com','admin','switch','Manual switch to Gcore','CF → GCORE','[["example.com", "Cloudflare proxied", "CNAME \u2192 cl-1.gcorecdn.com"]]','[]',0,NULL);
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
INSERT INTO "failover_state" VALUES('example.com','{"188.114.96.3": "2026-12-23T10:22:53.145985+00:00"}',NULL,'2026-11-01T13:00:00+00:00',0,NULL,'[]',NULL,'manual',NULL);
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
INSERT INTO "provider_credentials" VALUES(1,'cloudflare','Main','····mple','2026-12-23T10:22:53+00:00',NULL,NULL,NULL,NULL);
INSERT INTO "provider_credentials" VALUES(2,'gcore','Backup','····mple','2026-12-23T10:22:53+00:00',NULL,NULL,NULL,NULL);
CREATE TABLE recovery_codes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TEXT
);
INSERT INTO "recovery_codes" VALUES(1,'77f6362334bf5048c3920a271d8f9cc3ca021378b07ef109e55af83ac3c7de3e',NULL);
INSERT INTO "recovery_codes" VALUES(1,'f2415c20fdccd3ac3ba86d1a37327320fcf0329f3a4ff59fd18c065e12190d27',NULL);
INSERT INTO "recovery_codes" VALUES(1,'4bc82dbcfb87e1d0e1aee2067164068847da48a16f9a25bff529941478b8293b',NULL);
INSERT INTO "recovery_codes" VALUES(1,'0403c71769bd1c767f77a9fd5d4e37dcc00d590b18e4602d61feafebfcde02da',NULL);
INSERT INTO "recovery_codes" VALUES(1,'3c5fedd261a797a4cfe85defc31f976a193c5b99335d8dffa420db51b5db3789',NULL);
INSERT INTO "recovery_codes" VALUES(1,'66c18150e40bfb099f2cdebafdb587a5abb304f61e168b5fedb7119064c704a7',NULL);
INSERT INTO "recovery_codes" VALUES(1,'a24f362af5ee693f38aa0e07b3087647a434cee5cc845af6a8df6fbca1448349',NULL);
INSERT INTO "recovery_codes" VALUES(1,'91c03aab66bcceddd7c3bd29e9e9ddd831037b2c785b505afab866f9f9672785',NULL);
INSERT INTO "recovery_codes" VALUES(1,'2c41896df906a13f469f7a496d00783d1ba557b094e4cf046b0dd9e0ffcc6669',NULL);
INSERT INTO "recovery_codes" VALUES(1,'682190e830ccda424d6c95a49642f95f81b0990f23b5b57741e4b681261b5285',NULL);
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
INSERT INTO "secrets" VALUES('origin_ipv4:vps-1',X'67414141414142724B36443964384F536F6238596B68764A2D31554A4B5371327273472D506C49335551694F7A774E42745646415964624435645365663547694B57534E753847337A4E51523070726879515546486B57324373786D6732356545513D3D','····2.10','2026-12-23T10:22:53+00:00','panel');
INSERT INTO "secrets" VALUES('telegram_chat_id',X'67414141414142724B3644394E7256625456644A4B6B546263662D6A655A726B4E66336B377635326947466A5559514B687A4A63516E4A334273435665626C4F62376653775F614952787949326246773732586B6D6F4D44504F6D42726C63412D773D3D','12345','2026-12-23T10:22:53+00:00','panel');
INSERT INTO "secrets" VALUES('cred:1',X'67414141414142724B364439467879384F663879584F65667A6D7A6C696364646C4B515F7357337054466D6143444E6F65543069555868536C7338726948627A776248774335544D576C3866383646757958636A34717A55586C6F576577384E72513D3D','····mple','2026-12-23T10:22:53+00:00','panel');
INSERT INTO "secrets" VALUES('cred:2',X'67414141414142724B3644396D6D64776B315777796C6A656A46353135373858354776584247504E395075395467686A4D6D63756A626F3254344738585733336D535378366B756130465A422D6A2D4762306E6C51705F7248586367425A786B77773D3D','····mple','2026-12-23T10:22:53+00:00','panel');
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
INSERT INTO "users" VALUES(1,'admin','scrypt$32768$8$1$wjyIsy36szfTvoiaWol92w==$YFSKnnb4wmskb2B03bjcGe04kg/cf6PIFUbtyrSBdik=',X'67414141414142724B3644397359396B5139344C6C6A4239597A4A6A57796F4A7149684757314D4E76655F516B5030797164547A51547651616A723238494E74365F36436F364C726A7550555070474C6A4B3363382D6E5959524573786B53305132486B3153716E7750555A674D375571355535335A4F63486C6E7A7539326B6B674570384F4F6332475F34',1,0,'2026-12-23T10:22:53+00:00');
CREATE INDEX events_ts ON events(ts DESC);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('provider_credentials',2);
INSERT INTO "sqlite_sequence" VALUES('users',1);
INSERT INTO "sqlite_sequence" VALUES('events',1);
COMMIT;
