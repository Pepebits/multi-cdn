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
INSERT INTO "events" VALUES(1,'2026-12-23T10:22:52+00:00','example.com','admin','switch','Manual switch to Gcore','CF → GCORE','[["example.com", "Cloudflare proxied", "CNAME \u2192 cl-1.gcorecdn.com"]]','[]',0);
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
INSERT INTO "recovery_codes" VALUES(1,'6d606346bdc584d1ae39cf3ef2dec0ce5f1fc06c19851e1a01a074e995c0b287',NULL);
INSERT INTO "recovery_codes" VALUES(1,'6c68e7a9beab9a27a82f2521de753384508e4d1798d9e9986b5816f74368b4c1',NULL);
INSERT INTO "recovery_codes" VALUES(1,'1c5d7b3be58ef151746fd62c28655ea6525234be5147c4a6ca936233eb51409a',NULL);
INSERT INTO "recovery_codes" VALUES(1,'f76bd6393693d39092fe2742921c8f865bf5ac4f3b86b1677901a34179055655',NULL);
INSERT INTO "recovery_codes" VALUES(1,'1671d4c409697e1c21471b209b65956abda6b3d868ba4a2763c0acd61aa4ab22',NULL);
INSERT INTO "recovery_codes" VALUES(1,'fa9e6ab5e75b117083d0a713ec23dc2ed7c4719ea9f652267f03f3dbf35bd9d4',NULL);
INSERT INTO "recovery_codes" VALUES(1,'a959ad5ef4689c50dab75c25060e27113904cabb1c98938820a6beee9423a391',NULL);
INSERT INTO "recovery_codes" VALUES(1,'50316cd7dcbad57a49977cf9d88faa77049f271a856d1a8ef2d6a7ee592419f2',NULL);
INSERT INTO "recovery_codes" VALUES(1,'e5f0bbc49aeb5408ecbee33369fd352ff6cbefe021c3b951867857eaafdd5bb9',NULL);
INSERT INTO "recovery_codes" VALUES(1,'bf10a017a826833ff59cf138fa2cb8ac9aad38cc3f5a28bda0ed2eed8312281b',NULL);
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
INSERT INTO "secrets" VALUES('origin_ipv4:vps-1',X'67414141414142724B3644377753794B704C6C6433397871776F2D7A6E4A64727A6F7A385971674D4D6673706A7748426830496A4869666942726D4F637879427454344945696E744734304B4D55614E574B343045367745414962684B4C663946773D3D','····2.10','2026-12-23T10:22:51+00:00','panel');
INSERT INTO "secrets" VALUES('telegram_chat_id',X'67414141414142724B364437525670516C56485A5554345876533152304F7577337230475A4B6A6348376A612D736A656F64506A563671475A3877672D5567494C5A57754E557A56677852385974326963397964706C596F41504875676B536256413D3D','12345','2026-12-23T10:22:51+00:00','panel');
INSERT INTO "secrets" VALUES('cred:1',X'67414141414142724B3644373078335277642D4F3550786B576473424A565966653634436E4967756E63594C4F547837527864744E6C31664F39526A596C764656523849497836636274556E4F444F4E5A57784B4668524B3974746C5850583659513D3D','····mple','2026-12-23T10:22:51+00:00','panel');
INSERT INTO "secrets" VALUES('cred:2',X'67414141414142724B36443778784352714B3572614C75426D34614E56554E4C57416533513445767A31706A4D414641743248694E64532D63674B76455753543155315A754A6B5A7A304F675956354F6358634F57644C6E53796449327A6E4245513D3D','····mple','2026-12-23T10:22:51+00:00','panel');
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
INSERT INTO "users" VALUES(1,'admin','scrypt$32768$8$1$fivovEOz8/2lcSPtekWfTg==$b0DDR2iaAvNR5ZQNigTZUNQ1w2m3875887ZwWeRkjYI=',X'67414141414142724B36443873326F7731612D4974774568457175303153766D3956566267544F50566B6F675F394F744D3134534B7A437334482D667765545A5932633179376475587067736179374D695F304232765A38666F3376556E7163724378456E64452D686337796568756755727346564F4978444F6B4A5A694362626F6F44776263476A514267',1,0,'2026-12-23T10:22:52+00:00');
CREATE INDEX events_ts ON events(ts DESC);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('provider_credentials',2);
INSERT INTO "sqlite_sequence" VALUES('users',1);
INSERT INTO "sqlite_sequence" VALUES('events',1);
COMMIT;
