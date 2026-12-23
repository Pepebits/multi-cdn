# What stays stable

From 1.0.0, multi-cdn follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Nothing on this
page changes in an incompatible way within 1.x: that takes a 2.0. Versions before 1.0 do not promise it.

| Version | What it can bring | What you do |
|---|---|---|
| 1.0.**1** | Fixes | Update |
| 1.**1**.0 | New features, new options, changes to the database | Update; read the changelog before going *back* |
| **2**.0.0 | Changes that break something on this page | Read its changelog before updating |

`latest`, the default, follows every release, 2.0 included. To choose when to move, set
`MULTICDN_VERSION` in `.env`: `1.0.1` stays on that version and `1.0` takes only its fixes.

## What is covered

### Variables

Their names, meaning and default values.

- **`.env`**: `MULTICDN_SECRET_KEY`, `MULTICDN_DRY_RUN`, `ORIGIN_VPS1_IPV4`, `MULTICDN_ACME_EMAIL`,
  `MULTICDN_LANG`, `MULTICDN_COOKIE_SECURE`, `MULTICDN_TRUSTED_PROXIES`, `MULTICDN_LOG_LEVEL`,
  `MULTICDN_SENTRY_ENVIRONMENT`, `MULTICDN_SENTRY_TRACES_SAMPLE_RATE`.
- **`config/secrets.env`**: `CLOUDFLARE_API_TOKEN`, `GCORE_API_TOKEN`, `FASTLY_API_TOKEN`,
  `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `SMTP_URL`, `ALERT_EMAIL_TO`, `FOOTBALL_DATA_TOKEN`,
  `GLOBALPING_TOKEN`, `MULTICDN_HEARTBEAT_URL`, `MULTICDN_SENTRY_DSN`.
- **Docker Compose**: `MULTICDN_VERSION`, `MULTICDN_IMAGE`, `MULTICDN_ENV_FILE`,
  `MULTICDN_SECRETS_DIR`, `MULTICDN_UID`, `MULTICDN_GID`, `MULTICDN_MEM_LIMIT`,
  `MULTICDN_OOM_SCORE_ADJ`.

### Commands

Those of `python -m app.cli`, with their arguments and options: `create-user`, `change-password`,
`reset-totp`, `close-sessions`, `list-users`, `origin-secrets`, `rotate-origin-secret`,
`retire-previous-secret`, `backup`, `restore-check`, `status`, `switch` and `emergency-sheet`. They
end with 0 if they succeed and another number if they fail. The text they print can change.

`deploy/install.sh` keeps installing and updating, with `--build` as an option.

### Your data

- **Database**: any 1.x updates the database of any earlier version, since 0.1.0.
- **Backups**: any 1.x restores a backup made by an earlier version, with its master key.
- **Inventory**: any 1.x reads an inventory file exported by an earlier version.

This works forwards. An older version does not have to read what a newer one wrote: if a version
changes the database, its changelog says so, and going back can need the copy made before updating.

### The server

- The image runs without root and with a read-only filesystem, keeps its data in `/app/data` and
  listens on port 8765. It is published for amd64 and arm64.
- `GET /healthz` answers 200 if the panel works and 503 if it does not.
- The `X-Origin-Auth` header and the options of `/etc/multicdn/firewall.env`.

### Safety

- The panel never writes your server's IP in a public DNS record.
- Without `MULTICDN_DRY_RUN=false` it does not change your DNS.

## What can change in any version

- How the panel looks, its texts and the content of the alerts.
- The addresses its forms use. The panel has no API: do not automate it through them.
- The tables of the database, the modules in `app/` and variables that are not listed here.
- The switching rules and their default times, as blocks change. The changelog says it, and the times
  you have set are kept.
- What depends on others: the block feed, the match calendar, and the APIs and free plans of the CDNs.

If a security problem can only be fixed by breaking something on this page, it is fixed, and the
changelog says it first.

## Support

Fixes go into the latest version; older ones do not get their own. Before something on this page is
removed in a 2.0, a 1.x says so in its changelog.
