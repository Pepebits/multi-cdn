<p align="center"><img src="docs/banner.png" alt="multi-cdn" width="720"></p>

<p align="center">
  <a href="https://github.com/Pepebits/multi-cdn/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Pepebits/multi-cdn/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://hub.docker.com/r/pepebits/multi-cdn"><img alt="Docker Hub" src="https://img.shields.io/docker/v/pepebits/multi-cdn?label=docker"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/Pepebits/multi-cdn"></a>
</p>

🛡️ Keeps your sites online during Cloudflare IP blocks by failing over to Gcore or Fastly,
**without ever publishing your server's IP**.

## 🤔 Why

In Spain, ISPs block ranges of Cloudflare IPs by court order during LaLiga matches, and
every unrelated site behind those IPs goes down with them. The usual workaround, turning off
Cloudflare's proxy, publishes your server's IP for good.

multi-cdn moves each domain to a second CDN instead ⚡ before or as soon as its Cloudflare
IPs are blocked, and moves it back when the block is over. You get a Telegram message each
time.

## ✨ Features

- 📡 **Watches the blocks**: the public block feed by ISP ([hayahora.futbol](https://hayahora.futbol)),
  mass-block detection and the LaLiga match calendar.
- 🔎 **Second opinion** (optional): tests from home connections of the five ISPs, through
  [Globalping](https://globalping.io), alert you about a block that the feed does not show. They
  never switch a domain and never name yours.
- 🔀 **Switches on its own**: per domain, only when its IPs are blocked (*reactive*), also
  before matches (*preventive*), or never, just alerts (*manual*). It comes back to
  Cloudflare after 15–20 min without blocks. ⏱️ Both times are configurable, with defaults
  taken from two months of real block history. A few hours before a match it checks that it can
  still read your Cloudflare zone, so a revoked token shows in time.
- 🔁 **Leaves a failing backup**: with two backup CDNs prepared (Gcore and Fastly), a domain moves
  to the other one if the one serving it fails or gets blocked too.
- 🔒 **Never exposes the origin**: a hostname is always proxied by Cloudflare or a CNAME to
  the backup CDN. The code refuses any DNS change that would reveal your IP, and you get a
  warning if any other record of the zone, such as a forgotten subdomain, publishes it. The zone
  is read once a day by default, to spare the Cloudflare API.
- ☁️ **Backups ready in advance**: certificate, CDN resource and origin on Gcore, Fastly or both,
  prepared with one click and checked on every edge before a switch. Every 6 h it checks again
  that each backup could serve the domain (a drill without touching DNS), and every 5 min while
  one is serving it. You choose which is tried first.
- 🛡️ **Does not trust a broken feed**: an empty or reshaped block feed is rejected instead of
  being read as "no blocks", so a domain never goes back to Cloudflare in the middle of a block.
- 🧱 **Origin firewall**: only the CDNs can reach ports 80/443, plus a secret header so
  nobody else can use a CDN to reach your server.
- 🔔 **Alerts**: Telegram (times in your time zone) and email, retried if they fail, and an
  external heartbeat if the panel itself goes down. A stuck panel restarts itself and tells you
  why. A weekly summary every Monday, as a table in Telegram.
- 🆘 **Emergency sheet**: how to switch each domain by hand in the Cloudflare dashboard if the
  server is down, without the origin IP in it.
- 💾 **Checked backups**: a daily copy of the database, verified right after it is written.
- 🐞 **Optional error reporting** to Sentry or GlitchTip: off unless you set a DSN, and
  scrubbed of IPs, emails and tokens before anything is sent.
- 📊 **Statistics**: blocks, switches, how long each block left a domain unprotected, DNS
  propagation times and the traffic of each backup CDN; its usage against the plan in Settings.
- ♿ **Accessible and phone-ready**: checked in a real browser at desktop and phone size, with an
  automatic accessibility scan of every page. It works with the keyboard, on 320 px screens and
  with the browser's text at 200 %.
- 🌍 **English and Spanish**: the panel follows your browser; switch in the footer.

## 🚀 Get started

You need a Linux server with Docker (Compose 2.24 or later) and `python3`, a normal user with
access to Docker (the panel runs as that user), your domains on Cloudflare, and a free
account on [Gcore](https://gcore.com), [Fastly](https://www.fastly.com) or both. Nothing touches your DNS until the last step.

**1️⃣ Install** on your server:

```bash
git clone https://github.com/Pepebits/multi-cdn.git
cd multi-cdn
deploy/install.sh
```

It creates `.env` and prints a **master key**. 🔑 Save it in your password manager.

**2️⃣ Configure**: open `.env` and fill in your server's IP and your email:

```bash
nano .env      # ORIGIN_VPS1_IPV4=…  MULTICDN_ACME_EMAIL=…
```

**3️⃣ Start** the panel:

```bash
deploy/install.sh
```

**4️⃣ Create your user**: it asks for a password and shows a QR for your authenticator app:

```bash
docker compose exec panel python -m app.cli create-user <user>
```

**5️⃣ Open the panel** from your computer through an SSH tunnel:

```bash
ssh -N -L 8765:127.0.0.1:8765 <user>@<server>
```

Then go to <http://localhost:8765> and sign in.

> ⚠️ Never publish the panel through Cloudflare: during a block, that is exactly what goes
> down.

**6️⃣ Follow the checklist** on the panel's overview 📋:

1. Connect Cloudflare and a backup CDN: Gcore, Fastly or both (API tokens)
2. Add your origin server
3. Import your domains
4. Prepare each domain on its backup CDNs
5. Set up Telegram or email alerts

**7️⃣ Protect your server** with the firewall and Caddy snippets in
[`deploy/`](deploy/README.md#9-protect-the-origin) 🧱.

**8️⃣ Go live** ✅: everything is a simulation until you set this in `.env` and restart:

```bash
MULTICDN_DRY_RUN=false
```

```bash
docker compose up -d
```

📖 Every step in detail, with the exact token permissions: **[deployment guide](deploy/README.md)**.

## 🆘 When the panel is down

Switch from the server's terminal, with the same safeguards as the panel:

```bash
docker compose exec panel python -m app.cli status                    # where each domain is
docker compose exec panel python -m app.cli switch example.com gcore  # or: fastly, cloudflare
```

If the server itself is down, switch by hand in the Cloudflare dashboard with the **emergency
sheet** (Settings → System, or `python -m app.cli emergency-sheet`): which record to change in each
domain, to what, and how to undo it. It never contains the origin IP; keep it in your password
manager and generate it again when you add or prepare domains.

## 🐳 Docker image

`ghcr.io/pepebits/multi-cdn` or `pepebits/multi-cdn` on Docker Hub: Alpine, non-root,
read-only filesystem, amd64 and arm64, with SBOM and provenance. `compose.yaml` uses it
directly, so you can also run without cloning: download `compose.yaml` and `.env.example`
(as `.env`), set `MULTICDN_SECRET_KEY`, create the folder for the panel's secrets
(`mkdir -m 700 config`, see the deployment guide for the container's access to it), then
`docker compose up -d`.

## 🛠️ Develop

```bash
cp .env.example .env
uv sync
uv run pytest
uv run python -m app.cli create-user <user>
uv run uvicorn app.main:app --host 127.0.0.1 --port 8765
```

Browser tests (Playwright, desktop and phone size) run apart from the rest:

```bash
uv run playwright install chromium   # once
uv run pytest -m e2e
```

FastAPI with server-rendered templates, no frontend build. SQLite for inventory, encrypted
credentials, history and engine state. Interface texts are English in the code, with the
Spanish catalog in `app/locale/es/` (a test checks that nothing is missing). Examples and
tests only use `example.com` and documentation IPs.

Where things live:

- `app/main.py`: creates the app, starts the background tasks and applies the security middleware.
- `app/routes/`: the pages, one module per section (`domains`, `history`, `auth`…);
  `routes/settings/` has one per settings tab.
- `app/engine/`: automatic switching. `rules` decides, `switching` changes the DNS and checks the
  backups, `store` keeps the state of each domain, `failover` runs each cycle with its safeguards
  and `status_text` explains it in the panel.
- `app/tasks/`: background tasks, one module per subject; `schedule` lists what runs and how often.
- `app/cloudflare_sync.py`: when and how the Cloudflare zones are read.
- `app/block_check.py`: the optional second source of block data (Globalping). It only alerts.
- `app/state.py`: the state they share.
- `app/migrations.py`: the database tables and the numbered migrations that update an older one.
- `app/providers/` and `app/signals/`: the APIs of the CDNs, and the sources of block, DNS and
  match data.

Modules do not import each other in a circle, and only `main.py` imports the routes:
`tests/test_architecture.py` checks both.

New and changed code, comments and identifiers are in English. Older Spanish comments are
translated when their code is touched. URLs and form field names stay as they are, because
bookmarks and saved forms depend on them. History events that code reacts to carry a code from
`app/event_codes.py`; never match their translated text.

## 🔐 Security

- Password + mandatory TOTP, recovery codes, short sessions and lockouts. The first user can
  only be created from the server's terminal.
- CSRF tokens, `Origin` checks and a strict CSP without inline scripts.
- Provider tokens and the origin IP are encrypted at rest with a key kept outside the
  database, and never shown again.

Found a vulnerability? Report it privately through
[GitHub security advisories](https://github.com/Pepebits/multi-cdn/security/advisories/new),
not in issues.

## 🎨 Design

Neo-brutalist system shared with the other Pepebits products ([`DESIGN.md`](DESIGN.md)),
audited with axe-core and Lighthouse in light and dark themes.

## 📄 License

[Apache 2.0](LICENSE) · a [Pepebits](https://pepebits.com) product.
