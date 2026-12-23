# Contributing

Bug reports, fixes and translations are welcome. For a new feature or a change to the switching rules,
open an [issue](https://github.com/Pepebits/multi-cdn/issues) first, so we can agree on it before you write it.

**Security problems do not go in issues**: report them through
[GitHub security advisories](https://github.com/Pepebits/multi-cdn/security/advisories/new).

Never put real data in an issue, a test or a commit: no tokens, server IPs or private domains. Use
`example.com` and the documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## Run it on your computer

You need [uv](https://docs.astral.sh/uv/), which also installs Python.

```bash
git clone https://github.com/Pepebits/multi-cdn.git && cd multi-cdn
uv sync
cp .env.example .env
```

Set `MULTICDN_SECRET_KEY` in `.env`; this prints one:

```bash
python3 -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
```

Then create your user and start the panel on <http://localhost:8765>:

```bash
uv run python -m app.cli create-user <user>
```

```bash
uv run uvicorn app.main:app --host 127.0.0.1 --port 8765 --reload
```

It starts in dry run, so it changes no DNS. With `MULTICDN_OFFLINE=1` in front of the command it does not
run the background tasks either (block feed, calendar, alerts).

## Check your change

CI runs these on every pull request:

```bash
uv run pytest
```

```bash
uvx pyright@1.1.414 --pythonpath .venv/bin/python
```

```bash
uvx ruff@0.14.0 check app tests
```

The browser tests run apart, at desktop and phone size and with an accessibility scan of every page:

```bash
uv run playwright install chromium   # once
uv run pytest -m e2e
```

A fix comes with a test that fails without it. The tests never touch your `.env` or `data/`.

## Where things live

FastAPI with server-rendered templates, no frontend build. SQLite for inventory, encrypted
credentials, history and engine state.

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

## Rules that are not negotiable

- **The origin IP is never published.** A hostname is always proxied by Cloudflare or a CNAME to a
  backup CDN. Every DNS change goes through the code that refuses anything else; do not go around it.
- **When in doubt, do not switch.** Data that is missing, empty or odd is not read as "no blocks".
- **Secrets do not leave the database or `config/secrets.env`**: not in logs, alerts, history or pages.
- **What [docs/STABILITY.md](docs/STABILITY.md) promises stays** within a major version.

## Conventions

- **Language.** New and changed code, comments and identifiers are in English. Older Spanish comments
  are translated when their code is touched.
- **Texts of the interface.** Written in English in the code with `tr`/`tn` (or `_` in the templates),
  with the Spanish in `app/locale/es/`. A test checks that nothing is missing.
- **History.** Events that code reacts to carry a code from `app/event_codes.py`; never match their
  translated text.
- **Addresses.** The pages keep their address, because people bookmark them; if one has to move, the
  old one redirects.
- **Changing the database.** Add a function at the end of `MIGRATIONS` in `app/migrations.py`; never edit
  one already released. If the last release has no database in `tests/databases/` and changed the tables,
  add it first with `make.py`. Say in the changelog whether going back needs a restore, after trying the
  previous release on the new database.
- **Design.** Follow [`DESIGN.md`](DESIGN.md). Pages work with the keyboard, on a 320 px screen and in
  both themes.

## Commits and pull requests

- [Conventional Commits](https://www.conventionalcommits.org) in English: `fix: …`, `feat(db): …`. Add `!`
  if it breaks something in `docs/STABILITY.md`.
- One subject per pull request, against `main`. They are squashed when merged.
- If users notice the change, add a line under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md),
  written for them.

By contributing you agree that your work is published under the project's [Apache 2.0](LICENSE) license.

## Releases (maintainers)

1. In `CHANGELOG.md`, rename `## [Unreleased]` to the version and its date. Which number it takes:
   [docs/STABILITY.md](docs/STABILITY.md).
2. Set the version in `pyproject.toml`, run `uv lock` and commit the three files as
   `chore(release): X.Y.Z`.
3. Once CI passes on `main`, tag it: `git tag -a vX.Y.Z -m "vX.Y.Z" && git push origin vX.Y.Z`. The tag
   runs the whole CI again and publishes the image.
