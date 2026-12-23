# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-23

The first stable version. It works like 0.11.0, with nothing to change when updating. What is new is
the commitment: what [What stays stable](docs/STABILITY.md) lists does not break until a 2.0.

- **Your setup**: the variables, the terminal commands and the firewall options keep working as they are.
- **Your data**: any 1.x updates the database, restores the backups and reads the inventory files of
  every earlier version.
- **Your server's IP** is never published, and nothing touches your DNS while the panel is in dry run.

`latest` will also follow a future 2.0. To take only the fixes of this version, set `MULTICDN_VERSION=1.0`
in `.env`.

## [0.11.0] - 2026-12-23

The last preparations for 1.0. The switching rules and the settings work as before. The database is
updated when the new version starts, with nothing to do by hand.

### Changed
- **Numbered database migrations**: the database now carries its version. It is updated when the new
  version starts, all at once or not at all, from any release since 0.1.0. From now on, a version
  older than the database refuses to start on it, with a clear message, instead of risking damage.
- `restore-check` rejects a copy that comes from a later version of the panel.
- [What stays stable](docs/STABILITY.md) from 1.0 on: variables, commands, data and safety rules.
  [CONTRIBUTING.md](CONTRIBUTING.md) explains how to work on the code.

### Fixed
- The deployment guide said that the installer builds the image (it downloads the published one), and
  left `FASTLY_API_TOKEN` out of the panel's variables. The installer names it too when it lists the lines
  to move by hand because `python3` is missing.

### Removed
- **The database changes**: the domain columns that kept a copy of the Gcore data for 0.4.x
  are gone. Going back to any release from 0.5.0 to 0.10.0 needs no restore; to 0.4.x or earlier,
  restore the copy made before updating.
- The addresses that the settings forms used before 0.3.1. `/ajustes/operacion` still redirects, and
  inventory files from any version can still be imported.

## [0.10.0] - 2026-12-23

A release to make the code easier to maintain, on the way to 1.0. The panel, the switching rules and
the settings work as before, and there is nothing to change when updating.

### Changed
- The largest modules are split by responsibility: the switching engine, the background tasks and the
  settings pages. No module imports another in a circle any more, and a test keeps it that way. The
  README says where each thing lives.

### Fixed
- The terminal commands (`app.cli status`, `switch`…) no longer load the web panel: they printed its log
  lines, and their errors reached Sentry or GlitchTip as if they were the panel's.

## [0.9.0] - 2026-12-23

### Added
- **A second source of block data, optional and off by default**: [Globalping](https://globalping.io)
  tests from home connections of the five ISPs whether your domains' Cloudflare IPs are blocked. It
  alerts about a block that the block feed does not show, because it missed it, does not cover those
  IPs or is down, and the domain page shows whether both agree. It only observes: it never switches a
  domain. It measures only around matches, during blocks or while the feed is not available, every
  10, 15, 30 or 60 min (Settings → Automatic switching). It needs no account; the token of a free one
  can be saved in the panel to double the hourly limit. The measurements are public and never name
  your domains or your server's IP.

## [0.8.0] - 2026-12-23

### Changed
- **Far fewer calls to the Cloudflare API**: each zone is read once a day instead of about 380
  times. The interval is set in Settings → Automatic switching (1, 6, 12 or 24 h). A domain is also
  read when the panel starts, right before and after a switch, when its configuration changes,
  a few hours before a match, when public DNS shows a change the panel did not make, and after a
  failed read.
- The records that publish the server's IP and the state of each hostname come from the same read.
- The heartbeat reports Cloudflare as failing after 15 min of failed reads, not of old ones.

### Added
- "Read the zone again" on the domain page, to check a fixed record without waiting.

### Fixed
- The automatic refresh keeps the focus and the open sections: with the keyboard or a screen reader
  it sent you back to the start of the page.
- After saving, the focus goes to the message, so that screen readers read it, and the message is
  always in view.
- Plans and usage no longer overflows on 320 px screens, and the whole panel follows the browser's
  text size.
- Repeated buttons ("More info", "Save interval") have different names for screen readers, and
  tables that fit the screen are not a keyboard stop.
- A certbot that hangs is stopped and reported: the renewal waited for it forever.

## [0.7.0] - 2026-12-23

### Added
- **The whole DNS zone is watched.** Every 15 min the panel reads the Cloudflare zone of each
  domain and warns if a record that is not one of its hostnames publishes the server's IP: an
  unproxied `mail`, a forgotten subdomain, a wildcard or an SPF with the address. It never changes
  the record. One that has to be public can be accepted on the domain page.

### Changed
- Telegram alerts show their time in your phone's time zone and fold the DNS changes.
- The end of a block is sent as a reply to the message that said it started, with ✅ instead of ⚠️.
- Alerts say "Automatic" instead of "By: auto".
- The weekly summary arrives by Telegram as a table, and without sound, like certificate renewals.

### Fixed
- A very long alert is shortened without breaking its format: Telegram refused it and it was lost.
  Anything else Telegram refuses to format is sent again as plain text.
- When Telegram asks to wait before sending more, the next attempt waits that long.

## [0.6.0] - 2026-12-23

### Added
- **Automatic move from one backup CDN to another.** If the backup serving a domain fails two
  checks in a row (every 5 min) or its edge IPs appear in the block feed, the engine moves the
  domain to the next prepared backup that passes its checks. It does nothing if the origin itself
  is down, and stays (and says so) if no other backup works. The usual 15 min between switches apply.
- "Make first" on the domain page (in the backup's details): choose which backup CDN is tried first.

### Changed
- Overview: domains with a problem come first, in full; one that is fine, or already on a backup
  CDN, takes one line. Hostnames are listed only when they are not all on the same CDN, and on a
  phone the figures go two per row.
- Settings tabs stay in one row, which scrolls on a phone with the open tab in view.
- Yellow is kept for an active backup, warnings and main actions; the current menu item, tab,
  theme and language are black and white.
- The mass-block banner takes one line on a phone.

### Fixed
- Overview: a domain whose Cloudflare IPs are blocked while it is still on Cloudflare counts as
  needing attention and is shown in red, not green; "Match in progress" waits for the kickoff.
- Domain page: the backup serving the domain says it is checked every 5 min, not every 6 h.
- Statistics on a phone: charts keep a readable size, domain names and axis values stay in view
  while scrolling, and the keyboard can scroll them. The match bands can be seen in the dark theme.
- The 1 h pause after a switch from the terminal (`app.cli switch`) is kept: the running panel
  could overwrite it with its own older state and undo the switch.
- The origin firewall rejects an empty Fastly list (with `INCLUDE_FASTLY=1`) and keeps the current
  rules, as it already did for Cloudflare and Gcore. Update the installed script to get this.
- Adding or testing a credential and importing a domain show the error when the provider's API is
  down, instead of a 500 page.
- The backup CDN's edge IPs are checked at the same time, so one that does not answer no longer
  delays a switch by the sum of every timeout.

## [0.5.1] - 2026-12-22

### Security
- The image includes Alpine's fixes for busybox (CVE-2026-124747) and SQLite (CVE-2026-119586),
  both rated high. Update by pulling the new image; there is nothing to change in the
  configuration.

### Fixed
- Alpine security fixes now reach every new image: the build renews its OS packages daily instead
  of reusing old ones from the build cache.

## [0.5.0] - 2026-12-09

### Added
- **Fastly as a second backup CDN.** The domain page lists the backup CDNs in the order they are
  tried, each with its target, certificate, check and actions (details folded), and one
  "Switch CDN…" menu. On
  Fastly the panel creates a service per domain (HTTPS to the origin with its certificate
  checked, the secret `X-Origin-Auth` header, no caching unless the origin asks, HTTP → HTTPS)
  and uploads the same Let's Encrypt certificate it issues for Gcore; renewals replace it in
  place. Fastly tokens are added in Settings → Provider accounts or as `FASTLY_API_TOKEN`.
- **Automatic switching tries the backups in order.** If the first backup a domain was prepared
  on fails its check during a block, the engine switches to the next one and says why in the
  history. The 6-hourly readiness check, the 5-minute watch while serving, certificate renewal
  and expiry alerts cover every backup.
- **Backup CDN plans.** A new tab, Settings → Plans and usage, has a card per backup CDN with
  this month's usage (traffic, requests, TLS domains, resources) and its plan: the published one
  (Gcore pay as you go: 1 TB and 1,000 M requests a month; Fastly: 100 GB, 1 M requests and 5 TLS
  domains free) or a custom allowance. Neither CDN stops serving past it, both charge the card, so
  the panel alerts at 70/90/100 % of traffic and requests, when Fastly has more TLS domains than
  included (about $20 a month each, with or without traffic, also warned before preparing), and
  estimates the month's extra charge on a published plan. The overview shows every backup CDN's
  usage, and its figures no longer get cut. Statistics show Fastly's traffic too.

### Changed
- The Caddy secrets file (`origin-secrets --caddy`) now also carries Fastly's secret: regenerate
  it before preparing a domain on Fastly, and set `INCLUDE_FASTLY=1` in the firewall.
- Re-importing or adding a hostname no longer clears the backup target typed for it.
- Deleting a domain can delete its resources on every backup CDN.
- The domain page is shorter: backup targets are shown as text (edit them by hand in a folded
  section), and Configuration and the domain history are folded.
- The Gcore quota setting became Gcore's plan: a quota changed before counts as a custom plan.

## [0.4.1] - 2026-12-08

### Changed
- **sentry-sdk 3.** Error reporting keeps the same private defaults (no local variables, user
  data, cookies, headers or bodies), and performance traces, when
  `MULTICDN_SENTRY_TRACES_SAMPLE_RATE` is set, are scrubbed of IPs, emails and tokens like
  errors are. If you send errors to GlitchTip or Sentry, use the test button in Settings →
  System after updating.
- Dependencies updated (cryptography 51, FastAPI, uvicorn).

### CI
- `astral-sh/setup-uv` v10.

## [0.4.0] - 2026-12-04

### Changed
- **The flap limit never holds back a switch to Gcore.** After 4 switches in 6 h the engine used
  to pause the domain wherever it was, so a third block in 6 h could find it paused on
  Cloudflare. Now it only postpones the return to Cloudflare: the domain stays on Gcore until
  the 6 h window has room, with one alert that names the time, and nothing to resume by hand.
  Domains paused for this reason by 0.3.x stay paused until you resume them.
- **A Gcore API outage no longer cancels a switch.** If Gcore's control API fails, the HTTPS
  probes to its edge decide; a resource that no longer exists (HTTP 404) still cancels it.
- **Domains are evaluated at the same time**, so a slow Gcore check on one domain does not delay
  the switch of another.
- **`deploy/install.sh` installs the published image** (the one CI tested and scanned) instead of
  building it on the server; `deploy/install.sh --build` keeps the local build.
  `MULTICDN_IMAGE=pepebits/multi-cdn` in `.env` takes the image from Docker Hub.
- **Memory limit (512 MB) and a lower OOM-kill priority** for the panel in `compose.yaml`
  (`MULTICDN_MEM_LIMIT`, `MULTICDN_OOM_SCORE_ADJ`; set the latter to 0 with rootless Docker).

### Added
- **Cloudflare's IP ranges can no longer be missing.** The list is embedded, the last good
  download is saved, it is refreshed daily, and an alert says if downloads fail for 3 days.
  Before, a failed download at start left every hostname as "other" and the engine never
  switched.
- **Alerts that cannot be delivered are visible.** A failing channel is an open problem and
  makes the external heartbeat fail (that ping may be the only alert that gets out). It closes
  when a recheck every 10 min, the test button or new settings show the channel works. Switches
  and errors get one more delivery attempt after 5 min; channels are sent at the same time.
- **Disk space alert** at 10 % free and again at 5 % (then the heartbeat fails too): with a full
  disk the panel cannot record anything or send alerts.
- **Reactive domains whose Cloudflare IPs are not in the block feed** are alerted after 6 h: the
  reactive policy could never switch them.
- **`python -m app.cli restore-check <file>`** checks a backup read-only: integrity, its domains
  and whether every secret decrypts with this server's master key. deploy/README.md has a
  restore procedure.

### Fixed
- **The heartbeat saw an engine that never completed a cycle as healthy** (e.g. failing from
  the start); it now counts from the panel's start.
- **Origin health, origin exposure and "calendar unavailable" alerts survive a restart**: a
  restart neither repeats them nor loses the recovery message.
- **Background tasks keep a reference** (the DNS recheck after a switch, Gcore preparation,
  alert delivery): an unreferenced task can be collected before it ends.
- **Language links** keep their visible code in the accessible name.
- Dependencies updated (FastAPI, httpx, pydantic, PyYAML, python-multipart).

### CI
- Daily dependency audit and image scan, also of the published `latest` image; the scanned
  image must start read-only and answer `/healthz`; every action is pinned to a commit SHA;
  ruff checks for bug patterns.

## [0.3.8] - 2026-12-04

### Security
- **Alpine packages upgraded in the image** (`apk upgrade` at build time): busybox 1.37.0-r32
  and OpenSSL 3.5.10 fix CVE-2026-140044, CVE-2026-107494 and CVE-2026-124709, found by the
  image scan. 0.3.7 was tagged but its image was never published because of them; 0.3.8 ships
  everything below.

## [0.3.7] - 2026-12-04

### Added
- **Firewall at boot.** New `multicdn-firewall-boot.service` and `multicdn-firewall.sh restore`:
  the last good rules are loaded before the network, Docker and Caddy start, with no download.
  Before, nftables rules did not survive a reboot and 80/443 stayed open to anyone until the
  timer ran (up to ~30 min). Install it on the server (deploy/README.md §9.3).

### Fixed
- **Match calendar: ESPN was refusing the server (HTTP 403 from Akamai since 2 Dec).** The panel
  asked ESPN 20 times every 3 h (one day per request). Now it asks `site.web.api.espn.com` for the
  whole month in one request per league, **once a day**: 2 requests a day (4 when the next 8
  days cross into the next month). If it fails, one retry an hour later and nothing more until
  the next day; the last good read (kept in the database, so a restart does not ask again)
  still counts for 72 h. football-data.org works the same way, every 8 h instead of every 3 h
  (3 requests a day instead of 8); saving a new key still checks it at once.
- **ESPN down is a visible problem.** It is the only source with LaLiga Hypermotion, so when the
  retry fails too the alert says those matches are not covered, it shows in the overview's open problems, and a second
  alert says when it answers again. The same applies to football-data.org.
- **"Block ended" no longer promises a return during a match.** When a match window keeps the
  domain on Gcore, the alert says so and names the match.
- **The "feed with old data" alert is no longer repeated after a restart.** Whether it was
  already sent is now stored in the database (like the "feed down" alert), not in memory.
- **A Cloudflare outage is called an outage.** When the Cloudflare API answers with an error page
  instead of data, the alert says "the Cloudflare API is not answering (HTTP 5xx) … probably an
  outage on their side (cloudflarestatus.com)" and that the sites keep working, instead of
  "Expecting value: line 1 column 1" and "check the token".

## [0.3.6] - 2026-11-23

### Added
- **Weekly summary** every Monday at 07:00 UTC, through Telegram and email: the last 7 days of each
  domain (block episodes, time unprotected, time on Gcore, switches), the mass-block hours and
  the problems still open. On by default; switch it off in Settings → Notifications. It uses the
  same calculation as the statistics page, so both give the same numbers.
- **Backups are checked.** Each daily copy (and `app.cli backup`) is opened read-only right after
  and must pass SQLite's integrity check with the panel's tables in it. A failed or broken copy
  raises an alert and shows in open problems; before, it only went to the log.
- **The panel restarts itself when it is stuck.** Docker restarts a container whose process exits,
  not one that is hung. A watchdog ends the process if the event loop stops responding for 5 min
  or the panel's own tasks stay stopped for 20 min, so Docker starts it again; the next start
  records why in the history (and alerts). `MULTICDN_WATCHDOG=0` turns it off.
- **Gcore readiness check (a drill without DNS changes).** Every 6 h, for each domain prepared on
  Gcore and still on Cloudflare, the panel runs the pre-switch checks: resource active, edge
  answering HTTPS with the real hostname (which also tests the certificate and that the origin
  accepts Gcore), edge not blocked. On a failure it looks again in 10 min and alerts if it still
  fails, so a broken token, certificate or origin shows up before a match. "Check Gcore now" on
  the domain page runs it at once; the page shows the last result.
- **Gcore is watched while it serves.** Every 5 min, while a domain resolves to Gcore, the panel
  repeats the pre-switch checks (resource active, edge resolves and answers HTTPS for each
  hostname). It alerts on the second failure in a row, once, and again when Gcore serves it.
  From the server it cannot see blocks inside Spanish ISPs, only Gcore failing for everyone.
- `MULTICDN_VERSION` in `.env` pins the image version (`latest` by default), to roll back.
- **DNS propagation time**: after each real switch the history records how long public DNS took
  to show it, and an alert is raised if it still does not after 30 min.
- **Unprotected time on the statistics page**: for each block episode, how long the domain stayed
  on Cloudflare while its IPs were blocked, and the total for the period. It shows whether the
  automatic switch (and the lead time before matches) is fast enough.
- **Emergency sheet** (Settings → System, or `python -m app.cli emergency-sheet`): how to switch each
  domain by hand in the Cloudflare dashboard if the server is down, how to check first that Gcore
  serves it, and how to undo it. It never contains the origin IP.
- **Browser tests** with Playwright (`uv run pytest -m e2e`): the real panel on a throwaway
  database, at desktop and phone size. Every page without horizontal overflow or console errors,
  the phone navigation bar, dialog focus, typed confirmations, show/hide password, the colour
  theme and signing in with a recovery code. An axe-core scan of every page fails on any
  accessibility problem of moderate impact or more. CI runs them before publishing an image.
- Accessibility: the bars of the statistics charts are announced as images (they had a label but no
  role), and the session and credits at the end of each page sit in a named region.
- Tests for the code that changes things for real, against fake Cloudflare and Gcore APIs and a
  stand-in for certbot: the DNS `PATCH` of a switch, the origin guard, Gcore resources and
  certificates, the edge probe and the pre-switch checks. Coverage goes from 86 % to 89 % (Gcore
  adapter 25 → 82 %, certificates 33 → 95 %), and CI fails below 85 %.

### Fixed
- **A broken block feed no longer reads as "no blocks".** A feed with too few IPs (under 300; a
  real one lists about 3,100), fewer than 3 known ISPs, or under half the IPs of the previous
  read is rejected: the last good read stays, goes stale after 10 min and the engine stops
  deciding, as when the feed is down. Before, an empty or reshaped feed could send a domain back
  to Cloudflare in the middle of a block. The alert says why the feed was rejected.
- **Removing a hostname asks first, and is refused while it is on Gcore.** The red "Remove"
  button acted at once; removed while served by Gcore, nothing would ever bring the hostname back
  to Cloudflare.
- The "Show" button next to a password now reads "Hide" while the password is visible, and the
  recovery-code help no longer repeats the dropdown's title.
- Telegram and email alerts are retried twice (after 5 and 30 s); if they still fail, the history
  notes it.
- A Cloudflare error page in HTML no longer stops that cycle's reading of every domain.
- **Certificate renewal no longer gets in the way of a switch.** It waits while the domain is
  blocked, served by Gcore or inside a match window (it updates the Gcore resource, which then
  propagates for a few minutes), except in its last 7 days. If certbot keeps the current
  certificate, Gcore is not touched and no "renewed" alert is sent; it is tried again the next day.

## [0.3.5] - 2026-11-22

### Added
- **Show password** button next to the password fields (sign-in and change password). It only
  appears when JavaScript is available, and the field is hidden again on submit.

### Changed
- Internal: the panel routes live in `app/routes/` (one module per section), the code passes
  pyright in basic mode and CI checks it.
- Confirmation dialogs open with the focus on Cancel (or on the confirmation field), not on ✕.
- Changing the colour theme in one tab applies it in the other open tabs.
- Screen readers get the relative and local time of each date, which was only in the tooltip.
- Fields show an error style once you have typed in them or tried to submit (`:user-invalid`).
- Stacked tables on phones hide their header from screen readers too; each cell is labelled.

## [0.3.4] - 2026-11-22

### Changed
- **History events that the panel reacts to carry a stable code** (new `events.code` column, added
  automatically on start). The notifier and the restart logic match on it instead of on the
  translated summary, so rewording a message no longer changes which alerts are sent, and the
  block state survives a restart however much history came after it. Events stored before this
  version are still recognised by their text.

### Fixed
- **Recovery codes can be typed on a phone.** The sign-in code field opened the numeric keypad, so
  the letters of a recovery code could not be entered. Recovery codes now have their own field
  (under "No phone? Use a recovery code") with the normal keyboard.
- The origin IP fields in Settings → Servers no longer open the decimal keypad, which offers a comma
  instead of a dot in some languages.
- The page no longer scrolls behind an open dialog.
- The mobile navigation bar and the desktop status bar no longer cover the focused field or button.

## [0.3.3] - 2026-11-22

### Fixed
- **Block alerts no longer flap every minute.** Cloudflare answers each DNS query with a different
  pair from its anycast block (e.g. `188.114.96.x/97.x`), and the panel only watched the pair from
  the last query: when one of them was blocked at an ISP, the block state flipped on every DNS
  check, sending dozens of start/end alerts and delaying the return to Cloudflare. The engine now
  remembers every Cloudflare IP seen for a domain in the last 24 h and checks all of them.
- The "block ended" alert waits until there has been no block for 10 minutes in a row.
- Block start/end alerts are capped at 4 per domain and hour; the fifth one says the rest are
  muted for an hour (they stay in the history).

## [0.3.2] - 2026-11-16

### Changed
- **The container runs as the user who installs it** (`deploy/install.sh` writes `MULTICDN_UID`
  and `MULTICDN_GID` to `.env`; `compose.yaml` uses them in `user:`). `data/` and `config/`
  are simply yours: no ACL and no `acl` package, and `config/secrets.env` can be edited without
  `sudo`. The same on any Linux distribution and on macOS with Docker Desktop. As root,
  `install.sh` keeps the image's own user (uid 10001) instead of running the panel as root.

### Upgrading
- Run `deploy/install.sh` as the user who will own the panel (not root). It gives that user
  `data/` (it belonged to uid 10001) and `config/`, removes the ACL that 0.3.1 set, and moves
  the panel-managed lines from `.env` to `config/secrets.env` if that was not done yet.

## [0.3.1] - 2026-11-16

Settings overhaul, from a review of every settings page on desktop and phone.

### Added
- **The error-reporting DSN can be set, tested and removed from the panel** (Settings →
  System), and applies at once to logged errors; "Send test error" shows the event id. Only the
  server's scheme and host are ever shown.
- **Panel secrets file `config/secrets.env`.** The values the panel manages (Telegram, email,
  heartbeat, error-reporting DSN, football-data and the Cloudflare/Gcore tokens) live in that
  file, which the panel reads at start-up (it has priority) and rewrites atomically when you
  save or remove a value in Settings; every import is recorded in the history without the
  value. `.env` keeps the master key, dry run and the server settings, and the container can no
  longer change it. Backups of the secrets file (`data/secrets-backups/`) never contain the
  master key. If the file cannot be read or written, the panel keeps its own values and says so
  in Settings → System and in the open problems.
- Env files are read the way Docker Compose reads them (inline comments, quotes, `$$`,
  duplicates: the last one wins).
- **Confirmation before dangerous actions**: disabling automatic switching (with how many
  domains it affects), deleting a credential or a server, restoring default times, regenerating
  recovery codes, removing a saved value or the DSN.
- A warning (also in open problems) when 2 or fewer recovery codes are left.

### Changed
- **Settings has six tabs in setup order**: Provider accounts, Servers, Notifications,
  Automatic switching (was Operation) and the new System, plus My account. The language of
  alerts and the Gcore quota moved to Notifications. Old links redirect.
- Every card follows one pattern: explanation and fields in the body, actions in the footer,
  secondary help behind "More info", commands and variables formatted as code.
- Save messages appear inside the card that was saved.
- **The origin IP is no longer shown after saving** (only a hint); removing it is a separate,
  confirmed action.
- Test buttons are disabled until something is saved, and say they test the saved settings.
- The heartbeat status lists failures and notes separately, in the interface language.
- An origin firewall that is not installed is shown as a warning with a link to the guide.
- The feed status says why it is reading every 90 s (e.g. a match in 60 min).
- Spanish wording: "avisos" and "latido" throughout.

### Fixed
- A malformed error-reporting DSN no longer stops the panel from starting.
- Sending a test error no longer blocks the switching engine for a few seconds.
- Pressing Enter in a settings field saves it instead of pressing another button.
- A server's origin IP cannot be removed while one of its hostnames is on Gcore.

### Upgrading
- Install `acl` if missing (`sudo apt install acl`) and run `deploy/install.sh` again: it creates
  `config/`, gives the container access to it with an ACL and moves the panel-managed lines
  from `.env` to `config/secrets.env` (keeping a copy of the previous `.env` as
  `.env.bak-<date>`; delete it once the panel works, it holds your tokens). Before upgrading,
  check that any such line left in `.env` still holds the value in use: at the first start the
  file's value replaces the one saved in the panel.

## [0.3.0] - 2026-11-15

Reliability and observability, from a review of a week of production logs.

### Added
- **Optional error reporting to Sentry or GlitchTip** (`MULTICDN_SENTRY_DSN`). Off by default:
  without a DSN nothing is initialised or sent. Only errors are reported (unhandled exceptions
  in the panel and CLI, failed switches, failed notifications, crashed background tasks), and
  every IP address, email and token is removed before sending; no cookies, headers, bodies or
  local variables.
- **Alert when Cloudflare cannot be read** with a credential (expired or revoked token) and when
  it works again; the external heartbeat reports it too. Before, it was only discovered at
  switch time.
- "Block feed available again (down N min)" when the feed recovers.
- **Alert for domains with an automatic policy that cannot switch** (no Cloudflare credential,
  zone or readable token, no hostname marked, not prepared on Gcore); the domain page and
  `cli status` show the reason.
- **Feed polling interval** in Settings → Operation (90 s to 5 min when nothing is going on).
- `MULTICDN_TRUSTED_PROXIES` (set it to 1 behind `tailscale serve`) to take the client address
  from the proxy.
- The panel's own log lines now reach `docker compose logs` with date and level
  (`MULTICDN_LOG_LEVEL`, default INFO). Before, informational lines were dropped.

- **Open problems on the overview**: what is broken right now (feed, Cloudflare reading,
  firewall, origin, exposed hostnames, domains that cannot switch…), since when, and a link to
  where to fix it.
- **Last 7 days on each domain page**: time on Gcore, blocks of its Cloudflare IPs and matches,
  with a list of periods as text alternative.
- Settings → Operation shows whether error reporting is on and to which server (never the key).

### Changed
- **The feed is read every 5 min when nothing is going on, instead of every 90 s** (about 120 MB
  a day instead of 400 on days without matches). It is still read every 90 s during match
  windows, while a domain is on Gcore, during blocks, without a match calendar or while the feed
  is failing. A block outside a match window can be noticed up to 3.5 min later; choose 90 s in
  Settings → Operation to keep the previous behaviour.
- `/healthz` answers 503 when the panel's own loops (DNS check, Cloudflare reading, switching
  engine) have stopped, so `docker ps` shows the container as unhealthy. Third-party failures
  do not count, and there is a 3 min grace period after start.
- The "block feed unavailable" alert waits for a second failed read in a row.
- The panel no longer trusts `X-Forwarded-For` unless `MULTICDN_TRUSTED_PROXIES` says so:
  behind Tailscale without it, sign-ins show the gateway address.
- **One date format** across the panel ("14 Nov, 22:50 UTC"), with the relative and local time
  in the tooltip.
- **Phones**: ISP states as compact chips on the domain cards, a short priority tag, one-line
  code inputs and a footer that no longer overflows.
- **Consistent wording**: "Switch to Gcore" / "Return to Cloudflare" everywhere (no more
  "conmutar" in Spanish), "Delete" only for what is destroyed and "Remove" for what is taken
  out of a list.
- A failed switch and an undelivered notification are logged as errors, and the DNS re-check
  after a switch logs its failures instead of hiding them.

### Fixed
- The origin IP is removed from provider error texts before they reach the history, the
  notifications and the panel's messages; existing history entries are cleaned at start-up.
- The return to Cloudflare only rewrites hostnames that were moved to Gcore (or, on a manual
  return, are exposed), not every hostname that is not on Cloudflare.
- Preparing a domain twice on the same day with a different certificate no longer reuses the
  previous Gcore certificate.
- While on Gcore the firewall ranges are refreshed at most every 60 min (it was about 70).
- The external heartbeat no longer counts a redirect as delivered.

### Security
- Login lockouts can no longer be evaded or aimed at someone else with a forged
  `X-Forwarded-For`.
- TOTP attempts are limited during enrolment, password change and recovery-code regeneration.
- `next` redirects reject control characters; the heartbeat URL must be a public https host
  name (no IP addresses, ports, credentials or private addresses).

## [0.2.2] - 2026-11-14

Interface improvements from a review of the panel in every state, on desktop and phone.

### Changed
- **Typing the domain to confirm** a switch, return or deletion works on phones: no automatic
  capital letter, the field gets the focus when the dialog opens, and the check ignores case.
- **Getting started** no longer pushes the live status down: once there are domains it is
  folded at the bottom of the overview.
- The overview and the domain list show when a domain's automatic switching is paused, in
  maintenance or failed, and the overview opens with a one-line summary (domains on Gcore,
  exposed, needing attention).
- A failed automatic switch is shown first, with a "Dismiss failure" button instead of a
  misleading "Resume now".
- The domain page's main button follows the state: "Back to Cloudflare" when it is already on
  Gcore, and a hint when the origin is exposed.
- Upcoming switch and return times are larger and add "in 52 min (local time)" next to UTC.
- Sign out, access channel and DNS mode are available on phones.
- Dark theme: saturated status colours and higher-contrast borders.
- Small buttons no longer carry the red danger shadow; larger touch targets on phones; dialogs
  fit the screen with the keyboard open; the warning about ongoing blocks comes first in the
  return dialog.
- Statistics: the last day label is no longer cut and match bands are visible.
- Matches tile says "No upcoming matches" instead of "Loading…" forever; status blocks carry
  an icon; clearer wording in both languages.

## [0.2.1] - 2026-11-14

### Changed
- **Switching times are configurable** per priority in Settings → Operation, with new defaults
  taken from two months of block history (6,103 block endings, 95 matches): blocks start a
  median of 68 min before kick-off, so the preventive switch now happens 120 min before a match
  for critical domains (90 for the rest, was 45/30); a released IP was blocked again within
  15 min only 0.05 % of the time, so the return to Cloudflare now waits 20 min without blocks
  for critical domains (15 for the rest, was 45/30).

### Fixed
- Deleting a domain could delete its Gcore resource while DNS still pointed at it (always in
  dry run, where the DNS change is only simulated). It is now refused until DNS is back on
  Cloudflare.
- A switch made from the terminal was undone by the running panel within 90 s: the engine now
  re-reads its state every cycle and re-checks pauses right before touching DNS.
- Resuming a domain paused for too many switches paused it again on the next cycle.
- A failure that repeated on a later day (for example the following match) did not alert again.
- Manual switches, maintenance and deletion no longer race with an engine cycle.
- One failing domain no longer stops the engine for the others; background errors are logged,
  and the external heartbeat reports an engine that stops completing cycles.
- A block feed answering with old data now raises an alert (and another when it recovers).
- Email alerts verify the SMTP server's TLS certificate, and multi-line alerts are no longer
  dropped.
- The statistics page no longer fails when a hostname is momentarily unresolved.
- A warning when a switching hostname has several A/AAAA records on Cloudflare, which would make
  the switch to Gcore fail.
- Firewall script: it no longer follows links planted in the panel's data folder, restores the
  previous rules if the first run after a reboot cannot download the ranges, and retries every
  5 min after a failure.
- Panel backups are created private from the start and no longer leave SQLite side files
  behind.
- Releases are only published after the full CI passes.

## [0.2.0] - 2026-11-09

### Added
- **English interface**, with Spanish kept: each browser gets its preferred language and can
  switch in the footer. History entries, alerts and terminal output follow a separate setting
  (Settings → Operation); installs that already have history keep Spanish.
- **Getting started checklist** on the overview, with links to each pending step.
- English command names for the CLI (`create-user`, `status`, `switch`, `origin-secrets`…); the
  Spanish names keep working.
- Icons on headings, buttons and notices across the panel, including Telegram and email in
  the notification settings.

### Changed
- Step-by-step deployment guide in English (`deploy/README.md`), from an empty server to live
  failover.

## [0.1.0] - 2026-11-09

First release: a private panel and controller that keeps sites reachable in Spain
during the court-ordered blocks of Cloudflare IPs, by moving DNS to a second CDN
(Gcore) without ever publishing the origin server's IP.

### Added

- **Automatic failover** between Cloudflare and Gcore per domain, driven by the
  public block feed (hayahora.futbol), mass-block detection and the LaLiga match
  calendar (ESPN and football-data.org). Reactive, preventive and manual policies,
  a 45/30 min quiet period before returning, flap protection, a 1 h hold after a
  manual change and per-domain maintenance windows.
- **Origin guard**: the Cloudflare adapter refuses any DNS write that would expose
  the origin IP; a hostname is either proxied by Cloudflare or a DNS-only CNAME to
  the backup CDN.
- **Gcore preparation by API**: origin group, Let's Encrypt certificate by DNS-01
  (uploaded to Gcore and renewed 30 days before expiry, with alerts at 21 and 7
  days), CDN resource with WebSockets, host/SNI forwarding and a secret origin
  header; checked against every edge before any switch.
- **Origin protection kit** (`deploy/`): nftables firewall limited to CDN ranges,
  refreshed daily and before every switch, and Caddy snippets for the real client
  IP and the secret `X-Origin-Auth` header, applied to Cloudflare from the panel
  and rotated without downtime.
- **Panel** (FastAPI, server-rendered): domains, hostnames and provider accounts,
  live block status per ISP, statistics rebuilt from two months of feed history,
  change history with DNS diffs, light/dark theme, accessible markup.
- **Security**: password + TOTP login with recovery codes and lockouts, CSRF and
  strict CSP, credentials encrypted at rest, real DNS changes only enabled from the
  server environment.
- **Operations**: Telegram and email alerts, external heartbeat
  (healthchecks.io), origin health checks, Gcore traffic against the free quota,
  daily database backups, and a terminal runbook (`python -m app.cli estado` and
  `cambiar`) for when the panel is down.
- **Docker image** (~160 MB, Alpine, Python 3.15, non-root, read-only friendly) published to
  GitHub Container Registry and Docker Hub.

[0.3.2]: https://github.com/Pepebits/multi-cdn/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/Pepebits/multi-cdn/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Pepebits/multi-cdn/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/Pepebits/multi-cdn/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/Pepebits/multi-cdn/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Pepebits/multi-cdn/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Pepebits/multi-cdn/releases/tag/v0.1.0
