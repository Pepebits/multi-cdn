"""Server-side commands: panel users, origin secrets, backups and switching without the panel.

Usage (the Spanish names of 0.1.0 still work as aliases):
  python -m app.cli create-user <user>
  python -m app.cli change-password <user>
  python -m app.cli reset-totp <user>
  python -m app.cli close-sessions [<user>]
  python -m app.cli list-users
  python -m app.cli origin-secrets [--caddy|--show]     (X-Origin-Auth fingerprints, Caddy file)
  python -m app.cli rotate-origin-secret cloudflare|gcore|fastly
  python -m app.cli retire-previous-secret cloudflare|gcore|fastly
  python -m app.cli backup [<file>]
  python -m app.cli restore-check <file>                (would this backup bring the panel back?)
  python -m app.cli status                              (where each domain is served)
  python -m app.cli switch <domain> gcore|fastly|cloudflare [--yes] [--force]
  python -m app.cli emergency-sheet                     (how to switch by hand in Cloudflare)
  python -m app.cli migrate-secrets [<.env> [<config/secrets.env>]]   (deploy/install.sh runs it)
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from .auth import PASSWORD_MIN, AuthStore
from .config import load_dotenv
from .db import EventStore
from .i18n import tn, tnn
from .migrations import DatabaseTooNew
from .providers import backups
from .secrets_store import SecretStore


def _store() -> tuple[AuthStore, EventStore]:
    load_dotenv()
    db = os.environ.get("MULTICDN_DB", "data/multicdn.db")
    events = EventStore(db)
    _speak_notify_lang(events)
    secrets = SecretStore(db)
    from .env_sync import sync
    sync(secrets, events)  # config/secrets.env has priority at startup, also from the terminal
    return AuthStore(secrets), events


def _speak_notify_lang(events: EventStore | None = None) -> None:
    """The terminal speaks the notification language (Settings → Notifications)."""
    from . import i18n
    if events is not None:
        from .env_sync import load_notify_lang
        load_notify_lang(events)
    i18n.set_ui(i18n.notify_lang())


def _ask_password() -> str:
    while True:
        first = getpass.getpass(tn("New password (at least {min} characters): ", min=PASSWORD_MIN))
        if len(first) < PASSWORD_MIN:
            print(tn("Too short."))
            continue
        if getpass.getpass(tn("Repeat the password: ")) != first:
            print(tn("They do not match."))
            continue
        return first


# English name -> Spanish aliases (the Spanish names were the original ones and keep working).
COMMANDS = {
    "create-user": ["crear-usuario"],
    "change-password": ["cambiar-password"],
    "reset-totp": ["reiniciar-totp"],
    "close-sessions": ["cerrar-sesiones"],
    "list-users": ["listar-usuarios"],
    "origin-secrets": ["secretos-origen"],
    "rotate-origin-secret": ["rotar-secreto-origen"],
    "retire-previous-secret": ["retirar-secreto-anterior"],
    "backup": ["copia-seguridad"],
    "restore-check": ["comprobar-copia"],
    "status": ["estado"],
    "switch": ["cambiar"],
    "emergency-sheet": ["ficha-emergencia"],
    "migrate-secrets": [],
}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="Multi-CDN panel from the terminal")
    sub = parser.add_subparsers(dest="typed", required=True, metavar="command")

    def add(name: str, help_: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, aliases=COMMANDS[name], help=help_)
        p.set_defaults(cmd=name)
        return p

    add("create-user", "create a panel user (asks for the password)").add_argument("user")
    add("change-password", "change a user's password and close their sessions").add_argument("user")
    add("reset-totp", "reset a user's TOTP (set up again at next sign-in)").add_argument("user")
    add("close-sessions", "close the sessions of one user, or of everyone").add_argument("user", nargs="?")
    add("list-users", "list the panel users")
    so = add("origin-secrets", "fingerprints of the X-Origin-Auth secrets")
    so.add_argument("--caddy", action="store_true", help="print the file (origin_auth) for Caddy, with the values")
    so.add_argument("--show", "--mostrar", dest="show", action="store_true",
                    help="show the values (to configure a CDN by hand)")
    add("rotate-origin-secret", "new origin secret for a CDN (the previous one stays accepted)").add_argument(
        "cdn", choices=["cloudflare", *backups.BACKUPS])
    add("retire-previous-secret", "stop accepting a CDN's previous origin secret").add_argument(
        "cdn", choices=["cloudflare", *backups.BACKUPS])
    add("backup", "back up the database").add_argument("destination", nargs="?")
    add("restore-check", "check that a backup opens and its secrets decrypt with this master key (read-only)"
        ).add_argument("file")
    add("status", "where each domain is being served")
    sw = add("switch", "switch a domain's CDN without the panel")
    sw.add_argument("domain")
    sw.add_argument("target", choices=[*backups.BACKUPS, "cloudflare"])
    sw.add_argument("--yes", "--si", dest="yes", action="store_true", help="do not ask for confirmation")
    sw.add_argument("--force", "--forzar", dest="force", action="store_true",
                    help="move to the backup CDN even if the pre-check fails")
    add("emergency-sheet", "how to switch each domain by hand in Cloudflare (no origin IP in it)")
    ms = add("migrate-secrets", "move the panel-managed variables from .env to config/secrets.env (0.3.1)")
    ms.add_argument("env_file", nargs="?", default=".env")
    ms.add_argument("secrets_file", nargs="?", default="config/secrets.env")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.cmd == "migrate-secrets":  # on the host, before the panel exists: no database, no .env loading
        from pathlib import Path

        from .migrate_secrets import migrate
        return migrate(Path(args.env_file), Path(args.secrets_file))
    load_dotenv()
    from .error_reporting import init as init_error_reporting
    init_error_reporting("cli")  # logging stays quiet: the CLI prints its own output
    if args.cmd in ("status", "switch"):
        from . import runbook
        if args.cmd == "status":
            return runbook.run(runbook.status())
        return runbook.run(runbook.switch(args.domain, args.target, assume_yes=args.yes, force=args.force))
    if args.cmd == "backup":
        from pathlib import Path

        from .backup import backup
        load_dotenv()
        _speak_notify_lang()
        from .backup import verify
        path = backup(Path(args.destination) if args.destination else None)
        if problem := verify(path):
            print(tn("Backup saved to {path}, but it failed its check: {problem}", path=path, problem=problem),
                  file=sys.stderr)
            return 1
        print(tn("Backup saved to {path} and checked", path=path))
        return 0
    if args.cmd == "restore-check":
        from pathlib import Path

        from .backup import restore_check
        _speak_notify_lang()
        path = Path(args.file)
        if not path.is_file():
            print(tn("{path} does not exist", path=path), file=sys.stderr)
            return 1
        r = restore_check(path)
        if r.problem:
            print(tn("The copy is damaged: {problem}", problem=r.problem), file=sys.stderr)
            return 1
        print(tn("Database: sound. {events} history entries, the last one {when}", events=r.events,
                 when=r.last_event or "-"))
        print(tn("Domains: {domains}", domains=", ".join(r.domains) or "-"))
        if r.key == "invalid":
            print(tn("The master key is not valid (MULTICDN_SECRET_KEY or data/.secret_key): its {n} secrets cannot "
                     "be checked", n=r.secrets), file=sys.stderr)
        elif r.key == "missing":
            print(tn("No master key (MULTICDN_SECRET_KEY or data/.secret_key): its {n} secrets cannot be checked",
                     n=r.secrets), file=sys.stderr)
        elif r.undecryptable:
            print(tn("{bad} of {n} secrets do not decrypt with this master key: {names}", bad=len(r.undecryptable),
                     n=r.secrets, names=", ".join(r.undecryptable)), file=sys.stderr)
        else:
            print(tn("Secrets: all {n} decrypt with this master key", n=r.secrets))
        print(tn("It can be restored.") if r.ok else tn("Do not restore it with this master key."))
        return 0 if r.ok else 1
    if args.cmd == "emergency-sheet":
        from .emergency import sheet
        from .inventory_store import InventoryStore
        _speak_notify_lang()
        print(sheet(InventoryStore(SecretStore(os.environ.get("MULTICDN_DB", "data/multicdn.db"))).load(), tn), end="")
        return 0
    auth, events = _store()

    if args.cmd in ("origin-secrets", "rotate-origin-secret", "retire-previous-secret"):
        from .origin_auth import (caddy_origin_snippet, fingerprint, origin_cdns, origin_secret,
                                  retire_previous_secret, rotate_origin_secret)
        secrets = SecretStore(os.environ.get("MULTICDN_DB", "data/multicdn.db"))
        if args.cmd == "rotate-origin-secret":
            rotate_origin_secret(secrets, args.cdn)
            events.add(actor="cli", kind="config",
                       summary=tn("Origin secret for {cdn} rotated (the previous one is still accepted)", cdn=args.cdn))
            print(tn("New secret for {cdn}. Now: regenerate the Caddy file (--caddy) and reload it,", cdn=args.cdn))
            print(tn("apply the secret on that CDN (panel: «Apply on Cloudflare», or «Update» on the backup CDN) and, when"))
            print(tn("all its domains are up to date, retire the previous one: retire-previous-secret {cdn}",
                     cdn=args.cdn))
            return 0
        if args.cmd == "retire-previous-secret":
            done = retire_previous_secret(secrets, args.cdn)
            if done:
                events.add(actor="cli", kind="config", summary=tn("Previous origin secret for {cdn} retired", cdn=args.cdn))
            print(tn("Retired: regenerate the Caddy file (--caddy) and reload it.") if done
                  else tn("There was no previous secret."))
            return 0
        if args.caddy:
            print(caddy_origin_snippet(secrets), end="")
            return 0
        for cdn in origin_cdns():
            value = origin_secret(secrets, cdn)
            prev = secrets.get(f"origin_auth:{cdn}:anterior")
            line = tn("{cdn} fingerprint {fingerprint}", cdn=f"{cdn:10}", fingerprint=fingerprint(value))
            if prev:
                line += tn(" · previous {fingerprint} still accepted", fingerprint=fingerprint(prev))
            if args.show:
                line += tn(" · value {value}", value=value)
            print(line)
        if not args.show:
            print(tn("Values are not shown. File for Caddy: "
                     "origin-secrets --caddy | sudo tee /etc/caddy/origin-auth.caddy"))
        return 0

    if args.cmd == "list-users":
        for u in auth.list_users():
            print(f"{u.username}\t" + (tn("TOTP active") if u.totp_enabled else tn("TOTP pending")))
        return 0

    user = auth.get_user(args.user) if getattr(args, "user", None) else None
    if args.cmd == "create-user":
        auth.create_user(args.user, _ask_password())
        events.add(actor="cli", kind="auth", summary=tn("User {user} created from the terminal", user=args.user.lower()))
        print(tn("User {user} created. When you sign in to the panel you will be asked to set up TOTP.",
                 user=args.user.lower()))
        return 0
    if args.user and user is None:
        print(tn("User {user} does not exist", user=args.user), file=sys.stderr)
        return 1
    assert user is not None or args.cmd not in ("change-password", "reset-totp")  # both require --user
    if args.cmd == "change-password" and user is not None:
        auth.set_password(user.id, _ask_password())
        auth.close_sessions(user.id)
        events.add(actor="cli", kind="auth", summary=tn("Password of {user} changed from the terminal", user=user.username))
        print(tn("Password changed and sessions closed."))
    elif args.cmd == "reset-totp" and user is not None:
        auth.reset_totp(user.id)
        events.add(actor="cli", kind="auth", summary=tn("TOTP of {user} reset from the terminal", user=user.username))
        print(tn("TOTP reset: it will be set up again at the next sign-in."))
    elif args.cmd == "close-sessions":
        n = auth.close_sessions(user.id if user else None)
        events.add(actor="cli", kind="auth", summary=tnn("{n} session closed from the terminal",
                                                          "{n} sessions closed from the terminal", n))
        print(tnn("{n} session closed.", "{n} sessions closed.", n))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except DatabaseTooNew as exc:
        raise SystemExit(str(exc)) from None
