"""The backup CDNs a domain can switch to when Cloudflare is blocked, in one place.

Everything that needs to recognise a backup CDN (the public DNS check, the guard that refuses
DNS writes exposing the origin, the engine, the panel, the statistics) asks this registry
instead of comparing against one provider's name. Adding a provider starts with an entry here.

A provider is recognised by the CNAME its hostnames point to (the suffixes below): every backup
CDN is reached through a DNS-only CNAME written in Cloudflare, never an A record to the origin.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BackupCDN:
    key: str                         # stored in the database, events and settings: never change it
    label: str                       # shown in the panel and alerts
    cname_suffixes: tuple[str, ...]  # lowercase, leading dot, no trailing dot
    ip_list_url: str                 # its published edge/egress ranges (firewall)

    def owns(self, target: str | None) -> bool:
        """Whether a CNAME target (with or without the trailing dot) belongs to this CDN."""
        if not target:
            return False
        return target.rstrip(".").lower().endswith(self.cname_suffixes)


BACKUPS: dict[str, BackupCDN] = {
    # Current accounts hand out cl-xxxx.gcorecdn.com; the other two are older account domains.
    "gcore": BackupCDN("gcore", "Gcore", (".gcorecdn.com", ".gcdn.co", ".gcorelabs.net"),
                       "https://api.gcore.com/cdn/public-ip-list"),
}

PRIMARY = "cloudflare"


def is_backup(provider: str | None) -> bool:
    """Whether a provider key (a Resolution.provider, a status, a segment kind) is a backup CDN."""
    return provider in BACKUPS


def by_target(target: str | None) -> str | None:
    """The key of the backup CDN a CNAME target points to, or None."""
    return next((b.key for b in BACKUPS.values() if b.owns(target)), None)


def all_suffixes() -> tuple[str, ...]:
    return tuple(s for b in BACKUPS.values() for s in b.cname_suffixes)


def label(provider: str) -> str:
    """Display name of a CDN key (Cloudflare or a backup); the key itself if unknown."""
    if provider == PRIMARY:
        return "Cloudflare"
    return BACKUPS[provider].label if provider in BACKUPS else provider


# ---------------------------------------------------------------- history transitions
# Stored in events.transition. "CF → GCORE" / "GCORE → CF" predate this module and must keep
# reading the same way.

def transition_between(src: str, dst: str) -> str:
    """Transition text of a switch from `src` to `dst` (CDN keys)."""
    def code(p: str) -> str:
        return "CF" if p == PRIMARY else p.upper()
    return f"{code(src)} → {code(dst)}"


def transition_target(transition: str | None) -> str | None:
    """The CDN key a stored transition ended on ("cloudflare" or a backup key); None if it is not
    a CDN switch."""
    if not transition or " → " not in transition:
        return None
    src, dst = (p.strip().lower() for p in transition.split(" → ", 1))
    if dst == "cf" and src in BACKUPS:
        return PRIMARY
    if src == "cf" and dst in BACKUPS:
        return dst
    return None
