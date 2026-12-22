"""Watches the whole DNS zone of each domain, not only its imported hostnames: any other record
that publishes the origin IP (an unproxied `mail`, a forgotten subdomain, an SPF with the address)
undoes the protection. It only reads and warns: it never changes a record.

A record that has to be public (a mail server on the same machine) can be accepted on the domain
page. Records are kept and shown by type and name; their content, the IP, is never stored.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from typing import Any, NamedTuple

import httpx

from . import alerts
from .error_reporting import find_ips
from .i18n import tn, tnn
from .providers import cloudflare as cf

log = logging.getLogger("multicdn.zone")

INTERVAL = 900
ALERT = "zone_exposed:"        # alert key, by domain
ACCEPTED = "zone_accepted:"    # settings key, by domain: JSON list of "<type> <name>"
SHOWN = 5                      # records named in an alert
_SPF_PREFIX = re.compile(r"\bip[46]:", re.I)


class Leak(NamedTuple):
    type: str
    name: str

    @property
    def key(self) -> str:
        return f"{self.type} {self.name}"


def find_leaks(records: list[dict[str, Any]], origin_ips: set[str], hostnames: set[str]) -> list[Leak]:
    """Records whose public content has an origin IP. `hostnames`: the imported ones, whose
    addresses tasks.check_exposure already watches in public DNS."""
    origins = {ipaddress.ip_address(ip) for ip in origin_ips}
    leaks = set()
    for r in records:
        kind, name = str(r.get("type", "")), str(r.get("name", "")).lower()
        if r.get("proxied") or (kind in ("A", "AAAA") and name in hostnames):
            continue
        if origins & find_ips(_SPF_PREFIX.sub(" ", str(r.get("content") or ""))):
            leaks.add(Leak(kind, name))
    return sorted(leaks, key=lambda leak: (leak.name, leak.type))


def accepted(state, domain: str) -> set[str]:
    try:
        return set(json.loads(state.events.get_value(ACCEPTED + domain) or "[]"))
    except (ValueError, TypeError):
        return set()


def set_accepted(state, domain: str, keys: set[str]) -> None:
    state.events.set_value(ACCEPTED + domain, json.dumps(sorted(keys)))


def pending(state, domain: str) -> list[Leak]:
    ok = accepted(state, domain)
    return [leak for leak in state.zone_leaks.get(domain, []) if leak.key not in ok]


def names(keys: list[str]) -> str:
    """"mail.example.com (A), example.com (TXT)" from the keys of the records."""
    shown = [f"{name} ({kind})" for kind, _, name in (k.partition(" ") for k in keys[:SHOWN])]
    return ", ".join(shown) + (" …" if len(keys) > SHOWN else "")


def evaluate(state, domain: str) -> None:
    """One alert when a record starts publishing the IP, another only if a new one joins it, and
    one when none is left. Accepting the last one closes the problem without a message."""
    key = ALERT + domain
    leaks = [leak.key for leak in pending(state, domain)]
    if not leaks:
        fixed = tn("No other DNS record publishes the server's IP any more")
        alerts.clear(state, key, None if state.zone_leaks.get(domain) else fixed, domain=domain)
        return
    known = alerts.active(state, key).get(key)
    if known and known["alerted"] and set(leaks) <= set(known["fp"].split("|")):
        return  # some were fixed, none is new
    alerts.problem(state, key, tnn(
        "{n} DNS record publishes the server's IP: {records}. Turn on its proxy in Cloudflare, or accept it on the domain page",
        "{n} DNS records publish the server's IP: {records}. Turn on their proxy in Cloudflare, or accept them on the domain page",
        len(leaks), records=names(leaks)), domain=domain, fingerprint="|".join(leaks))


async def check(state) -> None:
    seen: set[str] = set()
    hostnames = {h.name.lower() for d in state.inventory.domains.values() for h in d.hostnames}
    for name, domain in list(state.inventory.domains.items()):
        token = state.creds.secret(domain.cloudflare_credential)
        if not token or not domain.zone_id or domain.zone_id in seen or not state.inventory.origin_ips:
            continue
        seen.add(domain.zone_id)  # two domains in one zone: said once
        try:
            records = await cf.list_records(token, domain.zone_id)
        except (RuntimeError, ValueError, httpx.HTTPError) as exc:
            # tasks.check_cloudflare_read already alerts when Cloudflare cannot be read.
            log.warning("zone of %s not read: %s", name, type(exc).__name__)
            continue
        if name not in state.inventory.domains:
            continue  # deleted meanwhile
        leaks = find_leaks(records, state.inventory.origin_ips, hostnames)
        state.zone_leaks[name] = leaks
        ok, present = accepted(state, name), {leak.key for leak in leaks}
        if ok - present:  # gone: if it ever comes back, it is news again
            set_accepted(state, name, ok & present)
        evaluate(state, name)


def forget(state, domain: str) -> None:
    state.zone_leaks.pop(domain, None)
    alerts.forget(state, ALERT + domain)
    set_accepted(state, domain, set())
