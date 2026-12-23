"""HTTPS tests from home connections in Spain, through the Globalping API (globalping.io).

Measurements are public and the API asks not to put anything confidential in them, so a test never
names a domain: it connects to a shared Cloudflare IP and asks for www.cloudflare.com, which any
Cloudflare edge serves. Blocks are applied by IP, so the name makes no difference to them. It also
means that the test never reaches the origin: an origin that is down cannot look like a block.

A TCP connection is not enough: OONI saw DIGI answer for the blocked IPs with a certificate of its
own (https://ooni.org/post/2026-laliga-collateral), so the certificate is checked too.

The API allows 250 tests per hour and IP address, or 500 with the token of a free account; one probe
is one test. Above the 500 it spends the credits of the account, so the panel stays below.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import httpx

from ..i18n import tn

log = logging.getLogger("multicdn")

API_URL = "https://api.globalping.io/v1/measurements"
LIMITS_URL = "https://api.globalping.io/v1/limits"
SNI = "www.cloudflare.com"
CONTROL = "www.google.com"  # not on Cloudflare: a probe that cannot open it says nothing about a block
ASNS = {3352: "Movistar", 12430: "Vodafone", 12479: "Orange", 57269: "DIGI", 15704: "Masmovil"}  # -> name in the feed
PROBES_PER_ISP = 2
TESTS_PER_TARGET = PROBES_PER_ISP * len(ASNS)
HOURLY_TESTS, HOURLY_TESTS_TOKEN = 240, 480  # below the 250 and 500 of the API
MAX_IPS, MAX_IPS_TOKEN = 5, 10

TEST_TIMEOUT = 10   # seconds each probe has
POLL_EVERY = 1.0    # the API asks for 0.5 s or more between reads
POLL_LIMIT = 30     # reads before giving up

# What one probe saw
OK, FAILED, INTERCEPTED, NODATA = "ok", "failed", "intercepted", "nodata"
# What an ISP does with an IP
BLOCKED, CLEAR, UNKNOWN = "blocked", "clear", "unknown"


class GlobalpingError(RuntimeError):
    """The API did not give a usable answer. `retry_after`: seconds it asks to wait, if it does."""

    def __init__(self, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.retry_after = retry_after


@dataclass(frozen=True)
class Probe:
    isp: str | None  # name in the feed
    outcome: str


@dataclass(frozen=True)
class Measurement:
    id: str
    probes: list[Probe]


@dataclass
class Watch:
    """What the panel remembers of its tests (app/block_check.py). In memory: a restart measures again."""
    # ip -> ISP -> (verdict, when)
    readings: dict[str, dict[str, tuple[str, datetime]]] = field(default_factory=dict)
    # (ip, ISP) -> rounds in a row in which the feed said blocked and the probes got through
    disputed: dict[tuple[str, str], int] = field(default_factory=dict)
    clear_rounds: dict[str, int] = field(default_factory=dict)  # domain -> rounds in a row without a block
    measured_at: dict[str, datetime] = field(default_factory=dict)  # ip -> last test, to take turns
    retry_at: datetime | None = None  # the API asked to wait until then
    error: str | None = None


def ips_per_round(interval: int, token: bool = False) -> int:
    """How many IPs fit in a round (plus its control) without going over the tests of an hour."""
    tests, most = (HOURLY_TESTS_TOKEN, MAX_IPS_TOKEN) if token else (HOURLY_TESTS, MAX_IPS)
    rounds = max(1, 3600 // interval)
    return max(1, min(most, tests // rounds // TESTS_PER_TARGET - 1))


def outcome(result: dict[str, Any]) -> str:
    """What a probe saw. Any HTTP status counts as reaching the target: the block is below HTTP."""
    if result.get("status") == "finished":
        tls = result.get("tls")
        if not isinstance(tls, dict):
            return NODATA
        return OK if tls.get("authorized") else INTERCEPTED
    if result.get("status") == "failed" and result.get("failureSource", "target") == "target":
        return FAILED
    return NODATA  # offline, or a failure of the probe itself or of its DNS


def verdicts(probes: list[Probe], healthy: list[bool] | None, reachable: bool) -> dict[str, str]:
    """ISP -> verdict for one IP. `healthy`: which of the probes opened the control target (None if it
    was not measured). `reachable`: whether the panel's own server opened the IP; if not, it may be
    Cloudflare that fails. Without both, a failure proves nothing, but it is not "clear" either."""
    out = {}
    for isp in ASNS.values():
        seen = [p.outcome for i, p in enumerate(probes)
                if p.isp == isp and (p.outcome == OK or healthy is None or healthy[i])]
        failed = seen.count(FAILED) + seen.count(INTERCEPTED)
        if failed and (healthy is None or not reachable):
            out[isp] = UNKNOWN
        elif INTERCEPTED in seen or (failed >= 2 and OK not in seen):
            out[isp] = BLOCKED
        else:
            out[isp] = CLEAR if OK in seen and not failed else UNKNOWN
    return out


def _seconds(value: str | None) -> int | None:
    return int(value) if value and value.isdigit() else None


def _check(response: httpx.Response) -> dict[str, Any]:
    if warning := response.headers.get("Sunset") or response.headers.get("Deprecation"):
        log.warning("Globalping: the API will change (%s): %s", warning[:60], response.headers.get("Link", "")[:200])
    if response.status_code == 429:
        wait = _seconds(response.headers.get("Retry-After")) or _seconds(response.headers.get("X-RateLimit-Reset"))
        raise GlobalpingError("HTTP 429", retry_after=wait or 3600)
    if response.status_code == 401:
        raise GlobalpingError(tn("it does not accept the token"))
    if response.status_code >= 400:
        raise GlobalpingError(f"HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise GlobalpingError("unexpected answer")
    return data


def _probe(item: Any) -> Probe:
    try:
        return Probe(ASNS.get(item["probe"]["asn"]), outcome(item["result"]))
    except (KeyError, TypeError, AttributeError):
        return Probe(None, NODATA)


def _auth(token: str | None) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"} if token else {}


async def verify_token(client: httpx.AsyncClient, token: str) -> None:
    """Raises GlobalpingError if the API does not accept the token. It costs no tests."""
    try:
        _check(await client.get(LIMITS_URL, headers=_auth(token), timeout=20))
    except httpx.HTTPError as exc:
        raise GlobalpingError(type(exc).__name__) from exc


async def measure(client: httpx.AsyncClient, target: str, same_probes: str | None = None,
                  token: str | None = None) -> Measurement:
    """HTTPS to `target` from PROBES_PER_ISP home connections of each ISP, or from the probes of the
    measurement `same_probes`, in the same order. An IP is asked for SNI, a name for itself."""
    request = {"method": "HEAD"} if target == CONTROL else {"method": "HEAD", "host": SNI}
    body = {
        "type": "http", "target": target, "timeout": TEST_TIMEOUT,
        "locations": same_probes or [{"country": "ES", "asn": asn, "tags": ["eyeball-network"], "limit": PROBES_PER_ISP}
                                     for asn in ASNS],
        "measurementOptions": {"protocol": "HTTPS", "request": request},
    }
    try:
        created = _check(await client.post(API_URL, json=body, headers=_auth(token), timeout=20))
        mid = created.get("id")
        if not isinstance(mid, str) or not re.fullmatch(r"[\w-]+", mid):
            raise GlobalpingError("unexpected answer")
        for _ in range(POLL_LIMIT):
            await asyncio.sleep(POLL_EVERY)
            data = _check(await client.get(f"{API_URL}/{mid}", timeout=20))
            if data.get("status") != "in-progress":
                results = data.get("results")
                if not isinstance(results, list):
                    raise GlobalpingError("unexpected answer")
                return Measurement(mid, [_probe(item) for item in results])
    except httpx.HTTPError as exc:
        raise GlobalpingError(type(exc).__name__) from exc
    raise GlobalpingError("the measurement did not finish")
