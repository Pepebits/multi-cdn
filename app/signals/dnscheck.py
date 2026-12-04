"""Resolución DNS pública de cada hostname para saber qué CDN lo sirve realmente."""

from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

CLOUDFLARE_IPV4_URL = "https://www.cloudflare.com/ips-v4"
CLOUDFLARE_IPV6_URL = "https://www.cloudflare.com/ips-v6"
GCORE_SUFFIXES = (".gcorecdn.com.", ".gcdn.co.", ".gcorelabs.net.")  # cuentas actuales: cl-xxxx.gcorecdn.com
PUBLIC_RESOLVERS = ["1.1.1.1", "8.8.8.8"]
# Cloudflare's published ranges as of 2026-12-04. Used until the first good download (and kept
# while downloads fail): without any list every proxied hostname reads as "other" and the engine
# would never see a domain on Cloudflare, so it would never switch.
FALLBACK_RANGES = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
)
MIN_IPV4_RANGES = 5  # a shorter answer is an error page or a truncated list, not Cloudflare's ranges


@dataclass(frozen=True)
class Resolution:
    hostname: str
    ips: tuple[str, ...]
    cname: str | None
    provider: str  # cloudflare | gcore | origin | other | unresolved
    error: str | None = None


def parse_ranges(lines) -> list[ipaddress._BaseNetwork]:
    """Networks, one per line. Raises ValueError on anything else (an HTML page, say)."""
    return [ipaddress.ip_network(line.strip()) for line in lines if line.strip()]


def fallback_ranges() -> list[ipaddress._BaseNetwork]:
    return parse_ranges(FALLBACK_RANGES)


async def fetch_cloudflare_ranges(client: httpx.AsyncClient) -> list[ipaddress._BaseNetwork]:
    nets: list[ipaddress._BaseNetwork] = []
    for url in (CLOUDFLARE_IPV4_URL, CLOUDFLARE_IPV6_URL):
        r = await client.get(url, timeout=15)
        r.raise_for_status()
        nets += parse_ranges(r.text.splitlines())
    if sum(isinstance(n, ipaddress.IPv4Network) for n in nets) < MIN_IPV4_RANGES:
        raise ValueError(f"only {sum(isinstance(n, ipaddress.IPv4Network) for n in nets)} IPv4 ranges")
    return nets


def classify(ips: tuple[str, ...], cname: str | None, cf_ranges, origin_ips: set[str]) -> str:
    if not ips:
        return "unresolved"
    if origin_ips & set(ips):
        return "origin"
    if cname and cname.endswith(GCORE_SUFFIXES):
        return "gcore"
    if cf_ranges and all(any(ipaddress.ip_address(ip) in net for net in cf_ranges) for ip in ips):
        return "cloudflare"
    return "other"


async def resolve(hostname: str, cf_ranges, origin_ips: set[str]) -> Resolution:
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = PUBLIC_RESOLVERS
    resolver.lifetime = 5
    try:
        answer = await resolver.resolve(hostname, "A")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return Resolution(hostname, (), None, "unresolved", "no A record")
    except dns.exception.DNSException as exc:
        return Resolution(hostname, (), None, "unresolved", type(exc).__name__)
    ips = tuple(sorted(r.address for r in answer))
    canonical = str(answer.canonical_name)
    cname = canonical if canonical.rstrip(".") != hostname.rstrip(".") else None
    return Resolution(hostname, ips, cname, classify(ips, cname, cf_ranges, origin_ips))


async def resolve_all(hostnames: list[str], cf_ranges, origin_ips: set[str]) -> dict[str, Resolution]:
    results = await asyncio.gather(*(resolve(h, cf_ranges, origin_ips) for h in hostnames))
    return {r.hostname: r for r in results}
