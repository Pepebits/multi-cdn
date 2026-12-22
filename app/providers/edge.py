"""Checks against a backup CDN's edge, the same for every provider: resolve its CNAME target from
several resolvers and make an HTTPS request for each hostname to every edge IP, with the real
hostname as SNI and Host. A switch only goes ahead if all of them answer."""

from __future__ import annotations

import asyncio
import socket
import ssl

from ..i18n import tn


async def probe_edge(edge_host: str, hostname: str, timeout: float = 15, *, cdn: str) -> tuple[bool, str]:
    """HEAD https://hostname/ connecting to the CDN edge `edge_host` (like curl --resolve)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(edge_host, 443, type=socket.SOCK_STREAM)
    # IPv4 primero: muchas redes no tienen salida IPv6 y el borde publica ambas
    ips = sorted({str(i[4][0]) for i in infos}, key=lambda a: (":" in a, a))  # always the same order
    ctx = ssl.create_default_context()
    reader = writer = None
    ip = "?"
    last_exc: Exception | None = None
    for candidate in ips:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(candidate, 443, ssl=ctx, server_hostname=hostname), timeout)
            ip = candidate
            break
        except (ssl.SSLError, OSError, asyncio.TimeoutError) as exc:
            last_exc = exc
    try:
        if writer is None:
            raise last_exc or OSError("no addresses")
    except ssl.SSLCertVerificationError as exc:
        return False, tn("{host}: invalid certificate on {cdn} ({error})", host=hostname, cdn=cdn, error=exc.verify_message)
    except ssl.SSLError as exc:
        return False, tn("{host}: TLS error at the {cdn} edge ({error}); if the resource is new, it may still be "
                         "propagating", host=hostname, cdn=cdn, error=exc.reason or exc.strerror or exc)
    except (OSError, asyncio.TimeoutError) as exc:
        return False, tn("{host}: cannot connect to the {cdn} edge ({error})", host=hostname, cdn=cdn, error=type(exc).__name__)
    assert reader is not None  # opened together with writer
    cert = writer.get_extra_info("peercert") or {}
    writer.write(f"HEAD / HTTP/1.1\r\nHost: {hostname}\r\nUser-Agent: multicdn-probe\r\nConnection: close\r\n\r\n".encode())
    await writer.drain()
    status = (await asyncio.wait_for(reader.readline(), timeout)).decode(errors="replace").strip()
    writer.close()
    expires = cert.get("notAfter", "?")
    code = status.split(" ")[1] if len(status.split(" ")) > 1 else "?"
    ok = code.isdigit() and int(code) < 500
    return ok, tn("{host}: HTTP {code} via {cdn} ({ip}), certificate valid until {expires}", host=hostname, code=code, cdn=cdn,
                  ip=ip, expires=expires)


EDGE_RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


async def edge_ipv4s(edge_host: str) -> list[str]:
    """Edge IPv4s seen from several resolvers: a CDN answers with different IPs depending on who asks."""
    import dns.asyncresolver
    import dns.exception

    loop = asyncio.get_running_loop()
    ips: set[str] = set()
    try:
        ips |= {str(i[4][0]) for i in await loop.getaddrinfo(edge_host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)}
    except OSError:
        pass

    async def ask(ns: str) -> set[str]:
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers, resolver.lifetime = [ns], 5
        try:
            return {r.address for r in await resolver.resolve(edge_host, "A")}
        except dns.exception.DNSException:
            return set()

    return sorted(ips.union(*await asyncio.gather(*(ask(ns) for ns in EDGE_RESOLVERS))))


async def probe_all_edges(edge_host: str, hostname: str, timeout: float = 15, *, cdn: str) -> tuple[bool, str]:
    """Como probe_edge, pero contra cada IPv4 conocida del borde: un recurso recién creado
    puede servir ya en un punto de presencia y dar 503 en otro."""
    ips = await edge_ipv4s(edge_host)
    if not ips:
        return False, tn("{host}: the {cdn} edge {edge} does not resolve", host=hostname, cdn=cdn, edge=edge_host)
    # At once: during a block, each dead IP tried in turn would delay the switch by its timeout.
    results = await asyncio.gather(*(probe_edge(ip, hostname, timeout, cdn=cdn) for ip in ips), return_exceptions=True)
    for result in results:
        if isinstance(result, BaseException):
            raise result
        ok, detail = result
        if not ok:
            return False, detail
    return True, tn("{host}: responds via {cdn} on {ips}", host=hostname, cdn=cdn, ips=", ".join(ips))
