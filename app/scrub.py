"""Removes what must not leave the server from texts: the origin IP from the history, alerts and
pages (scrub_origin), and every IP, email and token from error reports (scrub)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from typing import Any, overload

# A trailing full stop ends the sentence, not the address ("refused by 192.0.2.10.").
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:%\w+)?(?![\w:])")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b")
_SECRETS = [
    # Telegram bot token (also inside https://api.telegram.org/bot<token>/…)
    (re.compile(r"(?<!\d)\d{6,}:[\w-]{30,}"), "[token]"),
    # Authorization schemes used by the providers
    (re.compile(r"\b(Bearer|APIKey|Basic|token)\s+[\w.~+/=-]{8,}", re.I), r"\1 [token]"),
    # credentials in URLs: scheme://user:password@host
    (re.compile(r"(\w+://)[^/\s:@]+:[^/\s@]+@"), r"\1[credentials]@"),
    # query parameters that carry secrets
    (re.compile(r"([?&](?:token|key|apikey|api_key|secret|password|code)=)[^&\s#]+", re.I), r"\1[redacted]"),
]


def _scrub_ip(match: re.Match[str]) -> str:
    try:
        ipaddress.ip_address(match.group(0).split("%")[0])
    except ValueError:
        return match.group(0)
    return "[ip]"


def _no_origin_ips() -> Iterable[str]:
    return ()


_origin_ips: Callable[[], Iterable[str]] = _no_origin_ips
_TELEGRAM, _URL_CREDENTIALS = _SECRETS[0], _SECRETS[2]


def set_origin_ips(source: Callable[[], Iterable[str]]) -> None:
    """Where scrub_origin() gets the current origin IPs from (the panel registers its inventory)."""
    global _origin_ips
    _origin_ips = source


def _origins() -> set:
    out = set()
    try:
        for ip in _origin_ips() or ():
            try:
                out.add(ipaddress.ip_address(str(ip)))
            except ValueError:
                pass
    except Exception:
        pass
    return out


def find_ips(text: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """The IP addresses written in a text, in any notation."""
    out = set()
    for match in (*_IPV4.finditer(text), *_IPV6.finditer(text)):
        try:
            out.add(ipaddress.ip_address(match.group(0).split("%")[0]))
        except ValueError:
            pass
    return out


@overload
def scrub_origin(text: str) -> str: ...


@overload
def scrub_origin(text: None) -> None: ...


def scrub_origin(text: str | None) -> str | None:
    """Narrow scrub for texts kept in the history, sent as alerts or shown in the panel: only
    the origin IPs (any notation) become "[origin IP]", plus Telegram tokens and credentials in
    URLs. Other IPs (Gcore edges, clients) and words such as "token" stay as they are."""
    if not text:
        return text
    origins = _origins()
    if origins:
        def repl(m: re.Match[str]) -> str:
            try:
                return "[origin IP]" if ipaddress.ip_address(m.group(0).split("%")[0]) in origins else m.group(0)
            except ValueError:
                return m.group(0)
        text = _IPV6.sub(repl, _IPV4.sub(repl, text))
    for pattern, replacement in (_TELEGRAM, _URL_CREDENTIALS):
        text = pattern.sub(replacement, text)
    return text


def scrub_text(text: str) -> str:
    text = _IPV4.sub(_scrub_ip, text)
    text = _IPV6.sub(_scrub_ip, text)
    for pattern, repl in _SECRETS:
        text = pattern.sub(repl, text)
    return _EMAIL.sub("[email]", text)


def scrub(value: Any) -> Any:
    """Scrubs every string inside an event (dicts, lists, tuples), keys included."""
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {scrub(k): scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(scrub(v) for v in value)
    return value
