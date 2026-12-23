"""Cloudflare's IP ranges: never empty, saved when downloaded, alert only if downloads fail for days."""

import asyncio
import ipaddress
import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app import alerts, problems
from app.tasks import cf_ranges
from app.tasks import dns as dns_task
from app.signals import dnscheck
from app.signals.dnscheck import Resolution

T0 = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
V4 = "\n".join(f"104.{i}.0.0/16" for i in range(16, 24))
V6 = "2606:4700::/32\n"


@pytest.fixture
def st(make_client):
    return make_client().app.state.mc


def serve(state, answer):
    """answer(url) -> httpx.Response, or an exception to raise."""
    calls = []

    def handler(request):
        calls.append(str(request.url))
        out = answer(str(request.url))
        if isinstance(out, Exception):
            raise out
        return out
    state.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return calls


def good(url):
    return httpx.Response(200, text=V6 if url.endswith("v6") else V4)


def down(url):
    return httpx.ConnectError("unreachable")


def ensure(state, now):
    asyncio.run(cf_ranges.ensure_cf_ranges(state, now))


def test_failed_first_download_uses_the_embedded_list(st):
    serve(st, down)
    ensure(st, T0)
    assert st.cf_ranges == dnscheck.fallback_ranges() and st.cf_ranges_at is None
    # with it, a proxied hostname still reads as Cloudflare: the engine is not blind
    assert dnscheck.classify(("188.114.96.5",), None, st.cf_ranges, set()) == "cloudflare"


def test_download_is_saved_and_used_after_a_restart(st):
    serve(st, good)
    ensure(st, T0)
    assert ipaddress.ip_network("104.16.0.0/16") in st.cf_ranges and st.cf_ranges_at == T0
    st.cf_ranges, st.cf_ranges_at, st.cf_ranges_tried_at = [], None, None  # restart
    serve(st, down)
    ensure(st, T0 + timedelta(hours=2))
    assert ipaddress.ip_network("104.16.0.0/16") in st.cf_ranges and st.cf_ranges_at == T0


def test_downloads_once_a_day_and_hourly_while_failing(st):
    calls = serve(st, good)
    ensure(st, T0)
    ensure(st, T0 + timedelta(hours=23))
    assert len(calls) == 2  # v4 + v6, once
    ensure(st, T0 + timedelta(hours=24))
    assert len(calls) == 4
    calls = serve(st, down)
    ensure(st, T0 + timedelta(hours=48))
    ensure(st, T0 + timedelta(hours=48, minutes=30))
    ensure(st, T0 + timedelta(hours=49))
    assert len(calls) == 2


@pytest.mark.parametrize("answer", [
    lambda url: httpx.Response(200, text="<html>Just a moment...</html>"),
    lambda url: httpx.Response(200, text=""),
    lambda url: httpx.Response(503, text="busy"),
])
def test_a_bad_answer_never_replaces_the_list(st, answer):
    serve(st, good)
    ensure(st, T0)
    known = list(st.cf_ranges)
    serve(st, answer)
    ensure(st, T0 + timedelta(days=1))
    assert st.cf_ranges == known and st.cf_ranges_at == T0


def test_alerts_only_after_days_of_failures_and_clears(st):
    serve(st, down)
    t = T0
    while t < T0 + cf_ranges.CF_RANGES_ALERT:
        ensure(st, t)
        t += timedelta(hours=1)
    assert not [e for e in st.events.list(limit=20) if e.kind == "alert"]
    ensure(st, t)
    assert "cf_ranges" in alerts.active(st)
    assert any(p.key == "cf_ranges" for p in problems.open_problems(st, t))
    serve(st, good)
    ensure(st, t + timedelta(hours=1))
    assert "cf_ranges" not in alerts.active(st)


def test_damaged_saved_list_falls_back_to_the_embedded_one(st):
    st.events.set_value(cf_ranges.CF_RANGES_KEY, json.dumps({"at": T0.isoformat(), "ranges": ["nonsense"]}))
    serve(st, down)
    ensure(st, T0)
    assert st.cf_ranges == dnscheck.fallback_ranges()


def test_refresh_dns_classifies_with_the_ranges(st, monkeypatch):
    serve(st, down)

    async def resolve_all(hostnames, cf_ranges, origin_ips):
        return {h: Resolution(h, ("188.114.96.5",), None,
                              dnscheck.classify(("188.114.96.5",), None, cf_ranges, origin_ips)) for h in hostnames}
    monkeypatch.setattr(dnscheck, "resolve_all", resolve_all)
    asyncio.run(dns_task.refresh_dns(st))
    assert st.resolutions and all(r.provider == "cloudflare" for r in st.resolutions.values())
    assert st.dns_checked_at is not None
