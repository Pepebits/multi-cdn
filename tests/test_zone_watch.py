"""The DNS zone watch: which records publish the origin IP, when it alerts, and accepting one."""

import asyncio

import pytest

from app import alerts, zone_watch
from app import cloudflare_sync
from app.problems import open_problems

IP4, IP6 = "192.0.2.10", "2001:db8::10"


def rec(type_, name, content, proxied=False):
    return {"id": name, "type": type_, "name": name, "content": content, "proxied": proxied}


def test_finds_every_kind_of_record_with_the_origin_ip():
    records = [
        rec("A", "mail.example.com", IP4), rec("A", "*.example.com", IP4), rec("AAAA", "old.example.com", "2001:0db8:0::0010"),
        rec("TXT", "example.com", f"v=spf1 ip4:{IP4} ip6:{IP6}/128 -all"), rec("A", "_sip.example.com", IP4),
        rec("HTTPS", "example.com", f'1 . alpn="h2" ipv4hint="{IP4}"'),
        # none of these publishes it
        rec("A", "shop.example.com", IP4, proxied=True), rec("A", "other.example.com", "192.0.2.100"),
        rec("A", "www.example.com", IP4),  # imported: tasks.check_exposure watches it
        rec("TXT", "v.example.com", f"1{IP4}"), rec("CNAME", "cdn.example.com", "x.gcorecdn.com"), rec("MX", "example.com", "mail.example.com"),
    ]
    leaks = zone_watch.find_leaks(records, {IP4, IP6}, {"www.example.com"})
    assert {leak.key for leak in leaks} == {"A mail.example.com", "A *.example.com", "AAAA old.example.com", "TXT example.com",
                                            "A _sip.example.com", "HTTPS example.com"}


@pytest.fixture
def zone(make_client, monkeypatch):
    client = make_client(ORIGIN_VPS1_IPV4=IP4)
    state = client.app.state.mc
    cred = state.creds.add("cloudflare", "Main", "cf-token-123456")
    state.store.upsert_domain("example.com", policy="reactive", priority="medium", zone_id="z" * 32)
    state.store.set_credentials("example.com", cred)
    state.reload()
    state.records = []

    async def list_records(token, zone_id):
        if isinstance(state.records, Exception):
            raise state.records
        return state.records
    monkeypatch.setattr(cloudflare_sync.cf, "list_records", list_records)
    monkeypatch.setattr("app.firewall_status.read", lambda: None)
    state.page = client
    return state


def look(state, *records):
    state.records = records[0] if records and isinstance(records[0], Exception) else list(records)
    before = state.events.stats()["count"]
    asyncio.run(cloudflare_sync.refresh_cloudflare(state))
    return [e.summary for e in state.events.list(limit=state.events.stats()["count"] - before)] \
        if state.events.stats()["count"] > before else []


MAIL, OLD = rec("A", "mail.example.com", IP4), rec("A", "old.example.com", IP4)


def test_alerts_once_again_for_a_new_record_and_when_fixed(zone):
    [first] = look(zone, MAIL)
    assert first.startswith("1 registro DNS publica la IP del servidor: mail.example.com (A)") and IP4 not in first
    assert look(zone, MAIL) == []
    [second] = look(zone, MAIL, OLD)
    assert "mail.example.com (A), old.example.com (A)" in second
    assert look(zone, OLD) == []  # one fixed, none new
    [problem] = [p for p in open_problems(zone) if p.key == "zone_exposed:example.com"]
    assert problem.href == "/dominios/example.com#zona" and problem.severity == "warn" and IP4 not in problem.text
    assert look(zone) == ["Ningún otro registro DNS publica ya la IP del servidor"]
    assert not alerts.active(zone, "zone_exposed:")


def test_a_failed_read_changes_nothing(zone):
    look(zone, MAIL)
    assert look(zone, RuntimeError("HTTP 503")) == []
    assert alerts.active(zone, "zone_exposed:") and zone.zone_leaks["example.com"]


def test_accepting_a_record_closes_the_problem_until_it_changes(zone):
    look(zone, MAIL)
    page = zone.page.get("/dominios/example.com").text
    assert 'id="zona"' in page and "mail.example.com" in page and IP4 not in page
    post = lambda record, accept: zone.page.post("/dominios/example.com/zona/aceptar", data={"record": record, "accept": accept},
                                                 follow_redirects=True).text
    assert "aceptado, no habrá más avisos" in post("A mail.example.com", "1")
    assert not alerts.active(zone, "zone_exposed:") and look(zone, MAIL) == []
    [other] = look(zone, MAIL, OLD)
    assert "old.example.com" in other and "mail.example.com" not in other
    look(zone, OLD)                                  # the accepted one disappears…
    assert "mail.example.com" in look(zone, MAIL, OLD)[0]  # …and is news when it comes back
    assert "ya no publica" in post("A nope.example.com", "1")


def test_accepting_then_watching_again(zone):
    look(zone, MAIL)
    for accept, opened in (("1", False), ("0", True)):
        zone.page.post("/dominios/example.com/zona/aceptar", data={"record": "A mail.example.com", "accept": accept})
        assert bool(alerts.active(zone, "zone_exposed:")) is opened


def test_two_domains_in_one_zone_alert_once_and_deleting_forgets(zone):
    zone.store.upsert_domain("example.net", policy="reactive", priority="medium", zone_id="z" * 32)
    zone.store.set_credentials("example.net", zone.creds.list("cloudflare")[0].id)
    zone.reload()
    assert len(look(zone, MAIL)) == 1
    zone_watch.forget(zone, "example.com")
    assert not alerts.active(zone, "zone_exposed:") and "example.com" not in zone.zone_leaks


def test_reading_the_zone_again_from_the_page(zone):
    look(zone, MAIL)
    read = lambda: zone.page.post("/dominios/example.com/zona/leer", follow_redirects=True).text
    assert "Zona leída de nuevo" in read()
    zone.records = []
    assert "ningún otro registro publica la IP del servidor" in read() and not alerts.active(zone, "zone_exposed:")
    zone.records = RuntimeError("HTTP 503")
    assert "HTTP 503" in read()
