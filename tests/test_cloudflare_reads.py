"""How often the panel calls the Cloudflare API: one read per zone on the interval of Settings,
and only the extra ones that something calls for."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from app import alerts
from app import cloudflare_sync
from app.engine import rules, switching
from app.signals.calendar import Calendar, Match
from app.signals.dnscheck import Resolution

T0 = datetime(2026, 1, 10, 12, 0, tzinfo=UTC)


class Clock(datetime):
    current = T0

    @classmethod
    def now(cls, tz=None):
        return cls.current


@pytest.fixture
def api(make_client, monkeypatch):
    """The panel with example.com on Cloudflare, a clock to move and the reads it makes."""
    client = make_client(ORIGIN_VPS1_IPV4="192.0.2.10")
    state = client.app.state.mc
    state.store.set_credentials("example.com", state.creds.add("cloudflare", "Main", "cf-token-123456"))
    state.reload()
    state.page, state.reads, state.fail = client, [], False
    state.zone = [{"id": "rec1", "type": "A", "name": "example.com", "content": "192.0.2.10", "proxied": True}]

    async def list_records(token, zone_id):
        state.reads.append(Clock.current)
        if state.fail:
            raise RuntimeError("HTTP 403")
        return state.zone
    Clock.current = T0
    monkeypatch.setattr(cloudflare_sync, "datetime", Clock)
    monkeypatch.setattr(alerts, "datetime", Clock)
    monkeypatch.setattr(cloudflare_sync.cf, "list_records", list_records)
    return state


def minutes(state, n):
    """The panel's loop for n minutes; returns how many times it read Cloudflare."""
    before = len(state.reads)

    async def loop():
        for _ in range(n):
            await cloudflare_sync.sync_cloudflare(state)
            Clock.current += timedelta(minutes=1)
    asyncio.run(loop())
    return len(state.reads) - before


def dns(state, provider):
    state.resolutions = {"example.com": Resolution("example.com", ("198.51.100.1",), None, provider)}
    cloudflare_sync.note_dns_moves(state)


def test_one_read_a_day_and_the_loop_still_counts_as_alive(api):
    assert minutes(api, 24 * 60) == 1
    assert Clock.current - api.cf_sync_at <= timedelta(minutes=1)
    assert minutes(api, 24 * 60) == 1


def test_the_interval_is_set_in_settings(api):
    minutes(api, 1)
    page = api.page.get("/ajustes/cambio").text
    assert '<option value="86400" selected>24 horas (por defecto)</option>' in page
    assert "ok=" in api.page.post("/ajustes/cambio/cloudflare", data={"seconds": "21600"}, follow_redirects=False).headers["location"]
    assert minutes(api, 24 * 60) == 4
    for bad in ("300", "x", ""):
        assert "error=" in api.page.post("/ajustes/cambio/cloudflare", data={"seconds": bad}, follow_redirects=False).headers["location"]
    assert api.events.get_setting("cloudflare_interval") == 21600


def test_failed_reads_are_retried_soon_and_then_every_hour(api):
    api.fail = True
    assert minutes(api, 10) == 2 and alerts.active(api, "cf_read:")
    assert minutes(api, 24 * 60) <= 24
    api.fail = False
    assert minutes(api, 60) == 1 and not alerts.active(api, "cf_read:")


def test_a_new_configuration_is_read_at_once(api):
    minutes(api, 5)
    api.store.upsert_hostname("example.com", "blog.example.com", server="vps-1")
    api.reload()
    assert minutes(api, 60) == 1
    api.store.upsert_domain("example.com", policy="manual", priority="low", zone_id=api.inventory.domains["example.com"].zone_id)
    api.reload()
    assert minutes(api, 60) == 0  # nothing the read depends on


def test_public_dns_that_the_last_read_does_not_explain_reads_again(api):
    dns(api, "cloudflare")
    minutes(api, 10)
    dns(api, "cloudflare")
    dns(api, "unresolved")
    dns(api, "cloudflare")
    assert minutes(api, 10) == 0
    dns(api, "gcore")  # moved by hand
    api.zone = [{"id": "rec1", "type": "CNAME", "name": "example.com", "content": "cl-x.gcorecdn.com", "proxied": False}]
    assert minutes(api, 60) == 1 and api.cf_live["example.com"]["backup"] == "gcore"
    dns(api, "gcore")
    assert minutes(api, 60) == 0


def test_a_switch_the_panel_made_is_not_read_again_when_dns_shows_it(api):
    dns(api, "cloudflare")
    minutes(api, 10)
    api.cf_live["example.com"] = {"to_backup": True, "backup": "gcore", "target": "cl-x.gcorecdn.com"}  # read after it
    dns(api, "gcore")
    assert minutes(api, 60) == 0


def test_two_domains_in_one_zone_take_one_request(api):
    cfg = api.inventory.domains["example.com"]
    api.store.upsert_domain("example.net", policy="reactive", priority="low", zone_id=cfg.zone_id)
    api.store.set_credentials("example.net", cfg.cloudflare_credential)
    api.reload()
    assert minutes(api, 60) == 1 and set(api.cf_ok_at) >= {"example.com", "example.net"}


def test_the_zone_is_read_before_leaving_cloudflare(api, monkeypatch):
    """With daily reads, what the way back restores could be a day old."""
    minutes(api, 60)
    monkeypatch.setattr(switching, "datetime", Clock)
    api.zone = [{"id": "rec2", "type": "CNAME", "name": "example.com", "content": "new.cfargotunnel.com", "proxied": True}]
    monkeypatch.setattr(type(api), "dry_run", False)
    monkeypatch.delenv("MULTICDN_OFFLINE", raising=False)
    asyncio.run(switching._read_before_switch(api, "example.com"))
    host = next(h for h in api.inventory.domains["example.com"].hostnames if h.name == "example.com")
    assert (host.cloudflare_record_id, host.tunnel_target) == ("rec2", "new.cfargotunnel.com")
    before = len(api.reads)
    asyncio.run(switching._read_before_switch(api, "example.com"))  # just read
    assert len(api.reads) == before


def test_a_match_close_reads_once_more_so_a_failing_token_shows_in_time(api, monkeypatch):
    kickoff = T0 + timedelta(hours=14)  # the read of the day was 9 h before the check
    api.calendar = Calendar([Match("LaLiga", "Home", "Away", kickoff + timedelta(hours=h), "") for h in (0, 1, 2)], fetched_at=T0)
    minutes(api, 1)
    assert minutes(api, 20 * 60) == 0  # no backup ready: the match changes nothing
    monkeypatch.setattr(rules, "ready_backups", lambda cfg: ["gcore"])
    api.calendar.matches = [Match("LaLiga", "Home", "Away", Clock.current + timedelta(hours=h), "") for h in (10, 11, 12)]
    api.cf_tried_at["example.com"] = start = Clock.current
    before = len(api.reads)
    minutes(api, 13 * 60)
    (read,) = api.reads[before:]  # three matches in a row: one read
    lead = rules.match_lead(api, api.inventory.domains["example.com"].priority)
    assert timedelta(0) <= read - (start + timedelta(hours=10) - lead - cloudflare_sync.CF_BEFORE_MATCH) <= timedelta(hours=2)
    assert read <= start + timedelta(hours=10) - lead - timedelta(hours=1)
