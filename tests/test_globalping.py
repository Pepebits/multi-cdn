"""The second source of block data: what it measures, when, how it tells a block from other failures
and that it never does more than alert. The Globalping API is a fake."""

import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app import alerts, block_check
from app.tasks import dns as dns_task
from app.problems import open_problems
from app.signals import globalping as gp
from app.signals.calendar import Calendar, Match
from app.signals.dnscheck import Resolution, fallback_ranges
from app.signals.hayahora import FeedSnapshot, IspState

T0 = datetime(2026, 1, 10, 12, 0, tzinfo=UTC)
IP, IP2 = "188.114.96.5", "188.114.97.5"
ORIGIN = "192.0.2.10"
MOVISTAR, DIGI = 3352, 57269


class FakeApi:
    """Two probes per ISP. `broken`: (asn, target) -> outcome of each of its two probes."""

    def __init__(self):
        self.created, self.broken, self.status, self.headers = [], {}, 202, {}
        self.auth = []  # Authorization header of each request
        self.fail_on = None  # target whose measurement is refused

    def __call__(self, request):
        self.auth.append(request.headers.get("Authorization"))
        if str(request.url) == gp.LIMITS_URL:
            return httpx.Response(200 if self.auth[-1] == "Bearer good-token-123" else 401, json={"rateLimit": {}})
        assert str(request.url).startswith(gp.API_URL)
        if request.method == "POST":
            body = json.loads(request.content)
            if self.status != 202 or body["target"] == self.fail_on:
                return httpx.Response(self.status if self.status != 202 else 500, headers=self.headers, json={"error": {}})
            self.created.append(body)
            return httpx.Response(202, json={"id": f"m-{len(self.created)}", "probesCount": 10})
        target = self.created[int(str(request.url).rsplit("-", 1)[1]) - 1]["target"]
        results = []
        for asn in gp.ASNS:
            for kind in self.broken.get((asn, target), ("ok", "ok")):
                results.append({"probe": {"asn": asn}, "result": RESULTS[kind]})
        return httpx.Response(200, json={"status": "finished", "results": results})

    @property
    def targets(self):
        return [b["target"] for b in self.created]


RESULTS = {
    "ok": {"status": "finished", "statusCode": 403, "tls": {"authorized": True}},
    "fake cert": {"status": "finished", "statusCode": 200, "tls": {"authorized": False}},
    "timeout": {"status": "failed", "failureSource": "target", "rawOutput": "timed out"},
    "probe": {"status": "failed", "failureSource": "internal", "rawOutput": "x"},
    "dns": {"status": "failed", "failureSource": "resolver", "rawOutput": "x"},
    "offline": {"status": "offline", "rawOutput": "x"},
}


def feed(at, blocked=(), ips=(IP, IP2)):
    states = {ip: {isp: IspState((ip, isp) in blocked, at) for isp in gp.ASNS.values()} for ip in ips}
    return FeedSnapshot(last_update=at, fetched_at=at, states=states, providers={ip: "Cloudflare" for ip in ips})


@pytest.fixture
def panel(make_client, monkeypatch):
    """example.com on Cloudflare with automatic switching, a match underway and the checks on."""
    client = make_client(ORIGIN_VPS1_IPV4=ORIGIN)
    state = client.app.state.mc
    state.store.set_credentials("example.com", state.creds.add("cloudflare", "Main", "cf-token-123456"))
    state.reload()
    state.page, state.api, state.server_ok = client, FakeApi(), True
    state.client = httpx.AsyncClient(transport=httpx.MockTransport(state.api))
    state.cf_ranges = fallback_ranges()
    state.resolutions = {h.name: Resolution(h.name, (IP,), None, "cloudflare")
                         for h in state.inventory.domains["example.com"].hostnames}
    state.engine.remember_ips("example.com", [IP])
    state.events.set_setting(block_check.SETTING, 900)
    state.calendar = Calendar([Match("LaLiga", "Home", "Away", T0, "")], fetched_at=T0)
    state.feed = feed(T0)

    async def probe_edge(ip, hostname, timeout=15, *, cdn):
        assert (ip, hostname) != (ORIGIN, gp.SNI)
        return state.server_ok, ""
    monkeypatch.setattr(block_check.edge, "probe_edge", probe_edge)
    monkeypatch.setattr(gp, "POLL_EVERY", 0)
    return state


def run(state, minutes=0, *, blocked=(), fresh=True, **kw):
    """One pass of the loop `minutes` after T0, with a feed read just then."""
    now = T0 + timedelta(minutes=minutes)
    if fresh:
        state.feed = feed(now, blocked, **kw)
    asyncio.run(block_check.check(state, now))


def found(state):
    return alerts.active(state, block_check.ALERT_BLOCK)


def messages(state):
    return [e.summary for e in state.events.list(limit=50) if e.kind == "alert"]


def test_off_by_default_and_then_nothing_is_asked(panel):
    panel.events.conn.execute("DELETE FROM settings WHERE key = ?", (block_check.SETTING,))
    run(panel)
    assert not panel.api.created and block_check.interval(panel) == 0


def test_measures_only_with_a_reason_and_on_its_interval(panel):
    for minute in range(0, 60):
        run(panel, minute)
    assert len(panel.api.created) == 4
    panel.calendar = Calendar([], fetched_at=T0)
    run(panel, 90)
    assert len(panel.api.created) == 4  # no match, no block, the feed works
    panel.blocked_domains.add("example.com")
    run(panel, 91)
    assert len(panel.api.created) == 5
    panel.blocked_domains.clear()
    run(panel, 130, fresh=False)  # the feed is 39 min old
    assert len(panel.api.created) == 6


def test_a_restart_does_not_measure_before_time(panel):
    run(panel)
    panel.block_check = gp.Watch()
    run(panel, 5)
    assert len(panel.api.created) == 1


def test_never_names_a_domain_nor_the_origin(panel):
    panel.api.broken = {(MOVISTAR, IP): ("timeout", "timeout")}
    panel.engine.remember_ips("example.com", [IP, ORIGIN, "203.0.113.7", "2606:4700::1"])
    run(panel)
    assert panel.api.targets == [IP, gp.CONTROL]
    sent = json.dumps(panel.api.created)
    assert "example.com" not in sent and ORIGIN not in sent
    assert panel.api.created[0]["measurementOptions"]["request"] == {"method": "HEAD", "host": gp.SNI}
    assert panel.api.created[1]["locations"] == "m-1"  # the control uses the same probes


def test_manual_domains_are_not_measured(panel):
    cfg = panel.inventory.domains["example.com"]
    panel.store.upsert_domain("example.com", policy="manual", priority="low", zone_id=cfg.zone_id)
    panel.reload()
    run(panel)
    assert not panel.api.created


@pytest.mark.parametrize("asn, seen, blocked", [
    (MOVISTAR, ("timeout", "timeout"), True),
    (DIGI, ("fake cert", "ok"), True),       # one forged certificate is proof
    (MOVISTAR, ("timeout", "ok"), False),    # a single probe is not
    (MOVISTAR, ("timeout", "probe"), False),
    (MOVISTAR, ("timeout",), False),
    (MOVISTAR, ("dns", "offline"), False),
])
def test_what_counts_as_a_block(panel, asn, seen, blocked):
    panel.api.broken = {(asn, IP): seen, (asn, gp.CONTROL): ("ok",) * len(seen)}
    run(panel)
    assert bool(found(panel)) is blocked


def test_failing_probes_are_not_a_block(panel):
    panel.api.broken = {(MOVISTAR, t): ("timeout", "timeout") for t in (IP, gp.CONTROL)}
    run(panel)
    assert not found(panel) and panel.block_check.readings[IP]["Movistar"][0] == gp.UNKNOWN
    assert panel.block_check.readings[IP]["Orange"][0] == gp.CLEAR


def test_cloudflare_down_for_everyone_is_not_a_block(panel):
    panel.api.broken = {(asn, IP): ("timeout", "timeout") for asn in gp.ASNS}
    panel.server_ok = False
    run(panel)
    assert not found(panel)


def test_without_the_control_a_failure_proves_nothing(panel):
    panel.api.broken = {(MOVISTAR, IP): ("timeout", "timeout"), (DIGI, IP): ("timeout", "ok")}
    panel.api.fail_on = gp.CONTROL
    run(panel)
    assert not found(panel) and panel.block_check.error == "HTTP 500"
    readings = panel.block_check.readings[IP]
    assert readings["Movistar"][0] == readings["DIGI"][0] == gp.UNKNOWN and readings["Orange"][0] == gp.CLEAR


def test_alerts_once_and_says_when_it_is_over_without_switching(panel):
    panel.api.broken = {(MOVISTAR, IP): ("timeout", "timeout")}
    run(panel)
    run(panel, 15)
    (start,) = [m for m in messages(panel) if "Globalping" in m]
    assert "Movistar" in start and "no muestra ningún bloqueo" in start and ORIGIN not in start
    assert any(p.key == "globalping_block:example.com" for p in open_problems(panel))
    asyncio.run(dns_task.run_engine(panel))
    assert not [e for e in panel.events.list(limit=50) if e.transition]

    panel.calendar = Calendar([], fetched_at=T0)  # the match is over: it goes on until the block ends
    panel.api.broken = {}
    run(panel, 30)
    assert found(panel)
    run(panel, 45)
    assert not found(panel) and "ya no ve" in messages(panel)[0]
    asked = len(panel.api.created)
    run(panel, 60)
    assert len(panel.api.created) == asked


def test_a_round_without_data_does_not_end_a_block(panel):
    panel.api.broken = {(MOVISTAR, IP): ("timeout", "timeout")}
    run(panel)
    panel.api.broken = {(MOVISTAR, IP): ("offline", "offline")}
    run(panel, 15)
    run(panel, 30)
    assert found(panel)


def test_a_block_the_feed_already_shows_does_not_alert(panel):
    panel.api.broken = {(MOVISTAR, IP): ("timeout", "timeout")}
    run(panel, blocked={(IP, "Movistar")})
    assert not found(panel) and not messages(panel)
    cells = dict(block_check.table(panel, "example.com", T0).rows)
    assert cells["Movistar"] == [("blocked", "agrees")] and cells["Orange"] == [("free", None)]


@pytest.mark.parametrize("ips, stale, why", [((IP2,), False, "no incluye"), ((IP,), True, "no está disponible")])
def test_covers_what_the_feed_cannot(panel, ips, stale, why):
    panel.api.broken = {(MOVISTAR, IP): ("timeout", "timeout")}
    panel.feed = feed(T0 - timedelta(hours=1) if stale else T0, ips=ips)
    run(panel, fresh=False)
    assert why in messages(panel)[0]


def test_disagreeing_with_the_feed_takes_two_rounds(panel):
    run(panel, blocked={(IP, "Movistar")})
    assert dict(block_check.table(panel, "example.com", T0).rows)["Movistar"] == [("free", None)]
    run(panel, 15, blocked={(IP, "Movistar")})
    assert dict(block_check.table(panel, "example.com", T0 + timedelta(minutes=15)).rows)["Movistar"] == [("free", "disputed")]
    assert not messages(panel)


def test_the_hourly_limit_holds_and_ips_take_turns(panel):
    for interval in block_check.INTERVAL_OPTIONS[1:]:
        for token, limit in ((False, 250), (True, 500)):
            assert 3600 // interval * (gp.ips_per_round(interval, token) + 1) * gp.TESTS_PER_TARGET < limit
    ips = [f"188.114.96.{n}" for n in range(1, 9)]
    panel.engine.remember_ips("example.com", ips)
    run(panel)
    assert len(panel.api.created) == 5
    run(panel, 15)
    assert set(panel.api.targets) >= set(ips)
    assert panel.api.created[1]["locations"] == "m-1"


def test_waits_when_the_api_asks_to(panel):
    panel.api.status, panel.api.headers = 429, {"Retry-After": "2400"}
    run(panel)
    panel.api.status = 202
    run(panel, 30)
    assert not panel.api.created
    run(panel, 41)
    assert panel.api.created and panel.block_check.error is None


def test_a_lasting_failure_is_told_once_and_does_not_stop_anything(panel):
    panel.api.status = 503
    for minute in range(0, 100, 5):
        run(panel, minute)
    assert len(messages(panel)) == 1 and "HTTP 503" in messages(panel)[0]
    assert any(p.key == "globalping_api" for p in open_problems(panel))
    panel.api.status = 202
    run(panel, 105)
    assert "vuelve a responder" in messages(panel)[0] and not alerts.active(panel, "globalping_api")


@pytest.mark.parametrize("answer", [
    httpx.Response(202, text="<html>"), httpx.Response(202, json=[]), httpx.Response(202, json={"id": "../x"}),
    httpx.Response(202, json={"id": "abc", "status": "finished", "results": None}),
])
def test_an_unexpected_answer_is_an_error(monkeypatch, answer):
    monkeypatch.setattr(gp, "POLL_EVERY", 0)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: answer)) as client:
            await gp.measure(client, IP)
    with pytest.raises(gp.GlobalpingError):
        asyncio.run(go())


def test_network_errors_and_endless_measurements(monkeypatch):
    monkeypatch.setattr(gp, "POLL_EVERY", 0)

    def down(request):
        raise httpx.ConnectTimeout("x")

    async def go(handler):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            await gp.measure(client, IP)
    with pytest.raises(gp.GlobalpingError, match="ConnectTimeout"):
        asyncio.run(go(down))
    with pytest.raises(gp.GlobalpingError, match="did not finish"):
        asyncio.run(go(lambda r: httpx.Response(200, json={"id": "abc", "status": "in-progress"})))


def test_malformed_results_and_api_warnings(monkeypatch, caplog):
    monkeypatch.setattr(gp, "POLL_EVERY", 0)
    data = {"id": "abc", "status": "finished", "results": [None, {}, {"probe": {"asn": 3352}, "result": {"status": "finished"}}]}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json=data, headers={"Sunset": "2027"}))) as client:
            return await gp.measure(client, IP)
    with caplog.at_level(logging.WARNING, "multicdn"):
        probes = asyncio.run(go()).probes
    assert [p.outcome for p in probes] == [gp.NODATA] * 3 and "2027" in caplog.text


def test_settings_card(panel):
    page = panel.page
    assert '<option value="900" selected>15 min</option>' in page.get("/ajustes/cambio").text
    for bad in ("60", "x", ""):
        r = page.post("/ajustes/cambio/globalping", data={"seconds": bad}, follow_redirects=False)
        assert "error=" in r.headers["location"]
    assert "ok=" in page.post("/ajustes/cambio/globalping", data={"seconds": "1800"}, follow_redirects=False).headers["location"]
    assert block_check.interval(panel) == 1800
    panel.block_check.error = "HTTP 503"
    assert "HTTP 503" in page.get("/ajustes/cambio").text


def test_turning_it_off_forgets_what_it_found(panel):
    panel.api.broken = {(MOVISTAR, IP): ("timeout", "timeout")}
    run(panel)
    panel.feed = feed(datetime.now(UTC))  # the page compares with the feed of right now
    page = panel.page.get("/dominios/example.com").text
    assert 'id="globalping"' in page and "no está en el feed" in page
    panel.page.post("/ajustes/cambio/globalping", data={"seconds": "0"})
    run(panel, 1)
    assert not found(panel) and not panel.block_check.readings
    assert 'id="globalping"' not in panel.page.get("/dominios/example.com").text


def test_an_open_block_is_dropped_with_its_domain(panel):
    panel.api.broken = {(MOVISTAR, IP): ("timeout", "timeout")}
    run(panel)
    panel.store.delete_domain("example.com")
    panel.reload()
    run(panel, 15)
    assert not found(panel) and len(messages(panel)) == 1


def test_the_token_is_saved_encrypted_used_and_removed(panel):
    run(panel)
    assert set(panel.api.auth) == {None} and block_check.per_round(panel) == 5
    r = panel.page.post("/ajustes/cambio/globalping/token", data={"token": " good-token-123 "}, follow_redirects=True)
    assert "Token guardado y verificado" in r.text and "good-token-123" not in r.text
    row = panel.secrets.conn.execute("SELECT ciphertext FROM secrets WHERE name='globalping_token'").fetchone()
    assert b"good-token-123" not in bytes(row[0])
    assert not [e for e in panel.events.list(limit=50) if "good-token-123" in e.summary]
    panel.api.auth.clear()
    run(panel, 15)
    assert panel.api.auth[0] == "Bearer good-token-123" and block_check.per_round(panel) == 10
    panel.page.post("/ajustes/cambio/globalping/token/quitar")
    assert panel.secrets.get("globalping_token") is None and block_check.per_round(panel) == 5


def test_a_token_that_does_not_work_says_so(panel):
    panel.api.status = 401
    r = panel.page.post("/ajustes/cambio/globalping/token", data={"token": "bad-token-123"}, follow_redirects=True)
    assert "no acepta el token" in r.text
    run(panel)
    assert panel.block_check.error == "no acepta el token"
    for bad in ("", "a\nb", "clavé"):
        r = panel.page.post("/ajustes/cambio/globalping/token", data={"token": bad}, follow_redirects=False)
        assert "error=" in r.headers["location"]
    assert panel.secrets.get("globalping_token") == "bad-token-123"
