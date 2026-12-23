"""Block feed (conditional GET, adaptive interval, down/recovered alerts), Cloudflare read
alerts, heartbeat health and /healthz (v0.3.0)."""

import asyncio
import os
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app import alerts, heartbeat
from app import main as app_main
from app import cloudflare_sync
from app.engine import rules
from app.tasks import backup_checks
from app.tasks import dns as dns_task
from app.tasks import feed as feed_task
from app.tasks import loops
from app.db import EventStore
from app.signals import hayahora
from app.signals.calendar import Calendar, Match
from app.signals.dnscheck import Resolution
from tests.conftest import set_gcore

T0 = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)
CF_IP = "203.0.113.5"


def payload(now=T0, blocked=False, extra_blocked=0):
    ts = now.strftime("%Y-%m-%d %H:%M:%SZ")
    data = [{"ip": CF_IP, "isp": "Movistar", "description": "Cloudflare",
             "stateChanges": [{"timestamp": ts, "state": blocked}]}]
    for i in range(extra_blocked):
        data += [{"ip": f"198.51.100.{i}", "isp": isp, "description": "Cloudflare",
                  "stateChanges": [{"timestamp": ts, "state": True}]} for isp in ("Movistar", "Vodafone", "Orange")]
    data += FILLER  # a real feed has thousands of IPs; fewer is rejected as broken
    return {"lastUpdate": ts, "data": data}


# Free IPs (documentation ranges) at the five ISPs, so the payload passes hayahora.check_feed.
FILLER = [{"ip": ip, "isp": isp, "description": "Cloudflare",
           "stateChanges": [{"timestamp": "2026-11-01 00:00:00Z", "state": False}]}
          for ip in [f"192.0.2.{i}" for i in range(256)] + [f"203.0.113.{i}" for i in range(100, 250)]
          for isp in ("Movistar", "Vodafone", "Orange", "DIGI", "Masmovil")]


def feed_server(responses):
    """MockTransport that answers from the list (dict = 200 with ETag, int = that status,
    Exception = raised) and records the If-None-Match headers it receives."""
    seen = []

    def handler(request):
        seen.append(request.headers.get("If-None-Match"))
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        if isinstance(item, int):
            return httpx.Response(item)
        return httpx.Response(200, json=item, headers={"ETag": f'"v{len(seen)}"'})
    return httpx.AsyncClient(transport=httpx.MockTransport(handler)), seen


def summaries(state, kind="alert"):
    return [e.summary for e in state.events.list(limit=50) if e.kind == kind]


# ---------------------------------------------------------------- 5. feed

def test_fetch_feed_sends_etag_and_handles_304():
    client, seen = feed_server([payload(), 304])
    snap, etag = asyncio.run(hayahora.fetch_feed(client))
    assert snap is not None and snap.monitored(CF_IP) and etag == '"v1"' and seen == [None]
    snap, etag2 = asyncio.run(hayahora.fetch_feed(client, etag))
    assert snap is None and etag2 == '"v1"' and seen[-1] == '"v1"'


def test_refresh_feed_on_304_keeps_data_and_refreshes_fetched_at(client):
    state = client.app.state.mc
    state.client, seen = feed_server([payload(), 304])
    asyncio.run(feed_task.refresh_feed(state))
    first = state.feed
    first.fetched_at = datetime.now(UTC) - timedelta(minutes=5)
    asyncio.run(feed_task.refresh_feed(state))
    assert seen == [None, '"v1"'] and state.feed is first
    assert datetime.now(UTC) - state.feed.fetched_at < timedelta(seconds=30) and state.feed_error is None


@pytest.fixture
def quiet(client):
    """Nothing going on: fresh feed without blocks, calendar with no match near, all on Cloudflare."""
    state = client.app.state.mc
    state.feed = hayahora.parse_feed(payload(T0), fetched_at=T0)
    state.calendar = Calendar([Match("LaLiga", "Home", "Away", T0 + timedelta(days=2), "STATUS_SCHEDULED")], fetched_at=T0)
    state.resolutions = {"example.com": Resolution("example.com", (CF_IP,), None, "cloudflare")}
    return state


def test_feed_interval_idle_and_setting(quiet, client):
    assert feed_task.feed_interval(quiet, T0) == 300
    r = client.post("/ajustes/cambio/feed", data={"seconds": "120"}, follow_redirects=False)
    assert "ok=" in r.headers["location"] and quiet.events.get_setting("feed_interval") == 120
    assert feed_task.feed_interval(quiet, T0) == 120
    for bad in ("100", "600", "x"):
        r = client.post("/ajustes/cambio/feed", data={"seconds": bad}, follow_redirects=False)
        assert "error=" in r.headers["location"]
    assert quiet.events.get_setting("feed_interval") == 120
    assert summaries(quiet, "config") == ["Feed de bloqueos leído cada 120 s cuando no pasa nada"]
    page = client.get("/ajustes/operacion").text
    assert "Consulta del feed de bloqueos" in page and 'name="seconds"' in page
    assert '<option value="120" selected>' in page


def test_feed_interval_fast_conditions(quiet):
    lead_max = max(rules.match_lead(quiet, p) for p in rules.PRIORITIES)
    cases = []
    quiet.feed_error = "ConnectError: x"
    cases.append(feed_task.feed_interval(quiet, T0))
    quiet.feed_error = None
    cases.append(feed_task.feed_interval(quiet, T0 + timedelta(minutes=11)))  # stale feed
    quiet.calendar = None
    cases.append(feed_task.feed_interval(quiet, T0))
    quiet.calendar = Calendar([Match("LaLiga", "Home", "Away", T0 + lead_max - timedelta(minutes=1), "STATUS_SCHEDULED")],
                              fetched_at=T0)
    cases.append(feed_task.feed_interval(quiet, T0))  # match window (longest lead)
    quiet.calendar = Calendar([], fetched_at=T0 - timedelta(days=4))  # older than calendar.KEEP
    cases.append(feed_task.feed_interval(quiet, T0))  # expired calendar
    quiet.calendar = Calendar([], fetched_at=T0)
    assert feed_task.feed_interval(quiet, T0) == 300
    quiet.resolutions = {"example.com": Resolution("example.com", ("198.51.100.200",), "cl-x.gcorecdn.com.", "gcore")}
    cases.append(feed_task.feed_interval(quiet, T0))
    quiet.resolutions = {}
    es = quiet.engine.get("example.com")
    es.sim_backup = True
    quiet.engine.save(es)
    cases.append(feed_task.feed_interval(quiet, T0))
    es.sim_backup = None
    quiet.engine.save(es)
    quiet.blocked_domains.add("example.com")
    cases.append(feed_task.feed_interval(quiet, T0))
    quiet.blocked_domains.clear()
    assert feed_task.feed_interval(quiet, T0) == 300
    quiet.feed = hayahora.parse_feed(payload(T0, extra_blocked=feed_task.FEED_FAST_MASS), fetched_at=T0)
    cases.append(feed_task.feed_interval(quiet, T0))
    assert cases == [90] * len(cases)


def test_feed_interval_logs_only_mode_changes(quiet, caplog):
    caplog.set_level("INFO", logger="multicdn")
    for _ in range(3):
        feed_task.feed_interval(quiet, T0)
    quiet.calendar = None
    feed_task.feed_interval(quiet, T0)
    feed_task.feed_interval(quiet, T0, quiet=True)
    lines = [r.getMessage() for r in caplog.records if "feed polling" in r.getMessage()]
    assert lines == ["feed polling: every 300 s (idle)", "feed polling: every 90 s (no match calendar)"]


def test_loop_accepts_a_callable_interval(monkeypatch):
    waits, runs = [], []

    async def fake_sleep(seconds):
        waits.append(seconds)
        if len(waits) == 2:
            raise asyncio.CancelledError

    async def task():
        runs.append(1)
    monkeypatch.setattr(loops.asyncio, "sleep", fake_sleep)
    values = iter([300, 90])
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(loops._loop(lambda: next(values), task))
    assert waits == [300, 90] and len(runs) == 2


# ---------------------------------------------------------------- 2. feed down

def test_feed_down_alerts_once_after_second_failure_and_recovers(client, tmp_path):
    state = client.app.state.mc
    down = httpx.ConnectError("refused")
    state.client, _ = feed_server([down, down, down, payload(datetime.now(UTC))])
    asyncio.run(feed_task.refresh_feed(state, now=T0))
    assert state.feed_error and not summaries(state)  # an isolated failure is silent
    # The open problem lives in the database: a restart in between keeps it.
    state.events = EventStore(os.environ["MULTICDN_DB"])
    asyncio.run(feed_task.refresh_feed(state, now=T0 + timedelta(seconds=95)))
    asyncio.run(feed_task.refresh_feed(state, now=T0 + timedelta(seconds=190)))
    assert summaries(state) == ["Feed de bloqueos no disponible (ConnectError)"]
    asyncio.run(feed_task.refresh_feed(state, now=T0 + timedelta(minutes=7)))
    assert state.feed_error is None
    assert summaries(state)[0] == "El feed de bloqueos vuelve a estar disponible (caído 7 min)"
    assert not alerts.active(state, "feed_down")


def test_a_broken_feed_is_rejected_and_never_reads_as_no_blocks(client):
    """Empty, renamed or reshaped: the last good read stays (it goes stale and the engine stops
    deciding) instead of an empty one that would send domains back to Cloudflare mid-block."""
    state = client.app.state.mc
    now = datetime.now(UTC)
    good = payload(now, blocked=True)
    ts = now.strftime("%Y-%m-%d %H:%M:%SZ")
    renamed = {"lastUpdate": ts, "items": good["data"]}
    one_isp = {"lastUpdate": ts, "data": [e for e in good["data"] if e["isp"] == "Movistar"]}
    state.client, _ = feed_server([good, {"lastUpdate": ts, "data": []}, renamed, one_isp])
    asyncio.run(feed_task.refresh_feed(state, now=now))
    first = state.feed
    assert first.state(CF_IP, "Movistar").blocked
    for reason in ("solo 0 IPs", "solo 0 IPs", "solo 1 de las operadoras"):
        asyncio.run(feed_task.refresh_feed(state, now=now))
        assert state.feed is first and reason in state.feed_error


def test_a_sudden_drop_is_rejected_while_the_last_read_is_fresh():
    ips = ([f"192.0.2.{i}" for i in range(256)] + [f"198.51.100.{i}" for i in range(256)]
           + [f"203.0.113.{i}" for i in range(256)])

    def snapshot(n):
        return hayahora.parse_feed({"lastUpdate": "2026-11-15 12:00:00Z", "data": [
            {"ip": ip, "isp": isp, "stateChanges": [{"timestamp": "2026-11-01 00:00:00Z", "state": False}]}
            for ip in ips[:n] for isp in ("Movistar", "Vodafone", "Orange")]})
    big, small = snapshot(768), snapshot(320)  # small is a valid size, but less than half of big
    with pytest.raises(hayahora.FeedFormatError, match="lectura anterior"):
        hayahora.check_feed(small, big)
    hayahora.check_feed(small, None)  # with no fresh read to compare (stale), a lasting change is accepted


def test_feed_format_alert_says_why(client):
    state = client.app.state.mc
    ts = T0.strftime("%Y-%m-%d %H:%M:%SZ")
    state.client, _ = feed_server([{"lastUpdate": ts, "data": []}] * 2)
    asyncio.run(feed_task.refresh_feed(state, now=T0))
    asyncio.run(feed_task.refresh_feed(state, now=T0 + timedelta(seconds=95)))
    assert summaries(state) == ["Feed de bloqueos no disponible (solo 0 IPs en vez de miles)"]


# ---------------------------------------------------------------- Gcore readiness (drill without DNS)

@pytest.fixture
def ready_state(client, monkeypatch):
    """example.com prepared on Gcore and on Cloudflare; check_backup answers from `result`."""
    from app.engine import switching
    from app.signals.dnscheck import Resolution
    state = client.app.state.mc
    set_gcore(state.store, "example.com", 33, 22, (T0 + timedelta(days=80)).isoformat(), "cl-test.gcorecdn.com",
                          ["example.com", "www.example.com"])
    state.reload()
    state.resolutions = {h: Resolution(h, (CF_IP,), None, "cloudflare") for h in ("example.com", "www.example.com")}
    result = {"problem": "example.com: HTTP 502 via Gcore", "calls": []}

    async def check(state_, name, provider):
        result["calls"].append(name)
        return result["problem"]
    monkeypatch.setattr(switching, "check_backup", check)
    state.result = result
    return state


def test_readiness_check_alerts_on_the_retry_and_recovers(ready_state):
    state = ready_state
    asyncio.run(backup_checks.check_backup_readiness(state, now=T0))
    assert state.result["calls"] == ["example.com"]  # example.net is not prepared: skipped
    assert not summaries(state) and backup_checks.backup_ready_interval(state) == backup_checks.BACKUP_READY_RETRY
    asyncio.run(backup_checks.check_backup_readiness(state, now=T0 + timedelta(minutes=10)))
    assert summaries(state) == ["Gcore no podría servir example.com si hubiera que cambiar ahora: "
                                "example.com: HTTP 502 via Gcore"]
    state.result["problem"] = None
    asyncio.run(backup_checks.check_backup_readiness(state, now=T0 + timedelta(minutes=20)))
    assert summaries(state)[0] == "Gcore vuelve a estar listo para servir example.com (falló durante 20 min)"
    assert backup_checks.backup_ready_interval(state) == backup_checks.BACKUP_READY_INTERVAL


def test_readiness_skips_domains_already_on_gcore(ready_state):
    from app.signals.dnscheck import Resolution
    state = ready_state
    state.resolutions = {h: Resolution(h, ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")
                         for h in ("example.com", "www.example.com")}
    asyncio.run(backup_checks.check_backup_readiness(state, now=T0))
    assert state.result["calls"] == []  # watch_backups covers it while it serves


def test_check_gcore_now_button(ready_state, client):
    page = client.get("/dominios/example.com").text
    assert 'formaction="/dominios/example.com/respaldo/gcore/comprobar"' in page and "cada 6 h" in page
    r = client.post("/dominios/example.com/respaldo/gcore/comprobar", follow_redirects=True)
    assert "Gcore no podría servirlo ahora: example.com: HTTP 502 via Gcore" in r.text and "Falla" in r.text
    ready_state.result["problem"] = None
    r = client.post("/dominios/example.com/respaldo/gcore/comprobar", follow_redirects=True)
    assert "Gcore está listo: serviría example.com" in r.text and "Listo" in r.text
    r = client.post("/dominios/example.net/respaldo/gcore/comprobar", follow_redirects=True)
    assert "Prepara antes el dominio en Gcore" in r.text


# ---------------------------------------------------------------- DNS propagation after a switch

def test_propagation_time_is_recorded_when_public_dns_shows_the_switch(client):
    from app.signals.dnscheck import Resolution
    state = client.app.state.mc
    hosts = ["example.com", "www.example.com"]
    dns_task.expect_dns(state, "example.com", "gcore", hosts, now=T0)
    state.resolutions = {h: Resolution(h, (CF_IP,), None, "cloudflare") for h in hosts}
    dns_task.check_propagation(state, now=T0 + timedelta(seconds=40))
    assert not summaries(state, "verify")  # still on Cloudflare
    state.resolutions["example.com"] = Resolution("example.com", ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")
    dns_task.check_propagation(state, now=T0 + timedelta(seconds=70))
    assert not summaries(state, "verify")  # only one of the two hostnames
    state.resolutions["www.example.com"] = Resolution("www.example.com", ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")
    dns_task.check_propagation(state, now=T0 + timedelta(seconds=135))
    assert summaries(state, "verify") == ["El DNS público ya muestra example.com en Gcore 2 min 15 s después del cambio"]
    assert not state.pending_dns


def test_propagation_that_never_happens_raises_an_alert(client):
    from app.signals.dnscheck import Resolution
    state = client.app.state.mc
    dns_task.expect_dns(state, "example.com", "cloudflare", ["example.com"], now=T0)
    state.resolutions = {"example.com": Resolution("example.com", ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")}
    dns_task.check_propagation(state, now=T0 + timedelta(minutes=29))
    assert not summaries(state)
    dns_task.check_propagation(state, now=T0 + timedelta(minutes=31))
    assert summaries(state)[0].startswith("El DNS público aún no muestra example.com en Cloudflare 30 min")
    assert not state.pending_dns


def test_engine_passes_the_switched_hostnames_to_its_callback(client, monkeypatch):
    """A real automatic switch tells run_engine what to expect in public DNS."""
    from app.engine import failover
    state = client.app.state.mc
    seen = []

    async def evaluate(state_, now=None, on_switched=None):
        on_switched("example.com", "gcore", ["example.com", "www.example.com"])
    monkeypatch.setattr(failover, "evaluate", evaluate)
    monkeypatch.setattr(dns_task, "recheck_dns_soon", lambda *a: seen.append("recheck") or asyncio.sleep(0))
    asyncio.run(dns_task.run_engine(state))
    assert state.pending_dns["example.com"][:2] == ("gcore", ["example.com", "www.example.com"])


# ---------------------------------------------------------------- Gcore while it serves

def test_gcore_watch_alerts_on_the_second_failure_and_recovers(client, monkeypatch):
    from app.engine import switching
    from app.signals.dnscheck import Resolution
    state = client.app.state.mc
    set_gcore(state.store, "example.com", 33, 22, (T0 + timedelta(days=80)).isoformat(), "cl-test.gcorecdn.com",
                          ["example.com", "www.example.com"])
    state.reload()
    state.resolutions = {h: Resolution(h, ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")
                         for h in ("example.com", "www.example.com")}
    result = ["example.com: no response from the Gcore edge (TimeoutError)"]

    async def check(state_, name, provider):
        return result[0]
    monkeypatch.setattr(switching, "check_backup", check)
    asyncio.run(backup_checks.watch_backups(state, now=T0))
    assert not summaries(state, "error")  # one failed check is not enough
    asyncio.run(backup_checks.watch_backups(state, now=T0 + timedelta(minutes=5)))
    assert summaries(state, "error") == ["Gcore no está sirviendo example.com: example.com: no response from the "
                                         "Gcore edge (TimeoutError)"]
    asyncio.run(backup_checks.watch_backups(state, now=T0 + timedelta(minutes=10)))
    assert len(summaries(state, "error")) == 1  # once, not every check
    result[0] = None
    asyncio.run(backup_checks.watch_backups(state, now=T0 + timedelta(minutes=15)))
    assert summaries(state)[0] == "Gcore vuelve a servir example.com (falló durante 15 min)"
    assert not alerts.active(state, "gcore_serving:")


def test_gcore_watch_skips_domains_on_cloudflare(client, monkeypatch):
    from app.engine import switching
    from app.signals.dnscheck import Resolution
    state = client.app.state.mc
    state.resolutions = {h: Resolution(h, (CF_IP,), None, "cloudflare") for h in ("example.com", "www.example.com")}
    called = []

    async def check(state_, name, provider):
        called.append(name)
    monkeypatch.setattr(switching, "check_backup", check)
    asyncio.run(backup_checks.watch_backups(state, now=T0))
    assert called == []


# ---------------------------------------------------------------- 1. Cloudflare reads

@pytest.fixture
def cf_state(make_client, monkeypatch):
    c = make_client(ORIGIN_VPS1_IPV4="192.0.2.10")
    state = c.app.state.mc
    cred = state.creds.add("cloudflare", "Main", "cf-token-123456")
    state.store.set_credentials("example.com", cred)
    state.reload()
    result = {"fail": True}

    async def records(token, zone_id):
        if result["fail"]:
            raise RuntimeError("HTTP 403: origin 192.0.2.10 rejected")
        return []
    monkeypatch.setattr(cloudflare_sync.cf, "list_records", records)
    state.result = result
    return state


def test_cloudflare_read_failure_alerts_once_and_recovers(cf_state):
    asyncio.run(cloudflare_sync.refresh_cloudflare(cf_state, alert=False))
    assert cf_state.cf_sync_errors["example.com"] == "HTTP 403: origin [origin IP] rejected"
    cloudflare_sync.check_cloudflare_read(cf_state, T0)
    cloudflare_sync.check_cloudflare_read(cf_state, T0 + timedelta(minutes=5))
    assert not summaries(cf_state)
    cloudflare_sync.check_cloudflare_read(cf_state, T0 + timedelta(minutes=9))
    cloudflare_sync.check_cloudflare_read(cf_state, T0 + timedelta(minutes=14))
    alerts_ = summaries(cf_state)
    assert len(alerts_) == 1 and "«Main»" in alerts_[0] and "1 dominio(s)" in alerts_[0]
    assert "192.0.2.10" not in alerts_[0]
    cf_state.result["fail"] = False
    asyncio.run(cloudflare_sync.refresh_cloudflare(cf_state, alert=False))
    assert "example.com" in cf_state.cf_ok_at and "example.com" not in cf_state.cf_sync_errors
    cloudflare_sync.check_cloudflare_read(cf_state, T0 + timedelta(minutes=20))
    assert summaries(cf_state)[0] == "Cloudflare vuelve a poder leerse con la credencial «Main» (falló durante 20 min)"


def test_cloudflare_html_error_page_does_not_stop_the_read(cf_state, monkeypatch):
    """A 5xx answered with an HTML page (not JSON) counts as that domain failing, not as a crash."""
    import json as _json

    async def html_page(token, zone_id):
        raise _json.JSONDecodeError("Expecting value", "<html>502 Bad Gateway</html>", 0)
    monkeypatch.setattr(cloudflare_sync.cf, "list_records", html_page)
    asyncio.run(cloudflare_sync.refresh_cloudflare(cf_state, alert=False))
    assert "example.com" in cf_state.cf_sync_errors and cf_state.cf_sync_at is not None


def test_cloudflare_outage_alert_says_so_instead_of_blaming_the_token(cf_state, monkeypatch):
    async def outage(token, zone_id):
        raise cloudflare_sync.cf.CloudflareUnavailable(502)
    monkeypatch.setattr(cloudflare_sync.cf, "list_records", outage)
    asyncio.run(cloudflare_sync.refresh_cloudflare(cf_state, alert=False))
    assert "example.com" in cf_state.cf_outage
    cloudflare_sync.check_cloudflare_read(cf_state, T0)
    cloudflare_sync.check_cloudflare_read(cf_state, T0 + timedelta(minutes=9))
    (text,) = summaries(cf_state)
    assert text.startswith("La API de Cloudflare no responde") and "HTTP 502" in text
    assert "cloudflarestatus.com" in text and "revisa el token" not in text
    cf_state.result["fail"] = False
    monkeypatch.undo()
    monkeypatch.setattr(cloudflare_sync.cf, "list_records", lambda *a: asyncio.sleep(0, []))
    asyncio.run(cloudflare_sync.refresh_cloudflare(cf_state, alert=False))
    assert "example.com" not in cf_state.cf_outage


def test_cloudflare_outage_that_turns_into_a_token_error_alerts_again(cf_state, monkeypatch):
    async def outage(token, zone_id):
        raise cloudflare_sync.cf.CloudflareUnavailable(502)
    monkeypatch.setattr(cloudflare_sync.cf, "list_records", outage)
    asyncio.run(cloudflare_sync.refresh_cloudflare(cf_state, alert=False))
    cloudflare_sync.check_cloudflare_read(cf_state, T0)
    cloudflare_sync.check_cloudflare_read(cf_state, T0 + timedelta(minutes=9))

    async def rejected(token, zone_id):
        raise RuntimeError("Cloudflare: Invalid token")
    monkeypatch.setattr(cloudflare_sync.cf, "list_records", rejected)
    asyncio.run(cloudflare_sync.refresh_cloudflare(cf_state, alert=False))
    cloudflare_sync.check_cloudflare_read(cf_state, T0 + timedelta(minutes=10))
    texts = summaries(cf_state)
    assert len(texts) == 2 and "revisa el token" in texts[0] and texts[1].startswith("La API de Cloudflare no responde")


def test_cloudflare_read_without_alerts_from_the_cli(cf_state):
    for _ in range(2):
        asyncio.run(cloudflare_sync.refresh_cloudflare(cf_state, alert=False))
    assert not alerts.active(cf_state, "cf_read:") and not summaries(cf_state)
    asyncio.run(cloudflare_sync.refresh_cloudflare(cf_state))  # the panel's loop does alert (from 8 min)
    assert alerts.active(cf_state, "cf_read:")


def test_health_fails_after_15_min_of_failed_cloudflare_reads(cf_state):
    cf_state.dns_checked_at = cf_state.cf_sync_at = T0
    cf_state.cf_ok_at["example.com"] = T0 - timedelta(hours=20)
    assert heartbeat.health(cf_state, T0)[0]  # an old good read is not a failure: they are daily
    cf_state.cf_failing_since["example.com"] = T0 - timedelta(minutes=10)
    assert heartbeat.health(cf_state, T0)[0]
    cf_state.cf_failing_since["example.com"] = T0 - timedelta(minutes=16)
    ok, messages = heartbeat.health(cf_state, T0)
    assert not ok and messages[0] == "la lectura de Cloudflare lleva más de 15 min fallando"
    assert heartbeat.liveness(cf_state, T0) == []  # the loop itself is alive


# ---------------------------------------------------------------- 4. /healthz

def test_healthz_offline_and_grace_answer_200(client, monkeypatch):
    state = client.app.state.mc
    state.dns_checked_at = None
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["ok"] and r.json()["stale"] == []
    monkeypatch.setenv("MULTICDN_OFFLINE", "0")
    state.started_at = datetime.now(UTC) - timedelta(minutes=1)
    assert client.get("/healthz").status_code == 200


def test_healthz_503_when_dns_loop_stopped_not_for_cloudflare_errors(cf_state, monkeypatch):
    monkeypatch.setenv("MULTICDN_OFFLINE", "0")
    from fastapi.testclient import TestClient
    tc = TestClient(app_main.app)
    now = datetime.now(UTC)
    cf_state.started_at = now - timedelta(minutes=30)
    cf_state.engine_ok_at = now
    cf_state.dns_checked_at = now - timedelta(minutes=10)
    cf_state.cf_sync_at = now
    r = tc.get("/healthz")
    assert r.status_code == 503 and r.json() == {"ok": False, "stale": ["dns"], "feed": False,
                                                 "dns_checked_at": r.json()["dns_checked_at"]}
    cf_state.dns_checked_at = now
    cf_state.cf_sync_errors["example.com"] = "HTTP 403: token rejected"
    cf_state.cf_failing_since["example.com"] = now - timedelta(hours=1)
    r = tc.get("/healthz")
    assert r.status_code == 200 and r.json()["ok"]
    assert "HTTP 403" not in r.text and "token" not in r.text
