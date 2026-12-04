import asyncio
from datetime import UTC, datetime

from app import origin_health


def prober(results):
    seen = []

    async def fake(ip, hostname, headers):
        seen.append((ip, hostname, "X-Origin-Auth" in headers))
        return results.pop(0)
    return fake, seen


def alerts(state):
    return [e.summary for e in state.events.list(limit=20) if e.kind == "alert"]


def test_alerts_after_two_failures_and_on_recovery(make_client):
    client = make_client(ORIGIN_VPS1_IPV4="192.0.2.10")
    state = client.app.state.mc
    fake, seen = prober([(True, "HTTP 200"), (False, "no conecta (TimeoutError)"),
                         (False, "no conecta (TimeoutError)"), (False, "HTTP 502"), (True, "HTTP 200")])
    for _ in range(5):
        asyncio.run(origin_health.check(state, datetime.now(UTC), prober=fake))
        if len(seen) == 3:
            assert alerts(state) == ["El origen vps-1 no responde (example.com: no conecta (TimeoutError)); el problema no es el CDN"]
    assert seen[0] == ("192.0.2.10", "example.com", True)
    assert len(alerts(state)) == 2 and alerts(state)[0] == "El origen vps-1 responde de nuevo (example.com: HTTP 200)"
    assert "Responde" in client.get("/").text


def test_switch_failure_mentions_a_down_origin(make_client):
    client = make_client(ORIGIN_VPS1_IPV4="192.0.2.10")
    state = client.app.state.mc
    fake, _ = prober([(False, "HTTP 502")])
    asyncio.run(origin_health.check(state, datetime.now(UTC), prober=fake))
    assert "tampoco responde directamente: HTTP 502" in origin_health.down_note(state, "example.com")
    assert "No responde" in client.get("/").text


def test_origin_alert_survives_a_restart_without_repeating_and_recovers(make_client):
    from datetime import timedelta

    from app import alerts as open_alerts
    state = make_client(ORIGIN_VPS1_IPV4="192.0.2.10").app.state.mc
    now = datetime(2026, 12, 4, 12, tzinfo=UTC)
    answers = []

    async def prober(ip, hostname, headers):
        return answers.pop(0)
    servers = origin_health.targets(state)
    assert servers, "the test inventory has an origin to check"
    n = len(servers)

    def run(ok, t):
        answers.extend([(ok, "HTTP 200" if ok else "HTTP 502")] * n)
        asyncio.run(origin_health.check(state, t, prober=prober))

    def downs():
        return [e for e in state.events.list(limit=50) if "no responde" in e.summary]
    run(False, now)
    run(False, now + timedelta(minutes=2))
    assert len(downs()) == n
    state.origin_health.clear()  # restart
    run(False, now + timedelta(minutes=4))
    run(False, now + timedelta(minutes=6))
    assert len(downs()) == n  # not repeated
    run(True, now + timedelta(minutes=8))
    assert "responde de nuevo" in state.events.list(limit=1)[0].summary
    assert not open_alerts.active(state, "origin:")
