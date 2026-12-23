"""Calendario con dos fuentes: ESPN (Primera y Segunda) y football-data.org (Primera)."""

import asyncio
from datetime import UTC, datetime

import httpx
import pytest

from app.signals import calendar

NOW = datetime(2026, 11, 8, 12, tzinfo=UTC)


def espn_event(date, home, away, status="STATUS_SCHEDULED"):
    return {"date": date, "status": {"type": {"name": status}}, "competitions": [{"competitors": [
        {"homeAway": "home", "team": {"displayName": home}}, {"homeAway": "away", "team": {"displayName": away}}]}]}


def fd_match(date, home, away, status="TIMED"):
    return {"utcDate": date, "status": status, "homeTeam": {"shortName": home}, "awayTeam": {"shortName": away}}


def client(espn_ok=True, fd_status=200, seen=None):
    def handler(request: httpx.Request):
        if request.url.host == "site.web.api.espn.com":
            league, month = request.url.path.split("/")[-2], request.url.params["dates"]
            if seen is not None:
                seen.append((league, month))
            if not espn_ok:
                return httpx.Response(403, text="<HTML>Access Denied</HTML>")
            events = []
            if league == "esp.1" and month == "202611":
                events = [espn_event("2026-11-08T20:00Z", "Atlético Madrid", "Barcelona"),
                          espn_event("2026-10-30T20:00Z", "Girona", "Elche")]  # outside the window
            if league == "esp.2" and month == "202611":
                events = [espn_event("2026-11-09T19:30Z", "Albacete", "Eibar")]
            return httpx.Response(200, json={"events": events})
        assert request.headers["X-Auth-Token"] == "fd-token"
        if seen is not None:
            seen.append(("football-data", request.url.params["dateFrom"]))
        return httpx.Response(fd_status, json={"matches": [
            fd_match("2026-11-08T20:00:00Z", "Atleti", "Barça"),            # mismo partido que en ESPN
            fd_match("2026-11-10T18:00:00Z", "Sevilla FC", "Betis"),        # solo en football-data
            fd_match("2026-11-11T18:00:00Z", "Girona", "Getafe", "POSTPONED"),
        ]})
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def fetch(now=NOW, cache=None, fd=None, **kw):
    async def run():
        async with client(**{k: v for k, v in kw.items() if k in ("espn_ok", "fd_status", "seen")}) as c:
            return await calendar.fetch_calendar(c, now, football_data_token=kw.get("token"), espn=cache,
                                                 football_data=fd)
    return asyncio.run(run())


def test_sources_are_merged_without_duplicates():
    cal = fetch(token="fd-token")
    assert [m.name for m in cal.matches] == ["Atlético Madrid – Barcelona", "Albacete – Eibar", "Sevilla FC – Betis"]
    assert cal.sources == {"ESPN": "ok", "football-data.org": "ok"}


def test_espn_is_read_once_a_day_one_request_per_league_and_month():
    from datetime import timedelta
    cache, seen = calendar.espn_cache(), []
    fetch(cache=cache, seen=seen)
    assert seen == [("esp.1", "202611"), ("esp.2", "202611")]
    for hours in (3, 6, 23):
        cal = fetch(now=NOW + timedelta(hours=hours), cache=cache, seen=seen)
    assert len(seen) == 2 and [m.name for m in cal.matches] == ["Atlético Madrid – Barcelona", "Albacete – Eibar"]
    fetch(now=NOW + timedelta(hours=24), cache=cache, seen=seen)
    assert len(seen) == 4


def test_football_data_is_read_every_8_hours_with_one_retry():
    from datetime import timedelta
    espn, fd, seen = calendar.espn_cache(), calendar.fd_cache(), []
    fetch(cache=espn, fd=fd, seen=seen, token="fd-token")
    for hours in (1, 4, 7):
        fetch(now=NOW + timedelta(hours=hours), cache=espn, fd=fd, seen=seen, token="fd-token")
    assert [s for s in seen if s[0] == "football-data"] == [("football-data", "2026-11-07")]
    cal = fetch(now=NOW + timedelta(hours=8), cache=espn, fd=fd, seen=seen, token="fd-token")
    assert len([s for s in seen if s[0] == "football-data"]) == 2 and cal.sources["football-data.org"] == "ok"
    fetch(now=NOW + timedelta(hours=16), cache=espn, fd=fd, seen=seen, token="fd-token", fd_status=500)
    fetch(now=NOW + timedelta(hours=17), cache=espn, fd=fd, seen=seen, token="fd-token", fd_status=500)
    cal = fetch(now=NOW + timedelta(hours=20), cache=espn, fd=fd, seen=seen, token="fd-token", fd_status=500)
    assert len([s for s in seen if s[0] == "football-data"]) == 4 and fd.failures == 2
    assert "Sevilla FC – Betis" in [m.name for m in cal.matches]  # the last good read still counts


def test_the_next_month_is_asked_only_when_the_window_reaches_it():
    assert calendar.espn_months(datetime(2026, 11, 8, tzinfo=UTC)) == ["202611"]
    assert calendar.espn_months(datetime(2026, 11, 26, tzinfo=UTC)) == ["202611", "202612"]
    assert calendar.espn_months(datetime(2026, 12, 1, tzinfo=UTC)) == ["202611", "202612"]  # yesterday


def espn_calls(seen):
    return [x for x in seen if x[0] != "football-data"]


def test_a_failed_read_is_retried_once_after_an_hour_then_tomorrow():
    from datetime import timedelta
    cache, seen = calendar.espn_cache(), []
    cal = fetch(cache=cache, seen=seen, espn_ok=False, token="fd-token")
    assert len(espn_calls(seen)) == 1 and cal.sources["ESPN"].startswith("HTTPStatusError") and cache.failures == 1
    fetch(now=NOW + timedelta(minutes=59), cache=cache, seen=seen, espn_ok=False, token="fd-token")
    assert len(espn_calls(seen)) == 1  # the retry waits an hour
    fetch(now=NOW + timedelta(hours=1), cache=cache, seen=seen, espn_ok=False, token="fd-token")
    assert len(espn_calls(seen)) == 2 and cache.failures == 2
    for hours in (2, 12, 24):
        fetch(now=NOW + timedelta(hours=hours), cache=cache, seen=seen, espn_ok=False, token="fd-token")
    assert len(espn_calls(seen)) == 2  # nothing more until a day after the retry
    cal = fetch(now=NOW + timedelta(hours=25), cache=cache, seen=seen, token="fd-token")
    assert len(espn_calls(seen)) == 4 and cal.sources["ESPN"] == "ok" and cache.failures == 0


def test_a_recent_espn_read_still_gives_a_calendar_when_espn_fails():
    from datetime import timedelta
    cache = calendar.espn_cache()
    fetch(cache=cache)
    cal = fetch(now=NOW + timedelta(hours=25), cache=cache, espn_ok=False)
    assert len(cal.matches) == 2 and cal.sources["ESPN"] != "ok"
    with pytest.raises(RuntimeError, match="ESPN"):
        fetch(now=NOW + timedelta(hours=80), cache=cache, espn_ok=False)  # too old to count
    again = calendar.SourceCache.from_json(calendar.ESPN_EVERY, cache.to_json())
    assert again == cache


def test_one_source_is_enough():
    cal = fetch(espn_ok=False, token="fd-token")
    assert [m.name for m in cal.matches] == ["Atleti – Barça", "Sevilla FC – Betis"]
    assert cal.sources["ESPN"].startswith("HTTPStatusError")
    cal = fetch(fd_status=403, token="fd-token")
    assert "rechazó la clave" in cal.sources["football-data.org"] and len(cal.matches) == 2


def test_no_source_raises():
    with pytest.raises(RuntimeError, match="ESPN"):
        fetch(espn_ok=False)


def test_panel_saves_the_key_encrypted_and_shows_sources(client, monkeypatch):
    from app.tasks import calendar as calendar_task
    state = client.app.state.mc

    async def fake_fetch(http, now=None, football_data_token=None, espn=None, football_data=None, before=None):
        assert football_data_token == "fd-token-123"
        return calendar.Calendar([], sources={"ESPN": "ok", "football-data.org": "ok"})
    monkeypatch.setattr(calendar_task.match_calendar, "fetch_calendar", fake_fetch)
    r = client.post("/ajustes/operacion/football-data", data={"token": "fd-token-123"}, follow_redirects=True)
    assert "Clave guardada y verificada" in r.text and "Responde" in r.text
    row = state.secrets.conn.execute("SELECT ciphertext FROM secrets WHERE name='football_data_token'").fetchone()
    assert b"fd-token-123" not in row[0]
    r = client.post("/ajustes/operacion/football-data/eliminar", follow_redirects=True)
    assert state.secrets.get("football_data_token") is None


def test_espn_alert_comes_after_the_failed_retry_and_says_hypermotion_is_not_covered(client, monkeypatch):
    from datetime import timedelta

    from app.tasks import calendar as calendar_task
    from app.problems import open_problems
    state = client.app.state.mc
    monkeypatch.setattr("app.firewall_status.read", lambda: None)
    clock = {"now": NOW, "ok": False}

    async def fake_espn(http, now):
        if not clock["ok"]:
            raise httpx.HTTPStatusError("403 Forbidden", request=httpx.Request("GET", "https://x"),
                                        response=httpx.Response(403))
        return []
    monkeypatch.setattr(calendar_task.match_calendar, "_espn", fake_espn)
    real = calendar_task.match_calendar.fetch_calendar
    monkeypatch.setattr(calendar_task.match_calendar, "fetch_calendar",
                        lambda http, football_data_token=None, espn=None, football_data=None, before=None: real(
                            http, clock["now"], football_data_token="fd-token", espn=espn, football_data=football_data, before=before))
    monkeypatch.setattr(calendar_task.match_calendar, "_football_data", lambda c, t, now: asyncio.sleep(0, []))

    def alerts_():
        return [e.summary for e in state.events.list(limit=10) if e.kind == "alert"]
    asyncio.run(calendar_task.refresh_calendar(state))
    assert not alerts_()  # first failure: the retry comes first
    clock["now"] = NOW + timedelta(hours=1)
    asyncio.run(calendar_task.refresh_calendar(state))
    clock["now"] = NOW + timedelta(hours=4)
    asyncio.run(calendar_task.refresh_calendar(state))
    assert len(alerts_()) == 1 and "Hypermotion no están cubiertos" in alerts_()[0]
    assert any(p.key == "calendar_source:ESPN" and p.href == "/ajustes/cambio#calendario"
               for p in open_problems(state))
    state.calendar_reads.clear()  # restart: the read state comes back from the database
    assert calendar_task.calendar_read(state, "ESPN").failures == 2
    clock["now"], clock["ok"] = NOW + timedelta(hours=26), True
    asyncio.run(calendar_task.refresh_calendar(state))
    assert alerts_()[0].startswith("Calendario: ESPN vuelve a responder")
    assert not any(p.key.startswith("calendar_source:") for p in open_problems(state))


def test_an_unexpected_error_uses_up_the_attempt_too():
    """A reshaped answer (TypeError, AttributeError…) counts as a failure: no read every hour."""
    from datetime import timedelta
    cache, calls = calendar.espn_cache(), []

    async def reshaped():
        calls.append(1)
        raise TypeError("'NoneType' object is not subscriptable")
    for hours in (0, 0.5, 1, 2, 3, 24):
        asyncio.run(cache.read(reshaped, NOW + timedelta(hours=hours)))
    assert len(calls) == 2 and cache.failures == 2 and cache.error.startswith("TypeError")
    asyncio.run(cache.read(reshaped, NOW + timedelta(hours=25)))
    assert len(calls) == 3


def test_the_attempt_is_saved_before_the_request():
    """A crash mid-request leaves a failed attempt saved, never a clean slate that asks again."""
    cache, saved = calendar.espn_cache(), []

    async def hangs():
        saved_row = saved[-1]
        assert saved_row["failures"] == 1 and saved_row["failed_at"]  # already on disk
        raise KeyboardInterrupt  # the process dies here
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(cache.read(hangs, NOW, before=lambda: saved.append(cache.to_json())))
    restarted = calendar.SourceCache.from_json(calendar.ESPN_EVERY, saved[-1])
    assert not restarted.due(NOW) and restarted.error == "interrupted before an answer"


def test_a_read_older_than_72_hours_no_longer_counts():
    from datetime import timedelta
    cache = calendar.espn_cache()
    fetch(cache=cache)
    assert len(fetch(now=NOW + timedelta(hours=71), cache=cache, espn_ok=False).matches) == 2
    with pytest.raises(RuntimeError):
        fetch(now=NOW + timedelta(hours=73), cache=cache, espn_ok=False)


def test_an_empty_recent_read_is_still_a_calendar():
    """Off-season: ESPN answered with no matches. A later failure must not make it "unavailable"."""
    from datetime import timedelta
    cache = calendar.espn_cache()
    cache.read_at, cache.matches = NOW, []
    cal = fetch(now=NOW + timedelta(hours=25), cache=cache, espn_ok=False)
    assert cal.matches == [] and cal.fetched_at == NOW


@pytest.mark.parametrize("raw", ["null", "[1, 2]", '{"failures": 1}', '{"read_at": "2026-11-08T12:00:00"}', "{"])
def test_a_damaged_saved_read_starts_again_instead_of_stopping_the_calendar(client, raw):
    from app.tasks import calendar as calendar_task
    state = client.app.state.mc
    state.calendar_reads.clear()
    state.events.set_value("calendar_read:espn", raw)
    cache = calendar_task.calendar_read(state, "ESPN")
    assert cache.read_at is None and cache.failures == 0


def test_concurrent_refreshes_ask_espn_once(client, monkeypatch):
    from app.tasks import calendar as calendar_task
    state = client.app.state.mc
    state.calendar_reads.clear()
    state.events.set_value("calendar_read:espn", "")
    calls = []

    async def slow_espn(http, now):
        calls.append(1)
        await asyncio.sleep(0.05)
        return []
    monkeypatch.setattr(calendar_task.match_calendar, "_espn", slow_espn)
    monkeypatch.setattr(state.secrets, "get", lambda key: None)

    async def both():
        await asyncio.gather(calendar_task.refresh_calendar(state), calendar_task.refresh_calendar(state))
    asyncio.run(both())
    assert len(calls) == 1


def test_saving_or_removing_the_football_data_key_does_not_ask_espn(client, monkeypatch):
    from app.tasks import calendar as calendar_task
    state = client.app.state.mc
    espn_calls = []

    async def espn(http, now):
        espn_calls.append(1)
        return []

    async def fd(http, token, now):
        return []
    monkeypatch.setattr(calendar_task.match_calendar, "_espn", espn)
    monkeypatch.setattr(calendar_task.match_calendar, "_football_data", fd)
    asyncio.run(calendar_task.refresh_calendar(state))
    assert len(espn_calls) == 1
    r = client.post("/ajustes/cambio/football-data", data={"token": "fd-token-123"}, follow_redirects=True)
    assert "Clave guardada y verificada" in r.text
    client.post("/ajustes/cambio/football-data/quitar", follow_redirects=True)
    assert len(espn_calls) == 1
