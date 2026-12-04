"""Free disk space: alert at 10 % free, again at 5 %, and a recovery message."""

import asyncio
from collections import namedtuple
from datetime import UTC, datetime

from app import alerts, disk, heartbeat, problems

Usage = namedtuple("Usage", "total used free")
NOW = datetime(2026, 12, 4, 12, tzinfo=UTC)


def at(free_pct):
    return lambda path: Usage(100, 100 - free_pct, free_pct)


def check(state, free_pct):
    asyncio.run(disk.check(state, NOW, usage=at(free_pct)))


def kinds(state):
    return [e.kind for e in state.events.list(limit=20) if e.kind != "auth"]  # the test client's login


def test_alerts_when_low_again_when_critical_and_on_recovery(client):
    state = client.app.state.mc
    check(state, 30)
    assert "disk" not in alerts.active(state) and not kinds(state)
    check(state, 9)
    check(state, 8)
    assert kinds(state) == ["alert"] and "9 %" in state.events.list(limit=1)[0].summary
    assert [p.severity for p in problems.open_problems(state, NOW) if p.key == "disk"] == ["warn"]
    check(state, 4)
    assert kinds(state) == ["alert", "alert"]
    assert [p.severity for p in problems.open_problems(state, NOW) if p.key == "disk"] == ["error"]
    check(state, 40)
    assert kinds(state)[0] == "config" and "disk" not in alerts.active(state)


def test_unreadable_disk_is_not_an_alert(client):
    state = client.app.state.mc

    def broken(path):
        raise OSError("no such device")
    asyncio.run(disk.check(state, NOW, usage=broken))
    assert "disk" not in alerts.active(state)


def test_heartbeat_fails_only_when_critical(client, monkeypatch):
    state = client.app.state.mc
    state.dns_checked_at = NOW
    monkeypatch.setattr(disk, "level", lambda usage=None: "low")
    failures, notes = heartbeat.checks(state, NOW)
    assert disk.LOW_TEXT in notes and disk.CRITICAL_TEXT not in failures
    monkeypatch.setattr(disk, "level", lambda usage=None: "critical")
    assert disk.CRITICAL_TEXT in heartbeat.checks(state, NOW)[0]


def test_no_repeat_around_the_thresholds_and_no_recovery_when_unreadable(client):
    state = client.app.state.mc
    for pct in (9, 11, 9, 11, 9):  # around 10 %: one alert, no recovery below 12 %
        check(state, pct)
    assert kinds(state) == ["alert"]
    check(state, 4)
    for pct in (6, 4, 6):  # critical once; better again is not a new alert
        check(state, pct)
    assert kinds(state) == ["alert", "alert"]

    def broken(path):
        raise OSError("no such device")
    asyncio.run(disk.check(state, NOW, usage=broken))
    assert "disk" in alerts.active(state) and kinds(state) == ["alert", "alert"]
    check(state, 13)
    assert kinds(state)[0] == "config"
