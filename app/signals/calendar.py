"""Calendario de partidos (señal preventiva S3).

Los bloqueos se ordenan durante los partidos de LaLiga (Primera y Segunda), así que una
ventana alrededor de cada partido permite pasar a Gcore antes de que lleguen y de que las
cachés DNS lo noten.

Fuentes:
  - ESPN (marcadores públicos, no oficiales, sin clave): Primera y Segunda.
  - football-data.org (API con clave gratuita): solo Primera en el plan gratuito.
Se unen: si un partido aparece en cualquiera de las dos, cuenta. Basta con que responda
una para tener calendario; el panel indica qué fuente falla.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx

from ..i18n import tn

# ESPN's CDN (Akamai, on site.api.espn.com) blocked the server's IP on 2 Dec 2026 after months of
# 20 requests every 3 h. Now: site.web.api.espn.com, one request per league for the whole month
# (?dates=YYYYMM), once a day; one retry an hour later if it fails, and nothing more until the
# next day. 2 requests a day (4 when the next 8 days cross into the next month).
SOURCE = "https://site.web.api.espn.com/apis/site/v2/sports/soccer/{league}/scoreboard"
ESPN_EVERY = timedelta(hours=24)
FD_EVERY = timedelta(hours=8)  # football-data.org does not block, but fixtures barely change either
RETRY_AFTER = timedelta(hours=1)
KEEP = timedelta(hours=72)  # a read this old still counts (the month's fixtures barely change)
COMPETITIONS = {"esp.1": "LaLiga", "esp.2": "LaLiga Hypermotion"}
SKIP_STATUS = {"STATUS_POSTPONED", "STATUS_CANCELED", "STATUS_ABANDONED", "STATUS_FORFEIT"}
DAYS_AHEAD = 8
MATCH_LENGTH = timedelta(hours=2, minutes=30)  # 90 min + descanso + añadido + margen


@dataclass(frozen=True)
class Match:
    competition: str
    home: str
    away: str
    kickoff: datetime
    status: str

    @property
    def name(self) -> str:
        return f"{self.home} – {self.away}"


@dataclass
class Calendar:
    matches: list[Match]
    fetched_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    sources: dict = field(default_factory=dict)  # fuente -> "ok" | error

    def active(self, now: datetime, lead: timedelta) -> Match | None:
        """Partido cuya ventana [inicio − lead, inicio + duración] incluye ahora."""
        for m in self.matches:
            if m.kickoff - lead <= now <= m.kickoff + MATCH_LENGTH:
                return m
        return None

    def upcoming(self, now: datetime) -> Match | None:
        return next((m for m in self.matches if m.kickoff > now), None)

    def is_stale(self, now: datetime | None = None) -> bool:
        """fetched_at is when its newest source was read (ESPN only daily): older than KEEP is stale."""
        return (now or datetime.now(UTC)) - self.fetched_at > KEEP


def parse_scoreboard(payload: dict, competition: str) -> list[Match]:
    matches = []
    for event in payload.get("events", []):
        status = event.get("status", {}).get("type", {}).get("name", "")
        if status in SKIP_STATUS:
            continue
        comp = (event.get("competitions") or [{}])[0]
        teams = {c.get("homeAway"): c.get("team", {}).get("displayName", "?") for c in comp.get("competitors", [])}
        kickoff = datetime.fromisoformat(event["date"].replace("Z", "+00:00"))
        matches.append(Match(competition, teams.get("home", "?"), teams.get("away", "?"), kickoff, status))
    return matches


FD_SOURCE = "https://api.football-data.org/v4/competitions/PD/matches"
FD_SKIP = {"POSTPONED", "CANCELLED", "SUSPENDED", "AWARDED"}


def parse_football_data(payload: dict) -> list[Match]:
    return [Match("LaLiga", m["homeTeam"].get("shortName") or m["homeTeam"].get("name", "?"),
                  m["awayTeam"].get("shortName") or m["awayTeam"].get("name", "?"),
                  datetime.fromisoformat(m["utcDate"].replace("Z", "+00:00")), m.get("status", ""))
            for m in payload.get("matches", []) if m.get("status") not in FD_SKIP]


@dataclass
class SourceCache:
    """Last read of one calendar source, kept between refreshes and restarts (settings row).
    A read every `every`; after a failure one retry RETRY_AFTER later, then wait `every`."""
    every: timedelta
    matches: list[Match] = field(default_factory=list)
    read_at: datetime | None = None    # last good read
    failed_at: datetime | None = None  # last failed attempt
    failures: int = 0                  # failed attempts in a row (the second one is the retry)
    error: str | None = None

    def due(self, now: datetime) -> bool:
        if self.failures == 0:
            return self.read_at is None or now - self.read_at >= self.every
        assert self.failed_at is not None
        if self.failures == 1:
            return now - self.failed_at >= RETRY_AFTER
        return now - self.failed_at >= self.every  # retry used up: wait a full period

    def usable(self, now: datetime) -> list[Match]:
        return self.matches if self.read_at and now - self.read_at < KEEP else []

    @property
    def status(self) -> str:
        return "ok" if self.failures == 0 and self.read_at else (self.error or "?")

    def recent(self, now: datetime) -> bool:
        return self.read_at is not None and now - self.read_at < KEEP

    async def read(self, fetch: Callable[[], Awaitable[list[Match]]], now: datetime,
                   before: Callable[[], None] | None = None) -> bool:
        """Calls fetch if due. Returns whether it asked the source.

        The attempt counts as failed until the answer arrives, and `before` saves that first: a
        crash or restart mid-request, or any unexpected error, can never mean asking again early."""
        if not self.due(now):
            return False
        if self.failures >= 2:  # a new period: the retry counter starts again
            self.failures = 0
        self.failed_at, self.failures, self.error = now, self.failures + 1, "interrupted before an answer"
        if before is not None:
            before()
        try:
            self.matches = await fetch()
            self.read_at, self.failures, self.failed_at, self.error = now, 0, None, None
        except Exception as exc:  # any failure (also a reshaped answer) uses up this attempt
            self.error = str(exc) if isinstance(exc, RuntimeError) else f"{type(exc).__name__}: {exc}"
        return True

    def to_json(self) -> dict:
        return {"read_at": self.read_at and self.read_at.isoformat(),
                "failed_at": self.failed_at and self.failed_at.isoformat(),
                "failures": self.failures, "error": self.error,
                "matches": [[m.competition, m.home, m.away, m.kickoff.isoformat(), m.status] for m in self.matches]}

    @classmethod
    def from_json(cls, every: timedelta, data: dict) -> SourceCache:
        """Raises ValueError on anything that is not a row this class wrote."""
        if not isinstance(data, dict):
            raise ValueError("not an object")

        def aware(v: str) -> datetime:
            moment = datetime.fromisoformat(v)
            if moment.tzinfo is None:
                raise ValueError("naive datetime")
            return moment

        def when(v: str | None) -> datetime | None:
            return aware(v) if v else None
        cache = cls(every, [Match(c, h, a, aware(k), st) for c, h, a, k, st in data.get("matches", [])],
                    when(data.get("read_at")), when(data.get("failed_at")), int(data.get("failures", 0)),
                    data.get("error"))
        if cache.failures and cache.failed_at is None:
            raise ValueError("failures without failed_at")
        return cache


def espn_cache() -> SourceCache:
    return SourceCache(ESPN_EVERY)


def fd_cache() -> SourceCache:
    return SourceCache(FD_EVERY)


def espn_months(now: datetime) -> list[str]:
    """Months covering yesterday to DAYS_AHEAD: one, or two at the end of a month."""
    return sorted({f"{now - timedelta(days=1):%Y%m}", f"{now + timedelta(days=DAYS_AHEAD):%Y%m}"})


async def _espn(client: httpx.AsyncClient, now: datetime) -> list[Match]:
    """One request per league and month. Any failed request fails the whole read."""
    start, end = now - timedelta(days=1), now + timedelta(days=DAYS_AHEAD + 1)
    found: dict[tuple, Match] = {}
    for league, label in COMPETITIONS.items():
        for month in espn_months(now):
            r = await client.get(SOURCE.format(league=league), params={"dates": month}, timeout=20)
            r.raise_for_status()
            for m in parse_scoreboard(r.json(), label):
                if start <= m.kickoff <= end:
                    found[(m.competition, m.home, m.away, m.kickoff)] = m
    return sorted(found.values(), key=lambda m: m.kickoff)


async def _football_data(client: httpx.AsyncClient, token: str, now: datetime) -> list[Match]:
    r = await client.get(FD_SOURCE, headers={"X-Auth-Token": token}, timeout=20, params={
        "dateFrom": f"{now - timedelta(days=1):%Y-%m-%d}", "dateTo": f"{now + timedelta(days=DAYS_AHEAD):%Y-%m-%d}"})
    if r.status_code in (401, 403):
        raise RuntimeError(tn("football-data.org rejected the key (HTTP {status})", status=r.status_code))
    r.raise_for_status()
    return parse_football_data(r.json())


def merge(primary: list[Match], extra: list[Match]) -> list[Match]:
    """Une las fuentes. Los nombres de equipo no coinciden entre ellas: un partido de la segunda
    fuente se añade solo si no hay ninguno de la misma competición a la misma hora."""
    seen = {(m.competition, m.kickoff) for m in primary}
    return sorted(primary + [m for m in extra if (m.competition, m.kickoff) not in seen], key=lambda m: m.kickoff)


async def fetch_calendar(client: httpx.AsyncClient, now: datetime | None = None,
                         football_data_token: str | None = None, espn: SourceCache | None = None,
                         football_data: SourceCache | None = None,
                         before: Callable[[], None] | None = None) -> Calendar:
    """Each source through its cache (fresh ones if none given): ESPN once a day, football-data.org
    every 8 h, each with one retry. A recent good read counts even if the last attempt failed."""
    now = now or datetime.now(UTC)
    espn = espn if espn is not None else espn_cache()
    used = [espn]
    await espn.read(lambda: _espn(client, now), now, before)
    sources = {"ESPN": espn.status}
    if football_data_token:
        fd = football_data if football_data is not None else fd_cache()
        await fd.read(lambda: _football_data(client, football_data_token, now), now, before)
        sources["football-data.org"] = fd.status
        used.append(fd)
    recent = [c for c in used if c.recent(now)]  # an empty read (off-season) is still data
    if not recent:
        raise RuntimeError("; ".join(f"{k}: {v}" for k, v in sources.items()))
    matches = [c.usable(now) for c in used]
    newest = max(c.read_at for c in recent if c.read_at)
    return Calendar(merge(*matches) if len(matches) == 2 else matches[0], fetched_at=newest, sources=sources)


async def fetch_past_laliga(client: httpx.AsyncClient, token: str, start: datetime, end: datetime) -> list[Match]:
    """Partidos de LaLiga de un periodo pasado (para las estadísticas): una sola petición."""
    r = await client.get(FD_SOURCE, headers={"X-Auth-Token": token}, timeout=30, params={
        "dateFrom": f"{start:%Y-%m-%d}", "dateTo": f"{end:%Y-%m-%d}"})
    r.raise_for_status()
    return parse_football_data(r.json())
