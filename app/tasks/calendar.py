"""Reads the match calendar, each source at its own pace."""

from __future__ import annotations

import json
import logging
from contextlib import suppress

from .. import alerts
from ..i18n import tn
from ..signals import calendar as match_calendar
from ..state import State

log = logging.getLogger("multicdn")


CALENDAR_READS = {"ESPN": ("calendar_read:espn", match_calendar.ESPN_EVERY),
                  "football-data.org": ("calendar_read:football_data", match_calendar.FD_EVERY)}


def calendar_read(state: State, source: str) -> match_calendar.SourceCache:
    """The last read of a source survives restarts, so a restart does not ask it again."""
    if source not in state.calendar_reads:
        key, every = CALENDAR_READS[source]
        raw = state.events.get_value(key)
        try:
            cache = match_calendar.SourceCache.from_json(every, json.loads(raw)) if raw else None
        except Exception:  # a damaged row: start again rather than stop the calendar
            log.warning("calendar: ignoring a damaged %s row", key)
            cache = None
        state.calendar_reads[source] = cache or match_calendar.SourceCache(every)
    return state.calendar_reads[source]


def forget_calendar_read(state: State, source: str) -> None:
    """Next refresh asks the source again (e.g. a new football-data.org key)."""
    state.calendar_reads.pop(source, None)
    key, _every = CALENDAR_READS[source]
    state.events.set_value(key, "")


def save_calendar_reads(state: State) -> None:
    for source, cache in state.calendar_reads.items():
        state.events.set_value(CALENDAR_READS[source][0], json.dumps(cache.to_json()))


async def refresh_calendar(state: State) -> None:
    """One at a time: the hourly loop and the settings routes never ask a source twice."""
    async with state.calendar_lock:
        await _refresh_calendar(state)


async def _refresh_calendar(state: State) -> None:
    try:
        espn, fd = calendar_read(state, "ESPN"), calendar_read(state, "football-data.org")
        try:
            # Each attempt is saved before its request (before=): if saving fails, nothing is asked.
            state.calendar = await match_calendar.fetch_calendar(
                state.http, football_data_token=state.secrets.get("football_data_token"), espn=espn,
                football_data=fd, before=lambda: save_calendar_reads(state))
        finally:
            with suppress(Exception):
                save_calendar_reads(state)
        state.calendar_error = None
        alerts.clear(state, "calendar", tn("Match calendar available again"))
        for source, result in state.calendar.sources.items():
            key = f"calendar_source:{source}"
            if result == "ok":
                alerts.clear(state, key, lambda lasted, source=source: tn(
                    "Calendar: {source} is responding again (failing for {minutes} min)",
                    source=source, minutes=alerts.minutes(lasted)))
            elif calendar_read(state, source).failures < 2:
                continue  # alert once the retry has failed too
            elif source == "ESPN":  # the only source with LaLiga Hypermotion
                alerts.problem(state, key, tn(
                    "Calendar: ESPN is not responding ({result}); LaLiga Hypermotion matches are not covered "
                    "(football-data.org only has LaLiga)", result=result[:120]))
            else:
                alerts.problem(state, key, tn("Calendar: {source} is not responding ({result}); using the other source",
                                              source=source, result=result[:120]))
    except Exception as exc:  # fuente no oficial: si cae se sigue con el feed de bloqueos
        state.calendar_error = f"{type(exc).__name__}: {exc}"
        log.warning("match calendar unavailable: %s", state.calendar_error)
        alerts.problem(state, "calendar", tn("Match calendar unavailable ({error}): the preventive policy only uses "
                                             "the feed", error=type(exc).__name__))
