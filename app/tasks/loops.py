"""Runs background tasks: one-off (spawn) and periodic (_loop)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable

log = logging.getLogger("multicdn")


FALLBACK_WAIT = 90  # seconds, if an adaptive interval cannot be computed
_background: set[asyncio.Task] = set()


def spawn(coro) -> asyncio.Task:
    """create_task that keeps a reference until it ends: the event loop holds only a weak one,
    so an unreferenced task can be collected before it finishes."""
    task = asyncio.create_task(coro)
    _background.add(task)
    task.add_done_callback(_background.discard)
    return task


async def _delayed_loop(delay: int, interval: float | Callable[[], float], fn, *args) -> None:
    await asyncio.sleep(delay)  # no competir con el arranque
    await _loop(interval, fn, *args)


async def _loop(interval: float | Callable[[], float], fn: Callable[..., Awaitable[object]], *args: object) -> None:
    """interval: seconds, or a callable that returns them after each run (adaptive interval)."""
    while True:
        try:
            await fn(*args)
        except Exception:
            log.exception("background task %s failed", getattr(fn, "__name__", fn))
        try:
            wait = interval() if callable(interval) else interval
        except Exception:
            log.exception("interval of background task %s failed", getattr(fn, "__name__", fn))
            wait = FALLBACK_WAIT
        await asyncio.sleep(wait)
