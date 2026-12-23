"""The table of periodic tasks (app/tasks/schedule.py) and how it starts them."""

import asyncio

from app.tasks import schedule


def test_starts_each_task_with_its_delay_and_interval(monkeypatch):
    calls = []

    async def loop(interval, fn, *args):
        calls.append(("now", interval() if callable(interval) else interval, fn, args))

    async def delayed(delay, interval, fn, *args):
        calls.append((delay, interval() if callable(interval) else interval, fn, args))
    monkeypatch.setattr(schedule, "_loop", loop)
    monkeypatch.setattr(schedule, "_delayed_loop", delayed)

    async def one(state): ...
    async def two(state): ...
    monkeypatch.setattr(schedule, "PERIODIC", (
        schedule.Periodic(one, 60), schedule.Periodic(two, lambda state: state["wait"], delay=15)))

    async def main():
        await asyncio.gather(*schedule.start({"wait": 90}))
    asyncio.run(main())
    assert calls == [("now", 60, one, ({"wait": 90},)), (15, 90, two, ({"wait": 90},))]


def test_every_task_is_listed_once():
    runs = [p.run for p in schedule.PERIODIC]
    assert len(runs) == len(set(runs)) == 17
