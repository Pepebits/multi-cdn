"""Alerts by Telegram: format, length, refusals, waits, silence, replies and the weekly table."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser

import httpx
import pytest

from app import event_codes, notifier, summary, telegram
from app.db import EventStore

START, END = event_codes.BLOCK_START, event_codes.BLOCK_END


def ev(kind="alert", text="Bloqueo", **kw):
    return {"ts": "2026-12-22T23:20:00+00:00", "actor": "auto", "kind": kind, "summary": text, "domain": "example.com",
            "transition": None, "dns_diff": [], "signals": [], "simulated": False, "code": None} | kw


class Bot:
    """A fake Bot API: records the calls and answers what the test says (200 by default)."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, request):
        self.calls.append((request.url.path.rsplit("/", 1)[1], json.loads(request.content)))
        status, body = self.answers.pop(0) if self.answers else (200, {})
        return httpx.Response(status, json={"ok": status == 200, "result": {"message_id": 100 + len(self.calls)}} | body)

    def notifier(self, events=None, chat="42", **kw):
        secrets = {"telegram_token": "t", "telegram_chat_id": chat}
        return notifier.Notifier(secrets, events=events, retry_delays=(0, 0), late_retry=0,
                                 client_factory=lambda **k: httpx.AsyncClient(transport=httpx.MockTransport(self), **k), **kw)


class Parsed(HTMLParser):
    """Fails on a tag left open or closed out of order; `text` is what the reader sees."""

    def __init__(self, source):
        super().__init__()
        self.open, self.text = [], ""
        self.feed(source)
        self.close()
        assert not self.open, self.open

    def handle_starttag(self, tag, attrs): self.open.append(tag)
    def handle_endtag(self, tag): assert self.open.pop() == tag
    def handle_data(self, data): self.text += data


def test_message_has_the_local_time_and_the_dns_changes_folded():
    text = telegram.format_message(ev("switch", signals=["Movistar: bloqueada"], transition="CF → GCORE",
                                      dns_diff=[["example.com", "Cloudflare", "CNAME <x>"]]), "🔀 example.com: Cambio")
    assert text.startswith("<b>🔀 example.com: Cambio</b>\n") and "Movistar: bloqueada" in text
    assert "\n\n<blockquote expandable>example.com: Cloudflare → CNAME &lt;x&gt;</blockquote>\n\n<i>" in text
    assert "\n\n\n" not in text
    unix = int(datetime(2026, 12, 22, 23, 20, tzinfo=UTC).timestamp())
    assert f'<tg-time unix="{unix}" format="dt">' in text and "23:20 UTC</tg-time>" in text
    Parsed(text)


@pytest.mark.parametrize("filler", ["<&>", "😀", "ñandú "])
def test_long_alerts_fit_and_keep_their_tags_closed(filler):
    long = filler * 3000
    text = telegram.format_message(ev("error", signals=[long], dns_diff=[["h", long, long]], transition=long, actor=long), long)
    seen = Parsed(text).text
    assert len(seen.encode("utf-16-le")) // 2 <= telegram.LIMIT and "…" in seen and "\ufffd" not in seen


def test_a_refused_format_is_sent_again_as_plain_text():
    bot = Bot((400, {"description": "can't parse entities"}))
    assert asyncio.run(bot.notifier().send(ev(text="a <b> c"))) == {"telegram": "ok"}
    (_, first), (_, second) = bot.calls
    assert first["parse_mode"] == "HTML" and "parse_mode" not in second and "a <b> c" in second["text"]


def test_waits_as_long_as_telegram_asks(monkeypatch):
    slept = []

    async def sleep(seconds): slept.append(seconds)
    monkeypatch.setattr(notifier.asyncio, "sleep", sleep)
    bot = Bot((429, {"parameters": {"retry_after": 37}}), (500, {}))
    assert asyncio.run(bot.notifier().send(ev())) == {"telegram": "ok"}
    assert slept == [37, 0] and len(bot.calls) == 3


def test_only_alerts_with_nothing_to_do_are_silent():
    bot = Bot()
    n = bot.notifier()
    for event in (ev("config", code=event_codes.CERT_RENEWED), ev("config", code=event_codes.WEEKLY_SUMMARY),
                  ev("switch"), ev("error"), ev(code=START), ev(code=END)):
        asyncio.run(n.send(event))
    assert [c.get("disable_notification", False) for _, c in bot.calls] == [True, True, False, False, False, False]


def test_the_end_of_a_block_is_good_news_and_the_author_reads_well():
    text = lambda event: notifier.format_text(event)[1]
    assert text(ev(code=START)).startswith("⚠️") and text(ev(code=END)).startswith("✅")
    assert text(ev()).endswith("\nAutomático") and text(ev(actor="ana")).endswith("\nPor: ana")
    assert "</tg-time> · Automático</i>" in telegram.format_message(ev(), "x")


def _notify(n, event):
    async def run():
        n(event)
        await asyncio.gather(*n._tasks)
    asyncio.run(run())


def test_the_end_of_a_block_replies_to_its_start_even_after_a_restart(tmp_path):
    store, bot = EventStore(tmp_path / "e.db"), Bot()
    _notify(bot.notifier(store), ev(code=START))
    _notify(bot.notifier(store), ev(text="Otro dominio", domain="example.net", code=END))
    _notify(bot.notifier(store, chat="7"), ev(text="Fin en otro chat", code=END))
    _notify(bot.notifier(store), ev(text="Fin", code=END))
    assert [c.get("reply_parameters") for _, c in bot.calls] == [
        None, None, None, {"message_id": 101, "allow_sending_without_reply": True}]


def test_the_end_never_replies_to_an_older_block(tmp_path):
    store, bot = EventStore(tmp_path / "e.db"), Bot()
    _notify(bot.notifier(store), ev(code=START))
    bot.answers = [(500, {})] * 3
    _notify(bot.notifier(store), ev(text="Segundo bloqueo, no entregado", code=START))
    _notify(bot.notifier(store), ev(text="Fin", code=END))
    assert "reply_parameters" not in bot.calls[-1][1]


def _weekly(state):
    title, lines, table = summary.build(state, datetime(2026, 11, 23, 7, 30, tzinfo=UTC))
    return ev("config", title, domain=None, signals=lines, table=table, code=event_codes.WEEKLY_SUMMARY)


def test_weekly_summary_is_a_table_and_falls_back_to_a_message(client):
    event = _weekly(client.app.state.mc)
    bot = Bot()
    assert asyncio.run(bot.notifier().send(event)) == {"telegram": "ok"}
    [(method, call)] = bot.calls
    rich = call["rich_message"]["html"]
    assert method == "sendRichMessage" and call["disable_notification"] and call["rich_message"]["skip_entity_detection"]
    assert '<th align="left">Dominio</th><th align="right">Bloqueos</th>' in rich and rich.count("<tr>") == 3
    assert '<td align="left">example.net</td><td align="right">—</td>' in rich
    Parsed(rich)

    for status in (400, 404):
        bot = Bot((status, {}))
        assert asyncio.run(bot.notifier().send(event)) == {"telegram": "ok"}
        assert [m for m, _ in bot.calls] == ["sendRichMessage", "sendMessage"]
        assert "example.net: sin bloqueos" in bot.calls[1][1]["text"]


def test_weekly_table_counts_what_happened(client):
    from .test_summary import CF_IP, MONDAY, blocked_feed
    state = client.app.state.mc
    state.feed = blocked_feed(MONDAY)
    state.engine.remember_ips("example.com", [CF_IP], now=MONDAY - timedelta(days=6))
    _title, _lines, table = summary.build(state, MONDAY)
    assert ["example.com", "1", "3 h", "—"] in table["rows"] and ["example.net", "—", "—", "—"] in table["rows"]


def test_the_summary_reaches_the_listeners_with_its_table_but_it_is_not_stored(client):
    state, seen = client.app.state.mc, []
    state.events.listeners.append(seen.append)
    summary.send_if_due(state, datetime(2026, 11, 23, 7, 30, tzinfo=UTC))
    assert seen[0]["table"]["rows"] and datetime.fromisoformat(seen[0]["ts"]).tzinfo
    assert "table" not in vars(state.events.list(limit=1)[0])
