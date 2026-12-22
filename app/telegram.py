"""Alerts as Telegram messages: what they look like and how they are sent (Bot API).

An alert is an HTML message: title, switch, signals, the DNS changes folded, and its time, which
Telegram shows in the reader's time zone. The weekly summary is a rich message with a table (Bot API
10.1). Whatever Telegram refuses is sent again in a simpler form: an alert that looks plain is
better than one that never arrives.
"""

from __future__ import annotations

import html
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

import httpx

from . import event_codes
from .i18n import format_when, notify_lang, tn

LIMIT = 4096        # characters of a message, after its formatting is parsed (UTF-16 units)
TITLE_LIMIT = 1000
DETAIL_LIMIT = 2600  # signals and DNS changes; with the title, the switch and the footer, under LIMIT
MAX_ROWS = 100      # table rows of a rich message (Telegram allows 500 blocks)
MAX_WAIT = 3600     # the longest pause asked by Telegram that is followed
# Nothing to do about them: they arrive without sound.
SILENT = (event_codes.WEEKLY_SUMMARY, event_codes.CERT_RENEWED)


class Outcome(str):
    """"ok" or the reason of the failure, like the other channels, plus what Telegram answered."""

    status: int = 0
    wait: float = 0             # seconds Telegram asks to wait before trying again
    message_id: int | None = None


def _size(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def cut(text: str, limit: int) -> str:
    """At most `limit` characters as Telegram counts them, ending in "…" when something is left out."""
    if _size(text) <= limit:
        return text
    return text.encode("utf-16-le")[:(limit - 1) * 2].decode("utf-16-le", "ignore") + "…"


def _time(event: dict) -> datetime:
    try:
        return datetime.fromisoformat(event["ts"])
    except (KeyError, TypeError, ValueError):
        return datetime.now(UTC)


def author(event: dict) -> str:
    return tn("Automatic") if event["actor"] == "auto" else tn("By: {actor}", actor=event["actor"])


def format_message(event: dict, title: str) -> str:
    """The alert in Telegram's HTML. Texts are cut before adding the tags, never after: a message
    with a tag left open is refused. A blank line sets apart the DNS changes and the footer."""
    parts = [f"<b>{html.escape(cut(title, TITLE_LIMIT))}</b>"]
    if event.get("transition"):
        parts.append(html.escape(cut(tn("Switch: {transition}", transition=event["transition"]), 200)))
    left = DETAIL_LIMIT
    weekly = event.get("code") == event_codes.WEEKLY_SUMMARY
    if signals := event.get("signals"):
        text = cut("\n".join(signals) if weekly else tn("Signals: {signals}", signals=" · ".join(signals)), left)
        left -= _size(text)
        parts.append(html.escape(text))
    changes = "\n".join(f"{host}: {before} → {after}" for host, before, after in event.get("dns_diff") or [])
    if changes and left > 0:
        parts.append(f"\n<blockquote expandable>{html.escape(cut(changes, left))}</blockquote>")
    when = _time(event)
    by = "" if weekly else f' · {html.escape(cut(author(event), 100))}'
    parts.append(f'\n<i><tg-time unix="{int(when.timestamp())}" format="dt">{format_when(when, notify_lang())}</tg-time>{by}</i>')
    return "\n".join(parts)


def format_table(title: str, table: dict[str, Any]) -> str:
    """The weekly summary in Telegram's rich HTML: {"head": […], "rows": [[…]], "notes": […]}."""
    def cells(tag: str, row: Iterable[str]) -> str:
        return "".join(f'<{tag} align="{"right" if i else "left"}">{html.escape(c)}</{tag}>' for i, c in enumerate(row))
    out = [f"<p><b>{html.escape(cut(title, TITLE_LIMIT))}</b></p>", "<table bordered striped compact>",
           f"<tr>{cells('th', table['head'])}</tr>"]
    out += [f"<tr>{cells('td', row)}</tr>" for row in table["rows"]]
    out.append("</table>")
    if table["notes"]:
        out.append("<ul>" + "".join(f"<li>{html.escape(cut(n, 300))}</li>" for n in table["notes"]) + "</ul>")
    return "".join(out)


async def _call(client_factory, token: str, method: str, payload: dict) -> Outcome:
    try:
        async with client_factory(timeout=15) as c:
            r = await c.post(f"https://api.telegram.org/bot{token}/{method}", json=payload)
    except httpx.HTTPError as exc:
        return Outcome(type(exc).__name__)
    try:
        body = r.json()
    except ValueError:
        body = None
    body = body if isinstance(body, dict) else {}
    outcome = Outcome("ok" if r.status_code == 200 and body.get("ok") else f"HTTP {r.status_code}")
    outcome.status = r.status_code
    if outcome == "ok":
        outcome.message_id = (body.get("result") or {}).get("message_id")
    else:
        wait = (body.get("parameters") or {}).get("retry_after")
        outcome.wait = min(wait, MAX_WAIT) if isinstance(wait, (int, float)) else 0
    return outcome


async def send(client_factory, token: str, chat: str, event: dict, title: str, plain: str,
               reply_to: int | None = None) -> Outcome:
    """Sends one alert; `plain` is its text without formatting, the last resort."""
    common: dict[str, Any] = {"chat_id": chat}
    if event.get("code") in SILENT:
        common["disable_notification"] = True
    if reply_to is not None:
        common["reply_parameters"] = {"message_id": reply_to, "allow_sending_without_reply": True}
    table = event.get("table")
    if table and len(table["rows"]) <= MAX_ROWS:
        outcome = await _call(client_factory, token, "sendRichMessage", common | {
            "rich_message": {"html": format_table(title, table), "skip_entity_detection": True}})
        if outcome.status not in (400, 404):  # sent, or a failure that a simpler message would share
            return outcome
    message = common | {"link_preview_options": {"is_disabled": True}}
    outcome = await _call(client_factory, token, "sendMessage",
                          message | {"text": format_message(event, title), "parse_mode": "HTML"})
    if outcome.status == 400:
        outcome = await _call(client_factory, token, "sendMessage", message | {"text": cut(plain, LIMIT)})
    return outcome
