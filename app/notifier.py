"""Envío de alertas por Telegram y email a partir de los eventos del historial.

Qué se avisa:
  - cambios de CDN reales (no los simulados)
  - alertas (origen expuesto, bloqueos que empiezan o terminan, feed caído)
  - errores (conmutación o preparación fallida, renovación de certificado fallida)
  - seguridad (bloqueo por intentos fallidos)
  - preparación en Gcore y renovación de certificados correctas
Los avisos iguales se agrupan: el mismo texto no se repite en 10 minutos.
Los de inicio y fin de bloqueo tienen además un tope por dominio (BLOCK_BURST por hora): si el
estado va y viene, se avisa una vez de que se silencian y el resto queda solo en el historial.
"""

from __future__ import annotations

import asyncio
import logging
import smtplib
import ssl
import time
from email.message import EmailMessage
from types import SimpleNamespace
from urllib.parse import unquote, urlparse

import httpx

from . import alerts, event_codes, telegram
from .i18n import tn

log = logging.getLogger("multicdn.notify")
DEDUP_SECONDS = 600
BLOCK_BURST, BLOCK_WINDOW = 4, 3600
RETRY_DELAYS = (5, 30)  # seconds before the 2nd and 3rd attempt of a failed delivery
LATE_RETRY = 300  # one more attempt for switches and errors, the alerts that must not be lost
BLOCK_CODES = (event_codes.BLOCK_START, event_codes.BLOCK_END)
# Settings key of the Telegram message that said a domain's block started ("<chat>:<message id>"),
# so that the one about its end is a reply to it.
BLOCK_MESSAGE = "telegram_block:"
# Configuración que se avisa: la primera preparación y las renovaciones automáticas (una
# actualización la lanza el usuario, que ya lo ve en el panel).
NOTIFIED_CONFIG = (event_codes.BACKUP_PREPARED, event_codes.CERT_RENEWED, event_codes.WEEKLY_SUMMARY)
ICON = {"switch": "🔀", "alert": "⚠️", "error": "❌", "auth": "🔐", "config": "✅"}
ICON_BY_CODE = {event_codes.WEEKLY_SUMMARY: "📊", event_codes.BLOCK_END: "✅"}


CHANNEL_SECRETS = {"telegram": ("telegram_token", "telegram_chat_id"), "email": ("smtp_url", "alert_email_to")}


def failing_channels(state) -> list[str]:
    """Configured channels whose last delivery failed (a channel removed since does not count)."""
    return sorted(key.removeprefix("notify:") for key in alerts.active(state, "notify:")
                  if all(state.secrets.get(k) for k in CHANNEL_SECRETS.get(key.removeprefix("notify:"), ("-",))))


def should_notify(event: dict) -> bool:
    kind = event["kind"]
    if kind == "switch":
        return not event.get("simulated")
    if kind in ("alert", "error"):
        return True
    if kind == "auth":
        return event.get("code") == event_codes.LOGIN_LOCKED
    if kind == "config":
        return event.get("code") in NOTIFIED_CONFIG
    return False


def format_text(event: dict) -> tuple[str, str]:
    """Devuelve (asunto, cuerpo en texto plano)."""
    weekly = event.get("code") == event_codes.WEEKLY_SUMMARY
    icon = ICON_BY_CODE.get(event.get("code") or "") or ICON.get(event["kind"], "ℹ️")
    title = f"{icon} {event.get('domain') or 'Multi-CDN'}: {event['summary']}"
    lines = [title]
    if event.get("transition"):
        lines.append(tn("Switch: {transition}", transition=event["transition"]))
    for host, before, after in event.get("dns_diff") or []:
        lines.append(f"  {host}: {before} → {after}")
    if weekly:
        lines += event.get("signals") or []  # one line per domain, not "Signals: a · b"
        return title[:150], "\n".join(lines)
    if event.get("signals"):
        lines.append(tn("Signals: {signals}", signals=" · ".join(event["signals"])))
    lines.append(telegram.author(event))
    return title[:150], "\n".join(lines)


class Notifier:
    def __init__(self, secrets, client_factory=httpx.AsyncClient, events=None, retry_delays=RETRY_DELAYS,
                 late_retry: float = LATE_RETRY, track: bool = True):
        self.secrets = secrets
        self.client_factory = client_factory
        # Where to note an alert that could not be delivered (the history); None in tests.
        self.events = events
        self.retry_delays = retry_delays
        self.late_retry = late_retry
        # Keep "notify:<channel>" open problems (the panel; not the CLI, which only sends).
        self.track = track and events is not None
        self._tasks: set[asyncio.Task] = set()  # a task without a reference can be collected mid-send
        self._recent: dict[str, float] = {}
        self._block_sent: dict[str, list[float]] = {}  # dominio -> envíos de inicio/fin de bloqueo en la última hora

    # Llamado por EventStore.add (síncrono): programa el envío sin bloquear.
    def __call__(self, event: dict) -> None:
        if not should_notify(event):
            return
        key = f"{event.get('domain')}|{event['summary']}"
        now = time.monotonic()
        if now - self._recent.get(key, -DEDUP_SECONDS) < DEDUP_SECONDS:
            return
        self._recent[key] = now
        if event.get("code") in BLOCK_CODES:
            domain = event.get("domain") or ""
            if event["code"] == event_codes.BLOCK_START and self.track and self.events is not None:
                self.events.set_value(BLOCK_MESSAGE + domain, "")  # even if this one is muted or fails
            sent = [t for t in self._block_sent.get(domain, []) if now - t < BLOCK_WINDOW]
            self._block_sent[domain] = sent + [now]
            if len(sent) > BLOCK_BURST:
                return
            if len(sent) == BLOCK_BURST:
                event = {**event, "summary": tn(
                    "Block state keeps changing; block alerts for this domain are muted for 1 h (see the panel history)")}
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return  # fuera del servidor (CLI, scripts): sin envío
        task = loop.create_task(self.send(event))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def send(self, event: dict) -> dict[str, str]:
        subject, body = format_text(event)
        delays = self.retry_delays + ((self.late_retry,) if event["kind"] in ("switch", "error") else ())
        attempts = {}
        if self.secrets.get("telegram_token") and self.secrets.get("telegram_chat_id"):
            attempts["telegram"] = self._retry(lambda: self._telegram(event), delays)
        if self.secrets.get("smtp_url") and self.secrets.get("alert_email_to"):
            attempts["email"] = self._retry(lambda: asyncio.to_thread(self._email, subject, body), delays)
        # At once: one channel's retries (up to ~6 min for a switch) must not delay the other.
        results = dict(zip(attempts, await asyncio.gather(*attempts.values()), strict=True))
        for channel, outcome in results.items():
            lost = tn("Alert not delivered by {channel} ({error}): {summary}", channel=channel.capitalize(),
                      error=outcome, summary=event["summary"][:200])
            opened = self._track(channel, outcome, lost)
            if outcome != "ok":
                log.error("%s notification not sent: %s", channel, outcome)
                if self.events is not None and not opened:  # kind "verify" is never notified: no loop
                    self.events.add(actor="auto", kind="verify", domain=event.get("domain"), summary=lost)
        return results

    def _track(self, channel: str, outcome: str, lost: str = "") -> bool:
        """An open problem while a channel fails, so it shows in the panel and the heartbeat.
        True if that wrote the history entry for this failure (the first one of an outage)."""
        if not self.track:
            return False
        holder = SimpleNamespace(events=self.events)
        try:
            if outcome == "ok":
                alerts.clear(holder, f"notify:{channel}")
                return False
            # "verify": recorded, never notified (the channel is what fails)
            return alerts.problem(holder, f"notify:{channel}", lost, kind="verify", fingerprint=outcome)
        except Exception:
            log.exception("could not record the state of the %s channel", channel)
            return False

    async def _retry(self, attempt, delays=None) -> str:
        """Tries once and again after each delay; the last outcome."""
        outcome = await attempt()
        for delay in self.retry_delays if delays is None else delays:
            if outcome == "ok":
                break
            await asyncio.sleep(max(delay, getattr(outcome, "wait", 0)))  # Telegram may ask for longer
            outcome = await attempt()
        return outcome

    async def _telegram(self, event: dict) -> str:
        chat, code = self.secrets.get("telegram_chat_id"), event.get("code")
        key = BLOCK_MESSAGE + (event.get("domain") or "")
        reply_to = None
        if code == event_codes.BLOCK_END and self.track and self.events is not None:
            in_chat, _, number = (self.events.get_value(key) or "").rpartition(":")
            reply_to = int(number) if in_chat == str(chat) and number.isdigit() else None
        _subject, plain = format_text(event)
        outcome = await telegram.send(self.client_factory, self.secrets.get("telegram_token"), chat, event,
                                      plain.partition("\n")[0], plain, reply_to)
        if code == event_codes.BLOCK_START and outcome.message_id and self.track and self.events is not None:
            self.events.set_value(key, f"{chat}:{outcome.message_id}")
        return outcome

    def _email(self, subject: str, body: str) -> str:
        u = urlparse(self.secrets.get("smtp_url"))
        to = self.secrets.get("alert_email_to")
        sender = unquote(u.username) if u.username and "@" in unquote(u.username) else to
        # Una cabecera no admite saltos de línea (EmailMessage lanza ValueError): el asunto va en
        # una sola línea y el texto completo queda en el cuerpo.
        subject = " ".join(f"[Multi-CDN] {subject}".split())
        try:
            msg = EmailMessage()
            msg["Subject"], msg["From"], msg["To"] = subject, sender, to
            msg.set_content(body)
            port = u.port or (465 if u.scheme == "smtps" else 587)
            context = ssl.create_default_context()  # verifica certificado y nombre del servidor
            if u.scheme == "smtps":
                server = smtplib.SMTP_SSL(u.hostname, port, timeout=20, context=context)
            else:
                server = smtplib.SMTP(u.hostname, port, timeout=20)
            with server as s:
                if u.scheme == "smtp":
                    s.starttls(context=context)
                if u.username:
                    s.login(unquote(u.username), unquote(u.password or ""))
                s.send_message(msg)
            return "ok"
        except (smtplib.SMTPException, OSError) as exc:
            return type(exc).__name__
        except Exception as exc:  # nunca debe matar la tarea de envío sin dejar rastro
            log.exception("email notification failed")
            return type(exc).__name__
