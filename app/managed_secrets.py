"""The secrets the panel manages and the variable of config/secrets.env behind each one."""

from __future__ import annotations

from .i18n import N_
from .providers import backups as backup_cdns

# Loose secrets: name -> (label, environment variable, description).
# Provider credentials (Cloudflare and the backup CDNs) are apart: see credentials.py.
CREDENTIALS: dict[str, tuple[str, str, str]] = {
    "telegram_token": (N_("Telegram bot token"), "TELEGRAM_BOT_TOKEN", N_("Bot created with @BotFather.")),
    "telegram_chat_id": (N_("Telegram chat ID"), "TELEGRAM_CHAT_ID", N_("Chat or group that receives the alerts.")),
    "smtp_url": (N_("SMTP server"), "SMTP_URL", N_("Format smtps://user:password@host:465")),
    "alert_email_to": (N_("Alert email"), "ALERT_EMAIL_TO", N_("Recipient of the email alerts.")),
    "football_data_token": (N_("football-data.org key"), "FOOTBALL_DATA_TOKEN", N_("Second source for the LaLiga calendar.")),
    "globalping_token": (N_("Globalping token"), "GLOBALPING_TOKEN", N_("Raises the hourly limit of the block checks. Optional.")),
    "heartbeat_url": (N_("External heartbeat URL"), "MULTICDN_HEARTBEAT_URL",
                      N_("Ping URL from healthchecks.io (or compatible). Set its period to 5 min and grace to 10 min there.")),
    "sentry_dsn": (N_("Error reporting DSN"), "MULTICDN_SENTRY_DSN",
                   N_("DSN of a Sentry or GlitchTip project (https://key@host/project).")),
}

# Provider tokens that can also come from config/secrets.env (synced at startup, see envfile).
ENV_TOKENS = {"cloudflare": "CLOUDFLARE_API_TOKEN", **{k: f"{k.upper()}_API_TOKEN" for k in backup_cdns.BACKUPS}}
