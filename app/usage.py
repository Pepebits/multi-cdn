"""Usage of each backup CDN account this month against what its plan includes.

Neither Gcore nor Fastly stops serving past the allowance: both charge the card on file
automatically. So the panel says how close each account is, alerts at 70 %, 90 % and 100 % (once
per month and level), and on a published plan estimates what is being charged beyond it.

- Published plan: the allowance and prices each CDN publishes (checked December 2026).
- Custom plan (a contract or package): the allowance typed in Settings, no price estimate.

Fastly also charges per TLS domain beyond the 5 included, every month, whether the domain gets
traffic or not: a hostname prepared on Fastly costs even while Cloudflare serves it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx

from . import i18n
from .i18n import N_, tn
from .providers import backups

THRESHOLDS = (70, 90, 100)
GB = 1000**3  # los proveedores facturan en unidades decimales
MILLION = 1_000_000


@dataclass(frozen=True)
class Prices:
    currency: str
    per_gb: float
    per_million_requests: float
    per_tls_domain: float | None = None   # a month


@dataclass(frozen=True)
class Published:
    name: str                 # N_ string
    traffic_gb: int
    requests: int
    tls_domains: int | None
    prices: Prices
    source: str


PUBLISHED: dict[str, Published] = {
    # https://docs.gcore.com/cdn/cdn-packages · https://gcore.com/pricing/cdn (VAT excluded)
    "gcore": Published(N_("Pay as you go"), 1000, 1000 * MILLION, None, Prices("€", 0.01, 0.75),
                       "https://gcore.com/pricing/cdn"),
    # https://www.fastly.com/pricing (North America and Europe; Asia and elsewhere cost more)
    "fastly": Published(N_("Free allowance, then usage-based"), 100, 1 * MILLION, 5, Prices("$", 0.12, 1.0, 20.0),
                        "https://www.fastly.com/pricing"),
}

# Settings: <provider>_plan (0 published, 1 custom) and the custom allowance.
CUSTOM_KEYS = ("quota_gb", "requests_m", "tls_domains")


@dataclass(frozen=True)
class Allowance:
    traffic_gb: int
    requests: int | None
    tls_domains: int | None
    prices: Prices | None     # None on a custom plan: the contract says
    custom: bool


def allowance(events, provider: str) -> Allowance:
    pub = PUBLISHED[provider]
    custom = events.get_setting(f"{provider}_plan")
    if events.get_value(f"{provider}_plan") is None and provider == "gcore":
        # Before plans, Gcore's quota was the only setting: a changed one means a custom plan.
        custom = events.get_value("gcore_quota_gb") not in (None, str(pub.traffic_gb))
    if not custom:
        return Allowance(pub.traffic_gb, pub.requests, pub.tls_domains, pub.prices, False)
    tls = events.get_setting(f"{provider}_tls_domains") if pub.tls_domains is not None else None
    return Allowance(events.get_setting(f"{provider}_quota_gb"), events.get_setting(f"{provider}_requests_m") * MILLION,
                     tls, None, True)


def money(amount: float, currency: str, lang: str | None = None) -> str:
    """An amount as people read it in that language: $1,234.50 / 1.234,50 $ is not what Fastly
    writes, so only the separators change ($0,12 in Spanish, $0.12 in English)."""
    text = f"{amount:,.2f}"
    if (lang or i18n.ui_lang()) == "es":
        text = text.replace(",", " ").replace(".", ",").replace(" ", ".")
    return f"{currency}{text}" if currency == "$" else f"{text} {currency}"


@dataclass
class Usage:
    provider: str
    credential_id: int
    label: str
    month: str                     # AAAA-MM
    allowance: Allowance
    total: int = 0                 # bytes counted against the allowance
    sent: int = 0
    upstream: int | None = None    # fetched from the origin (Gcore counts it too)
    requests: int | None = None
    by_resource: dict = field(default_factory=dict)
    resources: int | None = None
    max_resources: int | None = None
    tls_domains: int | None = None
    checked_at: datetime | None = None
    error: str | None = None

    @property
    def quota_gb(self) -> int:
        return self.allowance.traffic_gb

    @property
    def percent(self) -> float:
        return 100 * self.total / (self.quota_gb * GB) if self.quota_gb else 0.0

    @property
    def requests_percent(self) -> float | None:
        if self.requests is None or not self.allowance.requests:
            return None
        return 100 * self.requests / self.allowance.requests

    @property
    def tls_over(self) -> int:
        if self.tls_domains is None or self.allowance.tls_domains is None:
            return 0
        return max(0, self.tls_domains - self.allowance.tls_domains)

    @property
    def over_plan(self) -> bool:
        return self.percent > 100 or (self.requests_percent or 0) > 100 or self.tls_over > 0

    @property
    def extra_cost(self) -> float | None:
        """Estimated charge beyond the allowance this month (published plans only)."""
        p = self.allowance.prices
        if p is None:
            return None
        cost = max(0, self.total / GB - self.quota_gb) * p.per_gb
        if self.requests is not None and self.allowance.requests:
            cost += max(0, self.requests - self.allowance.requests) / MILLION * p.per_million_requests
        if p.per_tls_domain:
            cost += self.tls_over * p.per_tls_domain
        return cost

    @property
    def extra_cost_text(self) -> str | None:
        cost = self.extra_cost
        return money(cost, self.allowance.prices.currency) if cost and self.allowance.prices else None


def human(n: int) -> str:
    for unit, size in (("TB", 1000**4), ("GB", GB), ("MB", 1000**2), ("KB", 1000)):
        if n >= size:
            return f"{n / size:.1f} {unit}".replace(".", ",")
    return f"{n} B"


def human_count(n: int) -> str:
    if n >= MILLION and n % MILLION == 0:
        return f"{n // MILLION:,} M".replace(",", ".")
    if n >= MILLION:
        return f"{n / MILLION:.1f} M".replace(".", ",")
    return f"{n:,}".replace(",", ".")


def month_start(now: datetime) -> datetime:
    return now.astimezone(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)


async def refresh_usage(state, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    usage = {}
    for provider in backups.BACKUPS:
        adapter = backups.adapter(provider)
        if not hasattr(adapter, "usage"):
            continue
        plan = allowance(state.events, provider)
        for cred in state.creds.list(provider):
            u = Usage(provider, cred.id, cred.label, f"{now:%Y-%m}", plan, checked_at=now)
            token = state.creds.secret(cred.id)
            try:
                if not token:
                    raise RuntimeError(tn("the credential cannot be decrypted"))
                got = await adapter.usage(token, month_start(now), now)
                for key, value in got.items():
                    setattr(u, key, value)
            except (RuntimeError, httpx.HTTPError) as exc:
                u.error = str(exc) or type(exc).__name__
            usage[cred.id] = u
            if not u.error:
                _alert(state, u)
    state.usage = usage


def _level(state, key: str, month: str, percent: float) -> int | None:
    """The threshold just passed, if it was not alerted this month yet."""
    last_month, _, last_level = (state.events.get_value(key) or "").partition(":")
    sent = int(last_level) if last_month == month and last_level.isdigit() else 0
    level = max((t for t in THRESHOLDS if percent >= t), default=0)
    return level if level > sent else None


def _alert(state, u: Usage) -> None:
    cdn = backups.label(u.provider)
    p = u.allowance.prices
    key = f"{u.provider}_usage_alert:{u.credential_id}"
    if (level := _level(state, key, u.month, u.percent)) is not None:
        summary = tn("{cdn} traffic («{label}») at {percent} % of the monthly quota: {used} of {quota} GB",
                     cdn=cdn, label=u.label, percent=f"{u.percent:.0f}", used=human(u.total), quota=u.quota_gb)
        if p:
            summary += " · " + tn("beyond it {cdn} charges about {price} per GB to the card on file", cdn=cdn,
                                  price=money(p.per_gb, p.currency, i18n.notify_lang()))
        state.events.add(actor="auto", kind="alert", summary=summary)
        state.events.set_value(key, f"{u.month}:{level}")
    rp = u.requests_percent
    rkey = f"{u.provider}_requests_alert:{u.credential_id}"
    if rp is not None and u.requests is not None and (level := _level(state, rkey, u.month, rp)) is not None:
        summary = tn("{cdn} requests («{label}») at {percent} % of the monthly quota: {used} of {quota}",
                     cdn=cdn, label=u.label, percent=f"{rp:.0f}", used=human_count(u.requests),
                     quota=human_count(u.allowance.requests or 0))
        if p:
            summary += " · " + tn("beyond it {cdn} charges about {price} per million", cdn=cdn,
                                  price=money(p.per_million_requests, p.currency, i18n.notify_lang()))
        state.events.add(actor="auto", kind="alert", summary=summary)
        state.events.set_value(rkey, f"{u.month}:{level}")
    tkey = f"{u.provider}_tls_alert:{u.credential_id}"
    if u.tls_over and state.events.get_value(tkey) != str(u.tls_domains):
        summary = tn("{cdn} («{label}»): {used} TLS domains, {included} included in the plan", cdn=cdn, label=u.label,
                     used=u.tls_domains, included=u.allowance.tls_domains)
        if p and p.per_tls_domain:
            summary += " · " + tn("each extra one costs about {price} a month, with or without traffic",
                                  price=money(p.per_tls_domain, p.currency, i18n.notify_lang()))
        state.events.add(actor="auto", kind="alert", summary=summary)
        state.events.set_value(tkey, str(u.tls_domains))
    if u.max_resources and u.resources is not None and u.resources >= u.max_resources - 2:
        rkey = f"{u.provider}_resources_alert:{u.credential_id}"
        if state.events.get_value(rkey) != str(u.resources):
            state.events.add(actor="auto", kind="alert",
                             summary=tn("{cdn} («{label}»): {used} of {max} CDN resources used", cdn=cdn,
                                        label=u.label, used=u.resources, max=u.max_resources))
            state.events.set_value(rkey, str(u.resources))
