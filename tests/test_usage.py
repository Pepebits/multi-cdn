"""Consumo de los CDN de respaldo frente a su plan: avisos por umbral (una vez por mes), coste
estimado y su presentación en el panel."""

import asyncio
from datetime import UTC, datetime

from app import usage as gcore_usage
from app.providers import fastly, gcore

NOW = datetime(2026, 11, 20, 12, tzinfo=UTC)


def setup(state, monkeypatch, total, resources=2):
    async def traffic(token, start, end):
        assert start == datetime(2026, 11, 1, tzinfo=UTC)
        return {"total_bytes": total, "sent_bytes": total // 2, "upstream_bytes": total // 2, "by_resource": {33: total}}

    async def account_limits(token):
        return {"resources": resources, "max_resources": 30}
    monkeypatch.setattr(gcore, "traffic", traffic)
    monkeypatch.setattr(gcore, "account_limits", account_limits)


def alerts(state):
    return [e.summary for e in state.events.list(limit=20) if e.kind == "alert"]


def test_alerts_once_per_threshold_and_month(client, monkeypatch):
    state = client.app.state.mc
    state.creds.add("gcore", "Gcore", "gc-token-123456")
    setup(state, monkeypatch, 500 * 1000**3)
    asyncio.run(gcore_usage.refresh_usage(state, NOW))
    assert not alerts(state)
    setup(state, monkeypatch, 720 * 1000**3)
    asyncio.run(gcore_usage.refresh_usage(state, NOW))
    asyncio.run(gcore_usage.refresh_usage(state, NOW))
    assert len(alerts(state)) == 1 and "al 72 %" in alerts(state)[0]
    setup(state, monkeypatch, 950 * 1000**3)
    asyncio.run(gcore_usage.refresh_usage(state, NOW))
    assert len(alerts(state)) == 2 and "950,0 GB de 1000 GB" in alerts(state)[0]
    # mes nuevo: vuelve a avisar al pasar el umbral
    setup(state, monkeypatch, 950 * 1000**3)
    monkeypatch.setattr(gcore_usage, "month_start", lambda now: datetime(2026, 11, 1, tzinfo=UTC))
    asyncio.run(gcore_usage.refresh_usage(state, datetime(2026, 12, 2, tzinfo=UTC)))
    assert len(alerts(state)) == 3


def test_resource_limit_alert_and_panel(client, monkeypatch):
    state = client.app.state.mc
    cid = state.creds.add("gcore", "Gcore", "gc-token-123456")
    setup(state, monkeypatch, 6_900_000, resources=28)
    asyncio.run(gcore_usage.refresh_usage(state, NOW))
    assert any("28 de 30 recursos" in a for a in alerts(state))
    page = client.get("/ajustes/cuentas").text
    assert "6,9 MB de 1000 GB" in page and "recursos CDN 28 de 30" in page
    home = client.get("/").text
    assert "CDN de respaldo · este mes" in home and "28 / 30" in home
    plans = client.get("/ajustes/planes").text
    assert "Recursos CDN" in plans and "28 / 30" in plans and "Dentro del plan" in plans
    r = client.post("/ajustes/planes/cuota", data={"cdn": "gcore", "plan": "1", "quota_gb": "500"}, follow_redirects=True)
    assert "Plan de Gcore guardado: 500 GB" in r.text and state.events.get_setting("gcore_quota_gb") == 500
    assert gcore_usage.allowance(state.events, "gcore").custom
    assert cid in state.usage


def test_human_sizes():
    assert gcore_usage.human(6_868_856) == "6,9 MB" and gcore_usage.human(1_200 * 1000**3) == "1,2 TB"


def fastly_usage(monkeypatch, gb, requests, tls):
    async def usage(token, start, end):
        return {"total": gb * 1000**3, "sent": gb * 1000**3, "requests": requests, "tls_domains": tls}
    monkeypatch.setattr(fastly, "usage", usage)


def test_fastly_alerts_on_traffic_requests_and_tls_domains_with_the_cost(client, monkeypatch):
    state = client.app.state.mc
    state.creds.add("fastly", "Fastly", "fa-token-123456")
    fastly_usage(monkeypatch, 50, 200_000, 5)
    asyncio.run(gcore_usage.refresh_usage(state, NOW))
    assert not alerts(state)
    fastly_usage(monkeypatch, 150, 1_500_000, 7)
    asyncio.run(gcore_usage.refresh_usage(state, NOW))
    got = alerts(state)
    assert any("Tráfico de Fastly" in a and "al 150 %" in a and "$0,12 por GB" in a for a in got)
    assert any("Peticiones de Fastly" in a and "1,5 M de 1 M" in a for a in got)
    assert any("7 dominios TLS, 5 incluidos" in a and "$20,00 al mes" in a for a in got)
    u = next(iter(state.usage.values()))
    assert u.extra_cost == 50 * 0.12 + 0.5 * 1.0 + 2 * 20.0  # 46.50
    page = client.get("/ajustes/cuentas").text
    assert "Dominios TLS 7 de 5" in page and "$46,50" in page
    home = client.get("/").text
    assert "CDN de respaldo · este mes" in home and "~$46,50 de más este mes" in home
    plans = client.get("/ajustes/planes").text
    assert "Por encima del plan" in plans and "~$46,50" in plans and "7 / 5" in plans
    asyncio.run(gcore_usage.refresh_usage(state, NOW))
    assert len(alerts(state)) == len(got)  # nothing repeated


def test_a_custom_plan_uses_its_allowance_and_no_estimate(client, monkeypatch):
    state = client.app.state.mc
    state.creds.add("fastly", "Fastly", "fa-token-123456")
    r = client.post("/ajustes/planes/cuota", data={"cdn": "fastly", "plan": "1", "quota_gb": "1000",
                                                   "requests_m": "50", "tls_domains": "20"}, follow_redirects=True)
    assert "Plan de Fastly guardado: 1000 GB" in r.text
    fastly_usage(monkeypatch, 150, 1_500_000, 7)
    asyncio.run(gcore_usage.refresh_usage(state, NOW))
    u = next(iter(state.usage.values()))
    assert u.allowance.custom and u.percent == 15 and u.extra_cost is None and not alerts(state)
    page = client.get("/ajustes/planes").text
    assert 'id="plan-fastly"' in page and 'value="20"' in page and "Plan propio" in page
    assert "Cargo estimado" not in page  # a custom plan has no estimate


def test_a_changed_gcore_quota_from_before_plans_counts_as_custom(client):
    state = client.app.state.mc
    assert not gcore_usage.allowance(state.events, "gcore").custom
    state.events.set_setting("gcore_quota_gb", 3000)
    a = gcore_usage.allowance(state.events, "gcore")
    assert a.custom and a.traffic_gb == 3000


def test_preparing_on_fastly_warns_about_paid_tls_domains(client, monkeypatch):
    from app import backup_setup
    state = client.app.state.mc
    lines = []

    class Job:
        def log(self, text, level="info"):
            lines.append((level, text))

    async def hosts(token):
        return {"a.example.org", "b.example.org", "c.example.org", "d.example.org"}
    monkeypatch.setattr(fastly, "tls_hostnames", hosts)
    asyncio.run(backup_setup._warn_tls_domains(state, "fastly", "tok", ["example.com", "www.example.com"], Job()))
    assert lines == [("warn", "Fastly tendrá 6 dominios TLS y el plan incluye 5 · cada uno de más cuesta unos $20,00 "
                              "al mes, tenga tráfico o no")]
    lines.clear()
    asyncio.run(backup_setup._warn_tls_domains(state, "fastly", "tok", ["a.example.org"], Job()))
    asyncio.run(backup_setup._warn_tls_domains(state, "gcore", "tok", ["x.example.com"] * 9, Job()))
    assert not lines  # nothing new on Fastly; Gcore does not charge per TLS domain


def test_human_counts():
    assert gcore_usage.human_count(1000 * 1000**2) == "1.000 M" and gcore_usage.human_count(1_500_000) == "1,5 M"
    assert gcore_usage.human_count(25_300) == "25.300"


def test_money_follows_the_language():
    assert gcore_usage.money(1234.5, "$", "en") == "$1,234.50" and gcore_usage.money(1234.5, "$", "es") == "$1.234,50"
    assert gcore_usage.money(0.01, "€", "es") == "0,01 €"
