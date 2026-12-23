"""Conmutación automática: decisiones, salvaguardas y pausas (en modo simulación)."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from app.engine import failover, rules, status_text, store, switching
from app.signals.dnscheck import Resolution
from app.signals.hayahora import parse_feed
from tests.conftest import set_gcore

CF_IP = "188.114.96.5"
T0 = datetime(2026, 11, 8, 20, 0, tzinfo=UTC)


def feed(blocked: bool, now: datetime = T0, extra_blocked: int = 0):
    data = [{"ip": CF_IP, "isp": "Movistar", "description": "Cloudflare",
             "stateChanges": [{"timestamp": now.strftime("%Y-%m-%d %H:%M:%SZ"), "state": blocked}]}]
    for i in range(extra_blocked):  # otras IPs de Cloudflare bloqueadas (bloqueo masivo)
        data += [{"ip": f"104.16.0.{i}", "isp": isp, "description": "Cloudflare",
                  "stateChanges": [{"timestamp": now.strftime("%Y-%m-%d %H:%M:%SZ"), "state": True}]}
                 for isp in ("Movistar", "Vodafone", "Orange")]
    return parse_feed({"lastUpdate": now.strftime("%Y-%m-%d %H:%M:%SZ"), "data": data})


@pytest.fixture
def client(make_client):
    # IP de origen de documentación: la vuelta a Cloudflare restaura el registro A con ella.
    return make_client(ORIGIN_VPS1_IPV4="192.0.2.10")


@pytest.fixture
def st(client, monkeypatch):
    """example.com preparado en Gcore, con credencial de Cloudflare y resolviendo a Cloudflare."""
    state = client.app.state.mc
    cf_id = state.creds.add("cloudflare", "CF", "cf-token-123456")
    state.store.set_credentials("example.com", cf_id)
    set_gcore(state.store, "example.com", 33, 22, (T0 + timedelta(days=80)).isoformat(), "cl-test.gcorecdn.com",
                          ["example.com", "www.example.com"])
    state.store.upsert_domain("example.net", policy="manual", priority="low")
    state.reload()
    state.resolutions = {h: Resolution(h, (CF_IP,), None, "cloudflare") for h in ("example.com", "www.example.com")}
    state.dns_checked_at = state.cf_sync_at = T0
    checks = []

    async def ok(state_, name, provider):
        checks.append(name)
        return None
    monkeypatch.setattr(switching, "check_backup", ok)
    state.checks = checks
    return state


def run(state, now):
    asyncio.run(failover.evaluate(state, now=now))


def switches(state):
    return [e for e in state.events.list(limit=50) if e.kind == "switch"]


def test_switches_on_block_and_returns_after_quiet_period(st):
    st.feed = feed(True)
    run(st, T0)
    run(st, T0 + timedelta(minutes=2))  # sin repetir
    sw = switches(st)
    assert len(sw) == 1 and sw[0].transition == "CF → GCORE" and sw[0].simulated and sw[0].actor == "auto"
    assert "bloqueadas en 1 operadora" in sw[0].summary and st.checks == ["example.com"]
    assert st.engine.get("example.com").sim_backup

    st.feed = feed(False, T0 + timedelta(minutes=20))
    run(st, T0 + timedelta(minutes=20))
    st.feed = feed(False, T0 + timedelta(minutes=35))
    run(st, T0 + timedelta(minutes=35))  # crítico: 20 min sin bloqueos aún no
    assert len(switches(st)) == 1
    st.feed = feed(False, T0 + timedelta(minutes=41))
    run(st, T0 + timedelta(minutes=41))
    sw = switches(st)
    assert len(sw) == 2 and sw[0].transition == "GCORE → CF" and "sin bloqueos desde 20:20" in sw[0].summary
    assert not st.engine.get("example.com").sim_backup


def test_preventive_switches_on_mass_block(st):
    st.feed = feed(False, extra_blocked=rules.MASS_BLOCK)
    run(st, T0)
    assert "bloqueo masivo" in switches(st)[0].summary


def test_stale_feed_or_disabled_engine_does_nothing(st):
    st.feed = feed(True, T0 - timedelta(hours=1))
    run(st, T0)
    st.feed = feed(True)
    st.events.set_setting("auto_switch", 0)
    run(st, T0)
    assert not switches(st)


def test_failed_backup_check_keeps_cloudflare_and_alerts_once(st, monkeypatch):
    async def broken(state_, name, provider):
        return "example.com: HTTP 502 vía Gcore"
    monkeypatch.setattr(switching, "check_backup", broken)
    st.feed = feed(True)
    run(st, T0)
    run(st, T0 + timedelta(minutes=2))
    errors = [e for e in st.events.list(limit=20) if e.kind == "error"]
    assert not switches(st) and len(errors) == 1 and "Sigue en Cloudflare" in errors[0].summary


def _flap(st, t):
    """FLAP_MAX switches 16 min apart (to Gcore, back, to Gcore, back): ends on Cloudflare."""
    for i in range(failover.FLAP_MAX):
        st.feed = feed(i % 2 == 0, t)
        es = st.engine.get("example.com")
        es.clear_since = t - timedelta(hours=1)  # la vuelta ya toca
        st.engine.save(es)
        run(st, t)
        t += timedelta(minutes=16)
    assert len(switches(st)) == failover.FLAP_MAX and not st.engine.get("example.com").sim_backup
    return t


def test_flap_limit_never_holds_back_a_switch_to_gcore(st):
    t = _flap(st, T0)
    st.feed = feed(True, t)
    run(st, t)  # third block in 6 h: it must go to Gcore
    es = st.engine.get("example.com")
    assert len(switches(st)) == failover.FLAP_MAX + 1 and es.sim_backup and not es.paused


def test_flap_limit_postpones_the_return_until_the_window_has_room(st):
    t = _flap(st, T0)
    st.feed = feed(True, t)
    run(st, t)
    for minutes in (16, 32):  # the block is over, but the return waits: it stays on Gcore
        now = t + timedelta(minutes=minutes)
        st.feed = feed(False, now)
        es = st.engine.get("example.com")
        es.clear_since = now - timedelta(hours=1)
        st.engine.save(es)
        run(st, now)
    alerts_ = [e for e in st.events.list(limit=50) if e.kind == "alert" and "aplazada" in e.summary]
    assert len(switches(st)) == failover.FLAP_MAX + 1 and len(alerts_) == 1  # one alert, not one per cycle
    assert st.engine.get("example.com").sim_backup and not st.engine.get("example.com").paused
    from app import problems
    assert any(p.key == "flapping:example.com" for p in problems.open_problems(st, t + timedelta(minutes=32)))
    later = T0 + failover.FLAP_WINDOW + timedelta(minutes=20)  # the oldest switches left the window
    st.feed = feed(False, later)
    run(st, later)
    assert switches(st)[0].transition == "GCORE → CF"
    assert not any(p.key == "flapping:example.com" for p in problems.open_problems(st, later))


def test_manual_change_holds_automation(st, client):
    r = client.post("/dominios/example.com/cambiar", data={"target": "gcore", "confirm": "example.com"}, follow_redirects=False)
    assert "pausa" in r.headers["location"]
    st.feed = feed(False)
    now = datetime.now(UTC)
    st.feed = feed(False, now)
    es = st.engine.get("example.com")
    es.clear_since = now - timedelta(hours=2)
    st.engine.save(es)
    run(st, now)  # en pausa: no vuelve aunque toque
    assert switches(st)[0].actor != "auto"
    assert "pausa" in status_text.describe(st, "example.com")["text"]
    client.post("/dominios/example.com/automatico/reanudar")
    run(st, now + timedelta(seconds=1))
    assert switches(st)[0].actor == "auto" and switches(st)[0].transition == "GCORE → CF"


def test_remembered_ips_track_the_block_while_on_gcore(st):
    """Estando en Gcore el DNS no muestra las IPs de Cloudflare: se usan las recordadas."""
    from app.tasks.blocks import check_block_transitions
    st.engine.remember_ips("example.com", [CF_IP])
    st.resolutions = {h: Resolution(h, ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")
                      for h in ("example.com", "www.example.com")}
    st.feed = feed(True, datetime.now(UTC))
    view = next(v for v in st.views() if v.name == "example.com")
    assert view.status == "gcore" and view.blocked_count == 1
    check_block_transitions(st)
    assert "ya se sirve por Gcore" in st.events.list(limit=1)[0].summary


def test_rotating_cloudflare_ips_do_not_flap_the_block_state(st):
    """Cloudflare da un par distinto de IPs en cada consulta: se vigilan todas las vistas hace poco,
    así que el estado no cambia según el par que toque (pasó el 22/11/2026 con www en Cloudflare)."""
    other = "188.114.97.0"
    data = [{"ip": ip, "isp": "Movistar", "description": "Cloudflare",
             "stateChanges": [{"timestamp": T0.strftime("%Y-%m-%d %H:%M:%SZ"), "state": ip == other}]}
            for ip in (CF_IP, other)]
    st.feed = parse_feed({"lastUpdate": T0.strftime("%Y-%m-%d %H:%M:%SZ"), "data": data})
    gcore = Resolution("example.com", ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")
    states = []
    for ip in (other, CF_IP, other, CF_IP):  # www se queda en Cloudflare con IPs que rotan
        st.resolutions = {"example.com": gcore, "www.example.com": Resolution("www.example.com", (ip,), None, "cloudflare")}
        st.engine.remember_ips("example.com", [ip], now=T0)
        states.append(next(v for v in st.views() if v.name == "example.com").blocked_count)
    assert states == [1, 1, 1, 1]


def test_remembered_ips_expire(st):
    eng = st.engine
    eng.remember_ips("example.com", ["188.114.96.0"], now=T0)
    eng.remember_ips("example.com", [CF_IP], now=T0 + timedelta(hours=1))
    assert eng.get("example.com").cf_ips == ["188.114.96.0", CF_IP]
    eng.remember_ips("example.com", [], now=T0 + timedelta(days=3))  # en Gcore: no olvida nada
    assert eng.get("example.com").cf_ips == ["188.114.96.0", CF_IP]
    eng.remember_ips("example.com", [CF_IP], now=T0 + store.CF_IP_MEMORY)
    assert eng.get("example.com").cf_ips == [CF_IP]
    eng.reload()  # se guarda con la fecha y se vuelve a leer igual
    assert eng.get("example.com").cf_seen == {CF_IP: T0 + store.CF_IP_MEMORY}


def test_old_ip_list_format_is_read(tmp_path):
    import sqlite3
    conn = sqlite3.connect(tmp_path / "x.db")
    store.EngineStore(conn)
    conn.execute("INSERT INTO failover_state (domain, cf_ips) VALUES ('example.com', ?)", ('["188.114.96.3"]',))
    conn.commit()
    assert store.EngineStore(conn).get("example.com").cf_ips == ["188.114.96.3"]


def test_decide_uses_real_dns_outside_simulation(st):
    st.feed = feed(False)
    view = next(v for v in st.views() if v.name == "example.com")
    for h in view.hosts:
        h.provider = "gcore"
    es = store.DomainState("example.com", clear_since=T0 - timedelta(hours=1))
    d = rules.decide(view, st.inventory.domains["example.com"], es, dry_run=False, mass=0, now=T0)
    assert d.action == "return"
    es.clear_since = None
    assert rules.decide(view, st.inventory.domains["example.com"], es, dry_run=False, mass=0, now=T0).action == "none"


def test_simulation_starts_from_real_dns(st):
    """En simulación, un dominio que ya está en Gcore de verdad no se «cambia» otra vez."""
    st.resolutions = {h: Resolution(h, ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")
                      for h in ("example.com", "www.example.com")}
    st.engine.remember_ips("example.com", [CF_IP])
    st.feed = feed(True)
    run(st, T0)
    assert not switches(st)


def test_old_engine_table_is_migrated(tmp_path):
    import sqlite3
    conn = sqlite3.connect(tmp_path / "x.db")
    conn.execute("CREATE TABLE failover_state (domain TEXT PRIMARY KEY, cf_ips TEXT NOT NULL DEFAULT '[]',"
                 " sim_backup INTEGER NOT NULL DEFAULT 0, hold_until TEXT, paused INTEGER NOT NULL DEFAULT 0,"
                 " clear_since TEXT, switches TEXT NOT NULL DEFAULT '[]', last_error TEXT)")
    engine = store.EngineStore(conn)
    engine.save(store.DomainState("example.com"))
    assert store.EngineStore(conn).get("example.com").sim_backup is None


def test_cli_origin_secrets_fingerprints_caddy_file_and_rotation(tmp_path, monkeypatch, capsys):
    import re
    from app import cli
    monkeypatch.setenv("MULTICDN_DB", str(tmp_path / "c.db"))
    monkeypatch.delenv("MULTICDN_SECRET_KEY", raising=False)

    def values(text):
        return re.findall(r"header X-Origin-Auth (\S+)", text)
    assert cli.main(["secretos-origen"]) == 0
    out = capsys.readouterr().out
    assert "huella" in out and "no se muestran" in out
    cli.main(["secretos-origen", "--caddy"])
    first = values(capsys.readouterr().out)
    assert len(first) == 3 and len(set(first)) == 3  # Cloudflare, Gcore and Fastly, each its own
    cli.main(["secretos-origen", "--caddy"])
    assert values(capsys.readouterr().out) == first  # estable
    cli.main(["rotar-secreto-origen", "gcore"])
    capsys.readouterr()
    cli.main(["secretos-origen", "--caddy"])
    rotating = values(capsys.readouterr().out)
    assert len(rotating) == 4 and first[1] in rotating  # el anterior sigue aceptado
    cli.main(["retirar-secreto-anterior", "gcore"])
    capsys.readouterr()
    cli.main(["secretos-origen", "--caddy"])
    final = values(capsys.readouterr().out)
    assert len(final) == 3 and first[1] not in final and first[0] in final and first[2] in final

def test_panel_shows_engine_state_and_global_switch(st, client):
    page = client.get("/dominios/example.com").text
    assert "Cambio automático:" in page and "Activo: cambia a Gcore" in page and "bloqueo masivo" in page
    assert "Política manual" in client.get("/dominios/example.net").text
    r = client.post("/ajustes/cambio/automatico", data={"enabled": "0"}, follow_redirects=True)
    assert "Desactivado" in r.text and not rules.auto_enabled(st)
    assert "desactivado en Ajustes" in client.get("/dominios/example.com").text


def calendar_at(kickoff):
    from app.signals.calendar import Calendar, Match
    return Calendar([Match("LaLiga", "Celta Vigo", "Levante", kickoff, "STATUS_SCHEDULED")], fetched_at=kickoff - timedelta(hours=2))


def test_preventive_switches_before_a_match_and_waits_after_it(st):
    kickoff = T0 + timedelta(hours=1)
    st.calendar = calendar_at(kickoff)
    kickoff = T0 + timedelta(hours=3)
    st.calendar = calendar_at(kickoff)
    st.feed = feed(False, kickoff - timedelta(minutes=125))
    run(st, kickoff - timedelta(minutes=125))  # aún fuera de la ventana (120 min en críticos)
    assert not switches(st)
    st.feed = feed(False, kickoff - timedelta(minutes=119))
    run(st, kickoff - timedelta(minutes=119))
    assert "partido de LaLiga (Celta Vigo – Levante, 23:00 UTC)" in switches(st)[0].summary
    end = kickoff + timedelta(hours=2, minutes=30)
    st.feed = feed(False, end - timedelta(minutes=1))
    run(st, end - timedelta(minutes=1))
    assert st.engine.get("example.com").clear_since is None  # el partido sigue contando
    for minutes in (1, 30, 47):
        st.feed = feed(False, end + timedelta(minutes=minutes))
        run(st, end + timedelta(minutes=minutes))
    sw = switches(st)
    assert len(sw) == 2 and sw[0].transition == "GCORE → CF"


def test_block_end_during_a_match_window_says_it_stays_on_gcore(st):
    from app.tasks.blocks import check_block_transitions
    st.engine.remember_ips("example.com", [CF_IP])
    st.resolutions = {h: Resolution(h, ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")
                      for h in ("example.com", "www.example.com")}
    now = datetime.now(UTC)
    st.calendar = calendar_at(now + timedelta(minutes=30))
    st.feed = feed(True, now)
    check_block_transitions(st, now)
    st.feed = feed(False, now)
    check_block_transitions(st, now)
    check_block_transitions(st, now + timedelta(minutes=11))
    end = st.events.list(limit=1)[0]
    assert end.code == "block_end" and "sigue en Gcore durante el partido de LaLiga (Celta Vigo – Levante" in end.summary


def test_block_end_ignores_a_stale_calendar_like_the_engine(st):
    from app.tasks.blocks import check_block_transitions
    st.engine.remember_ips("example.com", [CF_IP])
    st.resolutions = {h: Resolution(h, ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")
                      for h in ("example.com", "www.example.com")}
    now = datetime.now(UTC)
    st.calendar = calendar_at(now + timedelta(minutes=30))
    st.calendar.fetched_at = now - timedelta(days=4)
    st.feed = feed(True, now)
    check_block_transitions(st, now)
    st.feed = feed(False, now)
    check_block_transitions(st, now)
    check_block_transitions(st, now + timedelta(minutes=11))
    assert "durante el partido" not in st.events.list(limit=1)[0].summary


def test_reactive_ignores_the_calendar(st):
    st.store.upsert_domain("example.com", policy="reactive", priority="critical")
    st.reload()
    st.calendar = calendar_at(T0)
    st.feed = feed(False)
    run(st, T0)
    assert not switches(st)


def test_feed_down_during_a_match_still_switches_but_never_returns(st):
    st.calendar = calendar_at(T0)
    st.feed = None
    run(st, T0)
    assert switches(st)[0].transition == "CF → GCORE"
    st.calendar = None
    es = st.engine.get("example.com")
    es.switches = []
    st.engine.save(es)
    run(st, T0 + timedelta(hours=5))
    assert len(switches(st)) == 1


def test_parse_scoreboard_skips_postponed():
    from app.signals.calendar import parse_scoreboard

    def ev(date, status, home, away):
        return {"date": date, "status": {"type": {"name": status}}, "competitions": [{"competitors": [
            {"homeAway": "home", "team": {"displayName": home}}, {"homeAway": "away", "team": {"displayName": away}}]}]}
    matches = parse_scoreboard({"events": [ev("2026-11-08T17:30Z", "STATUS_SCHEDULED", "Celta Vigo", "Levante"),
                                           ev("2026-11-08T13:00Z", "STATUS_POSTPONED", "Andorra", "Mallorca")]}, "LaLiga")
    assert [m.name for m in matches] == ["Celta Vigo – Levante"] and matches[0].kickoff.hour == 17


def test_maintenance_pauses_automation_until_its_end(st, client):
    r = client.post("/dominios/example.com/automatico/mantenimiento", data={"horas": "6"}, follow_redirects=True)
    assert "en pausa 6 h" in r.text and "en mantenimiento" in r.text
    now = datetime.now(UTC)
    st.feed = feed(True, now)
    run(st, now)
    assert not switches(st)  # en mantenimiento no cambia
    run(st, now + timedelta(hours=7))
    st.feed = feed(True, now + timedelta(hours=7))
    run(st, now + timedelta(hours=7))
    assert switches(st)  # pasado el plazo, vuelve a actuar


def test_maintenance_until_resumed_and_bad_duration(st, client):
    client.post("/dominios/example.com/automatico/mantenimiento", data={"horas": "0"})
    assert status_text.describe(st, "example.com")["text"] == "En mantenimiento hasta que lo reanudes"
    st.feed = feed(True, datetime.now(UTC))
    run(st, datetime.now(UTC) + timedelta(days=30))
    assert not switches(st)
    r = client.post("/dominios/example.com/automatico/mantenimiento", data={"horas": "5"}, follow_redirects=True)
    assert "Duración no válida" in r.text
    client.post("/dominios/example.com/automatico/reanudar")
    text = status_text.describe(st, "example.com")["text"]
    assert "pausa" not in text and "mantenimiento" not in text  # reanudado (y el motor ya actúa)


def test_engine_table_gets_hold_reason_column(tmp_path):
    import sqlite3
    conn = sqlite3.connect(tmp_path / "y.db")
    conn.execute("CREATE TABLE failover_state (domain TEXT PRIMARY KEY, cf_ips TEXT NOT NULL DEFAULT '[]',"
                 " sim_backup INTEGER, hold_until TEXT, paused INTEGER NOT NULL DEFAULT 0, clear_since TEXT,"
                 " switches TEXT NOT NULL DEFAULT '[]', last_error TEXT)")
    conn.execute("INSERT INTO failover_state (domain, paused) VALUES ('example.com', 1)")
    conn.commit()
    engine = store.EngineStore(conn)
    assert engine.get("example.com").paused and engine.get("example.com").hold_reason is None
    engine.maintenance("example.com", None)
    assert store.EngineStore(conn).get("example.com").hold_reason == "mantenimiento"


def test_change_indicator_propagating_then_done(st):
    gcore = {h: Resolution(h, ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore") for h in ("example.com", "www.example.com")}
    st.resolutions = gcore
    st.events.add(actor="auto", kind="switch", domain="example.com", transition="GCORE → CF", summary="vuelta",
                  dns_diff=[["example.com", "CNAME → Gcore", "Cloudflare proxied"]])
    c = status_text.change_indicator(st, "example.com")
    assert c["kind"] == "propagating" and c["text"] == "Cambiando a Cloudflare… propagando DNS"
    st.resolutions = {h: Resolution(h, (CF_IP,), None, "cloudflare") for h in gcore}
    assert status_text.change_indicator(st, "example.com") is None  # propagado: nada que mostrar


def test_change_indicator_pending_return_and_preventive_match(st):
    # Today at noon: near midnight the expected time would fall tomorrow and gain a date.
    now = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
    st.resolutions = {h: Resolution(h, ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore") for h in ("example.com", "www.example.com")}
    es = st.engine.get("example.com")
    es.clear_since = now - timedelta(minutes=10)
    st.engine.save(es)
    c = status_text.change_indicator(st, "example.com", now)
    assert c["kind"] == "pending" and c["text"] == f"Vuelta a Cloudflare prevista: {(es.clear_since + timedelta(minutes=20)):%H:%M} UTC"
    st.engine.maintenance("example.com", None)
    assert status_text.change_indicator(st, "example.com", now) is None  # en pausa: no se promete nada
    st.engine.resume("example.com")
    st.resolutions = {h: Resolution(h, (CF_IP,), None, "cloudflare") for h in ("example.com", "www.example.com")}
    st.calendar = calendar_at(now + timedelta(hours=2))
    c = status_text.change_indicator(st, "example.com", now)
    assert c["target"] == "gcore" and "Cambio a Gcore previsto:" in c["text"] and "Celta Vigo – Levante" in c["text"]
    assert "Cambio a Gcore" in __import__("app.routes.common", fromlist=["x"]).templates.env.get_template("_macros.html").module.change_badge(c)


def test_cli_english_command_names(tmp_path, monkeypatch, capsys):
    from app import cli, runbook
    monkeypatch.setenv("MULTICDN_DB", str(tmp_path / "c.db"))
    monkeypatch.delenv("MULTICDN_SECRET_KEY", raising=False)
    assert cli.main(["origin-secrets"]) == 0
    assert "huella" in capsys.readouterr().out
    assert cli.main(["origin-secrets", "--caddy"]) == 0 and "X-Origin-Auth" in capsys.readouterr().out
    assert cli.main(["rotate-origin-secret", "gcore"]) == 0
    assert cli.main(["retire-previous-secret", "gcore"]) == 0
    assert cli.main(["list-users"]) == 0
    calls = []

    async def fake_switch(name, target, *, assume_yes=False, force=False, out=print, ask=input):
        calls.append((name, target, assume_yes, force))
        return 0
    monkeypatch.setattr(runbook, "switch", fake_switch)
    assert cli.main(["switch", "example.com", "gcore", "--yes", "--force"]) == 0
    assert cli.main(["cambiar", "example.com", "cloudflare", "--si", "--forzar"]) == 0
    assert calls == [("example.com", "gcore", True, True), ("example.com", "cloudflare", True, True)]
    names = set(cli._parser()._subparsers._group_actions[0].choices)
    for english, spanish in cli.COMMANDS.items():
        assert english in names and set(spanish) <= names


# ---------------------------------------------------------------- arreglos de la revisión de la 0.2.0

def test_resume_a_domain_paused_by_an_older_version(st):
    es = st.engine.get("example.com")
    es.paused, es.hold_reason = True, "demasiados cambios"  # 0.3.x paused after too many switches
    st.engine.save(es)
    st.engine.resume("example.com")
    st.feed = feed(True, T0)
    run(st, T0)
    assert not st.engine.get("example.com").paused and len(switches(st)) == 1


def test_same_failure_alerts_again_after_the_need_to_switch_ends(st, monkeypatch):
    calls = iter(["edge HTTP 502", "edge timeout", "edge HTTP 502"])

    async def broken(state_, name, provider):
        return next(calls)
    monkeypatch.setattr(switching, "check_backup", broken)
    errors = lambda: [e for e in st.events.list(limit=20) if e.kind == "error"]  # noqa: E731
    st.feed = feed(True)
    run(st, T0)
    run(st, T0 + timedelta(minutes=2))  # otro detalle, mismo tipo de fallo: no repite el aviso
    assert len(errors()) == 1 and "timeout" in st.engine.get("example.com").last_error
    st.feed = feed(False, T0 + timedelta(minutes=10))
    run(st, T0 + timedelta(minutes=10))  # ya no hace falta cambiar: se olvida el fallo
    assert st.engine.get("example.com").last_error is None
    st.feed = feed(True, T0 + timedelta(days=7))
    run(st, T0 + timedelta(days=7))  # la semana siguiente, el mismo fallo vuelve a avisar
    assert len(errors()) == 2


def test_hold_written_by_another_process_is_respected(st):
    """app.cli switch escribe la pausa desde otro proceso: el panel no la deshace."""
    import sqlite3
    from app.engine.store import EngineStore
    db_file = st.store.conn.execute("PRAGMA database_list").fetchone()[2]
    other = EngineStore(sqlite3.connect(db_file))
    other.manual_change("example.com", to_backup=False, simulated=True, now=T0)
    st.feed = feed(True)
    run(st, T0 + timedelta(minutes=5))
    assert not switches(st) and st.engine.get("example.com").hold_until is not None


def _terminal(st):
    """The engine's store as app.cli opens it: another connection, its own cache."""
    import sqlite3
    return store.EngineStore(sqlite3.connect(st.store.conn.execute("PRAGMA database_list").fetchone()[2]))


def test_dns_check_keeps_a_pause_written_by_the_terminal(st):
    st.engine.remember_ips("example.com", [CF_IP], T0)
    _terminal(st).manual_change("example.com", to_backup=True, simulated=False, now=T0)
    st.engine.remember_ips("example.com", ["188.114.97.5"], T0)  # before the engine reads the database again
    assert st.engine.held_now("example.com", T0)
    assert _terminal(st).get("example.com").cf_ips == [CF_IP, "188.114.97.5"]


def test_terminal_switch_during_a_cycle_keeps_its_pause(st, monkeypatch):
    async def slow_check(state_, name, provider):
        _terminal(st).manual_change(name, to_backup=False, simulated=True, now=T0)
        return None
    monkeypatch.setattr(switching, "check_backup", slow_check)
    st.feed = feed(True)
    run(st, T0)
    assert not switches(st) and st.engine.held_now("example.com", T0)
    assert st.engine.get("example.com").hold_reason == "manual"
    assert _terminal(st).get("example.com").sim_backup is False


def test_pause_written_while_the_engine_switches_is_kept_with_the_switch(st, monkeypatch):
    real = switching.switch_to_backup

    async def switch(state_, name, provider):
        out = await real(state_, name, provider)
        _terminal(st).maintenance(name, None)
        return out

    async def check(*_a): return None
    monkeypatch.setattr(switching, "check_backup", check)
    monkeypatch.setattr(switching, "switch_to_backup", switch)
    st.feed = feed(True)
    run(st, T0)
    saved = _terminal(st).get("example.com")
    assert len(switches(st)) == 1 and saved.switches == [T0] and saved.sim_backup is True
    assert saved.paused and st.engine.get("example.com").paused


def test_maintenance_set_while_checking_gcore_stops_the_switch(st, monkeypatch):
    async def slow_check(state_, name, provider):
        state_.engine.maintenance(name, None)  # el usuario pausa mientras se comprueba Gcore
        return None
    monkeypatch.setattr(switching, "check_backup", slow_check)
    st.feed = feed(True)
    run(st, T0)
    assert not switches(st)


def test_one_domain_error_does_not_stop_the_others(st, monkeypatch, caplog):
    st.store.set_credentials("example.net", st.creds.list("cloudflare")[0].id, None)
    st.reload()
    seen = []
    real = rules.decide

    def picky(view, cfg, *a, **kw):
        seen.append(view.name)
        if view.name == "example.com":
            raise RuntimeError("boom")
        return real(view, cfg, *a, **kw)
    monkeypatch.setattr(rules, "decide", picky)
    st.engine_ok_at = None
    run(st, T0)
    assert "example.com" in seen and st.engine_ok_at is None and "boom" in caplog.text


def test_switching_times_are_configurable(st, client):
    r = client.post("/ajustes/cambio/tiempos", data={
        "match_lead_critical": "60", "return_after_critical": "10", "match_lead_medium": "90",
        "return_after_medium": "15", "match_lead_low": "90", "return_after_low": "15"}, follow_redirects=True)
    assert "Tiempos de cambio guardados" in r.text
    assert rules.return_after(st, "critical") == timedelta(minutes=10)
    assert rules.match_lead(st, "critical") == timedelta(minutes=60)
    st.feed = feed(True)
    run(st, T0)
    st.feed = feed(False, T0 + timedelta(minutes=20))
    run(st, T0 + timedelta(minutes=20))
    st.feed = feed(False, T0 + timedelta(minutes=31))
    run(st, T0 + timedelta(minutes=31))  # 11 min sin bloqueos > 10 configurados
    assert switches(st)[0].transition == "GCORE → CF"
    bad = client.post("/ajustes/cambio/tiempos", data={"match_lead_critical": "5"}, follow_redirects=True)
    assert "Introduce minutos enteros" in bad.text or "deben estar entre" in bad.text
    client.post("/ajustes/cambio/tiempos", data={"reset": "1"})
    assert rules.return_after(st, "critical") == timedelta(minutes=rules.DEFAULT_RETURN_AFTER["critical"])


def test_delete_refuses_removing_gcore_resource_while_served_by_gcore(st, client, monkeypatch):
    from app.providers import gcore
    deleted = []

    async def fake_delete(token, rid):
        deleted.append(rid)
    monkeypatch.setattr(gcore, "delete_resource", fake_delete)
    st.resolutions = {h: Resolution(h, ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore") for h in ("example.com", "www.example.com")}
    r = client.post("/dominios/example.com/eliminar", data={"confirm": "example.com", "dns_action": "cloudflare",
                                                             "delete_backups": "1"}, follow_redirects=True)
    assert not deleted and "example.com" in st.inventory.domains and "aún no está en Cloudflare" in r.text


def test_stale_feed_alerts_once_and_on_recovery(st):
    from app.tasks.feed import check_stale_feed
    st.feed = feed(False, datetime.now(UTC) - timedelta(hours=1))
    check_stale_feed(st)
    check_stale_feed(st)
    st.feed = feed(False, datetime.now(UTC))
    check_stale_feed(st)
    alerts = [e.summary for e in st.events.list(limit=10) if e.kind == "alert"]
    assert len(alerts) == 2 and "datos viejos" in alerts[1] and "al día" in alerts[0]


def test_stale_feed_alert_mark_is_kept_in_the_database(st):
    """The "already alerted" mark is a settings row, not memory: a panel restart does not alert again."""
    import os
    import sqlite3

    from app.tasks.feed import check_stale_feed
    st.feed = feed(False, datetime.now(UTC) - timedelta(hours=1))
    check_stale_feed(st)
    row = sqlite3.connect(os.environ["MULTICDN_DB"]).execute(
        "SELECT value FROM settings WHERE key = 'alert:feed_stale'").fetchone()
    assert row and '"alerted": true' in row[0]
    st.feed = feed(False, datetime.now(UTC))
    check_stale_feed(st)
    assert sqlite3.connect(os.environ["MULTICDN_DB"]).execute(
        "SELECT 1 FROM settings WHERE key = 'alert:feed_stale'").fetchone() is None


# ---------------------------------------------------------------- domains that cannot switch (0.3.0)

def not_ready(state):
    return state.events.list(domain="example.net", limit=20)


def test_auto_domain_that_cannot_switch_alerts_once_after_30_min(st):
    st.store.upsert_domain("example.net", policy="reactive", priority="low")
    st.reload()
    assert rules.readiness(st, st.inventory.domains["example.net"]) == ["no_cf_credential", "no_zone", "not_prepared"]
    st.feed = feed(False)
    run(st, T0)
    run(st, T0 + timedelta(minutes=20))
    assert not not_ready(st)
    run(st, T0 + timedelta(minutes=31))
    run(st, T0 + timedelta(minutes=40))
    evs = not_ready(st)
    assert len(evs) == 1 and evs[0].kind == "alert"
    assert evs[0].summary == ("El cambio automático no puede actuar en este dominio: sin credencial de Cloudflare, "
                              "sin zona de Cloudflare, sin preparar en ningún CDN de respaldo. Durante un bloqueo se quedaría en Cloudflare")
    assert status_text.describe(st, "example.net")["text"].startswith("No puede cambiar automáticamente: sin credencial")
    # A different reason alerts again
    cf_id = st.inventory.domains["example.com"].cloudflare_credential
    st.store.set_credentials("example.net", cf_id)
    st.reload()
    run(st, T0 + timedelta(minutes=45))
    evs = not_ready(st)
    assert len(evs) == 2 and "sin credencial" not in evs[0].summary and "sin zona" in evs[0].summary
    # Fixed: a config entry
    st.store.upsert_domain("example.net", policy="reactive", priority="low", zone_id="0" * 32)
    set_gcore(st.store, "example.net", 34, 23, (T0 + timedelta(days=80)).isoformat(), "cl-test2.gcorecdn.com", ["example.net"])
    st.reload()
    assert rules.readiness(st, st.inventory.domains["example.net"]) == []
    run(st, T0 + timedelta(minutes=50))
    evs = not_ready(st)
    assert len(evs) == 3 and evs[0].kind == "config"
    assert evs[0].summary == "El cambio automático vuelve a poder actuar en este dominio"


def test_manual_policy_or_auto_off_never_alerts_not_ready(st):
    st.feed = feed(False)
    run(st, T0)
    run(st, T0 + timedelta(hours=2))  # example.net is manual in this fixture
    assert not not_ready(st)
    st.store.upsert_domain("example.net", policy="reactive", priority="low")
    st.reload()
    st.events.set_setting("auto_switch", 0)
    run(st, T0 + timedelta(hours=3))
    run(st, T0 + timedelta(hours=4))
    assert not not_ready(st)


def test_deleting_a_domain_forgets_its_not_ready_alert(st, client):
    from app import alerts
    st.store.upsert_domain("example.net", policy="reactive", priority="low")
    st.reload()
    run(st, T0)
    assert alerts.active(st, "auto_not_ready:example.net")
    client.post("/dominios/example.net/eliminar", data={"confirm": "example.net", "dns_action": "none"})
    assert "example.net" not in st.inventory.domains and not alerts.active(st, "auto_not_ready:example.net")


# ---------------------------------------------------------------- the return restores only what moved (0.3.0)

def test_return_restores_only_moved_hostnames(st):
    gc = Resolution("x", ("198.51.100.20",), "cl-test.gcorecdn.com.", "gcore")
    st.store.set_cloudflare_record("example.com", "rec-1", "ip", None)
    st.store.set_cloudflare_record("www.example.com", "rec-2", "ip", None)
    st.reload()
    # www resolves to the origin (exposed): only a manual return fixes it.
    st.resolutions = {"example.com": gc, "www.example.com": Resolution("www.example.com", ("192.0.2.10",), None, "origin")}
    diff, _ = asyncio.run(switching.return_to_cloudflare(st, "example.com", only_switchable=True))
    assert [row[0] for row in diff] == ["example.com"]
    diff, _ = asyncio.run(switching.return_to_cloudflare(st, "example.com"))
    assert [row[0] for row in diff] == ["example.com", "www.example.com"]
    # Another target (not ours) is left alone; a flattened apex on Gcore counts as moved.
    other = Resolution("x", ("198.51.100.30",), None, "other")
    st.resolutions = {"example.com": other, "www.example.com": other}
    st.cf_live = {"example.com": {"to_backup": True, "target": "cl-test.gcorecdn.com"}}
    diff, _ = asyncio.run(switching.return_to_cloudflare(st, "example.com", only_switchable=True))
    assert [row[0] for row in diff] == ["example.com"]
    # Simulation: nothing really moved, force_all simulates the switchable ones.
    st.cf_live = {}
    st.resolutions = {h: Resolution(h, (CF_IP,), None, "cloudflare") for h in ("example.com", "www.example.com")}
    diff, _ = asyncio.run(switching.return_to_cloudflare(st, "example.com", force_all=True, only_switchable=True))
    assert [row[0] for row in diff] == ["example.com", "www.example.com"]


def test_reactive_domain_whose_ips_are_not_in_the_feed_alerts_after_6_hours(st):
    from app import alerts, problems
    st.store.upsert_domain("example.com", policy="reactive", priority="critical")
    st.reload()
    other = parse_feed({"lastUpdate": T0.strftime("%Y-%m-%d %H:%M:%SZ"), "data": [
        {"ip": "104.16.0.1", "isp": "Movistar", "description": "Cloudflare",
         "stateChanges": [{"timestamp": T0.strftime("%Y-%m-%d %H:%M:%SZ"), "state": False}]}]})
    st.feed = other
    run(st, T0)
    assert "not_in_feed:example.com" in alerts.active(st)
    assert not any(e.kind == "alert" and "feed" in e.summary for e in st.events.list(limit=20))
    later = T0 + failover.NOT_IN_FEED_AFTER
    other.last_update = other.fetched_at = later
    run(st, later)
    assert any(p.key == "not_in_feed:example.com" for p in problems.open_problems(st, later))
    st.feed = feed(False, later + timedelta(minutes=1))  # its IP is in the feed again
    run(st, later + timedelta(minutes=1))
    assert "not_in_feed:example.com" not in alerts.active(st)
    assert "vuelven a estar en el feed" in st.events.list(limit=1)[0].summary


def test_preventive_domain_not_in_the_feed_is_not_alerted(st):
    from app import alerts
    assert st.inventory.domains["example.com"].policy == "preventive"
    st.feed = feed(False)
    st.resolutions = {h: Resolution(h, ("104.16.9.9",), None, "cloudflare") for h in ("example.com", "www.example.com")}
    for t in (T0, T0 + failover.NOT_IN_FEED_AFTER):
        st.feed = parse_feed({"lastUpdate": t.strftime("%Y-%m-%d %H:%M:%SZ"), "data": []})
        run(st, t)
    assert "not_in_feed:example.com" not in alerts.active(st)


def test_a_switch_that_fails_halfway_alerts_with_what_changed_and_retries(st, monkeypatch):
    applied, fail_on = [], {"www.example.com"}

    class Client:
        dry_run = False

        async def apply(self, zone_id, record_id, change):
            host = change.describe()
            name = "www.example.com" if record_id == "www" else "example.com"
            if name in fail_on:
                raise RuntimeError("HTTP 500 from Cloudflare")
            applied.append(name)
            return host

    by_name = {"example.com": "apex", "www.example.com": "www"}
    for h in st.inventory.domains["example.com"].hostnames:
        monkeypatch.setattr(h, "cloudflare_record_id", by_name[h.name], raising=False)
    monkeypatch.setattr(st, "cloudflare_for", lambda domain: Client())
    st.feed = feed(True)
    run(st, T0)
    errors = [e for e in st.events.list(limit=20) if e.kind == "error"]
    assert not switches(st) and len(errors) == 1 and "HTTP 500" in errors[0].summary
    assert [row[0] for row in errors[0].dns_diff] == ["example.com"]  # the half that did change
    assert st.engine.get("example.com").error_code == "switch_failed"
    fail_on.clear()
    st.feed = feed(True, T0 + timedelta(minutes=1))
    run(st, T0 + timedelta(minutes=1))  # still blocked: tries again and completes
    assert len(switches(st)) == 1 and "www.example.com" in applied
    assert st.engine.get("example.com").error_code is None


def test_domains_are_checked_at_the_same_time(st, monkeypatch):
    """A slow Gcore check on one domain must not delay the switch of another."""
    cf_id = st.inventory.domains["example.com"].cloudflare_credential
    st.store.upsert_domain("example.net", policy="reactive", priority="low", zone_id="0" * 32)
    st.store.set_credentials("example.net", cf_id)
    set_gcore(st.store, "example.net", 34, 23, (T0 + timedelta(days=80)).isoformat(), "cl-test2.gcorecdn.com",
                       ["example.net"])
    st.reload()
    st.resolutions["example.net"] = Resolution("example.net", (CF_IP,), None, "cloudflare")
    started = []

    async def both_must_start(state_, name, provider):
        started.append(name)
        for _ in range(50):  # sequential checks would never see the other domain start
            if len(started) == 2:
                return None
            await asyncio.sleep(0.01)
        return "the other domain's check never started"
    monkeypatch.setattr(switching, "check_backup", both_must_start)
    st.feed = feed(True)
    run(st, T0)
    assert sorted(started) == ["example.com", "example.net"]
    assert {e.domain for e in switches(st)} == {"example.com", "example.net"}


def test_flap_alert_names_when_the_return_fits_and_clears_after_a_manual_return(st):
    from app import alerts
    t = _flap(st, T0)  # switches at T0, +16, +32, +48 min
    st.feed = feed(True, t)
    run(st, t)  # the 5th: T0 + 64 min
    now = t + timedelta(minutes=16)
    st.feed = feed(False, now)
    es = st.engine.get("example.com")
    es.clear_since = now - timedelta(hours=1)
    st.engine.save(es)
    run(st, now)
    postponed = next(e for e in st.events.list(limit=10) if "aplazada" in e.summary)
    assert "02:16" in postponed.summary  # two must leave the window: T0 + 16 min + 6 h
    # back on Cloudflare by hand: nothing is postponed any more
    es = st.engine.get("example.com")
    es.sim_backup = False
    st.engine.save(es)
    run(st, now + timedelta(minutes=1))
    assert "flapping:example.com" not in alerts.active(st)

