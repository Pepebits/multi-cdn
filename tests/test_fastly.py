"""Fastly as a second backup CDN: the adapter against a fake API, and the panel and engine choosing
between Gcore and Fastly."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs

import httpx
import pytest

from app import backup_setup, certs, origin_auth
from app.engine import rules, status_text, switching
from app.providers import backups, cloudflare, edge, fastly
from app.signals.dnscheck import Resolution
from tests.test_failover import CF_IP, T0, feed, run, switches
from tests.conftest import set_gcore

SECRET = "s3cr3t-Value_123"


def _req(**kw) -> backups.Provision:
    lines = kw.pop("lines", [])
    base = dict(domain="example.com", primary="example.com", hostnames=["example.com", "www.example.com"],
                server="vps-1", origin_ip="192.0.2.10", fullchain="FULLCHAIN", privkey="KEY",
                cert_name="multicdn-example.com-20270301-abcdef12", secret_header=SECRET, previous_ssl_id=None,
                log=lambda text, level="info": lines.append((level, text)))
    return backups.Provision(**(base | kw))


def linked(api, sid):
    return {d["fqdn"] for d in api.domains.values() if d["service_id"] == sid}


class FakeFastly:
    """Just enough of api.fastly.com: one account, services with versions, TLS objects."""

    def __init__(self):
        self.services: dict[str, dict] = {}
        self.versions: dict[tuple[str, int], dict] = {}
        self.certs: dict[str, dict] = {}
        self.activations: dict[str, dict] = {}   # hostname -> activation
        self.keys: dict[str, str] = {}
        self.domains: dict[str, dict] = {}       # versionless: id -> {fqdn, service_id, description}
        self.cert_hosts: dict[str, set] = {}     # certificate -> hostnames it was activated on
        self.calls: list[tuple[str, str]] = []
        self.patch_fails = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        method, path = request.method, request.url.path
        self.calls.append((method, path))
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()} \
            if request.headers.get("content-type", "").startswith("application/x-www-form-urlencoded") else {}
        body = json.loads(request.content) if request.headers.get("content-type") in (
            fastly.JSONAPI, "application/json") else {}
        parts = path.strip("/").split("/")

        if path == "/tokens/self":
            return httpx.Response(200, json={"scopes": ["global"], "services": []})
        if path == "/service/search":
            name = request.url.params["name"]
            found = next((s for s in self.services.values() if s["name"] == name), None)
            return httpx.Response(200, json=found) if found else httpx.Response(404, json={"msg": "not found"})
        if path == "/service" and method == "POST":
            sid = f"SVC{len(self.services) + 1}"
            self.services[sid] = {"id": sid, "name": form["name"]}
            self.versions[(sid, 1)] = {"number": 1, "active": False, "locked": False, "backend": {},
                                       "header": {}, "request_settings": {}, "settings": {},
                                       "condition": {}, "cache_settings": {}}
            return httpx.Response(200, json={"id": sid, "versions": [{"number": 1}]})
        if parts[0] == "service" and len(parts) >= 2:
            sid = parts[1]
            if sid not in self.services:
                return httpx.Response(404, json={"msg": "not found"})
            mine = sorted(n for (s, n) in self.versions if s == sid)
            if method == "DELETE" and len(parts) == 2:
                del self.services[sid]
                return httpx.Response(200, json={"status": "ok"})
            if parts[2:] == ["details"]:
                active = next((self.versions[(sid, n)] for n in mine if self.versions[(sid, n)]["active"]), None)
                latest = self.versions[(sid, mine[-1])]
                return httpx.Response(200, json={
                    "id": sid, "name": self.services[sid]["name"],
                    "versions": [{"number": n, "active": self.versions[(sid, n)]["active"],
                                  "locked": self.versions[(sid, n)]["locked"]} for n in mine],
                    "active_version": active and {"number": active["number"]},
                    "version": {"number": latest["number"]}})
            if parts[2] == "version":
                n = int(parts[3])
                v = self.versions[(sid, n)]
                rest = parts[4:]
                if rest == ["clone"]:
                    m = mine[-1] + 1
                    self.versions[(sid, m)] = json.loads(json.dumps(v)) | {"number": m, "active": False, "locked": False}
                    return httpx.Response(200, json={"number": m})
                if rest == ["activate"]:
                    for k in mine:
                        self.versions[(sid, k)]["active"] = False
                    v["active"] = v["locked"] = True
                    return httpx.Response(200, json={"number": n, "active": True})
                if rest == ["deactivate"]:
                    v["active"] = False
                    return httpx.Response(200, json={})
                if rest == ["validate"]:
                    return httpx.Response(200, json={"status": "ok"})
                if rest == ["settings"]:
                    v["settings"] |= form
                    return httpx.Response(200, json=v["settings"])
                if v["locked"] and method != "GET":
                    return httpx.Response(400, json={"msg": "version locked"})
                kind, name = rest[0], (rest[1] if len(rest) > 1 else None)
                objs = v[kind]
                if method == "GET" and name is None:
                    return httpx.Response(200, json=[{"name": k, **o} for k, o in objs.items()])
                if method == "GET":
                    return httpx.Response(200, json=objs[name]) if name in objs else httpx.Response(404, json={})
                if method == "POST":
                    objs[form["name"]] = {k: val for k, val in form.items() if k != "name"}
                    return httpx.Response(200, json=objs[form["name"]])
                if method == "PUT":
                    objs[name] |= form
                    return httpx.Response(200, json=objs[name])
                if method == "DELETE":
                    objs.pop(name, None)
                    return httpx.Response(200, json={"status": "ok"})
        if path == fastly.DOMAINS and method == "GET":
            q = request.url.params
            found = [{"id": i, **d} for i, d in self.domains.items()
                     if ("fqdn" not in q or d["fqdn"] == q["fqdn"]) and ("service_id" not in q or d["service_id"] == q["service_id"])]
            return httpx.Response(200, json={"data": found, "meta": {"total": len(found), "limit": 100}})
        if path == fastly.DOMAINS and method == "POST":
            if any(d["fqdn"] == body["fqdn"] for d in self.domains.values()):
                return httpx.Response(409, json={"errors": [{"title": "already exists"}]})
            did = f"DOM{len(self.domains) + 1}"
            self.domains[did] = {"fqdn": body["fqdn"], "service_id": body.get("service_id"),
                                 "description": body.get("description")}
            return httpx.Response(201, json={"id": did, **self.domains[did]})
        if path.startswith(fastly.DOMAINS + "/"):
            did = parts[-1]
            if did not in self.domains:
                return httpx.Response(404, json={"errors": [{"title": "not found"}]})
            if method == "PATCH":
                self.domains[did]["service_id"] = body["service_id"]
                return httpx.Response(200, json={"id": did, **self.domains[did]})
            if method == "DELETE":
                named = [c for c, hosts in self.cert_hosts.items() if c in self.certs and self.domains[did]["fqdn"] in hosts]
                if named:
                    return httpx.Response(400, json={"errors": [{"title": "Invalid value for certificates"}]})
                del self.domains[did]
                return httpx.Response(204)
        if path == "/tls/private_keys" and method == "POST":
            key = body["data"]["attributes"]["key"]
            if key in self.keys.values():
                return httpx.Response(409, json={"errors": [{"title": "Key already exists"}]})
            kid = f"KEY{len(self.keys) + 1}"
            self.keys[kid] = key
            return httpx.Response(201, json={"data": {"id": kid}})
        if path == "/tls/private_keys" and method == "GET":
            return httpx.Response(200, json={"data": [
                {"id": k, "attributes": {"name": f"multicdn-example.com-20270301-{i:08x}"}}
                for i, k in enumerate(self.keys)]})
        if parts[:2] == ["tls", "private_keys"] and method == "DELETE":
            used = any(c["key"] == self.keys.get(parts[2]) for c in self.certs.values())
            if used:
                return httpx.Response(400, json={"errors": [{"title": "in use"}]})
            self.keys.pop(parts[2], None)
            return httpx.Response(204)
        if path == "/tls/certificates" and method == "GET":
            return httpx.Response(200, json={"data": [{"id": c, "attributes": {"name": v["name"]}}
                                                      for c, v in self.certs.items()], "meta": {"total_pages": 1}})
        if path == "/tls/certificates" and method == "POST":
            cid = f"CERT{len(self.certs) + 1}"
            self.certs[cid] = body["data"]["attributes"] | {"key": list(self.keys.values())[-1]}
            return httpx.Response(201, json={"data": {"id": cid}})
        if parts[:2] == ["tls", "certificates"] and method == "PATCH":
            if parts[2] not in self.certs:
                return httpx.Response(404, json={"errors": [{"title": "not found"}]})
            if self.patch_fails:
                return httpx.Response(422, json={"errors": [{"title": "SAN mismatch"}]})
            self.certs[parts[2]] |= body["data"]["attributes"] | {"key": list(self.keys.values())[-1]}
            return httpx.Response(200, json={"data": {"id": parts[2]}})
        if parts[:2] == ["tls", "certificates"] and method == "DELETE":
            if any(a["cert"] == parts[2] for a in self.activations.values()):
                return httpx.Response(400, json={"errors": [{"title": "enabled for a domain"}]})
            self.certs.pop(parts[2], None)
            return httpx.Response(204)

        def activation(host):
            a = self.activations[host]
            return {"id": a["id"], "type": "tls_activation", "relationships": {
                "tls_certificate": {"data": {"type": "tls_certificate", "id": a["cert"]}},
                "tls_configuration": {"data": {"type": "tls_configuration", "id": "CFG"}},
                "tls_domain": {"data": {"type": "tls_domain", "id": host}}}}
        if path == "/tls/activations" and method == "GET":
            host = request.url.params.get("filter[tls_domain.id]")
            if host is None:  # the whole account
                return httpx.Response(200, json={"data": [activation(h) for h in self.activations],
                                                 "meta": {"total_pages": 1}})
            return httpx.Response(200, json={"data": [activation(host)] if host in self.activations else []})
        if path == "/tls/activations" and method == "POST":
            rel = body["data"]["relationships"]
            host = rel["tls_domain"]["data"]["id"]
            self.activations[host] = {"id": f"ACT-{host}", "cert": rel["tls_certificate"]["data"]["id"]}
            self.cert_hosts.setdefault(self.activations[host]["cert"], set()).add(host)
            return httpx.Response(201, json={"data": activation(host)})
        if parts[:2] == ["tls", "activations"] and method in ("PATCH", "DELETE"):
            host = next(h for h, a in self.activations.items() if a["id"] == parts[2])
            if method == "DELETE":
                del self.activations[host]
                return httpx.Response(204)
            self.activations[host]["cert"] = body["data"]["relationships"]["tls_certificate"]["data"]["id"]
            self.cert_hosts.setdefault(self.activations[host]["cert"], set()).add(host)
            return httpx.Response(200, json={"data": activation(host)})
        if path == "/tls/configurations/CFG":
            return httpx.Response(200, json={
                "data": {"id": "CFG", "relationships": {"dns_records": {"data": [
                    {"type": "dns_record", "id": "t.sni.global.fastly.net"}, {"type": "dns_record", "id": "151.101.1.1"}]}}},
                "included": [
                    {"id": "151.101.1.1", "type": "dns_record", "attributes": {"record_type": "A", "region": "global"}},
                    {"id": "t.sni.global.fastly.net", "type": "dns_record",
                     "attributes": {"record_type": "CNAME", "region": "global"}}]})
        return httpx.Response(500, json={"msg": f"unexpected {method} {path}"})


@pytest.fixture
def api(monkeypatch):
    fake = FakeFastly()

    def client(token):
        return httpx.AsyncClient(base_url=fastly.API, transport=httpx.MockTransport(fake.handler),
                                 headers={"Fastly-Key": token, "Accept": "application/json"})
    monkeypatch.setattr(fastly, "_client", client)
    return fake


# ---------------------------------------------------------------- the adapter

def test_provision_creates_the_service_and_its_tls(api):
    lines = []
    done = asyncio.run(fastly.provision("tok", _req(lines=lines)))
    assert done == backups.Provisioned(resource_id="SVC1", ssl_id="CERT1", target="t.sni.global.fastly.net")
    v = api.versions[("SVC1", 1)]
    assert v["active"] and linked(api, "SVC1") == {"example.com", "www.example.com"}
    assert {d["description"] for d in api.domains.values()} == {fastly.DOMAIN_MARK}
    backend = v["backend"]["origin"]
    assert backend["address"] == "192.0.2.10" and backend["port"] == "443" and backend["use_ssl"] == "1"
    assert backend["ssl_check_cert"] == "1" and backend["ssl_cert_hostname"] == backend["ssl_sni_hostname"] == "example.com"
    assert "override_host" not in backend  # every hostname keeps its own Host
    assert v["header"]["multicdn-origin-auth"] == {"type": "request", "action": "set", "dst": "http.X-Origin-Auth",
                                                         "src": f'"{SECRET}"', "priority": "10"}
    assert v["request_settings"]["multicdn"] == {"force_ssl": "1", "xff": "append"}
    assert v["settings"] == {"general.default_ttl": "0"}  # nothing cached unless the origin asks
    assert {h: a["cert"] for h, a in api.activations.items()} == {"example.com": "CERT1", "www.example.com": "CERT1"}
    assert any(level == "warn" and "WebSockets" in text for level, text in lines)


def test_provision_again_clones_the_active_version_and_renews_in_place(api):
    asyncio.run(fastly.provision("tok", _req()))
    renewed = _req(fullchain="FULLCHAIN-2", privkey="KEY-2", cert_name="multicdn-example.com-20270601-12345678",
                   previous_ssl_id="CERT1", secret_header="new-secret")
    done = asyncio.run(fastly.provision("tok", renewed))
    assert done.resource_id == "SVC1" and done.ssl_id == "CERT1"  # same certificate id: activations untouched
    assert api.versions[("SVC1", 2)]["active"] and not api.versions[("SVC1", 1)]["active"]
    assert api.versions[("SVC1", 2)]["header"]["multicdn-origin-auth"]["src"] == '"new-secret"'
    assert api.certs["CERT1"]["cert_blob"] == "FULLCHAIN-2"
    assert ("POST", "/tls/activations") not in api.calls[api.calls.index(("PUT", "/service/SVC1/version/2/activate")):]
    assert list(api.keys) == ["KEY2"]  # the key the old certificate used is gone


def test_a_certificate_fastly_will_not_replace_is_uploaded_anew(api):
    asyncio.run(fastly.provision("tok", _req()))
    api.patch_fails = True
    done = asyncio.run(fastly.provision("tok", _req(fullchain="FC2", privkey="K2", cert_name="multicdn-example.com-x",
                                                    previous_ssl_id="CERT1")))
    assert done.ssl_id == "CERT2" and {a["cert"] for a in api.activations.values()} == {"CERT2"}
    asyncio.run(fastly.delete_certificate("tok", "CERT1"))  # what backup_setup does after saving
    assert "CERT1" not in api.certs


def test_hostnames_that_left_the_domain_leave_the_service(api):
    asyncio.run(fastly.provision("tok", _req()))
    asyncio.run(fastly.provision("tok", _req(hostnames=["example.com"])))
    assert linked(api, "SVC1") == {"example.com"}
    # The certificate still names www: Fastly keeps the domain, unlinked, until it is replaced.
    assert {d["fqdn"]: d["service_id"] for d in api.domains.values()} == {"example.com": "SVC1", "www.example.com": None}
    api.cert_hosts.clear()  # a renewal without www replaced the certificate
    asyncio.run(fastly.provision("tok", _req(hostnames=["example.com"])))
    assert [d["fqdn"] for d in api.domains.values()] == ["example.com"]


def test_a_domain_on_someone_elses_service_is_not_taken(api):
    api.domains["X"] = {"fqdn": "www.example.com", "service_id": "OTHER", "description": None}
    with pytest.raises(fastly.FastlyError) as err:
        asyncio.run(fastly.provision("tok", _req()))
    assert err.value.status == 409 and api.domains["X"]["service_id"] == "OTHER"


def test_an_unlinked_domain_is_linked_again(api):
    api.domains["X"] = {"fqdn": "www.example.com", "service_id": None, "description": fastly.DOMAIN_MARK}
    asyncio.run(fastly.provision("tok", _req()))
    assert api.domains["X"]["service_id"] == "SVC1" and len(api.domains) == 2


def test_only_the_panels_released_domains_are_cleaned_up(api):
    api.domains["MINE"] = {"fqdn": "old.example.com", "service_id": None, "description": fastly.DOMAIN_MARK}
    api.domains["USER"] = {"fqdn": "other.example.com", "service_id": None, "description": "by hand"}
    api.domains["ELSE"] = {"fqdn": "old.example.org", "service_id": None, "description": fastly.DOMAIN_MARK}
    asyncio.run(fastly.provision("tok", _req()))
    assert {"USER", "ELSE"} <= set(api.domains) and "MINE" not in api.domains


def test_a_secret_that_would_break_the_vcl_is_refused(api):
    with pytest.raises(ValueError):
        asyncio.run(fastly.provision("tok", _req(secret_header='abc"; evil')))


def test_status_and_delete(api):
    asyncio.run(fastly.provision("tok", _req()))
    assert asyncio.run(fastly.resource_status("tok", "SVC1")) == "active"
    with pytest.raises(fastly.FastlyError) as err:
        asyncio.run(fastly.resource_status("tok", "NOPE"))
    assert err.value.status == 404 and isinstance(err.value, backups.ProviderError)
    asyncio.run(fastly.delete_resource("tok", "SVC1"))
    assert not api.services and not api.activations and not api.certs and not api.domains
    asyncio.run(fastly.delete_resource("tok", "SVC1"))  # already gone: nothing to do


@pytest.mark.parametrize("token, ok, words", [
    ({"scopes": ["global"], "services": []}, True, "global"),
    ({"scopes": ["global:read"], "services": []}, False, "global"),
    ({"scopes": ["global"], "services": ["abc"]}, False, "servicios"),
])
def test_verify_token(monkeypatch, token, ok, words):
    def client(_token):
        return httpx.AsyncClient(base_url=fastly.API, transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json=token)))
    monkeypatch.setattr(fastly, "_client", client)
    got_ok, msg = asyncio.run(fastly.verify_token("tok"))
    assert got_ok is ok and words in msg


def test_fastly_targets_are_recognised_and_allowed():
    assert backups.by_target("t.sni.global.fastly.net.") == "fastly"
    assert backups.transition_between("cloudflare", "fastly") == "CF → FASTLY"
    assert backups.transition_target("FASTLY → CF") == "cloudflare"
    change = cloudflare.plan_to_backup("example.com", "t.sni.global.fastly.net")
    assert change.content == "t.sni.global.fastly.net" and not change.proxied


# ---------------------------------------------------------------- panel and engine with both

@pytest.fixture
def client(make_client):
    return make_client(ORIGIN_VPS1_IPV4="192.0.2.10")


@pytest.fixture
def both(client, monkeypatch):
    """example.com prepared on Gcore (first) and Fastly, on Cloudflare; each check from `result`."""
    state = client.app.state.mc
    cf_id = state.creds.add("cloudflare", "CF", "cf-token-123456")
    state.store.set_credentials("example.com", cf_id)
    hosts = ["example.com", "www.example.com"]
    until = (T0 + timedelta(days=80)).isoformat()
    set_gcore(state.store, "example.com", 33, 22, until, "cl-test.gcorecdn.com", hosts)
    state.store.set_backup("example.com", "fastly", resource_id="SVC1", ssl_id="CERT1", cert_not_after=until,
                           target="t.sni.global.fastly.net", hostnames=hosts)
    state.store.upsert_domain("example.net", policy="manual", priority="low")
    state.reload()
    state.resolutions = {h: Resolution(h, (CF_IP,), None, "cloudflare") for h in hosts}
    state.dns_checked_at = state.cf_sync_at = T0
    result = {"gcore": None, "fastly": None}
    calls = []

    async def check(state_, name, provider, **_kw):
        calls.append(provider)
        return result[provider]
    monkeypatch.setattr(switching, "check_backup", check)
    state.result, state.calls = result, calls
    return state


def test_engine_uses_the_first_backup_that_passes_its_check(both):
    assert rules.ready_backups(both.inventory.domains["example.com"]) == ["gcore", "fastly"]
    both.result["gcore"] = "example.com: HTTP 502 vía Gcore"
    both.feed = feed(True)
    run(both, T0)
    sw = switches(both)
    assert len(sw) == 1 and sw[0].transition == "CF → FASTLY" and both.calls == ["gcore", "fastly"]
    assert "a Fastly" in sw[0].summary and "HTTP 502" in sw[0].summary  # why not the first one
    assert all("t.sni.global.fastly.net" in after for _h, _before, after in sw[0].dns_diff)


def test_engine_stays_on_cloudflare_when_every_backup_fails(both):
    both.result.update(gcore="gcore broken", fastly="fastly broken")
    both.feed = feed(True)
    run(both, T0)
    assert not switches(both)
    err = both.engine.get("example.com").last_error
    assert "Gcore: gcore broken" in err and "Fastly: fastly broken" in err


def on_gcore(state, ip="5.188.126.61"):
    """Public DNS shows example.com on Gcore, live, while its Cloudflare IPs are still blocked."""
    state.dry_run_env = False
    state.resolutions = {h: Resolution(h, (ip,), "cl-test.gcorecdn.com.", "gcore")
                         for h in ("example.com", "www.example.com")}
    state.engine.remember_ips("example.com", [CF_IP], T0)
    state.feed = feed(True)


@pytest.fixture
def moved(both, monkeypatch):
    """Records the real switches the engine asks for, without calling Cloudflare."""
    targets = []

    async def switch(state_, name, provider):
        targets.append(provider)
        return [[name, "CNAME → Gcore", f"CNAME → {provider}"]], False
    monkeypatch.setattr(switching, "switch_to_backup", switch)
    on_gcore(both)
    return targets


def watch(state, now):
    from app.tasks import backup_checks
    asyncio.run(backup_checks.watch_backups(state, now=now))


def test_moves_to_the_next_backup_once_the_failure_is_confirmed(both, moved):
    both.result["gcore"] = "example.com: HTTP 502 vía Gcore"
    watch(both, T0)
    run(both, T0)
    assert moved == []  # a single failed check is not enough
    watch(both, T0 + timedelta(minutes=5))
    run(both, T0 + timedelta(minutes=5))
    run(both, T0 + timedelta(minutes=6))  # DNS still shows Gcore: not again
    sw = switches(both)
    assert moved == ["fastly"] and len(sw) == 1 and sw[0].transition == "GCORE → FASTLY"
    assert "Gcore ha dejado de servirlo" in sw[0].summary


def test_does_not_move_when_the_backup_recovered_or_the_origin_is_down(both, moved):
    from app.origin_health import OriginHealth
    both.result["gcore"] = "example.com: HTTP 502 vía Gcore"
    watch(both, T0)
    watch(both, T0 + timedelta(minutes=5))
    server = both.inventory.domains["example.com"].hostnames[0].server
    both.origin_health[server] = OriginHealth(server, "example.com", False, "HTTP 502", T0)
    run(both, T0 + timedelta(minutes=5))
    both.origin_health.clear()
    both.result["gcore"] = None
    run(both, T0 + timedelta(minutes=6))
    assert moved == [] and not switches(both)


def test_moves_when_the_edge_of_the_backup_is_blocked(both, moved):
    both.result["gcore"] = "blocked"
    on_gcore(both, ip=CF_IP)  # an edge IP the feed reports as blocked
    run(both, T0)
    assert moved == ["fastly"] and "Movistar" in switches(both)[0].summary


def test_stays_and_says_so_once_when_the_other_backup_fails_too(both, moved):
    both.result.update(gcore="gcore broken", fastly="fastly broken")
    watch(both, T0)
    for minute in (5, 6, 7):
        watch(both, T0 + timedelta(minutes=minute))
        run(both, T0 + timedelta(minutes=minute))
    cancelled = [e for e in both.events.list(limit=50) if "Cambio automático cancelado" in e.summary]
    assert moved == [] and len(cancelled) == 1
    assert "fastly broken" in cancelled[0].summary and "Sigue en Gcore" in cancelled[0].summary


def test_does_not_move_while_a_switch_is_propagating_or_paused(both, moved):
    on_gcore(both, ip=CF_IP)
    both.result["gcore"] = "blocked"
    both.cf_live = {h: {"to_backup": True, "backup": "fastly", "target": "t.sni.global.fastly.net"}
                    for h in ("example.com", "www.example.com")}
    run(both, T0)
    both.cf_live = {}
    both.engine.maintenance("example.com", None)
    run(both, T0)
    assert moved == []


def test_domain_page_says_how_often_each_backup_is_checked(both, client):
    assert "cada 5 min mientras sirve" not in client.get("/dominios/example.com").text
    on_gcore(both)
    page = client.get("/dominios/example.com").text
    assert page.count("cada 5 min mientras sirve el dominio") == 1 and page.count("<dd>cada 6 h</dd>") == 1


def test_a_backup_can_be_put_first_from_the_panel(both, client):
    page = client.get("/dominios/example.com").text
    assert "/respaldo/fastly/primero" in page and "/respaldo/gcore/primero" not in page
    r = client.post("/dominios/example.com/respaldo/fastly/primero", follow_redirects=True)
    assert "Fastly es ahora el primer CDN de respaldo" in r.text
    assert rules.ready_backups(both.inventory.domains["example.com"]) == ["fastly", "gcore"]
    assert "/respaldo/gcore/primero" in r.text
    assert client.post("/dominios/example.com/respaldo/nope/primero").status_code == 404


def test_domain_page_shows_a_row_and_a_switch_per_backup(both, client):
    page = client.get("/dominios/example.com").text
    for key in ("gcore", "fastly"):
        assert f'<li class="backup" id="{key}">' in page
        assert f'data-open="confirmar-{key}"' in page and f'action="/dominios/example.com/respaldo/{key}/preparar"' in page
    assert page.count('<section class="card" aria-labelledby="respaldo-titulo"') == 1  # one card for all of them
    assert "Cambiar de CDN…" in page  # one menu instead of a big button per CDN
    assert "Automático: opción 1" in page and "Automático: opción 2" in page
    assert "t.sni.global.fastly.net" in page and 'name="target:fastly:www.example.com"' in page


def test_manual_switch_to_fastly_and_back(both, client):
    r = client.post("/dominios/example.com/cambiar", data={"target": "fastly", "confirm": "example.com"},
                    follow_redirects=True)
    assert "simulado" in r.text.lower()
    sw = switches(both)
    assert sw[0].transition == "CF → FASTLY" and sw[0].summary == "Cambio manual a Fastly desde el panel"
    both.resolutions = {h: Resolution(h, ("151.101.1.1",), "t.sni.global.fastly.net.", "fastly")
                        for h in ("example.com", "www.example.com")}
    client.post("/dominios/example.com/volver", data={"confirm": "example.com"})
    assert switches(both)[0].transition == "FASTLY → CF"


def test_credentials_and_targets_are_saved_per_backup(both, client):
    fa = both.creds.add("fastly", "FA", "fa-token-123456")
    client.post("/dominios/example.com/configuracion", data={
        "priority": "critical", "policy": "reactive", "zone_id": "", "cloudflare_credential": "",
        "credential:fastly": str(fa)})
    d = both.store.load().domains["example.com"]
    assert d.backup("fastly").credential == fa and d.backup("gcore").credential is None
    form = {"server:example.com": "vps-1", "target:fastly:example.com": "u.sni.global.fastly.net",
            "failover:example.com": "1", "server:www.example.com": "vps-1", "failover:www.example.com": "1"}
    client.post("/dominios/example.com/hostnames", data=form)
    hosts = {h.name: h.targets for h in both.store.load().domains["example.com"].hostnames}
    assert hosts["example.com"] == {"gcore": "cl-test.gcorecdn.com", "fastly": "u.sni.global.fastly.net"}
    assert hosts["www.example.com"]["fastly"] == "t.sni.global.fastly.net"  # a field not sent keeps its value


def test_readiness_and_watch_check_each_backup(both):
    from app.tasks import backup_checks
    asyncio.run(backup_checks.check_backup_readiness(both, now=T0))
    assert both.calls == ["gcore", "fastly"] and set(both.backup_ready) == {("example.com", "gcore"),
                                                                            ("example.com", "fastly")}
    both.calls.clear()
    both.resolutions = {h: Resolution(h, ("151.101.1.1",), "t.sni.global.fastly.net.", "fastly")
                        for h in ("example.com", "www.example.com")}
    asyncio.run(backup_checks.check_backup_readiness(both, now=T0))
    assert both.calls == ["gcore"]  # Fastly serves it: watch_backups covers that one
    both.calls.clear()
    asyncio.run(backup_checks.watch_backups(both, now=T0))
    assert both.calls == ["fastly"]


def test_preparation_on_fastly_uses_the_shared_flow(both, monkeypatch, api):
    fa = both.creds.add("fastly", "FA", "fa-token-123456")
    both.store.set_credentials("example.com", both.inventory.domains["example.com"].cloudflare_credential,
                               {"fastly": fa})
    both.reload()

    async def issue(cert_name, hostnames, cf_token, log):
        return certs.IssuedCert("FULLCHAIN", "KEY", datetime.now(UTC) + timedelta(days=90), hostnames)

    async def probe(edge_host, host, *, cdn):
        return True, f"{host}: HTTP 200 via {cdn}"
    monkeypatch.setattr(certs, "issue", issue)
    monkeypatch.setattr(edge, "probe_edge", probe)
    job = backup_setup.Job("example.com", provider="fastly")
    asyncio.run(backup_setup.prepare_domain(both, "example.com", job))
    assert job.ok, job.lines
    b = both.inventory.domains["example.com"].backup("fastly")
    assert b.resource_id == "SVC1" and b.ssl_id == "CERT1"
    assert both.events.get_value("origin_header_fastly:example.com") == origin_auth.fingerprint(
        origin_auth.origin_secret(both.secrets, "fastly"))
    assert origin_auth.origin_secret(both.secrets, "fastly") != origin_auth.origin_secret(both.secrets, "gcore")
    assert any("HTTP 200 via Fastly" in text for _level, text in job.lines)
    assert not any("dominios TLS" in text for _level, text in job.lines)  # 2 of the 5 included
    assert asyncio.run(fastly.tls_hostnames("tok")) == {"example.com", "www.example.com"}


# ---------------------------------------------------------------- review fixes

def test_a_403_from_the_origin_vetoes_the_backup(both, monkeypatch):
    """Caddy without the CDN's secret answers 403, which the edge probe alone counts as serving."""
    from app import origin_health
    monkeypatch.delenv("MULTICDN_OFFLINE")
    seen = []

    async def probe(ip, host, headers, timeout=10):
        seen.append((ip, host, headers["X-Origin-Auth"]))
        return True, "HTTP 403"
    monkeypatch.setattr(origin_health, "probe", probe)
    cfg = both.inventory.domains["example.com"]
    problem = asyncio.run(switching.origin_rejects(both, cfg, "fastly"))
    assert "HTTP 403" in problem and "origin-secrets --caddy" in problem
    assert seen == [("192.0.2.10", "example.com", origin_auth.origin_secret(both.secrets, "fastly"))]

    async def accepted(ip, host, headers, timeout=10):
        return True, "HTTP 200"
    monkeypatch.setattr(origin_health, "probe", accepted)
    assert asyncio.run(switching.origin_rejects(both, cfg, "fastly")) is None


def test_simulation_remembers_which_backup_it_switched_to(both, client):
    both.result["gcore"] = "gcore broken"
    both.feed = feed(True)
    run(both, T0)
    assert switches(both)[0].transition == "CF → FASTLY"
    assert "En Fastly" in status_text.describe(both, "example.com", now=T0)["text"]
    client.post("/dominios/example.com/volver", data={"confirm": "example.com"})
    back = switches(both)[0]
    assert back.transition == "FASTLY → CF" and all(before == "CNAME → Fastly" for _h, before, _a in back.dns_diff)


def test_manual_switch_between_backups_names_both(both, client):
    both.resolutions = {h: Resolution(h, ("5.188.126.61",), "cl-test.gcorecdn.com.", "gcore")
                        for h in ("example.com", "www.example.com")}
    client.post("/dominios/example.com/cambiar", data={"target": "fastly", "confirm": "example.com"})
    assert switches(both)[0].transition == "GCORE → FASTLY"
    assert backups.transition_target("GCORE → FASTLY") == "fastly"


def test_targets_must_belong_to_their_cdn(both):
    with pytest.raises(ValueError, match="no es un destino de Gcore"):
        both.store.upsert_hostname("example.com", "example.com", server="vps-1",
                                   targets={"gcore": "t.sni.global.fastly.net"})
    with pytest.raises(ValueError, match="no es un destino de Fastly"):
        both.store.upsert_hostname("example.com", "example.com", server="vps-1", targets={"fastly": "origin.example.org"})


def test_a_failed_deletion_can_be_retried(both, client, monkeypatch):
    from app.providers import gcore
    gc, fa = both.creds.add("gcore", "GC", "gc-token-123456"), both.creds.add("fastly", "FA", "fa-token-123456")
    both.store.set_credentials("example.com", both.inventory.domains["example.com"].cloudflare_credential,
                               {"gcore": gc, "fastly": fa})
    both.reload()
    deleted, fail = [], [True]

    async def gcore_delete(token, rid):
        deleted.append(("gcore", rid))

    async def fastly_delete(token, rid):
        if fail[0]:
            raise RuntimeError("Fastly rejected the TLS activation removal (HTTP 500)")
        deleted.append(("fastly", rid))
    monkeypatch.setattr(gcore, "delete_resource", gcore_delete)
    monkeypatch.setattr(fastly, "delete_resource", fastly_delete)
    form = {"confirm": "example.com", "dns_action": "cloudflare", "delete_backups": "1"}
    client.post("/dominios/example.com/eliminar", data=form)
    both.reload()
    assert "example.com" in both.inventory.domains and deleted == [("gcore", "33")]
    fail[0] = False
    client.post("/dominios/example.com/eliminar", data=form)
    assert deleted == [("gcore", "33"), ("fastly", "SVC1")]  # Gcore is not asked again
    assert "example.com" not in both.store.load().domains


def test_deleting_the_domain_finds_a_service_whose_preparation_failed(both, client, monkeypatch):
    fa = both.creds.add("fastly", "FA", "fa-token-123456")
    both.store.set_credentials("example.com", both.inventory.domains["example.com"].cloudflare_credential,
                               {"gcore": None, "fastly": fa})
    both.store.set_backup("example.com", "fastly", resource_id=None, ssl_id=None, cert_not_after=None)
    both.store.set_backup("example.com", "gcore", resource_id=None, ssl_id=None, cert_not_after=None)
    both.reload()
    deleted = []

    async def find(token, domain):
        return "SVC9" if domain == "example.com" else None

    async def delete(token, rid):
        deleted.append(rid)
    monkeypatch.setattr(fastly, "find_resource", find)
    monkeypatch.setattr(fastly, "delete_resource", delete)
    client.post("/dominios/example.com/eliminar",
                data={"confirm": "example.com", "dns_action": "cloudflare", "delete_backups": "1"})
    assert deleted == ["SVC9"] and "example.com" not in both.store.load().domains


def test_find_resource_looks_the_service_up_by_name(api):
    assert asyncio.run(fastly.find_resource("tok", "example.com")) is None
    asyncio.run(fastly.provision("tok", _req()))
    assert asyncio.run(fastly.find_resource("tok", "example.com")) == "SVC1"


def test_gcore_resource_already_gone_counts_as_deleted(monkeypatch):
    from app.providers import gcore

    def client(token):
        return httpx.AsyncClient(base_url=gcore.API, transport=httpx.MockTransport(
            lambda r: httpx.Response(404, json={"detail": "not found"})))
    monkeypatch.setattr(gcore, "_client", client)
    asyncio.run(gcore.delete_resource("tok", "33"))


def test_scope_is_read_from_the_space_delimited_field(monkeypatch):
    def client(_token):
        return httpx.AsyncClient(base_url=fastly.API, transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"scope": "global purge_all", "services": []})))
    monkeypatch.setattr(fastly, "_client", client)
    assert asyncio.run(fastly.verify_token("tok"))[0]


def test_a_hostname_that_leaves_the_domain_releases_its_tls(api):
    asyncio.run(fastly.provision("tok", _req()))
    asyncio.run(fastly.provision("tok", _req(hostnames=["example.com"], previous_ssl_id="CERT1")))
    assert set(api.activations) == {"example.com"}


def test_deleting_the_service_keeps_a_certificate_that_is_not_ours(api):
    asyncio.run(fastly.provision("tok", _req()))
    api.certs["MINE"] = {"name": "my-own-cert", "key": "x"}
    api.activations["www.example.com"]["cert"] = "MINE"
    asyncio.run(fastly.delete_resource("tok", "SVC1"))
    assert "MINE" in api.certs and "www.example.com" in api.activations and "CERT1" not in api.certs


def test_uncacheable_and_private_requests_are_passed(api):
    asyncio.run(fastly.provision("tok", _req()))
    v = api.versions[("SVC1", 1)]
    assert v["request_settings"]["multicdn-private"] == {"action": "pass", "request_condition": "multicdn-private"}
    assert "req.http.Cookie" in v["condition"]["multicdn-private"]["statement"]
    assert v["cache_settings"]["multicdn-uncacheable"]["action"] == "pass"
    assert "beresp.ttl <= 0s" in v["condition"]["multicdn-uncacheable"]["statement"]


def test_an_update_with_the_same_certificate_does_not_upload_its_key_again(api):
    asyncio.run(fastly.provision("tok", _req()))
    api.calls.clear()
    asyncio.run(fastly.provision("tok", _req(previous_ssl_id="CERT1")))
    assert ("POST", "/tls/private_keys") not in api.calls
