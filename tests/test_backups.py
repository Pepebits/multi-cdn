"""The backup CDN registry, and that a second backup is recognised everywhere without other changes."""

import ipaddress
from dataclasses import replace

import pytest

from app import stats
from app.config import Domain, Hostname
from app.providers import backups
from app.providers.cloudflare import OriginExposureError, guard, plan_to_backup
from app.signals import dnscheck
from app.signals.dnscheck import Resolution
from app.views import build_domain

CF = [ipaddress.ip_network("104.16.0.0/13")]


@pytest.fixture
def second_backup(monkeypatch):
    """A made-up second backup CDN, registered only for the test."""
    extra = backups.BackupCDN("othercdn", "OtherCDN", (".edge.othercdn.example",), "https://othercdn.example/ips")
    monkeypatch.setitem(backups.BACKUPS, "othercdn", extra)
    monkeypatch.setattr(stats, "SEGMENT_KINDS", ("cloudflare", *backups.BACKUPS))
    return extra


@pytest.mark.parametrize("target, key", [
    ("cl-abc.gcorecdn.com", "gcore"), ("cl-abc.gcorecdn.com.", "gcore"), ("X.A.GCDN.CO", "gcore"),
    ("example-com.gcorelabs.net", "gcore"), ("gcorecdn.com.evil.example", None), ("notgcorecdn.com", None),
    ("", None), (None, None),
])
def test_by_target(target, key):
    assert backups.by_target(target) == key


def test_labels_and_keys():
    assert backups.is_backup("gcore") and not backups.is_backup("cloudflare") and not backups.is_backup(None)
    assert backups.label("gcore") == "Gcore" and backups.label("cloudflare") == "Cloudflare"
    assert backups.label("origin") == "origin"


def test_transitions_keep_the_stored_format():
    # Events written before the registry say exactly this: they must keep reading the same way.
    assert backups.transition_between("cloudflare", "gcore") == "CF → GCORE"
    assert backups.transition_between("gcore", "cloudflare") == "GCORE → CF"
    assert backups.transition_target("CF → GCORE") == "gcore"
    assert backups.transition_target("GCORE → CF") == "cloudflare"
    for value in (None, "", "something else", "CF → NOWHERE", "NOWHERE → CF"):
        assert backups.transition_target(value) is None


def test_a_second_backup_is_recognised(second_backup):
    target = "site.edge.othercdn.example"
    # public DNS
    assert dnscheck.classify(("203.0.113.9",), target + ".", CF, {"192.0.2.10"}) == "othercdn"
    # the DNS-write guard: DNS Only CNAME allowed, proxied refused
    guard(plan_to_backup("example.com", target), {"192.0.2.10"})
    proxied = replace(plan_to_backup("example.com", target), proxied=True)
    with pytest.raises(OriginExposureError):
        guard(proxied, {"192.0.2.10"})
    # history and statistics
    assert stats._kind(f"CNAME → {target} · TTL 60") == "othercdn"
    assert backups.transition_target(backups.transition_between("cloudflare", "othercdn")) == "othercdn"
    # the domain's status in the panel
    domain = Domain(hostnames=[Hostname(name="example.com", server="vps")])
    view = build_domain("example.com", domain, {"example.com": Resolution("example.com", ("203.0.113.9",), target + ".",
                                                                          "othercdn")}, None)
    assert view.status == "othercdn" and view.status_tone == "backup" and view.status_label == "OtherCDN activo"


def test_gcore_history_texts_still_classify():
    assert stats._kind("CNAME → cl-abc.gcorecdn.com · TTL 60") == "gcore"
    assert stats._kind("CNAME → Gcore") == "gcore"
    assert stats._kind("Cloudflare proxied") == "cloudflare"
