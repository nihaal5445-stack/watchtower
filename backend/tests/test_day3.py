from datetime import datetime, timezone

import pytest

from watchtower.adapters.certspotter import FallbackCertificateLog, parse_certspotter
from watchtower.adapters.internetdb import parse_internetdb
from watchtower.cli import build_pipeline
from watchtower.domain.ownership import Ownership
from watchtower.evaluation import evaluate
from watchtower.net import SourceUnavailable
from watchtower.ports import Observation
from watchtower.providers import classify_network, normalise_org
from watchtower.tenant import Tenant, adhoc_tenant

NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)


# --- real-world hardening ------------------------------------------------

def test_org_names_match_across_spelling_variants():
    assert normalise_org("EXAMPLE SMALL FINANCE BANK LIMITED") == normalise_org("Example Small Finance Bank Ltd.")
    t = Tenant("t", "t", ["x.example"], org_names=["Demo Small Finance Bank"])
    assert t.is_own_org("DEMO SMALL FINANCE BANK LTD")
    assert not t.is_own_org("Demo Small Finance Bank Employees Union")


def test_known_cdn_is_hosting_not_a_suspicious_operator():
    assert classify_network("Akamai Technologies, Inc.") == ("Akamai", "cdn")
    assert classify_network("Amazon.com, Inc.") == ("AWS", "cloud")
    assert classify_network("VPN MSP Services") is None


def test_large_ip_blocks_are_never_swept():
    t = Tenant("t", "t", ["x.example"], ip_blocks=["10.0.0.0/16", "198.51.100.0/30"])
    assert t.sweepable_ips() == ["198.51.100.1", "198.51.100.2"]


def test_adhoc_tenant_from_one_domain():
    t = adhoc_tenant("Example.ORG.")
    assert t.domains == ["example.org"] and t.ip_blocks == []


class _Down:
    def names_for(self, d):
        raise SourceUnavailable("crt.sh: timed out")


class _Up:
    def names_for(self, d):
        return [Observation("certspotter", f"www.{d}", "cert_name", {}, NOW)]


def test_certificate_logs_fall_back_when_crtsh_is_down():
    chain = FallbackCertificateLog(_Down(), _Up())
    assert [o.subject for o in chain.names_for("bank.example")] == ["www.bank.example"]
    assert chain.used["bank.example"] == "_Up"


def test_all_certificate_logs_down_is_reported_not_hidden():
    with pytest.raises(SourceUnavailable):
        FallbackCertificateLog(_Down(), _Down()).names_for("bank.example")


def test_certspotter_payload_goes_through_the_same_cleaning():
    issuances = [{"id": "9", "dns_names": ["*.bank.example", "api.bank.example", "other.org"],
                  "not_after": "2027-01-01T00:00:00Z", "issuer": {"friendly_name": "Let's Encrypt"}}]
    obs = parse_certspotter("bank.example", issuances, NOW)
    assert {o.subject for o in obs if o.signal == "cert_name"} == {"api.bank.example"}
    assert {o.subject for o in obs if o.signal == "cert_wildcard"} == {"bank.example"}


def test_internetdb_parse_and_no_data():
    o = parse_internetdb("1.2.3.4", {"ip": "1.2.3.4", "ports": [443, 22], "cpes": ["cpe:/a:jenkins:jenkins:2.426.2"],
                                     "hostnames": ["Build.Vendor.example"], "tags": [], "vulns": ["CVE-2024-23897"]}, NOW)[0]
    assert o.payload["ports"] == [22, 443]
    assert o.payload["hostnames"] == ["build.vendor.example"]
    assert o.payload["shodan_cve_guesses"] == ["CVE-2024-23897"]   # stored, but never trusted as a verdict
    assert parse_internetdb("1.2.3.4", {"detail": "No information available"}, NOW)[0].signal == "scan_none"


# --- lab pipeline -------------------------------------------------------

@pytest.fixture(scope="module")
def lab():
    p = build_pipeline("demo-bank", lab=True)
    return p, p.run()


def test_lab_scores_hold_with_traps_and_sweep(lab):
    rep = evaluate(lab[1])
    assert rep.fp == 0 and rep.recall == 1.0
    assert rep.status_match == rep.status_total
    assert rep.traps_rejected == rep.traps_total == 3
    assert rep.flag_hits == rep.flag_checks


def test_weak_pivots_never_claim_lookalikes(lab):
    _, a = lab
    for host in ("www.unrelated-shop.example", "demo-bank-fan-blog.example", "cdn-shared.example"):
        assert a[f"host:{host}"].verdict.status == Ownership.CANDIDATE


def test_ip_block_sweep_finds_hostless_bank_ips_as_probable(lab):
    _, a = lab
    assert a["ip:198.51.100.60"].scan["ports"] == [3389]
    assert a["ip:198.51.100.61"].verdict.status == Ownership.PROBABLE
    assert a["ip:198.51.100.60"].found_via == "IP block sweep"


def test_cdn_host_is_labelled_hosted_not_operated(lab):
    _, a = lab
    s = a["host:static.demo.bank.example"]
    assert s.network == "Akamai" and s.operator is None


def test_internal_only_name_is_not_called_stale_unless_cert_expired(lab):
    _, a = lab
    assert {"no_public_dns", "stale_name"} <= a["host:pilot-2024.demo.bank.example"].flags


def test_cdn_edge_ips_are_not_scanned(lab):
    _, a = lab
    edge = a["ip:192.0.2.80"]
    assert "cdn_edge" in edge.flags and edge.scan == {}


def test_live_wildcard_is_listed_as_a_coverage_gap(lab):
    p, _ = lab
    assert "demobank.example" in p.wildcards
