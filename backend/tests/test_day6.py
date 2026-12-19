from datetime import datetime, timezone

import pytest

from watchtower.cli import run_all
from watchtower.domain.risk import Queue
from watchtower.evaluation import evaluate, evaluate_findings
from watchtower.pipeline.vendors import VendorCatalog, registered_domain


def test_registered_domain_knows_indian_multi_part_suffixes():
    assert registered_domain("netbanking.au.bank.in") == "au.bank.in"
    assert registered_domain("cdn.vendor.co.in") == "vendor.co.in"
    assert registered_domain("build.kyc-vendor.example") == "kyc-vendor.example"


def test_catalog_matches_real_saas_traces():
    cat = VendorCatalog.load()
    assert cat.by_txt("atlassian-domain-verification=abc")["name"] == "Atlassian"
    assert cat.by_spf("_spf.salesforce.com")["name"] == "Salesforce"
    assert cat.by_mx("xyz.mail.protection.outlook.com")["name"] == "Microsoft 365"
    assert cat.by_host("ajax.googleapis.com")["platform"] is True


@pytest.fixture(scope="module")
def lab():
    return run_all("demo-bank", lab=True)


def test_all_vendors_found_through_the_right_clue(lab):
    via = {n: v.found_via for n, v in lab.vendors.items()}
    assert "script on a tenant page" in via["KYC Vendor"]
    assert "DNS verification record" in via["CRM SaaS"]
    assert "SPF include" in via["Helpdesk SaaS"]
    assert "CNAME" in via["VPN MSP Services"]
    assert "host:demobank.crm-saas.example" in lab.assets            # tenant found by DNS lookup


def test_vendor_systems_are_never_probed(lab):
    for a in lab.assets.values():
        if a.vendor:
            assert not a.http, a.key                                 # no request ever sent to a vendor host
            assert not lab.t.active_allowed(a.value)


def test_build_server_link_is_inferred_not_observed(lab):
    bridge = [l for l in lab.vendor_links if l.link_type == "build_serves"]
    assert len(bridge) == 1 and bridge[0].strength == "inferred"
    assert lab.assets["host:build.kyc-vendor.example"].software["jenkins"].version == "2.426.2"


def test_vendor_path_scores_90_fix_with_capped_inferred_factors(lab):
    f = next(f for f in lab.assess.sorted() if f.kind == "vendor_path")
    assert (f.asset_key, f.cve, f.risk.score, f.risk.queue) == (
        "host:loans.demo.bank.example", "CVE-2024-23897", 90, Queue.FIX)
    assert f.risk.factors["importance"].level == 3 and "inferred" in f.risk.factors["importance"].why
    assert any("build server" in w for w in f.why)


def test_script_with_sri_creates_no_finding(lab):
    nb = [f for f in lab.assess.sorted() if f.asset_key == "host:netbanking.demo.bank.example"]
    assert nb == []
    loans = {f.kind for f in lab.assess.sorted() if f.asset_key == "host:loans.demo.bank.example"}
    assert "third_party_script_no_sri" in loans


def test_legacy_domain_lapse_and_lock_findings(lab):
    kinds = {f.kind for f in lab.assess.sorted() if f.asset_key == "host:demobank.example"}
    assert {"domain_lapse_risk", "domain_no_transfer_lock"} <= kinds
    assert not [f for f in lab.assess.sorted() if f.asset_key == "host:demo.bank.example"]   # locked, far expiry


def test_domain_stage_handles_expired_and_far_dates():
    from watchtower.cli import build
    from watchtower.pipeline.domains import DomainStage

    p, _ = build("demo-bank", lab=True)
    p.run()
    DomainStage(p, now=datetime(2027, 3, 1, tzinfo=timezone.utc)).run()
    why = [e.why for e in p.assets["host:demobank.example"].exposures if e.kind == "domain_lapse_risk"]
    assert why and "expired" in why[0]


def test_full_lab_evaluation(lab):
    rep = evaluate(lab.assets)
    assert rep.fp == 0 and rep.recall == 1.0 and rep.flag_hits == rep.flag_checks
    assert rep.exp_fp == 0 and rep.exp_fn == 0
    frep = evaluate_findings(lab.assess.sorted(), set(lab.assets))
    assert frep.ok == frep.checks and not frep.pending
