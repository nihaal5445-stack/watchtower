"""RBI/CERT-In tagging, DMARC and .bank.in checks."""
from __future__ import annotations

from dataclasses import replace

import pytest

from watchtower.cli import build, run_all
from watchtower.domain import compliance
from watchtower.pipeline.regulatory import RegulatoryStage, parse_dmarc
from watchtower.report import snapshot
from watchtower.tenant import load_tenant


@pytest.fixture(scope="module")
def lab_snap():
    p = run_all("demo-bank", lab=True, progress=lambda m: None, ai=False)
    return snapshot(p, mode="lab", include_evidence=False)


def _stage(tenant, records=None):
    p, _ = build(tenant, True, None, lambda m: None)
    for d in tenant.domains + tenant.legacy_domains:
        p._asset("hostname", d, found_via="seed domain")
    if records is not None:
        p.dns.records = lambda name: records.get(name, [])
    st = RegulatoryStage(p)
    st.run()
    return p, st


def _kinds(p, host):
    return {e.kind for e in p.assets[f"host:{host}"].exposures}


# ---- DMARC parsing ---------------------------------------------------------
@pytest.mark.parametrize("values,policy", [
    (["v=DMARC1; p=reject"], "reject"),
    (['"v=DMARC1;p=quarantine;pct=50"'], "quarantine"),
    (["v=spf1 -all", "V=DMARC1; P=NONE; rua=mailto:x@y.example"], "none"),
])
def test_parse_dmarc(values, policy):
    assert parse_dmarc(values)["p"] == policy


def test_parse_dmarc_absent():
    assert parse_dmarc(["v=spf1 -all"]) is None
    assert parse_dmarc([]) is None


# ---- DMARC checks ------------------------------------------------------------
def test_lab_dmarc_results():
    p, st = _stage(load_tenant("demo-bank"))
    assert st.checked["demo.bank.example"] == "p=reject"
    assert st.checked["demobank.example"] == "p=none"
    assert "email_dmarc_not_enforced" in _kinds(p, "demobank.example")
    assert not _kinds(p, "demo.bank.example")


def test_dmarc_missing_and_partial(monkeypatch):
    from watchtower.ports import Observation
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    recs = {"_dmarc.demo.bank.example": [Observation("lab", "x", "dns_txt",
                                                     {"values": ["v=DMARC1; p=reject; pct=25"]}, now)]}
    p, st = _stage(load_tenant("demo-bank"), recs)
    assert "email_dmarc_not_enforced" in _kinds(p, "demo.bank.example")      # reject, but only 25%
    assert "email_dmarc_missing" in _kinds(p, "demobank.example")            # no record at all


def test_no_profile_means_no_checks_and_no_tags():
    t = replace(load_tenant("demo-bank"), compliance_profile=None)
    p, st = _stage(t)
    assert st.checked == {} and not _kinds(p, "demobank.example")
    assert compliance.tags_for("vulnerability", None) == []
    assert compliance.summary([], None) is None


# ---- .bank.in -----------------------------------------------------------------
def test_regulated_suffix_missing_is_a_finding():
    t = replace(load_tenant("demo-bank"), regulated_suffix="bank.in")
    p, st = _stage(t)
    assert "regulated_domain_missing" in _kinds(p, "demo.bank.example")
    assert st.checked["*.bank.in"] == "not found"


def test_regulated_domain_exists_but_out_of_scope_is_a_gap_not_a_finding():
    # demobank.vpn-msp.example resolves in the lab world: stands in for <brand>.bank.in existing
    t = replace(load_tenant("demo-bank"), regulated_suffix="vpn-msp.example")
    p, st = _stage(t)
    assert "regulated_domain_missing" not in _kinds(p, "demo.bank.example")
    assert any("demobank.vpn-msp.example" in g and "not in the tenant's seed domains" in g for g in p.gaps)


# ---- tags in the snapshot -----------------------------------------------------
def test_every_finding_tagged_under_sfb_profile(lab_snap):
    assert lab_snap["meta"]["compliance_profile"] == "rbi-sfb"
    for f in lab_snap["findings"]:
        assert f["compliance"], f["kind"]
        for t in f["compliance"]:
            assert t["number"] and t["where"] and t["url"].startswith("https://")


def test_kev_vulnerability_maps_to_emergency_patching(lab_snap):
    f = next(f for f in lab_snap["findings"] if f["kind"] == "vulnerability")
    assert {"emergency_patch", "patch", "vapt"} <= {t["control"] for t in f["compliance"]}
    assert any(t["number"] == "RBI/DoS/2026-27/419" for t in f["compliance"])


def test_phishing_lookalike_gets_report_checks_not_gaps(lab_snap):
    f = next(f for f in lab_snap["findings"] if f["kind"] == "lookalike_phishing")
    types = {t["control"]: t["type"] for t in f["compliance"]}
    assert types["incident_report"] == "report_check" and types["certin_report"] == "report_check"
    assert types["anti_phishing"] == "control"


def test_compliance_summary_groups_findings(lab_snap):
    c = lab_snap["compliance"]
    assert c["note"].startswith("Mapping for triage")
    ids = {f["id"] for f in lab_snap["findings"]}
    seen = set()
    for row in c["controls"]:
        assert set(row["findings"]) <= ids
        seen |= set(row["findings"])
    assert seen == ids
    # report checks are listed after the controls
    kinds = [r["type"] for r in c["controls"]]
    assert kinds == sorted(kinds, key=lambda k: k != "control")
    assert "RBI/2025-26/28" in {d["number"] for d in c["documents"]}


def test_commercial_profile_names_sections_only():
    tags = compliance.tags_for("vulnerability", "rbi-commercial")
    assert all("para" not in t["where"] for t in tags)
    assert all(t["number"] == "RBI/DoS/2026-27/410" for t in tags)
