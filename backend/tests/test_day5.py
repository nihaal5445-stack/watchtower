import pytest

from watchtower.adapters.feeds import LabFeeds
from watchtower.cli import run_all
from watchtower.domain.risk import Queue
from watchtower.domain.versions import Applicability, check
from watchtower.evaluation import evaluate_findings
from watchtower.vulns import VulnIntel, parse_epss, parse_kev, parse_nvd

# Shaped like the real NVD API 2.0 response for CVE-2024-23897
NVD_JENKINS = {"vulnerabilities": [{"cve": {
    "id": "CVE-2024-23897",
    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8}}]},
    "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:jenkins:jenkins:*:*:*:*:lts:*:*:*", "versionEndExcluding": "2.426.3"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:jenkins:jenkins:*:*:*:*:-:*:*:*", "versionEndExcluding": "2.442"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:jenkins:jenkins:*:*:*:*:*:*:*:*"},          # 'all versions': ignored
        {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
    ]}]}],
}}]}


def test_nvd_parser_splits_jenkins_release_lines_and_ignores_vague_ranges():
    rec = parse_nvd(NVD_JENKINS)
    assert rec.cvss == 9.8
    ranges = rec.ranges["jenkins"]
    assert {(r.branch, r.fixed) for r in ranges} == {("lts", "2.426.3"), ("weekly", "2.442")}
    assert check("jenkins", "2.441", ranges).applicability == Applicability.AFFECTED
    assert check("jenkins", "2.426.3", ranges).applicability == Applicability.FIXED


def test_nvd_exact_version_entries_become_single_version_ranges():
    data = {"vulnerabilities": [{"cve": {"id": "CVE-X", "metrics": {}, "configurations": [{"nodes": [
        {"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:ivanti:connect_secure:22.6:r1:*:*:*:*:*:*"}]}]}]}}]}
    r = parse_nvd(data).ranges["ivanti_connect_secure"][0]
    assert (r.introduced, r.last_affected) == ("22.6", "22.6")


def test_kev_and_epss_parsers():
    kev = parse_kev({"vulnerabilities": [{"cveID": "CVE-1", "vendorProject": "Cleo", "product": "Multiple",
                                          "vulnerabilityName": "x", "dateAdded": "2024-12-13",
                                          "knownRansomwareCampaignUse": "Known"}]})
    assert kev["CVE-1"]["ransomware"] is True
    assert parse_epss({"data": [{"cve": "CVE-1", "epss": "0.91", "date": "2026-12-15"}]}) == {"CVE-1": (0.91, "2026-12-15")}


def test_nvd_lookup_cap_is_reported_not_silent():
    intel = VulnIntel(LabFeeds(), max_lookups=1)
    intel.kev_for_products({"cleo"})
    assert intel.lookups == 1 and intel.skipped


@pytest.fixture(scope="module")
def lab():
    return run_all("demo-bank", lab=True)


def _f(lab, asset, cve=None, kind=None):
    return [f for f in lab.assess.sorted() if f.asset_key == asset and (cve is None or f.cve == cve)
            and (kind is None or f.kind == kind)]


def test_all_finding_expectations_met(lab):
    rep = evaluate_findings(lab.assess.sorted(), set(lab.assets))
    assert rep.ok == rep.checks and not rep.misses


def test_cleo_fixed_cve_is_not_raised_but_unfixed_one_is(lab):
    assert not _f(lab, "host:mft.demo.bank.example", "CVE-2024-50623")
    f = _f(lab, "host:mft.demo.bank.example", "CVE-2024-55956")[0]
    assert f.risk.score == 100 and f.risk.queue == Queue.FIX


def test_unknown_version_on_edge_product_goes_to_verify(lab):
    f = _f(lab, "host:vpn.demo.bank.example", "CVE-2024-21887")[0]
    assert f.applicability == "version_unknown" and f.risk.queue == Queue.VERIFY_AND_FIX


def test_generic_software_without_version_is_not_matched_and_is_reported(lab):
    assert not [f for f in lab.assess.sorted() if f.product in ("windows", "nginx")]
    assert any("not matched against KEV" in g for g in lab.gaps)


def test_takeover_is_fix_and_ip_duplicates_are_suppressed(lab):
    assert _f(lab, "host:promo.demobank.example", kind="dangling_dns")[0].risk.queue == Queue.FIX
    assert not _f(lab, "ip:198.51.100.33", kind="exposed_admin_panel")      # reported on the hostname instead


def test_every_finding_explains_each_factor(lab):
    for f in lab.assess.sorted():
        assert set(f.risk.factors) == {"exposure", "exploitation", "severity", "importance", "data_impact"}
        assert all(fac.why for fac in f.risk.factors.values())
        assert f.evidence_ids


def test_kev_trigger_finds_newly_exploited_product_fast(lab):
    entry = LabFeeds().d["replay"]["LAB-2026-0001"]
    new, secs = lab.assess.on_new_kev("LAB-2026-0001", entry)
    assert [f.asset_key for f in new] == ["host:grafana.demo.bank.example"]
    assert secs < 1.0
    again, _ = lab.assess.on_new_kev("LAB-2026-0001", entry)
    assert again == []                                                     # no duplicate findings
