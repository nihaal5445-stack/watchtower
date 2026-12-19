import pytest

from watchtower.adapters.http_probe import HttpProbe
from watchtower.cli import run_all
from watchtower.domain import fingerprints as fp
from watchtower.evaluation import evaluate
from watchtower.net import SourceUnavailable
from watchtower.tenant import Tenant, adhoc_tenant, load_tenant


# --- fingerprint rules ---------------------------------------------------

def test_jenkins_header_gives_version_with_high_confidence():
    hit = fp.from_headers({"X-Jenkins": "2.426.2"})[0]
    assert (hit.product, hit.version, hit.confidence) == ("jenkins", "2.426.2", "high")


def test_cleo_server_banner_and_distro_detection():
    cleo = fp.from_headers({"Server": "Cleo VLTrader/5.8.0.21 (Linux)"})[0]
    assert (cleo.product, cleo.version) == ("cleo", "5.8.0.21")
    apache = fp.from_headers({"Server": "Apache/2.4.41 (Ubuntu)"})[0]
    assert apache.distro == "ubuntu"          # feeds the backport rule in the version check


def test_cpe_parsing_both_formats():
    assert fp.parse_cpe("cpe:/a:jenkins:jenkins:2.426.2") == ("jenkins", "2.426.2")
    assert fp.parse_cpe("cpe:2.3:a:ivanti:connect_secure:*:*:*:*:*:*:*:*") == ("ivanti_connect_secure", None)
    assert fp.parse_cpe("cpe:/a:unknownvendor:thing") is None


def test_merge_keeps_highest_confidence_and_any_version():
    merged = fp.merge([fp.SoftwareHit("grafana", None, "medium", "title", "t"),
                       fp.SoftwareHit("grafana", "10.2.3", "low", "cpe via ip", "c")])
    assert merged["grafana"].confidence == "medium" and merged["grafana"].version == "10.2.3"


def test_ivanti_found_from_redirect_path_without_version():
    hit = fp.from_text(None, "/dana-na/auth/url_default/welcome.cgi")[0]
    assert hit.product == "ivanti_connect_secure" and hit.version is None


@pytest.mark.parametrize("host,env", [
    ("uat.bank.example", "non_production"),
    ("dev-api.bank.example", "non_production"),
    ("staging2.bank.example", "non_production"),
    ("contest.bank.example", "production"),        # 'test' inside a word must not trigger
    ("latest-offers.bank.example", "production"),
    ("netbanking.bank.example", "production"),
])
def test_environment_from_hostname_words(host, env):
    assert fp.environment(host) == env


def test_function_priority_redirect_then_product_then_words():
    assert fp.function_of("www.old.example", {"nginx"}, True, False).label == "redirect"
    assert fp.function_of("portal.bank.example", {"grafana"}, False, False).label == "admin dashboard"
    assert fp.function_of("staging-loans.bank.example", set(), False, False).label == "loan application"
    assert fp.function_of("uat.bank.example", set(), False, False).label == "test environment"
    assert fp.function_of("gone.bank.example", set(), False, False, resolves=False).label == "unknown"


def test_exposures_from_ports_and_products():
    kinds = {e.kind for e in fp.exposures(env="unknown", products=set(), ports=[3389, 9200],
                                          legacy_serving=False, resolves=True)}
    assert kinds == {"exposed_remote_admin", "exposed_database"}


# --- active-check scope -------------------------------------------------

def test_adhoc_and_unconfigured_tenants_never_allow_active_checks():
    assert not adhoc_tenant("example.org").active_allowed("www.example.org")


def test_lab_scope_allows_only_lab_seed_hosts():
    t = load_tenant("demo-bank")
    assert t.active_allowed("uat.demo.bank.example")
    assert not t.active_allowed("www.unrelated-shop.example")     # not a seed host
    assert not Tenant("x", "x", ["bank.in"], active_scope="lab-only").active_allowed("www.bank.in")


def test_http_probe_refuses_out_of_scope_host_by_itself():
    probe = HttpProbe(allowed=lambda h: False)
    with pytest.raises(SourceUnavailable):
        list(probe.fetch("www.example.org"))


# --- full lab run -------------------------------------------------------

@pytest.fixture(scope="module")
def lab():
    return run_all("demo-bank", lab=True)


def test_lab_labels_all_correct(lab):
    rep = evaluate(lab.assets)
    assert rep.env_ok == rep.env_total
    assert rep.fn_ok == rep.fn_total
    assert rep.sw_ok == rep.sw_total == 3      # incl. the vendor's Jenkins
    assert rep.exp_fp == 0 and rep.exp_fn == 0


def test_lookalikes_get_no_labels(lab):
    a = lab.assets["host:demo-bank-fan-blog.example"]
    assert a.environment == "unknown" and a.exposures == []


def test_cleo_version_read_from_banner(lab):
    sw = lab.assets["host:mft.demo.bank.example"].software["cleo"]
    assert sw.version == "5.8.0.21" and sw.confidence == "high"


def test_exposure_events_published(lab):
    assert lab.bus.count("exposure.found") >= 9


def test_name_cap_keeps_live_certs_and_reports_the_rest():
    p = run_all("demo-bank", lab=True, max_names=10)
    hosts = [a for a in p.assets.values() if a.kind == "hostname" and a.found_via == "certificate log"]
    assert len(hosts) == 10
    assert all("cert_expired" not in h.flags for h in hosts)       # live certificates first
    assert any("name limit" in g and "18 not analysed" in g for g in p.gaps)


def test_failed_rdap_lookup_does_not_crash_the_next_ip():
    from datetime import datetime, timezone

    from watchtower.bus import InMemoryBus
    from watchtower.evidence import InMemoryEvidenceStore
    from watchtower.pipeline.discovery import DiscoveryPipeline
    from watchtower.ports import Observation

    now = datetime(2026, 12, 16, tzinfo=timezone.utc)

    class Certs:
        def names_for(self, d):
            return [Observation("t", f"a.{d}", "cert_name", {}, now), Observation("t", f"b.{d}", "cert_name", {}, now)]

    class Dns:
        def resolve(self, n):
            return [Observation("t", n, "dns_a", {"ips": ["192.0.2.1" if n.startswith("a.") else "192.0.2.2"]}, now)]

    class FlakyRdap:
        def lookup(self, q):
            if q == "192.0.2.1":
                raise SourceUnavailable("rdap: timed out")
            return [Observation("t", q, "rdap_ip", {"found": True, "org": "X", "cidrs": ["None/None", "192.0.2.0/24"]}, now)]

    p = DiscoveryPipeline(adhoc_tenant("bank.example"), Certs(), Dns(), FlakyRdap(),
                          InMemoryEvidenceStore(), InMemoryBus())
    p.run()                                                    # must not raise
    assert any("rdap unavailable" in g for g in p.gaps)
    assert "ip:192.0.2.2" in p.assets


def test_crtsh_keeps_live_names_when_history_times_out():
    from watchtower.adapters.crtsh import CrtShLog

    class Live:
        def get_json(self, url):
            assert "exclude=expired" in url
            return [{"id": 1, "name_value": "www.bank.example", "not_after": "2027-06-01T00:00:00"}]

    class HistoryDown:
        def get_json(self, url):
            raise SourceUnavailable("crt.sh history: timed out")

    obs = list(CrtShLog(Live(), HistoryDown()).names_for("bank.example"))
    names = [o for o in obs if o.signal == "cert_name"]
    assert [o.subject for o in names] == ["www.bank.example"] and not names[0].payload["expired"]
    assert any(o.signal == "cert_history_unavailable" for o in obs)


def test_org_learned_from_seed_registration_makes_its_ips_the_orgs():
    from datetime import datetime, timezone

    from watchtower.bus import InMemoryBus
    from watchtower.domain.ownership import Ownership
    from watchtower.evidence import InMemoryEvidenceStore
    from watchtower.pipeline.discovery import DiscoveryPipeline
    from watchtower.ports import Observation

    now = datetime(2026, 12, 16, tzinfo=timezone.utc)

    class Certs:
        def names_for(self, d):
            return [Observation("t", f"www.{d}", "cert_name", {}, now)]

    class Dns:
        def resolve(self, n):
            return [Observation("t", n, "dns_a", {"ips": ["192.0.2.7"]}, now)]

    class Rdap:
        def lookup(self, q):
            if q == "corp.example":
                return [Observation("t", q, "rdap_domain", {"found": True, "registrant": "Example Corp LLC",
                                                           "redacted": False}, now)]
            return [Observation("t", q, "rdap_ip", {"found": True, "org": "EXAMPLE CORP", "cidrs": ["192.0.2.0/24"]}, now)]

    p = DiscoveryPipeline(adhoc_tenant("corp.example"), Certs(), Dns(), Rdap(), InMemoryEvidenceStore(), InMemoryBus())
    p.run()
    assert p.learned_orgs == ["Example Corp LLC"]
    ip = p.assets["ip:192.0.2.7"]
    assert ip.verdict.status == Ownership.PROBABLE and ip.network is None and ip.operator is None


def test_wildcard_zones_become_inventory_with_environment(lab):
    sit = lab.assets["zone:sit.demo.bank.example"]
    assert sit.verdict.status.value == "confirmed" and sit.environment == "non_production"
    assert [e.kind for e in sit.exposures] == ["non_production_zone"]
    old = lab.assets["zone:qa-old.demo.bank.example"]
    assert "cert_expired" in old.flags and old.exposures == []      # retired zone: no alert
    assert lab.assets["zone:campaigns.demo.bank.example"].exposures == []


def test_zone_grouping_and_no_limit():
    from watchtower.cli import _zone_group

    assert _zone_group("mail-qa1.sandbox.google.com", "google.com") == "sandbox.google.com"
    assert _zone_group("google.com", "google.com") == "google.com"
    p = run_all("demo-bank", lab=True, max_names=0)
    assert not any("name limit" in g for g in p.gaps)
