from watchtower.cli import build_pipeline
from watchtower.domain.ownership import Ownership
from watchtower.evaluation import evaluate


def run():
    p = build_pipeline("demo-bank", lab=True)
    return p, p.run()


def test_lab_attribution_has_no_false_positives_and_full_recall():
    _, assets = run()
    rep = evaluate(assets)
    assert rep.fp == 0
    assert rep.recall == 1.0
    assert rep.flag_hits == rep.flag_checks


def test_dangling_cname_and_stale_name_are_flagged():
    _, a = run()
    assert "dangling_cname" in a["host:promo.demobank.example"].flags
    assert "stale_name" in a["host:pilot-2024.demo.bank.example"].flags
    assert "cert_expired" in a["host:pilot-2024.demo.bank.example"].flags
    # old-loans' own cert expired, but a valid *.demobank.example wildcard still covers it
    assert "cert_expired" not in a["host:old-loans.demobank.example"].flags


def test_msp_machine_is_not_claimed_as_the_banks():
    _, a = run()
    assert a["host:remote.demo.bank.example"].operator == "VPN MSP Services"
    assert a["ip:203.0.113.50"].verdict.status != Ownership.CONFIRMED


def test_every_verdict_rests_on_stored_evidence_and_chain_is_intact():
    p, a = run()
    for asset in a.values():
        assert asset.evidence_ids, asset.key
    assert p.store.verify_chain("demo-bank") == (True, None)


def test_events_are_published_for_each_stage():
    p, a = run()
    assert p.bus.count("asset.discovered") == len(a)
    assert p.bus.count("evidence.appended") == len(p.store.all("demo-bank"))
    assert p.bus.count("asset.attributed") == len(a)
