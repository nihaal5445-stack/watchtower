"""Day 14: fix tracking (fixed / accepted / false positive) and scheduled rescans."""
from __future__ import annotations

import time
from datetime import date, datetime, timedelta, timezone

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from watchtower.adapters.lab import load_world  # noqa: E402
from watchtower.triage import TriageError, TriageStore, annotate, state_of  # noqa: E402

GRAFANA = "host:grafana.demo.bank.example|exposed_admin_panel"
KYC_TEST = "host:kyc-test.demo.bank.example|exposed_api_docs"


def _client(tmp_path, monkeypatch, token=None, public=False):
    import watchtower.api.main as main
    from watchtower.api.scans import ScanManager

    if token:
        monkeypatch.setenv("WATCHTOWER_API_TOKEN", token)
    else:
        monkeypatch.delenv("WATCHTOWER_API_TOKEN", raising=False)
    monkeypatch.setenv("WATCHTOWER_PUBLIC_DEMO", "1" if public else "0")
    monkeypatch.setenv("WATCHTOWER_DEMO", "0")
    monkeypatch.setenv("WATCHTOWER_SCHEDULER", "0")
    main.manager = ScanManager(tmp_path, allow_live=False)
    return TestClient(main.app), main.manager


def _wait(c, sid, headers=None):
    for _ in range(300):
        d = c.get(f"/api/scans/{sid}", headers=headers or {}).json()
        if d["status"] in ("done", "failed"):
            assert d["status"] == "done", d.get("error")
            return d
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def _scan(c, headers=None, **body):
    r = c.post("/api/scans", json={"tenant": "demo-bank", "lab": True, **body}, headers=headers or {})
    assert r.status_code == 202, r.text
    return _wait(c, r.json()["id"], headers)


def _by_key(c, sid, headers=None):
    return {f["key"]: f for f in c.get(f"/api/scans/{sid}/findings", headers=headers or {}).json()}


# ---- the lab world a week later -----------------------------------------------
def test_drift_overlay_changes_only_what_it_says():
    base, later = load_world(), load_world(drift=True)
    assert "drift" not in later and "drift" in base
    assert "grafana.demo.bank.example" in base["dns"] and "grafana.demo.bank.example" not in later["dns"]
    assert "kyc-test.demo.bank.example" in later["dns"] and "kyc-test.demo.bank.example" not in base["dns"]
    assert "p=reject" in later["dns"]["_dmarc.demobank.example"]["txt"][0]
    assert len(later["certificates"]) == len(base["certificates"]) + 1
    assert later["dns"]["www.demo.bank.example"] == base["dns"]["www.demo.bank.example"]
    assert "grafana.demo.bank.example" in load_world()["dns"]       # the base file is never changed


# ---- triage store rules ---------------------------------------------------------
def test_store_rules(tmp_path):
    st = TriageStore(tmp_path / "t.json")
    with pytest.raises(TriageError):
        st.set("t", "k", "accepted")                           # a reason is required
    with pytest.raises(TriageError):
        st.set("t", "k", "false_positive", note="")
    with pytest.raises(TriageError):
        st.set("t", "k", "wontfix")
    with pytest.raises(TriageError):
        st.set("t", "k", "accepted", note="x", until=(date.today() + timedelta(days=400)).isoformat())
    with pytest.raises(TriageError):
        st.set("t", "k", "accepted", note="x", until="2001-01-01")
    r = st.set("t", "k", "accepted", note="vendor patch due Q1")
    assert r["until"] == (datetime.now(timezone.utc).date() + timedelta(days=90)).isoformat()   # the store uses UTC
    r = st.set("t", "k", "fixed", note="upgraded")
    assert r["until"] is None and [h["status"] for h in r["history"]] == ["accepted", "fixed"]
    assert TriageStore(tmp_path / "t.json").get("t", "k")["status"] == "fixed"   # persisted


def test_states():
    finished = "2026-12-19T10:00:00+00:00"
    assert state_of(None, finished) == "open"
    assert state_of({"status": "fixed", "at": "2026-12-19T09:00:00+00:00"}, finished) == "fix_not_holding"
    assert state_of({"status": "fixed", "at": "2026-12-19T11:00:00+00:00"}, finished) == "fixed_pending"
    acc = {"status": "accepted", "at": "x", "until": "2027-01-31"}
    assert state_of(acc, finished, today=date(2027, 1, 31)) == "accepted"
    assert state_of(acc, finished, today=date(2027, 2, 1)) == "acceptance_expired"
    assert state_of({"status": "false_positive", "at": "x"}, finished) == "false_positive"


def test_annotate_never_changes_the_stored_snapshot(tmp_path):
    st = TriageStore(tmp_path / "t.json")
    snap = {"meta": {"tenant": "t", "finished": "2026-12-19T10:00:00+00:00"},
            "findings": [{"key": "a", "queue": "fix"}, {"key": "b", "queue": "plan"}]}
    st.set("t", "b", "false_positive", note="it is a honeypot")
    v = annotate(snap, st)
    assert "triage" not in snap["findings"][0]
    assert v["triage"]["needs_action"] == 1 and v["triage"]["open_by_queue"] == {"fix": 1}
    assert v["findings"][1]["triage"]["state"] == "false_positive"


# ---- the full loop through the API -----------------------------------------------
def test_fix_is_verified_then_regression_is_caught(tmp_path, monkeypatch):
    c, m = _client(tmp_path, monkeypatch)
    first = _scan(c)
    sid = first["id"]
    f = _by_key(c, sid)[GRAFANA]
    assert f["triage"]["state"] == "open"

    r = c.post(f"/api/scans/{sid}/findings/{f['id']}/triage", json={"status": "fixed", "note": "panel taken offline"})
    assert r.status_code == 200, r.text
    assert r.json()["finding"]["triage"]["state"] == "fixed_pending"
    assert r.json()["triage"]["needs_action"] == first["triage"]["needs_action"] - 1

    later = _scan(c, lab_drift=True)                           # a week later: grafana is gone, a new host appears
    assert later["evaluation"] is None                         # the answer key only describes the base world
    kinds = {a["kind"]: a for a in c.get("/api/alerts").json() if a["scan_id"] == later["id"]}
    assert "Fix verified" in kinds["fix_verified"]["title"]
    assert "kyc-test" in kinds["new_finding"]["title"] or any(
        "kyc-test" in a["title"] for a in c.get("/api/alerts").json() if a["kind"] == "new_finding")
    snap = c.get(f"/api/scans/{later['id']}/export").json()
    assert [v["key"] for v in snap["triage"]["verified_fixed"]] == [GRAFANA]
    assert KYC_TEST in {x["key"] for x in snap["findings"]}

    back = _scan(c)                                            # base world again: grafana is back
    alerts = [a for a in c.get("/api/alerts").json() if a["scan_id"] == back["id"]]
    re = [a for a in alerts if a["kind"] == "reopened"]
    assert len(re) == 1 and "grafana" in re[0]["title"] and "panel taken offline" in re[0]["detail"]
    assert _by_key(c, back["id"])[GRAFANA]["triage"]["state"] == "fix_not_holding"
    # the earlier scan still shows the decision, and the record keeps where it was verified
    rec = c.get("/api/triage", params={"tenant": "demo-bank"}).json()[0]
    assert rec["key"] == GRAFANA and rec["verified_in"] == later["id"]


def test_accept_and_false_positive_leave_the_action_count(tmp_path, monkeypatch):
    c, _ = _client(tmp_path, monkeypatch)
    sid = _scan(c)["id"]
    fs = list(_by_key(c, sid).values())
    before = c.get(f"/api/scans/{sid}").json()["triage"]["needs_action"]
    assert c.post(f"/api/scans/{sid}/findings/{fs[0]['id']}/triage", json={"status": "accepted"}).status_code == 400
    c.post(f"/api/scans/{sid}/findings/{fs[0]['id']}/triage", json={"status": "accepted", "note": "compensating WAF rule"})
    c.post(f"/api/scans/{sid}/findings/{fs[1]['id']}/triage", json={"status": "false_positive", "note": "honeypot"})
    t = c.get(f"/api/scans/{sid}").json()["triage"]
    assert t["needs_action"] == before - 2
    assert t["by_state"]["accepted"] == 1 and t["by_state"]["false_positive"] == 1
    c.post(f"/api/scans/{sid}/findings/{fs[1]['id']}/triage", json={"status": "open"})   # undo
    assert c.get(f"/api/scans/{sid}").json()["triage"]["needs_action"] == before - 1


def test_triage_permissions(tmp_path, monkeypatch):
    c, m = _client(tmp_path, monkeypatch, token="s3cret", public=True)
    h = {"Authorization": "Bearer s3cret"}
    sid = _scan(c, h)["id"]
    fid = next(iter(_by_key(c, sid).values()))["id"]
    # public demo viewers may triage a lab scan, and are recorded as such
    r = c.post(f"/api/scans/{sid}/findings/{fid}/triage", json={"status": "fixed"})
    assert r.status_code == 200 and r.json()["record"]["by"] == "public demo"
    r = c.post(f"/api/scans/{sid}/findings/{fid}/triage", json={"status": "fixed"}, headers=h)
    assert r.json()["record"]["by"] == "token holder"
    # ...but not a real scan
    m.scans[sid].snap["meta"]["mode"] = "passive"
    assert c.post(f"/api/scans/{sid}/findings/{fid}/triage", json={"status": "fixed"}).status_code == 401
    assert c.post(f"/api/scans/{sid}/findings/{fid}/triage", json={"status": "fixed"}, headers=h).status_code == 200
    assert c.post(f"/api/scans/{sid}/findings/F999/triage", json={"status": "fixed"}, headers=h).status_code == 404
    assert c.post(f"/api/scans/{sid}/findings/{fid}/triage", json={"status": "bogus"}, headers=h).status_code == 422
    assert c.post(f"/api/scans/{sid}/findings/{fid}/triage",
                  json={"status": "fixed", "note": "x" * 501}, headers=h).status_code == 422


def test_drift_is_lab_only(tmp_path, monkeypatch):
    c, _ = _client(tmp_path, monkeypatch)
    r = c.post("/api/scans", json={"tenant": "demo-bank", "lab": False, "lab_drift": True})
    assert r.status_code == 400


# ---- scheduled rescans -----------------------------------------------------------
def test_scheduler_alternates_lab_worlds_and_waits_its_turn(tmp_path, monkeypatch):
    c, m = _client(tmp_path, monkeypatch)
    sch = {s["tenant"]: s for s in c.get("/api/schedules").json()["schedules"]}
    assert sch["demo-bank"]["every_hours"] == 6 and sch["demo-bank"]["lab"] and sch["demo-bank"]["paused"] is None

    first = m.tick()                                      # nothing has run: due now
    assert len(first) == 1 and first[0].request["scheduled"] and first[0].request["lab_drift"] is True
    _wait(c, first[0].id)
    assert m.tick() == []                                 # not due again for 6 hours
    later = datetime.now(timezone.utc) + timedelta(hours=6, minutes=1)
    second = m.tick(later)
    assert len(second) == 1 and second[0].request["lab_drift"] is False   # back to the base world
    assert m.tick(later) == []                            # one queued per tenant, never a pile-up
    _wait(c, second[0].id)
    digests = [a for a in c.get("/api/alerts").json() if a["kind"] == "rescan"]
    assert digests and digests[0]["title"].startswith("Scheduled rescan of Demo Small Finance Bank:")
    assert "new" in digests[0]["title"] and "gone" in digests[0]["title"]
    meta = c.get(f"/api/scans/{second[0].id}/export").json()["meta"]
    assert meta["scheduled"] is True and meta["lab_drift"] is False


def test_live_schedules_pause_when_live_scans_are_off(tmp_path, monkeypatch):
    import watchtower.api.scans as scans
    from watchtower.tenant import Tenant

    c, m = _client(tmp_path, monkeypatch)
    real = scans.load_tenant

    def fake(tid):
        if tid == "demo-bank":
            return Tenant(id="demo-bank", name="Real Bank", domains=["bank.test"], rescan_hours=24)
        return real(tid)
    monkeypatch.setattr(scans, "load_tenant", fake)
    s = m.schedules()[0]
    assert s["lab"] is False and s["paused"] == "live scans are off on this server"
    assert m.tick() == []


def test_rescan_hours_floor():
    from watchtower.tenant import _hours

    assert _hours(None) is None and _hours(6) == 6.0
    with pytest.raises(ValueError):
        _hours(0.25)
