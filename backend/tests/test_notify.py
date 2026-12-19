"""Notifications (routing, outbox, optional webhook) and responsible-disclosure drafts."""
from __future__ import annotations

import http.server
import json
import threading
import time

import pytest

fastapi = pytest.importorskip("fastapi")

from watchtower.notify import Outbox, disclosure_draft, urgency  # noqa: E402

ROUTES = {"email": ["soc@bank.test"], "chat": "#sec"}


def test_urgency_rules():
    assert urgency({"kind": "new_kev"}) == "urgent"
    assert urgency({"kind": "reopened"}) == "urgent"
    assert urgency({"kind": "new_finding", "queue": "fix"}) == "urgent"
    assert urgency({"kind": "new_finding", "queue": "plan"}) == "digest"
    assert urgency({"kind": "rescan"}) == "digest"
    assert urgency({"kind": "kev_baseline"}) is None


def test_outbox_records_and_never_claims_delivery(tmp_path):
    ob = Outbox(tmp_path / "o.json", webhook="")
    a = {"id": "a1", "tenant": "t", "kind": "new_kev", "title": "CVE-X hits vpn", "score": 95, "queue": "fix"}
    items = ob.route(a, ROUTES)
    assert [i["channel"] for i in items] == ["email", "chat"]
    assert items[0]["status"] == "recorded" and items[1]["status"] == "simulated"
    assert items[0]["subject"].startswith("[Watchtower] URGENT:")
    assert ob.route(a, None) == []                      # no routes, nothing recorded
    assert Outbox(tmp_path / "o.json", webhook="").for_tenant("t")[0]["channel"] == "chat"   # persisted


def test_webhook_delivery(tmp_path):
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ob = Outbox(tmp_path / "o.json", webhook=f"http://127.0.0.1:{srv.server_port}/hook")
    item = ob.route({"id": "a", "tenant": "t", "kind": "reopened", "title": "Back: grafana"}, {"chat": "#x"})[0]
    for _ in range(100):
        if item["status"] != "queued":
            break
        time.sleep(0.02)
    srv.shutdown()
    assert item["status"] == "sent" and "Back: grafana" in got[0]["text"]


FINDING = {"id": "F1", "key": "host:mft.bank.test|CVE-2024-55956", "asset_key": "host:mft.bank.test",
           "kind": "vulnerability", "title": "CVE-2024-55956 in cleo", "cve": "CVE-2024-55956", "product": "cleo",
           "version": "5.8.0.21", "why": ["5.8.0.21 is in the affected range", "KEV since 2024-12-17"],
           "evidence_ids": [1]}
EV = [{"id": 1, "source": "lab", "signal": "http_response", "subject": "mft.bank.test",
       "observed_at": "2026-12-19T10:00:00+00:00", "hash": "ab" * 32}]


def test_disclosure_draft_is_factual():
    d = disclosure_draft(FINDING, {"http_title": "Cleo"}, EV, "Test Bank", {"contact": "security@bank.test"},
                         "2026-12-19T10:00:00+00:00")
    assert d["to"] == "security@bank.test"
    body = d["body"]
    assert "CVE-2024-55956 (cleo 5.8.0.21)" in body and "abababababababab" in body
    assert "no exploitation" in body and "upgrade to a fixed version" in body
    for word in ("payload", "exploit code", "proof of concept"):
        assert word not in body.lower()


def test_disclosure_goes_to_the_right_party():
    vendor = {**FINDING, "kind": "vendor_path", "why": ["x", "action: ask the vendor to patch"]}
    d = disclosure_draft(vendor, None, [], "Bank", {"contact": "security@bank.test"}, None)
    assert "vendor" in d["to"] and "ask the vendor to patch" in d["body"]
    look = {**FINDING, "kind": "lookalike_phishing", "cve": None}
    assert "abuse" in disclosure_draft(look, None, [], "Bank", {}, None)["to"]


def _client(tmp_path, monkeypatch):
    import watchtower.api.main as main
    from fastapi.testclient import TestClient
    from watchtower.api.scans import ScanManager

    monkeypatch.delenv("WATCHTOWER_API_TOKEN", raising=False)
    monkeypatch.delenv("WATCHTOWER_NOTIFY_WEBHOOK", raising=False)
    for k, v in {"WATCHTOWER_DEMO": "0", "WATCHTOWER_SCHEDULER": "0", "WATCHTOWER_PUBLIC_DEMO": "0"}.items():
        monkeypatch.setenv(k, v)
    main.manager = ScanManager(tmp_path, allow_live=False)
    return TestClient(main.app), main.manager


def _wait(c, sid):
    for _ in range(300):
        if c.get(f"/api/scans/{sid}").json()["status"] == "done":
            return
        time.sleep(0.05)
    raise AssertionError


def test_reporting_api_and_disclosure_flow(tmp_path, monkeypatch):
    c, m = _client(tmp_path, monkeypatch)
    sid = c.post("/api/scans", json={"tenant": "demo-bank", "lab": True}).json()["id"]
    _wait(c, sid)
    r = c.get("/api/tenants/demo-bank/reporting").json()
    assert r["disclosure"]["contact"] == "security@demo.bank.example"
    assert r["scope"]["active"] == "lab-only" and r["scope"]["live_scans_allowed"] is False
    assert r["outbox"] == []                              # a first scan has nothing to compare: no alerts yet
    c.post("/api/scans", json={"tenant": "demo-bank", "lab": True, "lab_drift": True})
    time.sleep(0.1)
    _wait(c, c.get("/api/scans").json()[0]["id"])
    out = c.get("/api/tenants/demo-bank/reporting").json()["outbox"]
    urgent = [o for o in out if o["urgency"] == "urgent"]
    assert urgent and all(o["channel"] in ("email", "chat") for o in out)
    assert any("kyc-test" in o["subject"] for o in urgent)   # the new must-fix test API went out at once
    d = c.post(f"/api/scans/{sid}/findings/F1/disclosure").json()
    assert d["to"] == "security@demo.bank.example" and "What we did NOT do" in d["body"]
    assert c.get("/api/tenants/demo-bank/reporting").json()["outbox"][0]["status"] == "draft"
    assert c.get("/api/tenants/nope/reporting").status_code == 404
