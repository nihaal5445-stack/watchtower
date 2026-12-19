"""Watchtower HTTP API + dashboard.

Run locally:   uvicorn watchtower.api.main:app --port 8000      (from backend/)
Auth:          set WATCHTOWER_API_TOKEN; every /api route except /api/health then needs
               'Authorization: Bearer <token>'. The dashboard asks for it once per browser tab.
Live scans:    off unless WATCHTOWER_ALLOW_LIVE=1. Lab scans are always allowed.
"""
from __future__ import annotations

import hmac
import json
import os
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..envfile import load_env
from .scans import ScanManager, ScanRejected, known_tenants

load_env()
DASHBOARD = Path(__file__).resolve().parents[3] / "web" / "dashboard"
MAX_IMPORT_BYTES = 25 * 1024 * 1024
VERSION = "0.9.1"

manager: ScanManager | None = None


def get_manager() -> ScanManager:
    global manager
    if manager is None:
        manager = ScanManager()
    return manager


@asynccontextmanager
async def lifespan(_app: FastAPI):
    m = get_manager()
    if os.environ.get("WATCHTOWER_DEMO", "1") == "1" and "demo-bank" in known_tenants():
        m.submit({"tenant": "demo-bank", "lab": True})      # fresh lab inventory, so the KEV replay works
    stop = threading.Event()
    if os.environ.get("WATCHTOWER_SCHEDULER", "1") == "1":
        def scheduler() -> None:              # continuous monitoring: queue due rescans once a minute
            while not stop.wait(60):
                try:
                    m.tick()
                except Exception as e:  # noqa: BLE001 - one bad tick must not stop monitoring
                    m._alert("rescan_skipped", "-", None, f"Scheduler error: {type(e).__name__}")
        threading.Thread(target=scheduler, name="rescan-scheduler", daemon=True).start()
    hours = float(os.environ.get("WATCHTOWER_KEV_POLL_HOURS", "0") or 0)
    if hours > 0 and m.allow_live:          # it calls CISA and NVD, so it counts as live
        def watch() -> None:
            delay = 10.0                       # first poll shortly after start, then every N hours
            while not stop.wait(delay):
                delay = hours * 3600
                try:
                    m.poll_kev()
                except Exception as e:  # noqa: BLE001 - a feed outage must not kill the server
                    m._alert("kev_error", "-", None, f"KEV watch: feed unavailable ({type(e).__name__})")
        threading.Thread(target=watch, name="kev-watch", daemon=True).start()
    yield
    stop.set()


app = FastAPI(title="Watchtower API", version=VERSION, docs_url="/api/docs", redoc_url=None,
              openapi_url="/api/openapi.json", lifespan=lifespan)


def public_demo() -> bool:
    """WATCHTOWER_PUBLIC_DEMO=1: anyone may view, run lab scans with the scripted model and replay a
    KEV entry (all free and bounded). Real-AI scans, imports, live scans and KEV polling still need the token."""
    return os.environ.get("WATCHTOWER_PUBLIC_DEMO", "0") == "1"


def has_token(request: Request) -> bool:
    token = os.environ.get("WATCHTOWER_API_TOKEN", "")
    if not token:
        return True                               # open mode: local development only
    got = request.headers.get("authorization", "")
    return got.startswith("Bearer ") and hmac.compare_digest(got[7:].encode(), token.encode())


def _deny() -> None:
    raise HTTPException(status_code=401, detail="missing or wrong API token", headers={"WWW-Authenticate": "Bearer"})


def require_token(request: Request) -> None:
    if not has_token(request):
        _deny()


def viewer_or_token(request: Request) -> None:
    if not (public_demo() or has_token(request)):
        _deny()


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp: Response = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    if not request.url.path.startswith("/api/docs"):
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
    if request.url.path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    elif request.url.path == "/" or request.url.path.startswith("/static/"):
        # always revalidate (a cheap 304 when unchanged), so a new release never mixes with an old cached script or stylesheet
        resp.headers.setdefault("Cache-Control", "no-cache")
    return resp




# ---- helpers ----------------------------------------------------------------
def _scan(scan_id: str, m: ScanManager) -> Any:
    s = m.latest_done() if scan_id == "latest" else m.get(scan_id)
    if not s:
        raise HTTPException(404, "no such scan" if scan_id != "latest" else "no finished scan yet")
    return s


def _snap(scan_id: str, m: ScanManager) -> dict[str, Any]:
    s = _scan(scan_id, m)
    if s.status != "done" or not s.snap:
        raise HTTPException(409, f"scan is {s.status}")
    return m.view(s)                      # with each finding's current fix-tracking decision


# ---- routes -----------------------------------------------------------------
@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "version": VERSION}


auth = [Depends(require_token)]           # always needs the token
view = [Depends(viewer_or_token)]          # open in public demo mode


@app.get("/api/config", dependencies=view)
def config(m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    from ..ai.models import model_from_env

    model = model_from_env()
    return {"version": VERSION, "tenants": known_tenants(), "live_scans_allowed": m.allow_live,
            "real_ai_available": model.name != "none", "model": model.name,
            "model_id": getattr(model, "model", None),
            "auth_required": bool(os.environ.get("WATCHTOWER_API_TOKEN")), "public_demo": public_demo()}


class ScanRequest(BaseModel):
    tenant: str | None = Field(None, max_length=63)
    domain: str | None = Field(None, max_length=253)
    lab: bool = False
    real_ai: bool = False
    max_names: int = Field(300, ge=1, le=2000)
    lookalikes: bool | None = None
    lab_drift: bool = False               # lab only: scan the lab world 'a week later'


@app.get("/api/scans", dependencies=view)
def list_scans(m: ScanManager = Depends(get_manager)) -> list[dict[str, Any]]:
    return m.listing()


@app.post("/api/scans", status_code=202, dependencies=view)
def start_scan(req: ScanRequest, request: Request, m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    if not has_token(request) and (req.real_ai or not req.lab):
        _deny()                                    # public demo: scripted lab scans only
    try:
        s = m.submit(req.model_dump())
    except ScanRejected as e:
        raise HTTPException(400 if "too many" not in str(e) else 429, str(e)) from e
    return s.header()


@app.post("/api/scans/import", status_code=201, dependencies=auth)
async def import_scan(request: Request, m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    body = await request.body()
    if len(body) > MAX_IMPORT_BYTES:
        raise HTTPException(413, "snapshot too large")
    try:
        s = m.import_snapshot(json.loads(body))
    except (ValueError, ScanRejected) as e:
        raise HTTPException(400, str(e)) from e
    return s.header()


@app.get("/api/scans/{scan_id}", dependencies=view)
def scan_detail(scan_id: str, m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    s = _scan(scan_id, m)
    out = {**s.header(), "progress": s.progress[-40:]}
    if s.snap:
        v = m.view(s)
        out.update({k: v.get(k) for k in ("gaps", "ai", "evaluation", "vendors", "triage")})
        out["evidence"] = {k: x for k, x in v["evidence"].items() if k != "records"}
        out["top_findings"] = v["findings"][:5]
    return out


@app.get("/api/scans/{scan_id}/assets", dependencies=view)
def assets(scan_id: str, ownership: str | None = None, kind: str | None = None,
           environment: str | None = None, q: str | None = Query(None, max_length=100),
           m: ScanManager = Depends(get_manager)) -> list[dict[str, Any]]:
    rows = _snap(scan_id, m)["assets"]
    if ownership:
        rows = [a for a in rows if a["ownership"] == ownership]
    if kind:
        rows = [a for a in rows if a["kind"] == kind]
    if environment:
        rows = [a for a in rows if a["environment"] == environment]
    if q:
        rows = [a for a in rows if q.lower() in a["value"]]
    return rows


@app.get("/api/scans/{scan_id}/findings", dependencies=view)
def findings(scan_id: str, queue: str | None = None, m: ScanManager = Depends(get_manager)) -> list[dict[str, Any]]:
    rows = _snap(scan_id, m)["findings"]
    return [f for f in rows if f["queue"] == queue] if queue else rows


@app.get("/api/scans/{scan_id}/findings/{finding_id}", dependencies=view)
def finding(scan_id: str, finding_id: str, m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    snap = _snap(scan_id, m)
    f = next((x for x in snap["findings"] if x["id"] == finding_id), None)
    if not f:
        raise HTTPException(404, "no such finding")
    every = snap["assets"] + snap["zones"] + snap["lookalikes"] + snap["vendor_systems"]
    asset = next((a for a in every if a["key"] == f["asset_key"]), None)
    recs = {r["id"]: r for r in snap["evidence"].get("records", [])}
    return {"finding": f, "asset": asset,
            "evidence": [recs[i] for i in f["evidence_ids"] if i in recs],
            "vendor_links": [l for l in snap["vendor_links"] if l["from"] == f["asset_key"]]}


class TriageRequest(BaseModel):
    status: str = Field(..., pattern=r"^(open|fixed|accepted|false_positive)$")
    note: str = Field("", max_length=500)
    until: str | None = Field(None, pattern=r"^\d{4}-\d{2}-\d{2}$")


@app.post("/api/scans/{scan_id}/findings/{finding_id}/triage", dependencies=view)
def triage_finding(scan_id: str, finding_id: str, req: TriageRequest, request: Request,
                   m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    """Record a decision (fixed / accepted / false positive / open) for this finding's asset and issue.
    It carries over to later scans. Public demo viewers may triage lab scans only."""
    from ..triage import TriageError

    s = _scan(scan_id, m)
    if s.status != "done" or not s.snap:
        raise HTTPException(409, f"scan is {s.status}")
    token = has_token(request)
    if not token and not s.snap["meta"]["mode"].startswith("lab"):
        _deny()
    f = next((x for x in s.snap["findings"] if x["id"] == finding_id), None)
    if not f:
        raise HTTPException(404, "no such finding")
    try:
        rec = m.triage.set(s.snap["meta"]["tenant"], f["key"], req.status, note=req.note, until=req.until,
                           by=("token holder" if os.environ.get("WATCHTOWER_API_TOKEN") else "open server") if token
                           else "public demo",
                           title=f["title"], asset=f["asset_key"].split(":", 1)[1])
    except TriageError as e:
        raise HTTPException(400, str(e)) from e
    v = m.view(s)
    return {"record": rec, "finding": next(x for x in v["findings"] if x["id"] == finding_id), "triage": v["triage"]}


@app.get("/api/triage", dependencies=view)
def triage_records(tenant: str = Query(..., max_length=80), m: ScanManager = Depends(get_manager)) -> list[dict[str, Any]]:
    """Every decision recorded for a tenant, newest first, with its history."""
    return sorted(m.triage.records(tenant).values(), key=lambda r: r["at"], reverse=True)


@app.get("/api/tenants/{tenant}/reporting", dependencies=view)
def reporting(tenant: str, m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    """Scope of checks, disclosure contact, notification routes and the outbox for one tenant."""
    from ..notify import DIGEST, URGENT
    from ..tenant import load_tenant

    if tenant not in known_tenants():
        raise HTTPException(404, "no such tenant")
    t = load_tenant(tenant)
    return {
        "tenant": tenant, "name": t.name,
        "scope": {"active": t.active_scope, "live_scans_allowed": m.allow_live,
                  "domains": t.domains, "legacy_domains": t.legacy_domains, "ip_blocks": t.ip_blocks},
        "disclosure": t.disclosure, "notifications": t.notifications,
        "rules": {"urgent": sorted(URGENT) + ["new_finding (fix queue)"], "digest": sorted(DIGEST)},
        "webhook_configured": bool(m.outbox.webhook),
        "outbox": m.outbox.for_tenant(tenant),
    }


@app.post("/api/scans/{scan_id}/findings/{finding_id}/disclosure", dependencies=view)
def draft_disclosure(scan_id: str, finding_id: str, request: Request, m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    """Draft a responsible-disclosure notice for this finding and log it in the outbox as a draft.
    Watchtower never sends it: a person reviews and sends. Public demo viewers may draft for lab scans only."""
    from ..notify import disclosure_draft
    from ..tenant import load_tenant

    s = _scan(scan_id, m)
    if s.status != "done" or not s.snap:
        raise HTTPException(409, f"scan is {s.status}")
    if not has_token(request) and not s.snap["meta"]["mode"].startswith("lab"):
        _deny()
    snap = s.snap
    f = next((x for x in snap["findings"] if x["id"] == finding_id), None)
    if not f:
        raise HTTPException(404, "no such finding")
    every = snap["assets"] + snap["zones"] + snap["lookalikes"] + snap["vendor_systems"]
    asset = next((a for a in every if a["key"] == f["asset_key"]), None)
    recs = {r["id"]: r for r in snap["evidence"].get("records", [])}
    tenant = snap["meta"]["tenant"]
    try:
        contact = load_tenant(tenant).disclosure
    except (OSError, ValueError, KeyError):
        contact = {}
    d = disclosure_draft(f, asset, [recs[i] for i in f["evidence_ids"] if i in recs], snap["meta"]["name"],
                         contact, snap["meta"].get("finished"))
    item = m.outbox.add({"tenant": tenant, "kind": "disclosure", "channel": "disclosure", "urgency": "review",
                         "to": d["to"], "subject": d["subject"], "body": d["body"], "finding_key": f["key"],
                         "status": "draft", "status_note": "a person reviews and sends it"})
    return {**d, "outbox_id": item["id"]}


@app.get("/api/schedules", dependencies=view)
def schedules(m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    return {"enabled": os.environ.get("WATCHTOWER_SCHEDULER", "1") == "1", "schedules": m.schedules()}


@app.get("/api/scans/{scan_id}/zones", dependencies=view)
def zones(scan_id: str, m: ScanManager = Depends(get_manager)) -> list[dict[str, Any]]:
    return _snap(scan_id, m)["zones"]


@app.get("/api/scans/{scan_id}/lookalikes", dependencies=view)
def lookalikes(scan_id: str, m: ScanManager = Depends(get_manager)) -> list[dict[str, Any]]:
    return _snap(scan_id, m)["lookalikes"]


@app.get("/api/scans/{scan_id}/vendors", dependencies=view)
def vendors(scan_id: str, m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    s = _snap(scan_id, m)
    return {"vendors": s["vendors"], "links": s["vendor_links"], "systems": s["vendor_systems"]}


@app.get("/api/scans/{scan_id}/evidence/{evidence_id}", dependencies=view)
def evidence(scan_id: str, evidence_id: int, m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    for r in _snap(scan_id, m)["evidence"].get("records", []):
        if r["id"] == evidence_id:
            return r
    raise HTTPException(404, "no such evidence record")


@app.get("/api/alerts", dependencies=view)
def alerts(limit: int = Query(100, ge=1, le=500), m: ScanManager = Depends(get_manager)) -> list[dict[str, Any]]:
    return list(reversed(m.alerts))[:limit]


class KevReplay(BaseModel):
    cve: str = Field("LAB-2026-0001", pattern=r"^(CVE|LAB)-\d{4}-\d{4,7}$")


@app.post("/api/alerts/kev-replay", dependencies=view)
def kev_replay(req: KevReplay, m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    """Lab: a new KEV entry 'arrives'; every kept lab inventory is checked at once."""
    try:
        return m.lab_replay(req.cve)
    except ScanRejected as e:
        raise HTTPException(409, str(e)) from e


@app.post("/api/alerts/kev-poll", dependencies=auth)
def kev_poll(m: ScanManager = Depends(get_manager)) -> dict[str, Any]:
    """Fetch CISA KEV now; new entries are checked against every live inventory kept in memory."""
    if not m.allow_live:
        raise HTTPException(409, "KEV polling needs WATCHTOWER_ALLOW_LIVE=1 (it calls CISA and NVD)")
    try:
        return m.poll_kev()
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"KEV feed unavailable: {type(e).__name__}") from e


@app.get("/api/scans/{scan_id}/export", dependencies=view)
def export(scan_id: str, m: ScanManager = Depends(get_manager)) -> JSONResponse:
    snap = _snap(scan_id, m)
    name = f"watchtower-{snap['meta']['tenant']}-{scan_id}.json"
    return JSONResponse(snap, headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ---- dashboard (static, holds no data; everything comes from the API) --------
if DASHBOARD.is_dir():
    @app.get("/", include_in_schema=False)
    def index() -> Response:
        # stamp the version on the asset links, so browsers fetch new files after an update
        html = (DASHBOARD / "index.html").read_text().replace(".css\"", f".css?v={VERSION}\"").replace(".js\"", f".js?v={VERSION}\"")
        return Response(html, media_type="text/html")

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> FileResponse:
        return FileResponse(DASHBOARD / "favicon.svg", media_type="image/svg+xml")

    app.mount("/static", StaticFiles(directory=DASHBOARD), name="static")
