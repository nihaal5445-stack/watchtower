"""Scan manager: runs one pipeline at a time in a background thread and keeps the snapshots.

Snapshots are written to WATCHTOWER_DATA_DIR (default ./data/scans) so a restart keeps them.
That folder is git-ignored: real scan results never go into the repository.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..report import SNAPSHOT_VERSION, lab_evaluation, snapshot
from ..tenant import CONFIG_DIR, load_tenant
from ..notify import Outbox
from ..triage import TriageStore, annotate

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
MAX_QUEUED = 3
MAX_KEPT = 50


class ScanRejected(ValueError):
    pass


def known_tenants() -> list[str]:
    return sorted(p.stem for p in CONFIG_DIR.glob("*.yaml") if TENANT_RE.match(p.stem))


@dataclass
class Scan:
    id: str
    request: dict[str, Any]
    status: str = "queued"            # queued | running | done | failed
    created: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    started: str | None = None
    finished: str | None = None
    progress: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    snap: dict[str, Any] | None = None

    def header(self) -> dict[str, Any]:
        return {"id": self.id, "request": self.request, "status": self.status, "created": self.created,
                "started": self.started, "finished": self.finished, "error": self.error,
                "meta": self.snap["meta"] if self.snap else None,
                "summary": self.snap["summary"] if self.snap else None}


class ScanManager:
    def __init__(self, data_dir: Path | None = None, allow_live: bool | None = None) -> None:
        self.dir = Path(data_dir or os.environ.get("WATCHTOWER_DATA_DIR", "data/scans"))
        self.dir.mkdir(parents=True, exist_ok=True)
        self.allow_live = (os.environ.get("WATCHTOWER_ALLOW_LIVE", "0") == "1") if allow_live is None else allow_live
        self.scans: dict[str, Scan] = {}
        self.pipelines: dict[str, Any] = {}   # live pipelines of scans run in this process (latest per tenant)
        self.alerts: list[dict[str, Any]] = []
        self.triage = TriageStore(self.dir / "triage" / "triage.json")
        self.outbox = Outbox(self.dir / "notify" / "outbox.json")
        self._routes: dict[str, dict[str, Any] | None] = {}
        self.lock = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan")
        self._load()

    # ---- persistence --------------------------------------------------------
    def _load(self) -> None:
        alerts = self.dir / "alerts" / "alerts.json"
        if alerts.exists():
            try:
                self.alerts = json.loads(alerts.read_text())
            except ValueError:
                self.alerts = []
        for path in sorted(self.dir.glob("*.json")):
            try:
                d = json.loads(path.read_text())
                s = Scan(id=d["id"], request=d["request"], status="done", created=d["created"],
                         started=d.get("started"), finished=d.get("finished"), progress=d.get("progress", []),
                         snap=d["snap"])
                self.scans[s.id] = s
            except (OSError, ValueError, KeyError):
                continue          # a damaged file is skipped, never fatal

    def _save(self, s: Scan) -> None:
        tmp = self.dir / f".{s.id}.tmp"
        tmp.write_text(json.dumps({"id": s.id, "request": s.request, "created": s.created, "started": s.started,
                                   "finished": s.finished, "progress": s.progress, "snap": s.snap}, default=str))
        tmp.replace(self.dir / f"{s.id}.json")
        # keep the newest MAX_KEPT runs on disk, so repeated scans cannot fill it
        files = sorted(self.dir.glob("*.json"), key=lambda f: f.stat().st_mtime)
        for old in files[:-MAX_KEPT]:
            old.unlink(missing_ok=True)

    def _save_alerts(self) -> None:
        d = self.dir / "alerts"
        d.mkdir(exist_ok=True)
        tmp = d / ".alerts.tmp"
        tmp.write_text(json.dumps(self.alerts[-500:], default=str))
        tmp.replace(d / "alerts.json")

    def _alert(self, kind: str, tenant: str, scan_id: str | None, title: str, **extra: Any) -> dict[str, Any]:
        a = {"id": uuid.uuid4().hex[:10], "created": datetime.now(timezone.utc).isoformat(), "kind": kind,
             "tenant": tenant, "scan_id": scan_id, "title": title, **extra}
        self.alerts.append(a)
        try:
            self.outbox.route(a, self.routes_for(tenant))
        except Exception:  # noqa: BLE001 - a notification problem never breaks a scan
            pass
        return a

    def routes_for(self, tenant: str) -> dict[str, Any] | None:
        if tenant not in self._routes:
            try:
                self._routes[tenant] = load_tenant(tenant).notifications or None
            except (OSError, ValueError, KeyError):
                self._routes[tenant] = None          # ad-hoc domain scans have no routes
        return self._routes[tenant]

    # ---- alerts: what changed since the last scan of the same tenant ---------
    def _previous(self, s: Scan) -> Scan | None:
        tenant = s.snap["meta"]["tenant"]
        older = [x for x in self.scans.values() if x is not s and x.status == "done" and x.snap
                 and x.snap["meta"]["tenant"] == tenant and (x.finished or "") < (s.finished or "~")]
        return max(older, key=lambda x: x.finished or "", default=None)

    def diff_alerts(self, s: Scan) -> list[dict[str, Any]]:
        prev = self._previous(s)
        if not prev:
            return []
        tenant, out = s.snap["meta"]["tenant"], []
        old_f = {f["key"]: f for f in prev.snap["findings"]}
        new_f = {f["key"]: f for f in s.snap["findings"]}
        for k in sorted(new_f.keys() - old_f.keys()):
            f, rec = new_f[k], self.triage.get(tenant, k)
            where = f['asset_key'].split(':', 1)[1]
            if rec and rec.get("status") == "fixed" and rec["at"] < (s.finished or "~"):
                out.append(self._alert("reopened", tenant, s.id, f"Back after being marked fixed: {f['title']} on {where}",
                                       score=f["score"], queue=f["queue"], finding_id=f["id"],
                                       detail=f"Marked fixed {rec['at'][:10]} by {rec['by']}" + (f": {rec['note']}" if rec.get("note") else "")))
            else:
                out.append(self._alert("new_finding", tenant, s.id, f"New: {f['title']} on {where}",
                                       score=f["score"], queue=f["queue"], finding_id=f["id"]))
        replayed = set(prev.snap["meta"].get("kev_added", []))
        for k in sorted(old_f.keys() - new_f.keys() - replayed):
            f, rec = old_f[k], self.triage.get(tenant, k)
            where = f['asset_key'].split(':', 1)[1]
            if rec and rec.get("status") == "fixed" and rec["at"] < (s.finished or "~"):
                self.triage.mark_verified(tenant, k, s.id, s.finished or "")
                out.append(self._alert("fix_verified", tenant, s.id, f"Fix verified: {f['title']} on {where}",
                                       score=f["score"], queue=f["queue"],
                                       detail=f"Marked fixed {rec['at'][:10]}; this scan no longer sees it."))
            else:
                out.append(self._alert("resolved", tenant, s.id, f"Gone: {f['title']} on {where}",
                                       score=f["score"], queue=f["queue"]))
        old_a = {a["key"] for a in prev.snap["assets"] if a["ownership"] == "confirmed"}
        added = [a for a in s.snap["assets"] if a["ownership"] == "confirmed" and a["key"] not in old_a]
        for a in added[:20]:
            out.append(self._alert("new_asset", tenant, s.id, f"New confirmed asset: {a['value']}",
                                   environment=a["environment"]))
        if len(added) > 20:
            out.append(self._alert("new_asset", tenant, s.id, f"... and {len(added) - 20} more new confirmed assets"))
        return out

    # ---- alerts: a new CISA KEV entry, checked against every kept inventory --
    def kev_check(self, cve: str, entry: dict[str, Any], *, lab_only: bool | None = None) -> dict[str, Any]:
        from ..ai.grounding import explain
        from ..ai.models import NoModel

        result = {"cve": cve, "name": entry.get("vulnerabilityName", ""), "checked": []}
        for scan_id, p in list(self.pipelines.items()):
            s = self.scans.get(scan_id)
            if not s or not s.snap or not getattr(p, "assess", None) or not p.assess.intel:
                continue
            is_lab = s.snap["meta"]["mode"].startswith("lab")
            if lab_only is not None and is_lab != lab_only:
                continue
            with self.lock:
                new, secs = p.assess.on_new_kev(cve, entry)
                model = getattr(p, "ai_model", None) or NoModel()
                for f in new:
                    v = explain(model, f, p.assets[f.asset_key])
                    f.explanation, f.explanation_source = v.text, v.source
                evaluation = s.snap.get("evaluation")
                meta = s.snap["meta"]
                s.snap = snapshot(p, mode=meta["mode"],
                                  started=datetime.fromisoformat(meta["started"]) if meta.get("started") else None,
                                  finished=datetime.fromisoformat(meta["finished"]) if meta.get("finished") else None)
                s.snap["evaluation"] = evaluation
                s.snap["meta"]["kev_added"] = sorted(set(meta.get("kev_added", [])) | {f.key for f in new})
                ids = {f["key"]: f["id"] for f in s.snap["findings"]}
                tenant = meta["tenant"]
                assets = len(s.snap["assets"]) + len(s.snap["vendor_systems"])
                ms = round(secs * 1000, 2)
                if new:
                    for f in new:
                        self._alert("new_kev", tenant, scan_id, f"{cve} hits {f.asset_key.split(':', 1)[1]}",
                                    score=f.risk.score, queue=f.risk.queue.value, finding_id=ids.get(f.key),
                                    detail=f"{result['name']}. Whole inventory ({assets} assets) checked in {ms} ms.")
                else:
                    self._alert("kev_clear", tenant, scan_id, f"{cve}: not affected",
                                detail=f"{result['name']}. Whole inventory ({assets} assets) checked in {ms} ms.")
                result["checked"].append({"scan_id": scan_id, "tenant": tenant, "matches": len(new), "ms": ms})
                self._save(s)
        self._save_alerts()
        return result

    def lab_replay(self, cve: str) -> dict[str, Any]:
        from ..adapters.feeds import LabFeeds

        entry = (LabFeeds().d.get("replay") or {}).get(cve)
        if not entry:
            raise ScanRejected(f"no lab replay entry for {cve}")
        if not any(self.scans[i].snap["meta"]["mode"].startswith("lab") for i in self.pipelines if i in self.scans
                   and self.scans[i].snap):
            raise ScanRejected("run a lab scan on this server first (imported or restarted scans cannot be re-checked)")
        return self.kev_check(cve, entry, lab_only=True)

    def poll_kev(self, fetch: Any = None) -> dict[str, Any]:
        """Fetch CISA's KEV list; entries not seen before are checked against every live inventory.
        The first poll only records a baseline, so old entries do not flood the alert list."""
        if fetch is None:
            from ..adapters.feeds import KEV_URL, PublicFeeds

            def fetch():
                return PublicFeeds().kev_http.get_json(KEV_URL).get("vulnerabilities", [])
        entries = {e["cveID"]: e for e in fetch() if e.get("cveID")}
        seen_path = self.dir / "alerts" / "kev_seen.json"
        seen_path.parent.mkdir(exist_ok=True)
        seen = set(json.loads(seen_path.read_text())) if seen_path.exists() else None
        if seen is None:
            seen_path.write_text(json.dumps(sorted(entries)))
            self._alert("kev_baseline", "-", None, f"KEV watch started: {len(entries)} known entries recorded")
            self._save_alerts()
            return {"baseline": len(entries), "new": []}
        fresh = [c for c in entries if c not in seen]
        results = [self.kev_check(c, entries[c], lab_only=False) for c in fresh]
        seen_path.write_text(json.dumps(sorted(seen | set(entries))))
        self._save_alerts()
        return {"baseline": None, "new": fresh, "results": results}

    # ---- submit -------------------------------------------------------------
    def validate(self, req: dict[str, Any]) -> dict[str, Any]:
        tenant, domain = req.get("tenant"), req.get("domain")
        if bool(tenant) == bool(domain):
            raise ScanRejected("give exactly one of 'tenant' or 'domain'")
        if tenant and tenant not in known_tenants():
            raise ScanRejected(f"unknown tenant '{tenant}'")
        if domain:
            domain = domain.lower().strip().rstrip(".")
            if not DOMAIN_RE.match(domain):
                raise ScanRejected("not a valid domain name")
            if req.get("lab"):
                raise ScanRejected("lab mode needs a tenant, not a domain")
        if not req.get("lab") and not self.allow_live:
            raise ScanRejected("live scans are disabled on this server (WATCHTOWER_ALLOW_LIVE=1 enables them); "
                               "lab scans are always allowed")
        max_names = int(req.get("max_names") or 300)
        if not 1 <= max_names <= 2000:
            raise ScanRejected("max_names must be between 1 and 2000")
        if req.get("real_ai"):
            from ..ai.models import model_from_env

            if model_from_env().name == "none":
                raise ScanRejected("real_ai needs a configured model (LLM_PROVIDER and key on the server)")
        if req.get("lab_drift") and not req.get("lab"):
            raise ScanRejected("lab_drift applies to lab scans only")
        return {"tenant": tenant, "domain": domain, "lab": bool(req.get("lab")),
                "real_ai": bool(req.get("real_ai")), "max_names": max_names, "lookalikes": req.get("lookalikes"),
                "lab_drift": bool(req.get("lab_drift")), "scheduled": bool(req.get("scheduled"))}

    def submit(self, req: dict[str, Any], *, scheduled: bool = False) -> Scan:
        clean = self.validate({**req, "scheduled": scheduled})
        with self.lock:
            waiting = sum(1 for s in self.scans.values() if s.status in ("queued", "running"))
            if waiting >= MAX_QUEUED:
                raise ScanRejected("too many scans waiting; try again when one finishes")
            s = Scan(id=uuid.uuid4().hex[:12], request=clean)
            self.scans[s.id] = s
        self.pool.submit(self._run, s)
        return s

    def _run(self, s: Scan) -> None:
        from ..cli import run_all
        from ..tenant import adhoc_tenant

        t0 = time.monotonic()
        s.status, s.started = "running", datetime.now(timezone.utc).isoformat()

        def progress(msg: str) -> None:
            s.progress.append({"t": round(time.monotonic() - t0, 1), "msg": msg})

        r = s.request
        try:
            started = datetime.now(timezone.utc)
            looks = r["lookalikes"] if r["lookalikes"] is not None else not r["domain"]
            p = run_all(adhoc_tenant(r["domain"]) if r["domain"] else r["tenant"], lab=r["lab"],
                        max_names=r["max_names"] or None, progress=progress, lookalikes=looks,
                        real_ai=r["real_ai"], drift=r.get("lab_drift", False))
            finished = datetime.now(timezone.utc)
            mode = ("lab" + ("+real-ai" if r["real_ai"] else "")) if r["lab"] else "passive"
            snap = snapshot(p, mode=mode, started=started, finished=finished)
            snap["meta"]["scheduled"] = bool(r.get("scheduled"))
            snap["meta"]["lab_drift"] = bool(r.get("lab_drift"))
            if r["lab"] and not r.get("lab_drift"):
                snap["evaluation"] = lab_evaluation(p)     # the answer key describes the base lab world only
            s.snap = snap
            progress("done")
            s.finished = datetime.now(timezone.utc).isoformat()
            with self.lock:
                for old in [i for i, x in self.pipelines.items()
                            if i in self.scans and self.scans[i].snap and self.scans[i].snap["meta"]["tenant"] == p.t.id]:
                    self.pipelines.pop(old, None)          # keep only the latest pipeline per tenant
                self.pipelines[s.id] = p
                s.status = "done"
                changes = self.diff_alerts(s)
                if r.get("scheduled"):
                    self._alert("rescan", p.t.id, s.id, self._digest(changes, s),
                                detail="Lab world a week later" if r.get("lab_drift") else None)
            self._save_alerts()
        except Exception as e:  # noqa: BLE001 - a failed scan is reported, never crashes the server
            s.status, s.error = "failed", f"{type(e).__name__}: {e}"[:500]
        if s.status != "done":
            s.finished = datetime.now(timezone.utc).isoformat()
        else:
            self._save(s)

    def import_snapshot(self, snap: dict[str, Any]) -> Scan:
        if not isinstance(snap, dict) or snap.get("version") != SNAPSHOT_VERSION or "meta" not in snap:
            raise ScanRejected(f"not a Watchtower snapshot (version {SNAPSHOT_VERSION} expected)")
        for k in ("summary", "assets", "findings", "evidence"):
            if k not in snap:
                raise ScanRejected(f"snapshot is missing '{k}'")
        now = datetime.now(timezone.utc).isoformat()
        s = Scan(id=uuid.uuid4().hex[:12], request={"imported": True, "tenant": snap["meta"].get("tenant")},
                 status="done", started=snap["meta"].get("started") or now, finished=snap["meta"].get("finished") or now,
                 snap=snap)
        with self.lock:
            self.scans[s.id] = s
            self.diff_alerts(s)
        self._save(s)
        self._save_alerts()
        return s

    # ---- fix tracking ---------------------------------------------------------
    def view(self, s: Scan) -> dict[str, Any]:
        """The snapshot as people see it: with each finding's current decision (fixed, accepted, ...)."""
        return annotate(s.snap, self.triage)

    # ---- continuous monitoring ------------------------------------------------
    @staticmethod
    def _digest(changes: list[dict[str, Any]], s: Scan) -> str:
        n = {}
        for a in changes:
            n[a["kind"]] = n.get(a["kind"], 0) + 1
        parts = [f"{n[k]} {label}" for k, label in (("new_finding", "new"), ("reopened", "back after a fix"),
                 ("fix_verified", "fixes verified"), ("resolved", "gone"), ("new_asset", "new assets")) if n.get(k)]
        return f"Scheduled rescan of {s.snap['meta']['name']}: " + (", ".join(parts) if parts else "no change")

    def _last_for(self, tenant: str) -> Scan | None:
        mine = [x for x in self.scans.values() if x.request.get("tenant") == tenant and not x.request.get("imported")]
        return max(mine, key=lambda x: x.created, default=None)

    def schedules(self, now: datetime | None = None) -> list[dict[str, Any]]:
        """Tenants with monitoring.rescan_hours, when each last ran and when the next scan is due."""
        now = now or datetime.now(timezone.utc)
        out = []
        for tid in known_tenants():
            try:
                t = load_tenant(tid)
            except (OSError, ValueError, KeyError):
                continue
            if not t.rescan_hours:
                continue
            lab = t.active_scope == "lab-only" or all(d.endswith(".example") for d in t.all_domains)
            last = self._last_for(tid)
            due = (datetime.fromisoformat(last.created) + timedelta(hours=t.rescan_hours)) if last else now
            paused = None if lab or self.allow_live else "live scans are off on this server"
            out.append({"tenant": tid, "name": t.name, "every_hours": t.rescan_hours, "lab": lab,
                        "last_scan": last.id if last else None, "last_status": last.status if last else None,
                        "last_run": last.created if last else None, "next_due": due.isoformat(), "paused": paused})
        return out

    def tick(self, now: datetime | None = None) -> list[Scan]:
        """Queue every due rescan. Called once a minute by the server; safe to call more often."""
        now = now or datetime.now(timezone.utc)
        started = []
        for sch in self.schedules(now):
            if sch["paused"] or sch["last_status"] in ("queued", "running"):
                continue
            if datetime.fromisoformat(sch["next_due"]) > now:
                continue
            req: dict[str, Any] = {"tenant": sch["tenant"], "lab": sch["lab"]}
            if sch["lab"]:
                last = self.scans.get(sch["last_scan"]) if sch["last_scan"] else None
                req["lab_drift"] = not (last and last.request.get("lab_drift"))   # alternate the two lab worlds
            try:
                started.append(self.submit(req, scheduled=True))
            except ScanRejected as e:
                self._alert("rescan_skipped", sch["tenant"], None, f"Scheduled rescan skipped: {e}")
                self._save_alerts()
        return started

    # ---- read ---------------------------------------------------------------
    def get(self, scan_id: str) -> Scan | None:
        return self.scans.get(scan_id)

    def latest_done(self) -> Scan | None:
        done = [s for s in self.scans.values() if s.status == "done"]
        return max(done, key=lambda s: s.finished or "", default=None)

    def listing(self) -> list[dict[str, Any]]:
        return [s.header() for s in sorted(self.scans.values(), key=lambda s: s.created, reverse=True)]
