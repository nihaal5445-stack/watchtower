"""Fix tracking: what people decided about each finding, carried from one scan to the next.

A decision is keyed by tenant + finding key (asset and issue), not by the per-scan finding id,
so it survives rescans. Scans never change a decision; they only check it:

  open            nobody has decided yet
  fixed           someone says it is fixed. The next scan that no longer sees it verifies the fix;
                  a later scan that still sees it shows the fix did not hold.
  accepted        risk accepted until a date (default 90 days, at most a year); then it is open again
  false_positive  not a real issue. Recorded so the rules can be tuned; the finding stays visible.

Every change is appended to the record's history: who (token holder or public demo), when, and the note.
The store is one JSON file next to the saved scans, never in the repository.
"""
from __future__ import annotations

import json
import threading
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

STATUSES = ("open", "fixed", "accepted", "false_positive")
ACCEPT_DEFAULT_DAYS = 90
ACCEPT_MAX_DAYS = 365
NOTE_MAX = 500
HISTORY_MAX = 50
# per-scan states that still need someone to act
ACTION_STATES = ("open", "fix_not_holding", "acceptance_expired")


class TriageError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


class TriageStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.lock = threading.Lock()
        self.d: dict[str, dict[str, dict[str, Any]]] = {}
        if self.path.exists():
            try:
                self.d = json.loads(self.path.read_text())
            except ValueError:
                self.d = {}

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.d, indent=1, default=str))
        tmp.replace(self.path)

    def get(self, tenant: str, key: str) -> dict[str, Any] | None:
        return (self.d.get(tenant) or {}).get(key)

    def records(self, tenant: str) -> dict[str, dict[str, Any]]:
        return dict(self.d.get(tenant) or {})

    def set(self, tenant: str, key: str, status: str, *, note: str = "", by: str = "api",
            until: str | None = None, title: str = "", asset: str = "", now: datetime | None = None) -> dict[str, Any]:
        if status not in STATUSES:
            raise TriageError(f"status must be one of {', '.join(STATUSES)}")
        note = (note or "").strip()
        if len(note) > NOTE_MAX:
            raise TriageError(f"note is longer than {NOTE_MAX} characters")
        if status in ("accepted", "false_positive") and not note:
            raise TriageError("say why: a note is required to accept a risk or call it a false positive")
        now = now or _now()
        today = now.date()
        if status == "accepted":
            if until:
                try:
                    u = date.fromisoformat(until)
                except ValueError as e:
                    raise TriageError("until must be a date like 2027-03-31") from e
                if u <= today:
                    raise TriageError("until must be in the future")
                if u > today + timedelta(days=ACCEPT_MAX_DAYS):
                    raise TriageError(f"a risk can be accepted for at most {ACCEPT_MAX_DAYS} days")
            else:
                u = today + timedelta(days=ACCEPT_DEFAULT_DAYS)
            until = u.isoformat()
        else:
            until = None
        with self.lock:
            rec = self.d.setdefault(tenant, {}).get(key) or {"key": key, "history": []}
            rec.update({"status": status, "note": note, "by": by, "at": now.isoformat(), "until": until,
                        "title": title or rec.get("title", ""), "asset": asset or rec.get("asset", "")})
            rec.pop("verified_in", None)
            rec.pop("verified_at", None)
            rec["history"] = (rec.get("history") or [])[-(HISTORY_MAX - 1):] + [
                {"status": status, "note": note, "by": by, "at": now.isoformat(), "until": until}]
            self.d[tenant][key] = rec
            self._save()
            return dict(rec)

    def mark_verified(self, tenant: str, key: str, scan_id: str, at: str) -> None:
        with self.lock:
            rec = (self.d.get(tenant) or {}).get(key)
            if rec and rec.get("status") == "fixed" and not rec.get("verified_in"):
                rec["verified_in"], rec["verified_at"] = scan_id, at
                self._save()


def state_of(rec: dict[str, Any] | None, scan_finished: str | None, today: date | None = None) -> str:
    """What a decision means for a finding that IS present in a scan finished at scan_finished."""
    if not rec or rec.get("status") == "open":
        return "open"
    st = rec["status"]
    if st == "fixed":
        # marked before this scan ran, and the scan still saw it: the fix did not hold
        return "fix_not_holding" if scan_finished and rec["at"] < scan_finished else "fixed_pending"
    if st == "accepted":
        today = today or _now().date()
        return "accepted" if rec.get("until") and date.fromisoformat(rec["until"]) >= today else "acceptance_expired"
    return "false_positive"


def annotate(snap: dict[str, Any], store: TriageStore, today: date | None = None) -> dict[str, Any]:
    """Return a copy of the snapshot with each finding's decision and a triage summary.
    The stored snapshot is never changed, so a decision can be undone without rescanning."""
    tenant, finished = snap["meta"]["tenant"], snap["meta"].get("finished")
    recs = store.records(tenant)
    findings, counts, open_q = [], {}, {}
    for f in snap["findings"]:
        rec = recs.get(f["key"])
        st = state_of(rec, finished, today)
        counts[st] = counts.get(st, 0) + 1
        if st in ACTION_STATES:
            open_q[f["queue"]] = open_q.get(f["queue"], 0) + 1
        findings.append({**f, "triage": {"state": st, **({k: rec.get(k) for k in ("status", "note", "by", "at", "until")}
                                                          if rec else {"status": "open"})}})
    present = {f["key"] for f in snap["findings"]}
    verified = [{"key": k, "title": r.get("title", ""), "asset": r.get("asset", ""), "marked": r["at"],
                 "note": r.get("note", ""), "verified_in": r.get("verified_in")}
                for k, r in sorted(recs.items(), key=lambda kv: kv[1]["at"], reverse=True)
                if r.get("status") == "fixed" and k not in present and finished and r["at"] < finished]
    out = dict(snap)
    out["findings"] = findings
    out["triage"] = {"by_state": counts, "needs_action": sum(counts.get(s, 0) for s in ACTION_STATES),
                     "open_by_queue": open_q, "verified_fixed": verified}
    return out
