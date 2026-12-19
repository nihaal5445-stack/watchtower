"""Certificate Transparency via crt.sh (passive: we query the log, not the target)."""
from __future__ import annotations

import urllib.parse
from datetime import datetime, timezone
from typing import Any, Iterable

from ..net import HttpSource, SourceUnavailable
from ..ports import Observation


def _parse_time(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "")).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _newer(a: datetime | None, b: datetime | None) -> bool:
    """True if a is strictly newer than b (missing dates count as oldest)."""
    return (a or datetime.min.replace(tzinfo=timezone.utc)) > (b or datetime.min.replace(tzinfo=timezone.utc))


def parse_crtsh(domain: str, rows: list[dict[str, Any]] | None, now: datetime) -> list[Observation]:
    """One observation per distinct hostname, keeping its most recent certificate.

    Wildcard entries (*.x.example) are kept separately: they hide the real
    subdomain names (reported as a coverage gap) and they also keep names
    like www.x.example covered, so those are not wrongly called expired.
    """
    domain = domain.lower().rstrip(".")
    exact: dict[str, dict[str, Any]] = {}
    wild: dict[str, dict[str, Any]] = {}
    for row in rows or []:
        not_after = _parse_time(row.get("not_after"))
        for raw in str(row.get("name_value", "")).splitlines():
            name = raw.strip().lower().rstrip(".")
            is_wild = name.startswith("*.")
            base = name[2:] if is_wild else name
            if not base or "@" in base or not (base == domain or base.endswith("." + domain)):
                continue
            table = wild if is_wild else exact
            current = table.get(base)
            if current and not _newer(not_after, current["_not_after"]):
                current["cert_count"] += 1
                continue
            table[base] = {
                "_not_after": not_after, "name": base, "issuer": row.get("issuer_name"),
                "cert_id": row.get("id"), "not_before": row.get("not_before"),
                "not_after": row.get("not_after"),
                "cert_count": (current["cert_count"] + 1) if current else 1,
            }
    out = []
    for name, p in sorted(exact.items()):
        parent = name.split(".", 1)[1] if "." in name else ""
        cover = wild.get(parent)
        latest = p["_not_after"]
        covered = bool(cover and _newer(cover["_not_after"], latest))
        if covered:
            latest = cover["_not_after"]
        expired = bool(latest and latest < now)
        payload = {k: v for k, v in p.items() if not k.startswith("_")} | {
            "expired": expired, "covered_by_wildcard": covered, "seed": domain}
        out.append(Observation("crtsh", name, "cert_name", payload, now))
    for parent, p in sorted(wild.items()):
        expired = bool(p["_not_after"] and p["_not_after"] < now)
        out.append(Observation("crtsh", parent, "cert_wildcard",
                               {k: v for k, v in p.items() if not k.startswith("_")} | {"expired": expired, "seed": domain},
                               now))
    return out


class CrtShLog:
    label = "crt.sh"

    """Two queries: live certificates first (small, reliable), then full history.

    Live names are what's actually in use. History finds old names (stale
    hosts, forgotten projects) but is huge for large domains and often times
    out; when it does, live results still stand and the gap is reported.
    """

    def __init__(self, http: HttpSource | None = None, history_http: HttpSource | None = None) -> None:
        self.http = http or HttpSource("crt.sh", min_interval_s=5.0, timeout_s=60.0)
        self.history_http = history_http or HttpSource("crt.sh history", min_interval_s=5.0, timeout_s=45.0, retries=1)

    def names_for(self, domain: str) -> Iterable[Observation]:
        now = datetime.now(timezone.utc)
        q = urllib.parse.quote(f"%.{domain}")
        live = self.http.get_json(f"https://crt.sh/?q={q}&output=json&exclude=expired&deduplicate=Y")
        rows = list(live or [])
        status = {"live_rows": len(rows), "history": "complete"}
        try:
            hist = self.history_http.get_json(f"https://crt.sh/?q={q}&output=json&deduplicate=Y")
            rows += list(hist or [])
            status["history_rows"] = len(hist or [])
        except SourceUnavailable as e:
            status["history"] = f"unavailable: {e}"
        out = parse_crtsh(domain, rows, now)
        if status["history"] != "complete":
            out.append(Observation("crtsh", domain, "cert_history_unavailable", status, now))
        return out
