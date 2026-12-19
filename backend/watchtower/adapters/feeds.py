"""Public vulnerability feeds (passive: we read published data, not targets)."""
from __future__ import annotations

import os
import urllib.parse
from pathlib import Path
from typing import Any

import yaml

from ..domain.versions import AffectedRange
from ..net import HttpSource
from ..vulns import CveRecord, parse_epss, parse_kev, parse_nvd

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"


class PublicFeeds:
    def __init__(self) -> None:
        key = os.environ.get("NVD_API_KEY")
        # NVD allows about 5 requests per 30 s without a key, 50 with one.
        self.kev_http = HttpSource("cisa kev", min_interval_s=0, timeout_s=60)
        self.nvd_http = HttpSource("nvd", min_interval_s=0.7 if key else 6.5, timeout_s=30,
                                   headers={"apiKey": key} if key else {})
        self.epss_http = HttpSource("epss", min_interval_s=1.0, timeout_s=30)
        self.nvd_key = key

    def kev(self) -> dict[str, dict[str, Any]]:
        return parse_kev(self.kev_http.get_json(KEV_URL))

    def nvd(self, cve_id: str) -> CveRecord | None:
        url = f"{NVD_URL}?cveId={urllib.parse.quote(cve_id)}"
        return parse_nvd(self.nvd_http.get_json(url))

    def epss(self, cve_ids: list[str]) -> dict[str, tuple[float, str]]:
        if not cve_ids:
            return {}
        return parse_epss(self.epss_http.get_json(f"{EPSS_URL}?cve={','.join(cve_ids)}"))


class LabFeeds:
    """Lab vulnerability data from lab/vulns.yaml (same shapes after parsing)."""

    def __init__(self, path: Path | None = None) -> None:
        path = path or Path(__file__).resolve().parents[3] / "lab" / "vulns.yaml"
        self.d = yaml.safe_load(open(path))

    def kev(self) -> dict[str, dict[str, Any]]:
        return parse_kev({"vulnerabilities": self.d.get("kev", [])})

    def add_kev(self, entry: dict[str, Any]) -> None:
        self.d.setdefault("kev", []).append(entry)

    def nvd(self, cve_id: str) -> CveRecord | None:
        c = (self.d.get("nvd") or {}).get(cve_id)
        if c is None:
            return None
        rec = CveRecord(cve_id, name=c.get("name", ""), cvss=c.get("cvss"), sources=["lab nvd"])
        for product, ranges in c.get("ranges", {}).items():
            rec.ranges[product] = [AffectedRange(**r) for r in ranges]
        return rec

    def epss(self, cve_ids: list[str]) -> dict[str, tuple[float, str]]:
        e = self.d.get("epss") or {}
        return {c: (float(e[c]), "lab") for c in cve_ids if c in e}
