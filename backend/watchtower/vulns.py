"""Vulnerability intelligence: CISA KEV, NVD affected ranges, FIRST EPSS.

KEV-first: the platform's job is "which known-exploited bugs touch our
internet edge?", so it starts from the KEV list (about 1,500 entries), maps
each entry to products via NVD's CPE data, and only then compares versions.
Shodan's CVE guesses are never used as verdicts.

Parsers here are pure; HTTP clients live in adapters/feeds.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Protocol

from .domain.fingerprints import CPE_PRODUCTS
from .domain.versions import AffectedRange


@dataclass
class CveRecord:
    cve_id: str
    name: str = ""
    cvss: float | None = None
    ranges: dict[str, list[AffectedRange]] = field(default_factory=dict)   # product -> ranges
    in_kev: bool = False
    kev_added: str | None = None
    ransomware: bool = False
    epss: float | None = None
    epss_date: str | None = None
    sources: list[str] = field(default_factory=list)

    @property
    def products(self) -> set[str]:
        return set(self.ranges)


# ---- KEV ------------------------------------------------------------------

def parse_kev(data: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """CISA KEV JSON -> {cve_id: entry}."""
    out = {}
    for v in (data or {}).get("vulnerabilities", []):
        out[v["cveID"]] = {
            "vendor": v.get("vendorProject", ""), "product": v.get("product", ""),
            "name": v.get("vulnerabilityName", ""), "added": v.get("dateAdded"),
            "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
            "due": v.get("dueDate"),
        }
    return out


# ---- NVD ------------------------------------------------------------------

def _cpe23_parts(criteria: str) -> list[str]:
    p = criteria.split(":")
    return p + ["*"] * (13 - len(p))


def _branch(product: str, parts: list[str]) -> str:
    if product == "jenkins":
        # NVD marks Jenkins LTS with sw_edition 'lts'; everything else is the weekly line.
        return "lts" if parts[9] == "lts" else "weekly"
    return "default"


def parse_nvd(data: dict[str, Any] | None) -> CveRecord | None:
    """NVD API 2.0 response for one CVE -> record with per-product ranges."""
    vulns = (data or {}).get("vulnerabilities") or []
    if not vulns:
        return None
    cve = vulns[0]["cve"]
    rec = CveRecord(cve["id"], sources=["nvd"])
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        if metrics.get(key):
            primary = next((m for m in metrics[key] if m.get("type") == "Primary"), metrics[key][0])
            rec.cvss = float(primary["cvssData"]["baseScore"])
            break
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = _cpe23_parts(m["criteria"])
                product = CPE_PRODUCTS.get((parts[3], parts[4]))
                if not product:
                    continue
                version = parts[5]
                if version not in ("*", "-"):
                    r = AffectedRange(_branch(product, parts), introduced=version, last_affected=version)
                else:
                    start = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                    r = AffectedRange(_branch(product, parts), introduced=start,
                                      fixed=m.get("versionEndExcluding"),
                                      last_affected=m.get("versionEndIncluding"))
                    if not (r.fixed or r.last_affected):
                        continue   # "all versions" wildcard: too vague to match on
                if r not in rec.ranges.setdefault(product, []):
                    rec.ranges[product].append(r)
    return rec


# ---- EPSS -----------------------------------------------------------------

def parse_epss(data: dict[str, Any] | None) -> dict[str, tuple[float, str]]:
    return {row["cve"]: (float(row["epss"]), row.get("date", "")) for row in (data or {}).get("data", [])}


# ---- service --------------------------------------------------------------

class VulnSource(Protocol):
    def kev(self) -> dict[str, dict[str, Any]]: ...
    def nvd(self, cve_id: str) -> CveRecord | None: ...
    def epss(self, cve_ids: list[str]) -> dict[str, tuple[float, str]]: ...


VENDOR_HINTS = {          # cheap pre-filter: KEV vendor words per product, before any NVD call
    "jenkins": ["jenkins"], "cleo": ["cleo"], "ivanti_connect_secure": ["ivanti", "pulse"],
    "grafana": ["grafana"], "elasticsearch": ["elastic"], "moveit_transfer": ["progress"],
    "goanywhere_mft": ["fortra", "goanywhere"], "citrix_netscaler": ["citrix"],
    "fortinet_sslvpn": ["fortinet"], "paloalto_globalprotect": ["palo alto"],
    "nginx": ["nginx"], "apache_httpd": ["apache http server", "apache httpd"],
    "microsoft_iis": ["internet information services", "iis"],
}

# Without a version, "product present + KEV entry exists" is only meaningful for
# edge products attackers target directly; for generic software it would flood.
EDGE_PRODUCTS = {"ivanti_connect_secure", "paloalto_globalprotect", "fortinet_sslvpn", "citrix_netscaler",
                 "cleo", "moveit_transfer", "goanywhere_mft", "jenkins", "grafana", "kibana"}


class VulnIntel:
    """Caches KEV, NVD records and EPSS scores; answers 'which KEV CVEs hit product X?'."""

    def __init__(self, source: VulnSource, max_lookups: int = 80) -> None:
        self.src = source
        self._kev: dict[str, dict[str, Any]] | None = None
        self._records: dict[str, CveRecord | None] = {}
        self.max_lookups = max_lookups
        self.lookups = 0
        self.skipped: list[str] = []

    def kev(self) -> dict[str, dict[str, Any]]:
        if self._kev is None:
            self._kev = self.src.kev()
        return self._kev

    def record(self, cve_id: str) -> CveRecord | None:
        if cve_id not in self._records:
            if self.lookups >= self.max_lookups:
                self.skipped.append(cve_id)
                return None
            self.lookups += 1
            rec = self.src.nvd(cve_id)
            k = self.kev().get(cve_id)
            if rec and k:
                rec.in_kev, rec.kev_added, rec.ransomware = True, k["added"], k["ransomware"]
                rec.name = rec.name or k["name"]
                rec.sources.append("kev")
            self._records[cve_id] = rec
        return self._records[cve_id]

    def kev_for_products(self, products: Iterable[str]) -> list[CveRecord]:
        products = set(products)
        words = {w for p in products for w in VENDOR_HINTS.get(p, [p])}
        out = []
        for cve_id, k in self.kev().items():
            vendor = f"{k['vendor']} {k['product']}".lower()
            if not any(w in vendor for w in words):
                continue
            rec = self.record(cve_id)
            if rec and rec.products & products:
                out.append(rec)
        self._attach_epss(out)
        return out

    def _attach_epss(self, recs: list[CveRecord]) -> None:
        missing = [r.cve_id for r in recs if r.epss is None]
        for i in range(0, len(missing), 100):
            for cve_id, (score, day) in self.src.epss(missing[i:i + 100]).items():
                r = self._records.get(cve_id)
                if r:
                    r.epss, r.epss_date = score, day
                    r.sources.append("epss")
