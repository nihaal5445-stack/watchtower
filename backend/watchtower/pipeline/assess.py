"""Assessment stage: turn inventory into scored, queued findings.

Two kinds of finding:
  vulnerability  a KEV-listed CVE whose affected range matches software we saw
  exposure       something reachable that shouldn't be (open database, test
                 system, dangling DNS...), from the fingerprint stage

Every finding carries: the rule outcome (applicability), a 0-100 score with
the five factors and why each was set, a queue, and the evidence IDs.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from ..domain import context as ctx
from ..domain.ownership import Ownership
from ..domain.risk import Queue, RiskResult, exploitation_level, score_finding, severity_level
from ..domain.versions import Applicability, check
from ..net import SourceUnavailable
from ..vulns import EDGE_PRODUCTS, CveRecord, VulnIntel
from .discovery import AssetState, DiscoveryPipeline

OWNED = (Ownership.CONFIRMED, Ownership.PROBABLE)

# Rule-based levels for exposures (there is no CVE to look up): (exploitation, severity, why)
EXPOSURE_RULES: dict[str, tuple[int, int, str, str]] = {
    "dangling_dns": (4, 3, "Subdomain takeover", "anyone with an account at the cloud provider can claim the deleted target"),
    "exposed_database": (3, 4, "Database port open to the internet", "data theft if authentication is weak or missing"),
    "exposed_remote_admin": (3, 3, "Remote admin port open to the internet", "brute force and remote-desktop exploits"),
    "exposed_admin_panel": (2, 3, "Admin dashboard login exposed", "credential attacks on an admin interface"),
    "exposed_api_docs": (2, 2, "API documentation public", "maps every endpoint for an attacker"),
    "non_production_exposed": (2, 2, "Test system reachable from the internet", "test systems are usually weaker"),
    "legacy_still_serving": (2, 2, "Old-domain page still serving content", "unmaintained page on a trusted name"),
    "non_production_zone": (1, 2, "Live test zone (wildcard certificate)", "a maintained test zone; hosts hidden"),
    "third_party_script_no_sri": (2, 3, "Third-party script without integrity check",
                                  "if the vendor is compromised, its code runs on this page (PCI DSS 6.4.3)"),
    "domain_lapse_risk": (3, 4, "Domain registration about to lapse",
                          "if it lapses, anyone can register it and receive the bank's email and links"),
    "domain_no_transfer_lock": (2, 3, "Domain not locked against transfer",
                                "easier to hijack through the registrar"),
    "email_dmarc_missing": (3, 3, "No DMARC policy on an email domain",
                            "anyone can send mail that appears to come from this domain"),
    "email_dmarc_not_enforced": (3, 2, "DMARC not enforced on an email domain",
                                 "spoofed mail from this domain is still delivered to customers"),
    "pqc_not_ready": (1, 2, "Not ready for post-quantum TLS",
                      "traffic recorded today could be decrypted later by a quantum computer"),
    "pqc_stopgap": (1, 1, "TLS on the interim curve, no post-quantum key exchange",
                    "P-384 is CERT-In's stopgap; hybrid post-quantum key exchange is the target"),
    "weak_certificate": (2, 3, "Weak certificate",
                         "a short key or an old hash makes the certificate easier to forge"),
    "regulated_domain_missing": (2, 2, "Not on the .bank.in domain",
                                 "customers cannot use the domain to tell the real bank from lookalikes"),
}


@dataclass
class Finding:
    asset_key: str
    kind: str                      # 'vulnerability' | exposure kind
    title: str
    risk: RiskResult
    applicability: str | None = None
    cve: str | None = None
    product: str | None = None
    version: str | None = None
    evidence_ids: list[int] = field(default_factory=list)
    why: list[str] = field(default_factory=list)
    explanation: str | None = None
    explanation_source: str | None = None       # 'ai_verified' | 'template'

    @property
    def key(self) -> str:
        return f"{self.asset_key}|{self.cve or self.kind}"


class AssessStage:
    def __init__(self, pipeline: DiscoveryPipeline, intel: VulnIntel | None) -> None:
        self.p, self.intel = pipeline, intel
        self.findings: dict[str, Finding] = {}

    # ---- factor helpers ---------------------------------------------------
    def _exposure_level(self, a: AssetState) -> tuple[int, str]:
        if a.kind == "zone":
            return 2, "zone known from a certificate; reachability of its hosts unknown"
        if a.kind == "hostname" and not a.ips:
            return 1, "name does not resolve publicly"
        if a.network_category == "cdn":
            return 3, f"reachable, but behind {a.network} (CDN)"
        return 4, "directly reachable from the internet"

    def _context(self, a: AssetState, kind: str) -> tuple[tuple, tuple]:
        imp = ctx.importance(a.function, a.value, self.p.t.context)
        dat = ctx.data_impact(a.function, a.value, self.p.t.context)
        forced = ctx.EXPOSURE_FORCED.get(kind, {})
        imp, dat = forced.get("importance", imp), forced.get("data_impact", dat)
        d = ctx.EXPOSURE_DEFAULTS.get(kind, {})
        if imp[0] is None and "importance" in d:
            imp = d["importance"]
        if dat[0] is None and "data_impact" in d:
            dat = d["data_impact"]
        return imp, dat

    def _add(self, f: Finding) -> Finding | None:
        if f.key in self.findings:
            return None
        if f.risk.reason.startswith("High score, ownership confirmed, affected version"):
            # the generic Fix reason only fits software findings; say what was actually confirmed
            if f.kind.startswith("lookalike"):
                f.risk.reason = "High score, impersonates the organisation's brand, signals observed"
            elif f.kind == "vendor_path":
                f.risk.reason = "High score, link to the vendor confirmed, affected version confirmed"
            elif f.kind != "vulnerability":
                f.risk.reason = "High score, ownership confirmed, condition observed directly"
        self.findings[f.key] = f
        self.p.bus.publish("finding.created", {"tenant": self.p.t.id, "asset": f.asset_key, "kind": f.kind,
                                               "cve": f.cve, "score": f.risk.score, "queue": f.risk.queue.value})
        return f

    # ---- vulnerability findings -------------------------------------------
    def _covered_by_hostname(self, ip_asset: AssetState, product: str) -> bool:
        return any(h.kind == "hostname" and ip_asset.value in h.ips and product in h.software
                   for h in self.p.assets.values())

    def _vuln_findings(self, rec: CveRecord, only_assets: list[AssetState] | None = None) -> list[Finding]:
        out = []
        for a in only_assets or list(self.p.assets.values()):
            if not a.verdict or a.verdict.status not in OWNED:
                continue
            for product, hit in a.software.items():
                if product not in rec.ranges:
                    continue
                if a.kind == "ip" and self._covered_by_hostname(a, product):
                    continue   # the hostname finding already covers this machine, with better evidence
                res = check(product, hit.version, rec.ranges[product], distro_packaged=bool(hit.distro))
                if res.applicability in (Applicability.FIXED, Applicability.NOT_AFFECTED):
                    continue
                imp, dat = self._context(a, "vulnerability")
                risk = score_finding(
                    ownership=a.verdict.status, applicability=res.applicability,
                    exposure=self._exposure_level(a),
                    exploitation=exploitation_level(rec.in_kev, rec.epss, None),
                    severity=severity_level(rec.cvss), importance=imp, data_impact=dat)
                f = Finding(a.key, "vulnerability", f"{rec.cve_id} in {product}", risk,
                            res.applicability.value, rec.cve_id, product, hit.version, list(a.evidence_ids),
                            [res.reason, f"seen via {hit.source}: {hit.detail}",
                             f"KEV since {rec.kev_added}" + (" (used by ransomware)" if rec.ransomware else "")
                             if rec.in_kev else "not in KEV"])
                if self._add(f):
                    out.append(f)
        return out

    # ---- supply-chain paths -----------------------------------------------
    def _vendor_path_findings(self) -> None:
        """Tenant page -> vendor script -> vendor system with a known-exploited flaw.

        The finding is filed on the tenant's page: that is the tenant's risk. The
        page-to-script link is observed; the vendor-system-to-script link is
        inferred, so importance and data impact are capped at level 3 and say why.
        """
        links = getattr(self.p, "vendor_links", [])
        scripts = [l for l in links if l.link_type == "script_from"]
        if not scripts or not self.intel:
            return
        vendor_assets = [a for a in self.p.assets.values() if a.vendor and a.kind == "hostname" and a.software]
        products = {p for a in vendor_assets for p, h in a.software.items() if h.version or p in EDGE_PRODUCTS}
        if not products:
            return
        recs = self.intel.kev_for_products(products)
        for page_link in scripts:
            page = self.p.assets[page_link.from_key]
            for va in [a for a in vendor_assets if a.vendor == page_link.vendor]:
                bridge = next((l for l in links if l.link_type == "build_serves" and l.to_key == va.key
                               and l.from_key == page_link.to_key), None)
                if va.key != page_link.to_key and not bridge:
                    continue
                for rec in recs:
                    for product, hit in va.software.items():
                        if product not in rec.ranges:
                            continue
                        res = check(product, hit.version, rec.ranges[product], distro_packaged=bool(hit.distro))
                        if res.applicability in (Applicability.FIXED, Applicability.NOT_AFFECTED):
                            continue
                        p_imp = ctx.importance(page.function, page.value, self.p.t.context)
                        p_dat = ctx.data_impact(page.function, page.value, self.p.t.context)
                        inferred = bridge is not None
                        imp = (min(p_imp[0] or 2, 3 if inferred else 4),
                               f"serves code to {page.value} ({page.function})" +
                               ("; build-server link is inferred" if inferred else ""))
                        dat = (min(p_dat[0] or 2, 3 if inferred else 4),
                               f"{page.value} handles data rated {p_dat[0]}" +
                               ("; link inferred, capped at 3" if inferred else ""))
                        risk = score_finding(
                            ownership=Ownership.CONFIRMED,   # the dependency itself is observed on our page
                            applicability=res.applicability,
                            exposure=self._exposure_level(va),
                            exploitation=exploitation_level(rec.in_kev, rec.epss, None),
                            severity=severity_level(rec.cvss), importance=imp, data_impact=dat)
                        path = [f"{page.value} loads {page_link.to_key.split(':', 1)[1]} ({page_link.strength})"]
                        if bridge:
                            path.append(f"{bridge.detail} ({bridge.strength})")
                        path.append(f"{va.value} runs {product} {hit.version or '(version unknown)'}: {res.reason}")
                        f = Finding(page.key, "vendor_path", f"Vendor path: {rec.cve_id} at {page_link.vendor}",
                                    risk, res.applicability.value, rec.cve_id, product, hit.version,
                                    list(page.evidence_ids) + list(va.evidence_ids),
                                    path + [f"KEV since {rec.kev_added}" if rec.in_kev else "not in KEV",
                                            "action: ask the vendor to patch; add SRI or self-host the script"])
                        self._add(f)

    # ---- lookalike domains -------------------------------------------------
    LOOKALIKE_RULES = {
        # triage: (exposure, exploitation, severity, importance, data impact, routing ownership, title)
        "phishing": ((4, "live in DNS"), (3, "certificate and/or mail server already set up"), (3, "impersonation"),
                     (4, "impersonates the bank to its customers"), (4, "built to collect logins or KYC data"),
                     Ownership.CONFIRMED, "Lookalike domain: likely phishing"),
        "parked": ((3, "parked: no live content yet"), (1, "not weaponised yet"), (2, "brand misuse"),
                   (3, "could be activated against customers later"), (2, "no data collection seen"),
                   Ownership.CONFIRMED, "Lookalike domain: parked"),
        "suspicious": ((4, "live in DNS"), (2, "unclear intent"), (2, "possible impersonation"),
                       (3, "uses the bank's name"), (3, "unknown"), Ownership.REVIEW,
                       "Lookalike domain: needs a human look"),
    }

    def _lookalike_findings(self) -> None:
        for a in self.p.assets.values():
            if "lookalike" not in a.flags or a.function not in self.LOOKALIKE_RULES:
                continue
            exp_, expl, sev, imp, dat, routing, title = self.LOOKALIKE_RULES[a.function]
            risk = score_finding(ownership=routing, applicability=Applicability.AFFECTED, exposure=exp_,
                                 exploitation=expl, severity=sev, importance=imp, data_impact=dat)
            kind = f"lookalike_{a.function}"
            action = ("action: request takedown via the registrar/host and warn customers"
                      if a.function == "phishing" else "action: monitor; consider acquiring or blocking it")
            self._add(Finding(a.key, kind, title, risk, evidence_ids=list(a.evidence_ids),
                              why=[f"triage by rules: {a.function_why}", action]))

    # ---- exposure findings ------------------------------------------------
    def _exposure_findings(self) -> None:
        for a in self.p.assets.values():
            if not a.verdict or a.verdict.status not in OWNED:
                continue
            kinds = [e.kind for e in a.exposures]
            if "dangling_cname" in a.flags:
                kinds.append("dangling_dns")
            for kind in kinds:
                rule = EXPOSURE_RULES.get(kind)
                if not rule:
                    continue
                if a.kind == "ip" and any(h.kind == "hostname" and a.value in h.ips and
                                          kind in {e.kind for e in h.exposures} for h in self.p.assets.values()):
                    continue   # same exposure already reported on the hostname
                expl, sev, title, why = rule
                imp, dat = self._context(a, kind)
                exposure = (4, "the name is live in DNS") if kind == "dangling_dns" else self._exposure_level(a)
                risk = score_finding(
                    ownership=a.verdict.status, applicability=Applicability.AFFECTED,
                    exposure=exposure, exploitation=(expl, f"rule-based estimate: {why}"),
                    severity=(sev, "rule-based estimate"), importance=imp, data_impact=dat)
                self._add(Finding(a.key, kind, title, risk, evidence_ids=list(a.evidence_ids), why=[why]))

    # ---- run / trigger ----------------------------------------------------
    def run(self) -> list[Finding]:
        hits = [(p, h) for a in self.p.assets.values() if a.verdict and a.verdict.status in OWNED
                for p, h in a.software.items() if h.source != "port"]
        products = {p for p, h in hits if h.version or p in EDGE_PRODUCTS}
        if self.intel and products:
            self.p.progress(f"vulnerabilities: checking CISA KEV for {', '.join(sorted(products))}")
            try:
                for rec in self.intel.kev_for_products(products):
                    self._vuln_findings(rec)
            except SourceUnavailable as e:
                self.p.gaps.append(f"vulnerability feeds unavailable ({e}): no CVE findings this run")
            if self.intel.skipped:
                self.p.gaps.append(f"NVD lookup limit reached: {len(self.intel.skipped)} KEV entries not checked")
        skipped_generic = {p for p, h in hits if not h.version and p not in EDGE_PRODUCTS}
        if skipped_generic:
            self.p.gaps.append("no version visible for " + ", ".join(sorted(skipped_generic)) +
                               ": not matched against KEV (would only produce guesses)")
        self._exposure_findings()
        self._lookalike_findings()
        try:
            self._vendor_path_findings()
        except SourceUnavailable as e:
            self.p.gaps.append(f"vulnerability feeds unavailable for vendor systems ({e})")
        return self.sorted()

    def on_new_kev(self, cve_id: str, entry: dict[str, Any]) -> tuple[list[Finding], float]:
        """'A new exploited bug was announced: are we affected?' Returns new findings and seconds taken."""
        start = time.perf_counter()
        from ..vulns import parse_kev

        self.intel.kev()[cve_id] = parse_kev({"vulnerabilities": [entry]})[cve_id]
        self.intel._records.pop(cve_id, None)
        rec = self.intel.record(cve_id)
        new: list[Finding] = []
        if rec:
            self.intel._attach_epss([rec])
            new = self._vuln_findings(rec)
        elapsed = time.perf_counter() - start
        self.p.bus.publish("kev.checked", {"tenant": self.p.t.id, "cve": cve_id, "matches": len(new),
                                           "seconds": round(elapsed, 4)})
        return new, elapsed

    def sorted(self) -> list[Finding]:
        order = {Queue.FIX: 0, Queue.VERIFY_AND_FIX: 1, Queue.REVIEW: 2, Queue.PLAN: 3}
        return sorted(self.findings.values(), key=lambda f: (order[f.risk.queue], -f.risk.score, f.asset_key))
