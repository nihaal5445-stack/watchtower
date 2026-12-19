"""Fingerprint stage: software, environment, function and exposures.

Runs after discovery. Passive inputs (scan-index CPEs and ports) are always
used. The HTTP probe (one GET /) runs only for hosts the tenant's approved
scope allows; everywhere else it is skipped and recorded as a coverage gap.
"""
from __future__ import annotations

from urllib.parse import urlparse

from ..domain import fingerprints as fp
from ..ports import HttpProbe
from .discovery import AssetState, DiscoveryPipeline


class FingerprintStage:
    def __init__(self, pipeline: DiscoveryPipeline, probe: HttpProbe | None) -> None:
        self.p, self.probe = pipeline, probe
        self.probed = 0
        self.skipped: list[str] = []

    def _probe(self, a: AssetState) -> None:
        if not self.probe or not a.ips:
            return
        if not self.p.t.active_allowed(a.value):
            self.skipped.append(a.value)
            return
        for obs in self.p._safe("http probe", self.probe.fetch, a.value):
            self.p._record(a, obs)
            if obs.signal == "http_response":
                a.http = obs.payload
                self.probed += 1

    def _redirects_to_current_domain(self, a: AssetState) -> bool:
        loc = (a.http.get("headers") or {}).get("location")
        if not loc or a.http.get("status") not in (301, 302, 307, 308):
            return False
        target = urlparse(loc).hostname
        if not target:
            return False
        return target in self.p.t.domains or any(target.endswith("." + d) for d in self.p.t.domains)

    def run(self) -> None:
        hosts = [a for a in self.p.assets.values() if a.kind == "hostname"]
        for a in hosts:
            self._probe(a)

        ips = {a.value: a for a in self.p.assets.values() if a.kind == "ip"}
        for a in self.p.assets.values():
            if a.kind == "zone":
                self._zone(a)
                continue
            hits: list[fp.SoftwareHit] = []
            if a.kind == "ip":
                hits += fp.from_scan(a.scan.get("cpes", []), a.scan.get("ports", []))
            else:
                for ip in a.ips:                     # what the scan index saw on this host's IPs
                    s = ips.get(ip)
                    if s and s.scan:
                        hits += fp.from_scan(s.scan.get("cpes", []), [], via_ip=True)
                if a.http:
                    headers = a.http.get("headers") or {}
                    hits += fp.from_headers(headers)
                    loc_path = urlparse(headers.get("location", "")).path or None
                    hits += fp.from_text(a.http.get("title"), a.http.get("path"))
                    if loc_path:
                        hits += fp.from_text(None, loc_path)
            a.software = fp.merge(hits)
            products = set(a.software)

            if a.kind == "hostname" and not self.p.t.seed_domain_of(a.value):
                continue  # not the tenant's: no environment, function or exposure labels
            if a.kind == "hostname":
                resolves = bool(a.ips)
                a.environment = fp.environment(a.value)
                redirect = self._redirects_to_current_domain(a)
                is_apex = a.value in self.p.t.all_domains
                guess = fp.function_of(a.value, products, redirect, is_apex, resolves)
                a.function, a.function_why = guess.label, guess.why
                legacy = (any(a.value == d or a.value.endswith("." + d) for d in self.p.t.legacy_domains)
                          and a.http.get("status") == 200)
                a.exposures = fp.exposures(env=a.environment, products=products, ports=[],
                                           legacy_serving=legacy, resolves=resolves)
            else:
                a.exposures = fp.exposures(env="unknown", products=products, ports=a.scan.get("ports", []),
                                           legacy_serving=False, resolves=True)
            for e in a.exposures:
                self.p.bus.publish("exposure.found", {"tenant": self.p.t.id, "asset": a.key, "kind": e.kind})

        zones = [a for a in self.p.assets.values() if a.kind == "zone"]
        if zones:
            live = [z for z in zones if "cert_expired" not in z.flags]
            self.p.progress(f"wildcard zones: {len(live)} live "
                            f"({sum(1 for z in live if z.environment == 'non_production')} non-production), "
                            f"{len(zones) - len(live)} expired")
        if self.skipped:
            gap = (f"active checks not authorised for {len(self.skipped)} hosts: headers/titles not read, "
                   f"fingerprints rely on scan-index data only")
            if gap not in self.p.gaps:
                self.p.gaps.append(gap)

    def _zone(self, a: AssetState) -> None:
        if not self.p.t.seed_domain_of(a.value):
            return
        a.environment = fp.environment(a.value)
        a.function, a.function_why = "wildcard zone", "covered by a wildcard certificate; host names hidden"
        if a.environment == "non_production" and "cert_expired" not in a.flags:
            a.exposures = [fp.Exposure("non_production_zone",
                                       "a test/staging zone holds a live wildcard certificate, so it likely serves traffic")]
            self.p.bus.publish("exposure.found", {"tenant": self.p.t.id, "asset": a.key, "kind": "non_production_zone"})
