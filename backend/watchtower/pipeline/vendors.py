"""Vendor stage: who the tenant depends on, and what those vendors expose.

Sources (all passive except reading the tenant's own pages, which only
happens inside the approved active scope):
  scripts on tenant pages   <script src> from another organisation's domain
  DNS TXT                   SaaS verification tokens (e.g. atlassian-domain-verification=)
  SPF / MX                  who sends and receives the tenant's email
  CNAME                     names that point into someone else's service
Then, for vendors whose code runs on tenant pages, the vendor's own exposed
systems are mapped passively (certificate logs, DNS, RDAP, scan index): never
probed, because vendors are outside the tenant's scope.

Link strength:
  observed   seen directly (the script tag is on the page)
  inferred   reasoned (the vendor's build server could alter the script it serves)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from ..domain import fingerprints as fp
from ..domain.ownership import score_ownership
from ..providers import normalise_org
from .discovery import AssetState, DiscoveryPipeline

CATALOG = Path(__file__).resolve().parents[3] / "config" / "vendors.yaml"
MULTI_PART_SUFFIXES = {"co.in", "bank.in", "gov.in", "ac.in", "org.in", "net.in", "firm.in", "gen.in", "ind.in",
                       "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.sg", "com.br"}
CI_PRODUCTS = {"jenkins"}             # systems that build and publish code
MAX_VENDOR_NAMES = 50


def registered_domain(host: str) -> str:
    labels = host.lower().rstrip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


@dataclass
class Vendor:
    name: str
    domain: str
    category: str = "unknown"
    platform: bool = False
    found_via: set[str] = field(default_factory=set)


@dataclass
class VendorLink:
    from_key: str
    vendor: str
    to_key: str | None
    link_type: str                 # script_from | build_serves | verified_saas | mail_via | cname_to | saas_tenant
    strength: str                  # observed | inferred
    detail: str
    evidence_ids: list[int] = field(default_factory=list)


def _entry_domain(e: dict[str, Any]) -> str:
    """Best public domain for a catalogue entry found only by a TXT record (no hostname seen)."""
    for key in ("domains", "spf", "mx"):
        if e.get(key):
            return registered_domain(e[key][0])
    for pat in e.get("tenant", []):
        return registered_domain(pat.replace("{brand}.", ""))
    return ""


class VendorCatalog:
    def __init__(self, entries: list[dict[str, Any]]) -> None:
        self.entries = entries

    @classmethod
    def load(cls, extra: list[dict[str, Any]] | None = None) -> "VendorCatalog":
        return cls(list(yaml.safe_load(open(CATALOG)) or []) + list(extra or []))

    def by_host(self, host: str) -> dict[str, Any] | None:
        for e in self.entries:
            if any(host == d or host.endswith("." + d) for d in e.get("domains", [])):
                return e
        return None

    def by_txt(self, value: str) -> dict[str, Any] | None:
        return next((e for e in self.entries if any(value.startswith(t) for t in e.get("txt", []))), None)

    def by_spf(self, include: str) -> dict[str, Any] | None:
        return next((e for e in self.entries if include in e.get("spf", [])), None)

    def by_mx(self, mx: str) -> dict[str, Any] | None:
        return next((e for e in self.entries if any(mx == m or mx.endswith("." + m) for m in e.get("mx", []))), None)


class VendorStage:
    def __init__(self, pipeline: DiscoveryPipeline, catalog: VendorCatalog, map_vendors: bool = True) -> None:
        self.p, self.cat, self.map_vendors = pipeline, catalog, map_vendors
        self.p.vendors = {}
        self.p.vendor_links = []

    # ---- helpers -------------------------------------------------------
    def _vendor(self, name: str, domain: str, entry: dict[str, Any] | None, via: str) -> Vendor:
        v = self.p.vendors.get(name)
        if v is None:
            v = Vendor(name, domain, (entry or {}).get("category", "unknown"), bool((entry or {}).get("platform")))
            self.p.vendors[name] = v
        v.found_via.add(via)
        return v

    def _link(self, link: VendorLink) -> None:
        self.p.vendor_links.append(link)
        self.p.bus.publish("vendor.linked", {"tenant": self.p.t.id, "from": link.from_key, "vendor": link.vendor,
                                             "type": link.link_type, "strength": link.strength})

    def _third_party_host(self, host: str, vendor: str, via: str) -> AssetState:
        a = self.p._asset("hostname", host, found_via=via)
        a.vendor = vendor
        a.flags.add("third_party")
        return a

    def _name_for(self, host: str) -> tuple[str, dict[str, Any] | None]:
        entry = self.cat.by_host(host)
        if entry:
            return entry["name"], entry
        # Unknown vendor: name it after the registry organisation of its IP, else its domain.
        for obs in self.p._safe("dns", self.p.dns.resolve, host):
            if obs.signal == "dns_a" and obs.payload["ips"]:
                rd = self.p._rdap_for(obs.payload["ips"][0])
                if rd and rd.payload.get("org"):
                    return normalise_org(rd.payload["org"]).title(), None
        return registered_domain(host), None

    # ---- signals ---------------------------------------------------------
    def scripts(self) -> None:
        for a in [x for x in self.p.assets.values() if x.kind == "hostname" and self.p.t.seed_domain_of(x.value)]:
            for s in (a.http or {}).get("scripts", []):
                host = (urlparse(s["src"]).hostname or "").lower()
                if not host or self.p.t.seed_domain_of(host):
                    continue
                name, entry = self._name_for(host)
                v = self._vendor(name, registered_domain(host), entry, "script on a tenant page")
                sh = self._third_party_host(host, name, "script on a tenant page")
                self._link(VendorLink(a.key, name, sh.key, "script_from", "observed",
                                      f"{a.value} loads {s['src']}" + ("" if s.get("integrity") else " without SRI"),
                                      list(a.evidence_ids[-1:])))
                if not s.get("integrity"):
                    a.exposures.append(fp.Exposure("third_party_script_no_sri",
                                                   f"{s['src']} runs on this page without an integrity check"))
                    self.p.bus.publish("exposure.found", {"tenant": self.p.t.id, "asset": a.key,
                                                          "kind": "third_party_script_no_sri"})
                if v.platform:
                    v.found_via.add("shared platform: its own systems not mapped")

    def dns_clues(self) -> None:
        for seed in self.p.t.domains + self.p.t.legacy_domains:
            apex = self.p._asset("hostname", seed, found_via="seed domain")
            for obs in self.p._safe("dns", self.p.dns.records, seed):
                eid = self.p._record(apex, obs)
                if obs.signal == "dns_txt":
                    for val in obs.payload["values"]:
                        if val.lower().startswith("v=spf1"):
                            for inc in re.findall(r"include:([^\s]+)", val):
                                e = self.cat.by_spf(inc.lower())
                                name = e["name"] if e else registered_domain(inc)
                                self._vendor(name, registered_domain(inc), e, "SPF include")
                                self._link(VendorLink(apex.key, name, None, "mail_via", "observed",
                                                      f"{seed} lets {inc} send its email", [eid]))
                                self._tenants(e, name, apex, eid)
                        else:
                            e = self.cat.by_txt(val)
                            if e:
                                self._vendor(e["name"], _entry_domain(e), e, "DNS verification record")
                                self._link(VendorLink(apex.key, e["name"], None, "verified_saas", "observed",
                                                      f"{seed} verified a {e['name']} account ({val.split('=')[0]}=…)",
                                                      [eid]))
                                self._tenants(e, e["name"], apex, eid)
                elif obs.signal == "dns_mx":
                    if obs.payload.get("null_mx"):
                        apex.flags.add("null_mx")             # domain declares it accepts no email
                    for mx in obs.payload["hosts"]:
                        if not mx or self.p.t.seed_domain_of(mx):
                            continue
                        e = self.cat.by_mx(mx)
                        name = e["name"] if e else registered_domain(mx)
                        self._vendor(name, registered_domain(mx), e, "MX record")
                        self._link(VendorLink(apex.key, name, None, "mail_via", "observed",
                                              f"{seed} receives email through {mx}", [eid]))
        for a in self.p.assets.values():          # CNAMEs into an unknown operator's service
            if a.operator and a.cname and self.p.t.seed_domain_of(a.value):
                self._vendor(a.operator, registered_domain(a.cname), None, "CNAME")
                self._link(VendorLink(a.key, a.operator, None, "cname_to", "observed",
                                      f"{a.value} points to {a.cname}", a.evidence_ids[-1:]))

    def _tenants(self, entry: dict[str, Any] | None, vendor: str, apex: AssetState, eid: int) -> None:
        """A verified SaaS often has a tenant at a predictable name: check if it exists (DNS only)."""
        for pattern in (entry or {}).get("tenant", []):
            for brand in self.p.t.brands:
                host = pattern.format(brand=brand)
                obs = self.p._safe("dns", self.p.dns.resolve, host)
                if any(o.signal in ("dns_a", "dns_cname") for o in obs):
                    t = self._third_party_host(host, vendor, "SaaS tenant lookup")
                    for o in obs:
                        self.p._record(t, o)
                        if o.signal == "dns_a":
                            t.ips = o.payload["ips"]
                    t.function = "saas tenant"
                    self._link(VendorLink(apex.key, vendor, t.key, "saas_tenant", "observed",
                                          f"{host} exists ({vendor} tenant for '{brand}')", [eid]))

    # ---- vendor exposure ---------------------------------------------------
    def map_vendor_systems(self) -> None:
        if not self.map_vendors:
            return
        script_vendors = {l.vendor for l in self.p.vendor_links if l.link_type == "script_from"}
        for name in sorted(script_vendors):
            v = self.p.vendors[name]
            if v.platform:
                continue
            self.p.progress(f"vendors: mapping {name}'s exposed systems ({v.domain}) from public records")
            names = self.p._safe("certificate log", self.p.certs.names_for, v.domain)
            names = [o for o in names if o.signal == "cert_name"][:MAX_VENDOR_NAMES]
            for obs in names:
                h = self._third_party_host(obs.subject, name, "vendor certificate log")
                self.p._record(h, obs)
            for h in [a for a in self.p.assets.values() if a.vendor == name and a.kind == "hostname" and not a.ips]:
                for obs in self.p._safe("dns", self.p.dns.resolve, h.value):
                    self.p._record(h, obs)
                    if obs.signal == "dns_a":
                        h.ips = obs.payload["ips"]
                for ip in h.ips:
                    ipa = self.p._asset("ip", ip, found_via="vendor dns")
                    ipa.vendor = name
                    rd = self.p._rdap_for(ip)
                    if rd and ipa.key not in self.p._rdap_recorded:
                        self.p._record(ipa, rd)
                        self.p._rdap_recorded.add(ipa.key)
                    if self.p.scan and not ipa.scan:
                        for so in self.p._safe("scan index", self.p.scan.host, ip):
                            self.p._record(ipa, so)
                            if so.signal == "scan_ports":
                                ipa.scan = so.payload
                    # Software on the vendor host comes from scan data only (never probed).
                    strong = h.value in ipa.scan.get("hostnames", [])
                    for hit in fp.from_scan(ipa.scan.get("cpes", []), [], via_ip=not strong):
                        h.software.setdefault(hit.product, hit)
                if set(h.software) & CI_PRODUCTS:
                    h.function = "build server"
                    for l in [l for l in self.p.vendor_links if l.vendor == name and l.link_type == "script_from"]:
                        self._link(VendorLink(l.to_key, name, h.key, "build_serves", "inferred",
                                              f"{h.value} is {name}'s build server; it could alter the script at "
                                              f"{l.to_key.split(':', 1)[1]}", list(h.evidence_ids[-1:])))

    def run(self) -> None:
        self.scripts()
        self.dns_clues()
        self.map_vendor_systems()
        for a in self.p.assets.values():
            if a.verdict is None:
                a.verdict = score_ownership(a.signals)
        if self.p.vendors:
            self.p.progress(f"vendors: {len(self.p.vendors)} found, {len(self.p.vendor_links)} links")
