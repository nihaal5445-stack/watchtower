"""Checks that come from banking rules, using DNS only (passive: ordinary lookups
through a public resolver, nothing sent to the bank's servers).

  DMARC     every seed domain, current or legacy, should publish an enforcing
            DMARC policy. A legacy domain that sends no mail is the easiest one
            to spoof, so it is checked too. (RBI cyber directions, secure mail.)
  .bank.in  a bank tenant should be on the regulated suffix. If no seed domain
            is, we look up <brand>.<suffix>: if it exists, the scope is missing
            it (a gap to fix in config); if not, that is a finding.
"""
from __future__ import annotations

from ..domain import fingerprints as fp
from .discovery import DiscoveryPipeline


def parse_dmarc(values: list[str]) -> dict[str, str] | None:
    """The tags of the first v=DMARC1 record, or None if there is none."""
    for v in values:
        s = v.strip().strip('"')
        if s.lower().replace(" ", "").startswith("v=dmarc1"):
            tags = {}
            for part in s.split(";"):
                if "=" in part:
                    k, _, val = part.partition("=")
                    tags[k.strip().lower()] = val.strip().lower()
            return tags
    return None


class RegulatoryStage:
    def __init__(self, pipeline: DiscoveryPipeline) -> None:
        self.p = pipeline
        self.checked: dict[str, str] = {}      # domain -> dmarc result, for the report

    def run(self) -> None:
        if not self.p.t.compliance_profile:
            return
        self.p.progress("regulatory checks: DMARC and .bank.in (DNS only)")
        for domain in self.p.t.domains + self.p.t.legacy_domains:
            self._dmarc(domain)
        self._regulated_suffix()

    # ---- DMARC ------------------------------------------------------------
    def _dmarc(self, domain: str) -> None:
        apex = self.p.assets.get(f"host:{domain}")
        if apex is None:          # the domain does not exist publicly; nothing to protect
            return
        name = f"_dmarc.{domain}"
        records = getattr(self.p.dns, "records", None)
        if records is None:
            self.p.gaps.append("TXT lookups unavailable: DMARC not checked")
            return
        obs = [o for o in self.p._safe("dns", records, name) if o.signal == "dns_txt"]
        values = obs[0].payload.get("values", []) if obs else []
        if obs:
            self.p._record(apex, obs[0])
        tags = parse_dmarc(values)
        legacy = domain in self.p.t.legacy_domains
        label = "legacy domain" if legacy else "domain"
        if tags is None:
            self.checked[domain] = "missing"
            self._exposure(apex, "email_dmarc_missing",
                           f"{label} {domain} publishes no DMARC record at {name}: mail claiming to be "
                           f"from it is not rejected")
            return
        policy = tags.get("p", "none")
        pct = tags.get("pct", "100")
        self.checked[domain] = f"p={policy}" + (f", pct={pct}" if pct != "100" else "")
        if policy not in ("reject", "quarantine"):
            self._exposure(apex, "email_dmarc_not_enforced",
                           f"{label} {domain} has DMARC p={policy}: spoofed mail is reported, not blocked")
        elif pct != "100":
            self._exposure(apex, "email_dmarc_not_enforced",
                           f"{label} {domain} has DMARC p={policy} but only for {pct}% of mail")

    # ---- .bank.in -----------------------------------------------------------
    def _regulated_suffix(self) -> None:
        suffix = self.p.t.regulated_suffix
        if not suffix:
            return
        on = [d for d in self.p.t.domains if d == suffix or d.endswith("." + suffix)]
        if on:
            self.checked[f"*.{suffix}"] = "in scope: " + ", ".join(on)
            return
        found = []
        for brand in self.p.t.brands:
            cand = f"{brand.lower()}.{suffix}"
            obs = self.p._safe("dns", self.p.dns.resolve, cand)
            if any(o.signal in ("dns_a", "dns_cname") for o in obs):
                found.append(cand)
        if found:
            gap = (f"{', '.join(found)} exists on .{suffix} but is not in the tenant's seed domains: "
                   f"add it so it is monitored")
            self.p.gaps.append(gap)
            self.checked[f"*.{suffix}"] = "exists, not in scope: " + ", ".join(found)
            return
        if not self.p.t.domains:
            return
        primary = self.p._asset("hostname", self.p.t.domains[0], found_via="seed domain")
        tried = ", ".join(f"{b.lower()}.{suffix}" for b in self.p.t.brands) or "no brand configured"
        self.checked[f"*.{suffix}"] = "not found"
        self._exposure(primary, "regulated_domain_missing",
                       f"no seed domain is on .{suffix} and none was found in DNS (tried {tried})")

    def _exposure(self, a, kind: str, why: str) -> None:
        if any(e.kind == kind for e in a.exposures):
            return
        a.exposures.append(fp.Exposure(kind, why))
        self.p.bus.publish("exposure.found", {"tenant": self.p.t.id, "asset": a.key, "kind": kind})
