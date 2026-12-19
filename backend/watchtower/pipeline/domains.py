"""Domain-registration checks from RDAP (passive: registry data only).

  domain_lapse_risk        expires within 60 days, or already expired. If a
                           domain lapses, anyone can register it and receive the
                           organisation's email and old links. Matters most for
                           legacy domains after a migration (e.g. to .bank.in).
  domain_no_transfer_lock  no 'transfer prohibited' status: easier to hijack
                           through the registrar.
DNSSEC is recorded as information only.
"""
from __future__ import annotations

from datetime import datetime, timezone

from ..domain import fingerprints as fp
from .discovery import DiscoveryPipeline

LAPSE_WINDOW_DAYS = 60


class DomainStage:
    def __init__(self, pipeline: DiscoveryPipeline, now: datetime | None = None) -> None:
        self.p = pipeline
        self.now = now or datetime.now(timezone.utc)

    def run(self) -> None:
        for domain in self.p.t.domains + self.p.t.legacy_domains:
            info = self.p.domain_info.get(domain)
            if info is None:
                obs = self.p._safe("rdap", self.p.rdap.lookup, domain)
                info = obs[0].payload if obs and obs[0].signal == "rdap_domain" else None
                if obs:
                    self.p._record(self.p._asset("hostname", domain, found_via="seed domain"), obs[0])
                self.p.domain_info[domain] = info or {}
            if not info or not info.get("found"):
                continue
            apex = self.p._asset("hostname", domain, found_via="seed domain")
            legacy = domain in self.p.t.legacy_domains
            label = "legacy domain" if legacy else "domain"
            exp = info.get("expires")
            if exp:
                when = datetime.fromisoformat(exp.replace("Z", "+00:00"))
                days = (when - self.now).days
                if days < LAPSE_WINDOW_DAYS:
                    why = (f"{label} {domain} expired {-days} days ago" if days < 0
                           else f"{label} {domain} expires in {days} days ({exp[:10]})")
                    self._exposure(apex, "domain_lapse_risk", why)
            status = " ".join(info.get("status", [])).lower()
            if "transfer prohibited" not in status:
                self._exposure(apex, "domain_no_transfer_lock",
                               f"{label} {domain} has no transfer lock (status: {status or 'none'})")
            if not info.get("dnssec"):
                apex.flags.add("dnssec_off")

    def _exposure(self, a, kind: str, why: str) -> None:
        if any(e.kind == kind for e in a.exposures):
            return
        a.exposures.append(fp.Exposure(kind, why))
        self.p.bus.publish("exposure.found", {"tenant": self.p.t.id, "asset": a.key, "kind": kind})
