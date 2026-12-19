"""Lookalike domains: names built to be mistaken for the tenant's.

Discovery: generate plausible variants of the brand (character swaps,
added words like 'secure-login', other endings) and keep only those that
exist in DNS. Everything is passive: DNS, RDAP, certificate logs, scan index.
Lookalike sites are never visited.

Triage is done by RULES, not AI (AI only writes the explanation):
  likely phishing  registered recently AND (has a certificate or mail server)
                   AND the name uses a lure word (login, secure, kyc, verify...)
  parked           hosted by a known domain-parking service
  unrelated        a named, long-standing owner that is not the tenant
  suspicious       none of the above: a human should look
None of them can ever be attributed to the tenant: they carry no ownership signal.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable, Protocol

from ..domain.ownership import score_ownership
from ..ports import Observation
from ..providers import normalise_org
from .discovery import DiscoveryPipeline

LURE_WORDS = ["login", "secure", "verify", "kyc", "update", "netbanking", "support", "otp", "auth", "account", "rewards"]
OTHER_WORDS = ["careers", "offers", "loans", "pay"]
PARKING = ["sedo", "bodis", "parkingcrew", "above.com", "domain parking", "parklogic", "dan.com"]
HOMOGLYPHS = {"o": "0", "i": "1", "l": "1", "e": "3", "a": "4", "s": "5"}
RECENT_DAYS = 180
OLD_DAYS = 730
MAX_DEEP_CHECKS = 25        # live variants that get certificate/registry checks; the rest are listed as a gap


def permutations(brand: str, endings: list[str], limit: int = 200) -> list[str]:
    """Candidate lookalike names for a brand (deterministic, capped)."""
    out: list[str] = []
    stems = {brand}
    for i, ch in enumerate(brand):                       # one-character homoglyph swaps
        if ch in HOMOGLYPHS:
            stems.add(brand[:i] + HOMOGLYPHS[ch] + brand[i + 1:])
    for i in range(len(brand) - 1):                      # neighbour swaps
        stems.add(brand[:i] + brand[i + 1] + brand[i] + brand[i + 2:])
    for w in LURE_WORDS + OTHER_WORDS:
        stems.add(f"{brand}-{w}")
        stems.add(f"{brand}{w}")
    stems.add(f"{brand}-secure-login")
    for stem in sorted(stems):
        for end in endings:
            out.append(f"{stem}.{end}")
    return out[:limit]


class LookalikeSource(Protocol):
    def candidates(self, brand: str) -> Iterable[str]: ...


class PermutationSource:
    def __init__(self, endings: list[str]) -> None:
        self.endings = endings

    def candidates(self, brand: str) -> Iterable[str]:
        return permutations(brand, self.endings)


class LookalikeStage:
    def __init__(self, pipeline: DiscoveryPipeline, source: LookalikeSource, now: datetime | None = None) -> None:
        self.p, self.src = pipeline, source
        self.now = now or datetime.now(timezone.utc)

    def _own(self, name: str) -> bool:
        return self.p.t.seed_domain_of(name) is not None

    def run(self) -> None:
        checked, deep, skipped = 0, 0, 0
        for brand in self.p.t.brands:
            names = [n for n in self.src.candidates(brand) if not self._own(n)]
            self.p.progress(f"lookalikes: checking {len(names)} variants of '{brand}' in DNS")
            for i, name in enumerate(names, 1):
                checked += 1
                if i % 25 == 0:
                    live = sum(1 for a in self.p.assets.values() if "lookalike" in a.flags)
                    self.p.progress(f"lookalikes: {i}/{len(names)} checked, {live} live so far")
                dns = self.p._safe("dns", self.p.dns.resolve, name)
                if not any(o.signal in ("dns_a", "dns_cname") for o in dns):
                    continue                                   # not registered / not live
                if deep >= MAX_DEEP_CHECKS:
                    skipped += 1
                    continue
                deep += 1
                a = self.p._asset("hostname", name, found_via="lookalike search")
                a.flags.add("lookalike")
                for o in dns:
                    self.p._record(a, o)
                    if o.signal == "dns_a":
                        a.ips = o.payload["ips"]
                facts = self._signals(a, name)
                a.function, a.function_why = self._triage(name, facts)
                a.verdict = score_ownership([])                # never the tenant's
                self.p.bus.publish("lookalike.found", {"tenant": self.p.t.id, "asset": a.key, "triage": a.function})
        if skipped:
            self.p.gaps.append(f"lookalikes: {skipped} more live variants not examined (limit {MAX_DEEP_CHECKS}); "
                               f"a generic brand word produces many unrelated domains")
        if checked:
            found = sum(1 for a in self.p.assets.values() if "lookalike" in a.flags)
            self.p.progress(f"lookalikes: {found} live of {checked} variants checked")

    def _signals(self, a, name: str) -> dict:
        facts: dict = {"mx": False, "cert": False, "age_days": None, "registrant": None, "parking": False}
        for o in self.p._safe("dns", self.p.dns.records, name):
            self.p._record(a, o)
            if o.signal == "dns_mx" and o.payload["hosts"]:
                facts["mx"] = True
        quick = getattr(self, "quick_certs", None) or self.p.certs
        for o in self.p._safe("certificate log", quick.names_for, name):
            if o.signal == "cert_name" and o.subject == name and not o.payload.get("expired"):
                self.p._record(a, o)
                facts["cert"] = True
        for o in self.p._safe("rdap", self.p.rdap.lookup, name):
            self.p._record(a, o)
            if o.signal == "rdap_domain" and o.payload.get("found"):
                reg = o.payload.get("registered")
                if reg:
                    when = datetime.fromisoformat(reg.replace("Z", "+00:00"))
                    if when.tzinfo is None:
                        when = when.replace(tzinfo=timezone.utc)
                    facts["age_days"] = (self.now - when).days
                if not o.payload.get("redacted"):
                    facts["registrant"] = o.payload.get("registrant")
        for ip in a.ips[:1]:
            rd = self.p._rdap_for(ip)
            org = (rd.payload.get("org") if rd else "") or ""
            facts["parking"] = any(p in org.lower() for p in PARKING)
            facts["host_org"] = org
        a.lookalike = facts
        return facts

    def _triage(self, name: str, f: dict) -> tuple[str, str]:
        lure = next((w for w in LURE_WORDS if w in name), None)
        age = f.get("age_days")
        if f.get("parking"):
            return "parked", f"hosted by a domain-parking service ({f.get('host_org')})"
        if lure and age is not None and age <= RECENT_DAYS and (f["cert"] or f["mx"]):
            return "phishing", (f"registered {age} days ago, uses lure word '{lure}', has "
                                f"{'a certificate' if f['cert'] else ''}{' and ' if f['cert'] and f['mx'] else ''}"
                                f"{'a mail server' if f['mx'] else ''}")
        if f.get("registrant") and age is not None and age > OLD_DAYS and \
                normalise_org(f["registrant"]) not in {normalise_org(n) for n in self.p.t.org_names}:
            return "unrelated", f"owned by '{f['registrant']}' for {age // 365} years"
        return "suspicious", "live lookalike that no rule could classify: a human should look"
