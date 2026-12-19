"""Discovery and attribution (pipes and filters over the event bus).

  seeds ─▶ certificate logs ─▶ hostnames ─▶ DNS ─▶ IPs / CNAMEs ─▶ RDAP
        └▶ seed IP blocks ─▶ scan index ─▶ IP-only assets
        └▶ pivots (favicon / logo / CDN) ─▶ weak-evidence candidates
                                                   ─▶ ownership rules

Every fact is stored as evidence first; verdicts are computed only from
stored evidence, so each verdict lists the evidence IDs it rests on.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from ..domain.ownership import Ownership, OwnershipVerdict, Signal, score_ownership
from ..net import SourceUnavailable
from ..ports import CertificateLog, DnsResolver, Observation, PivotSearch, Registry, ScanIndex
from ..providers import classify_network
from ..tenant import Tenant

PIVOT_SIGNAL = {"favicon": "logo", "logo": "logo", "cdn": "shared_cdn"}


@dataclass
class AssetState:
    key: str                      # 'host:www.x' or 'ip:1.2.3.4'
    kind: str                     # 'hostname' | 'ip'
    value: str
    evidence_ids: list[int] = field(default_factory=list)
    signals: list[Signal] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    cname: str | None = None
    operator: str | None = None   # unknown third party running the machine: review the relationship
    network: str | None = None    # known CDN / cloud / data centre hosting it: neutral
    network_category: str | None = None
    scan: dict[str, Any] = field(default_factory=dict)
    found_via: str = "certificate log"
    flags: set[str] = field(default_factory=set)
    verdict: OwnershipVerdict | None = None
    # filled by the fingerprint stage
    http: dict[str, Any] = field(default_factory=dict)
    software: dict[str, Any] = field(default_factory=dict)       # product -> SoftwareHit
    environment: str = "unknown"
    function: str = "unknown"
    function_why: str = ""
    exposures: list[Any] = field(default_factory=list)
    vendor: str | None = None      # set when this asset belongs to a third party the tenant depends on
    lookalike: dict[str, Any] = field(default_factory=dict)       # signals for lookalike domains
    function_suggestion: str | None = None   # AI suggestion for 'unknown' hosts; never used in scoring
    tls: dict[str, Any] | None = None        # post-quantum readiness grade, when a handshake was allowed


class DiscoveryPipeline:
    def __init__(self, tenant: Tenant, certs: CertificateLog, dns: DnsResolver, rdap: Registry,
                 store: Any, bus: Any, scan: ScanIndex | None = None, pivots: PivotSearch | None = None,
                 max_names: int | None = None, progress: Any = None) -> None:
        self.t, self.certs, self.dns, self.rdap = tenant, certs, dns, rdap
        self.max_names = max_names
        self.progress = progress or (lambda msg: None)
        self.scan, self.pivots = scan, pivots
        self.store, self.bus = store, bus
        self.assets: dict[str, AssetState] = {}
        self.gaps: list[str] = []          # sources that failed: shown in "what we didn't see"
        self._rdap: dict[str, Observation] = {}
        self._rdap_recorded: set[str] = set()
        self.wildcards: list[str] = []     # *.x certificates: subdomain names hidden from us
        self.learned_orgs: list[str] = []  # organisation names learned from seed-domain registrations
        self.vendors: dict[str, Any] = {}
        self.vendor_links: list[Any] = []
        self.domain_info: dict[str, dict[str, Any]] = {}

    # ---- helpers -------------------------------------------------------
    def _asset(self, kind: str, value: str, found_via: str = "certificate log") -> AssetState:
        key = f"{ {'hostname': 'host', 'ip': 'ip', 'zone': 'zone'}[kind] }:{value}"
        if key not in self.assets:
            self.assets[key] = AssetState(key, kind, value, found_via=found_via)
            self.bus.publish("asset.discovered", {"tenant": self.t.id, "asset": key, "via": found_via})
        return self.assets[key]

    def _record(self, asset: AssetState, obs: Observation) -> int:
        eid = self.store.append(self.t.id, obs, asset.key)
        asset.evidence_ids.append(eid)
        self.bus.publish("evidence.appended", {"tenant": self.t.id, "asset": asset.key, "id": eid,
                                               "signal": obs.signal})
        return eid

    def _safe(self, source: str, fn, *args) -> list[Observation]:
        try:
            return list(fn(*args))
        except SourceUnavailable as e:
            gap = f"{source} unavailable ({e})"
            if gap not in self.gaps:
                self.gaps.append(gap)
            return []

    def _rdap_for(self, ip: str) -> Observation | None:
        if ip in self._rdap:
            return self._rdap[ip]
        addr = ipaddress.ip_address(ip)
        for cached in list(self._rdap.values()):   # reuse a block we already looked up
            if cached is None:                      # an earlier lookup failed: nothing to reuse
                continue
            for c in cached.payload.get("cidrs") or []:
                try:
                    net = ipaddress.ip_network(c, strict=False)
                except ValueError:
                    continue                        # malformed block in the registry answer
                if addr.version == net.version and addr in net:
                    self._rdap[ip] = Observation(cached.source, ip, cached.signal,
                                                 {**cached.payload, "reused_from": cached.subject}, cached.observed_at)
                    return self._rdap[ip]
        obs = self._safe("rdap", self.rdap.lookup, ip)
        self._rdap[ip] = obs[0] if obs else None
        return self._rdap[ip]

    # ---- stages --------------------------------------------------------
    def collect_names(self) -> None:
        names: list[Observation] = []
        for seed in self.t.all_domains:
            self.progress(f"certificate logs: querying {seed} (large domains can take minutes)")
            for obs in self._safe("certificate log", self.certs.names_for, seed):
                if obs.signal == "cert_history_unavailable":
                    self.store.append(self.t.id, obs, None)
                    why = obs.payload.get("reason") or "history query failed"
                    self.gaps.append(f"certificate history for {seed} unavailable ({why}): only live certificates "
                                     f"read, so old/stale names may be missing")
                    continue
                if obs.signal == "cert_pages_capped":
                    self.store.append(self.t.id, obs, None)
                    self.gaps.append(f"certificate listing for {seed} stopped at {obs.payload['pages']} pages "
                                     f"({obs.payload['rows']} certificates): more names may exist")
                    continue
                if obs.signal == "cert_wildcard":
                    # A wildcard zone (*.x) is inventory in its own right: its name says what
                    # kind of zone it is (uat, staging...), even though its hosts stay hidden.
                    z = self._asset("zone", obs.subject, found_via="wildcard certificate")
                    eid = self._record(z, obs)
                    z.signals.append(Signal("cert_or_registration", eid))
                    if obs.payload.get("expired"):
                        z.flags.add("cert_expired")
                    elif obs.subject not in self.wildcards:
                        self.wildcards.append(obs.subject)
                    continue
                names.append(obs)
        total = len(names)
        if self.max_names and self.max_names > 0 and total > self.max_names:
            # Keep live certificates first, most recently issued first; say what was left out.
            live = [o for o in names if not o.payload.get("expired")]
            dead = [o for o in names if o.payload.get("expired")]
            live.sort(key=lambda o: str(o.payload.get("not_after") or ""), reverse=True)
            dead.sort(key=lambda o: str(o.payload.get("not_after") or ""), reverse=True)
            names = (live + dead)[: self.max_names]
            self.gaps.append(f"name limit: certificate logs listed {total} names; analysed the "
                             f"{self.max_names} most recently certified, {total - self.max_names} not analysed "
                             f"(raise --max-names to cover more)")
        self.progress(f"certificate logs: {total} names found, analysing {len(names)}")
        for obs in names:
            a = self._asset("hostname", obs.subject)
            eid = self._record(a, obs)
            a.signals.append(Signal("cert_or_registration", eid))
            if obs.payload.get("expired"):
                a.flags.add("cert_expired")

    def resolve(self) -> None:
        hosts = [x for x in self.assets.values() if x.kind == "hostname"]
        for i, a in enumerate(hosts, 1):
            if i % 25 == 0 or i == len(hosts):
                self.progress(f"dns: {i}/{len(hosts)} names resolved")
            no_dns = False
            for obs in self._safe("dns", self.dns.resolve, a.value):
                self._record(a, obs)
                if obs.signal == "dns_a":
                    a.ips = obs.payload["ips"]
                elif obs.signal == "dns_cname":
                    a.cname = obs.payload["target"]
                elif obs.signal in ("dns_nxdomain", "dns_no_answer"):
                    no_dns = True
            if a.cname and not a.ips:
                no_dns = False
                for obs in self._safe("dns", self.dns.resolve, a.cname):
                    self._record(a, obs)
                    if obs.signal == "dns_a":
                        a.ips = obs.payload["ips"]
                    elif obs.signal == "dns_nxdomain":
                        a.flags.add("dangling_cname")     # target deleted: takeover risk
            if no_dns:
                # Could be internal-only (normal) or abandoned. Only an expired
                # certificate plus no DNS is treated as a stale name.
                a.flags.add("no_public_dns")
                if "cert_expired" in a.flags:
                    a.flags.add("stale_name")

    def registry(self) -> None:
        self.progress("rdap: looking up who owns each IP (one lookup per address block)")
        for a in [x for x in self.assets.values() if x.kind == "hostname"]:
            for ip in a.ips:
                ipa = self._asset("ip", ip, found_via="dns")
                rd = self._rdap_for(ip)
                if rd and ipa.key not in self._rdap_recorded:
                    self._record(ipa, rd)
                    self._rdap_recorded.add(ipa.key)
                self._label_network(a, ip, rd)

    def _label_network(self, a: AssetState, ip: str, rd: Observation | None) -> None:
        org = rd.payload.get("org") if rd else None
        if self.t.ip_block_of(ip) or self.t.is_own_org(org):
            return
        known = classify_network(org)
        if known:
            a.network, a.network_category = known
        else:
            a.operator = org or "unknown operator"

    def sweep_blocks(self) -> None:
        """Ask the scan index about every address in the tenant's own (small) blocks."""
        if not self.scan:
            return
        if self.t.sweepable_ips():
            self.progress(f"ip blocks: sweeping {len(self.t.sweepable_ips())} addresses in the tenant's own blocks")
        for ip in self.t.sweepable_ips():
            obs = self._safe("scan index", self.scan.host, ip)
            if obs and obs[0].signal != "scan_none":
                a = self._asset("ip", ip, found_via="IP block sweep")
                self._record(a, obs[0])
                a.scan = obs[0].payload
                rd = self._rdap_for(ip)
                if rd and a.key not in self._rdap_recorded:
                    self._record(a, rd)
                    self._rdap_recorded.add(a.key)

    def scan_known(self) -> None:
        if not self.scan:
            return
        todo = [x for x in self.assets.values() if x.kind == "ip" and not x.scan]
        self.progress(f"scan index: checking {len(todo)} IPs (about one per second; CDN edges skipped)")
        for a in todo:
            rd = self._rdap.get(a.value)
            known = classify_network(rd.payload.get("org")) if rd else None
            if known and known[1] == "cdn":
                # A shared CDN edge: its open ports belong to the CDN, not the tenant.
                a.flags.add("cdn_edge")
                continue
            for obs in self._safe("scan index", self.scan.host, a.value):
                self._record(a, obs)
                if obs.signal == "scan_ports":
                    a.scan = obs.payload

    def pivot(self) -> None:
        if not self.pivots:
            return
        sources = [x for x in self.assets.values() if x.kind == "hostname" and self.t.seed_domain_of(x.value)]
        for src in sources:
            for obs in self._safe("pivot search", self.pivots.related, src.value):
                if self.t.seed_domain_of(obs.subject):
                    continue  # already a seed-domain host
                a = self._asset("hostname", obs.subject, found_via=f"{obs.payload['kind']} pivot")
                eid = self._record(a, obs)
                a.signals.append(Signal(PIVOT_SIGNAL[obs.payload["kind"]], eid))

    def attribute(self) -> None:
        for a in self.assets.values():
            first = a.evidence_ids[0] if a.evidence_ids else 0
            if a.kind in ("hostname", "zone") and self.t.seed_domain_of(a.value):
                a.signals.append(Signal("own_domain", first))
            if a.kind == "ip":
                rd = self._rdap.get(a.value)
                if self.t.ip_block_of(a.value):
                    a.signals.append(Signal("own_ip_block", first))
                if rd and self.t.is_own_org(rd.payload.get("org")):
                    a.signals.append(Signal("cert_or_registration", first))
                elif rd and rd.payload.get("org") and not a.operator:
                    known = classify_network(rd.payload["org"])
                    if known:
                        a.network, a.network_category = known
                    else:
                        a.operator = rd.payload["org"]
                linked = next((h for h in self.assets.values() if h.kind == "hostname"
                               and a.value in h.ips and self.t.seed_domain_of(h.value)), None)
                ptr = next((h for h in a.scan.get("hostnames", []) if self.t.seed_domain_of(h)), None)
                if linked:
                    a.signals.append(Signal("linked_id", linked.evidence_ids[0]))
                elif ptr:
                    a.signals.append(Signal("linked_id", first))
            before = a.verdict.status if a.verdict else None
            a.verdict = score_ownership(a.signals)
            if a.kind == "ip" and a.verdict.status not in (Ownership.CONFIRMED, Ownership.PROBABLE) and a.operator:
                a.flags.add("third_party_machine")
            if a.verdict.status != before:
                self.bus.publish("asset.attributed", {"tenant": self.t.id, "asset": a.key,
                                                      "status": a.verdict.status.value})

    def learn_org(self) -> None:
        """Read the seed domains' registration. A named (not privacy-redacted)
        registrant is the organisation, so IPs registered to it count as its own."""
        for seed in self.t.domains:
            for obs in self._safe("rdap", self.rdap.lookup, seed):
                eid = self.store.append(self.t.id, obs, None)
                self.bus.publish("evidence.appended", {"tenant": self.t.id, "asset": None, "id": eid,
                                                       "signal": obs.signal})
                if obs.signal == "rdap_domain":
                    self.domain_info[seed] = obs.payload
                reg = obs.payload.get("registrant")
                if obs.signal == "rdap_domain" and reg and not obs.payload.get("redacted"):
                    if not self.t.is_own_org(reg):
                        self.t.org_names.append(reg)
                        self.learned_orgs.append(reg)
                        self.progress(f"rdap: {seed} is registered to '{reg}'; IPs registered to it count as its own")

    def run(self) -> dict[str, AssetState]:
        self.learn_org()
        self.collect_names()
        self.resolve()
        self.registry()
        self.sweep_blocks()
        self.scan_known()
        self.pivot()
        self.attribute()
        return self.assets
