"""Tenant configuration: seed scope and optional business context."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .providers import normalise_org

CONFIG_DIR = Path(__file__).resolve().parents[2] / "config" / "tenants"
MAX_SWEEP_PREFIX = 22        # never sweep blocks larger than /22 (1,024 addresses)


@dataclass
class Tenant:
    id: str
    name: str
    domains: list[str]
    legacy_domains: list[str] = field(default_factory=list)
    ip_blocks: list[str] = field(default_factory=list)
    org_names: list[str] = field(default_factory=list)
    context: dict[str, Any] = field(default_factory=dict)
    brands: list[str] = field(default_factory=list)   # short names used in SaaS tenant hostnames
    active_scope: str = "none"          # 'none' | 'lab-only' | 'seed-domains' (needs written approval)
    compliance_profile: str | None = None   # 'rbi-sfb' | 'rbi-commercial' | None (no regulatory tags)
    regulated_suffix: str | None = None     # e.g. 'bank.in'; the lab uses 'bank.example'
    rescan_hours: float | None = None       # continuous monitoring: rescan this often (None = only on demand)
    disclosure: dict[str, Any] = field(default_factory=dict)      # who a real vulnerability is reported to
    notifications: dict[str, Any] = field(default_factory=dict)   # where alerts go: email list, chat channel

    @property
    def all_domains(self) -> list[str]:
        return self.domains + self.legacy_domains

    def seed_domain_of(self, host: str) -> str | None:
        host = host.lower().rstrip(".")
        for d in self.all_domains:
            if host == d or host.endswith("." + d):
                return d
        return None

    def ip_block_of(self, ip: str) -> str | None:
        addr = ipaddress.ip_address(ip)
        for block in self.ip_blocks:
            if addr in ipaddress.ip_network(block):
                return block
        return None

    def is_own_org(self, org: str | None) -> bool:
        n = normalise_org(org)
        return bool(n) and any(n == normalise_org(x) for x in self.org_names)

    def active_allowed(self, host: str) -> bool:
        """May we send our own request (HTTP GET, TLS handshake) to this host?"""
        if self.active_scope == "lab-only":
            return host.endswith(".example") and self.seed_domain_of(host) is not None
        if self.active_scope == "seed-domains":
            return self.seed_domain_of(host) is not None
        return False

    def sweepable_ips(self) -> list[str]:
        out: list[str] = []
        for block in self.ip_blocks:
            net = ipaddress.ip_network(block)
            if net.prefixlen < MAX_SWEEP_PREFIX:
                continue  # too large to sweep politely; rely on DNS-discovered IPs instead
            out += [str(h) for h in net.hosts()]
        return out


def load_tenant(tenant_id: str, config_dir: Path = CONFIG_DIR) -> Tenant:
    with open(config_dir / f"{tenant_id}.yaml") as f:
        c = yaml.safe_load(f)
    seeds = c.get("seeds", {})
    return Tenant(
        id=c["id"], name=c["name"],
        domains=[d.lower() for d in seeds.get("domains", [])],
        legacy_domains=[d.lower() for d in seeds.get("legacy_domains", [])],
        ip_blocks=seeds.get("ip_blocks", []),
        org_names=seeds.get("org_names", []),
        brands=seeds.get("brands", []),
        context=c.get("context", {}),
        compliance_profile=(c.get("compliance") or {}).get("profile"),
        regulated_suffix=((c.get("compliance") or {}).get("regulated_suffix") or "").lower().strip(".") or None,
        rescan_hours=_hours((c.get("monitoring") or {}).get("rescan_hours")),
        disclosure=dict(c.get("disclosure") or {}),
        notifications=dict(c.get("notifications") or {}),
        active_scope=(c.get("active_checks") or {}).get("scope", "none")
        if (c.get("active_checks") or {}).get("allowed") else "none",
    )


MIN_RESCAN_HOURS = 1.0


def _hours(v: Any) -> float | None:
    if v in (None, "", 0):
        return None
    h = float(v)
    if h < MIN_RESCAN_HOURS:
        raise ValueError(f"monitoring.rescan_hours must be at least {MIN_RESCAN_HOURS}")
    return h


def adhoc_tenant(domain: str) -> Tenant:
    """For quick passive runs: one domain, no other seeds."""
    d = domain.lower().strip().rstrip(".")
    labels = d.split(".")
    return Tenant(id=f"adhoc-{d}", name=d, domains=[d], brands=[labels[-3] if len(labels) > 2 and
                                                                ".".join(labels[-2:]) in ("bank.in", "co.in") else labels[0]])
