"""Lab adapters: the same ports as the real sources, served from lab/world.yaml.

The pipeline cannot tell lab data from real data, which is what lets the
evaluation page measure accuracy against a known answer key.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml

from ..ports import Observation

ROOT = Path(__file__).resolve().parents[3]
WORLD = ROOT / "lab" / "world.yaml"


def load_world(path: Path = WORLD, drift: bool = False) -> dict[str, Any]:
    with open(path) as f:
        w = yaml.safe_load(f)
    return apply_drift(w) if drift else w


def apply_drift(w: dict[str, Any]) -> dict[str, Any]:
    """The lab world 'a week later' (the `drift:` section of world.yaml): some hosts fixed or gone,
    one new host. Scheduled lab rescans alternate between the two worlds, so monitoring has
    something to notice. The answer key describes only the base world."""
    d = w.get("drift") or {}
    out = {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
           for k, v in w.items() if k != "drift"}
    for section, keys in (d.get("remove") or {}).items():
        for k in keys:
            (out.get(section) or {}).pop(k, None)
    for section, items in (d.get("set") or {}).items():
        out.setdefault(section, {}).update(items)
    for section, items in (d.get("add") or {}).items():
        out[section] = list(out.get(section) or []) + list(items)
    return out


class LabWorld:
    def __init__(self, world: dict[str, Any] | None = None, now: datetime | None = None) -> None:
        self.w = world or load_world()
        self.now = now or datetime.now(timezone.utc)


class LabCertificateLog(LabWorld):
    def names_for(self, domain: str) -> Iterable[Observation]:
        from .crtsh import parse_crtsh

        rows = [
            {"name_value": "\n".join(c["names"]), "issuer_name": c["issuer"],
             "not_after": c["not_after"], "id": i}
            for i, c in enumerate(self.w.get("certificates", []), start=1)
        ]
        return [Observation("lab", o.subject, o.signal, o.payload, self.now)
                for o in parse_crtsh(domain, rows, self.now)]


class LabResolver(LabWorld):
    def records(self, name: str) -> Iterable[Observation]:
        rec = (self.w.get("dns") or {}).get(name.lower()) or {}
        out = []
        if rec.get("txt"):
            out.append(Observation("lab", name, "dns_txt", {"values": rec["txt"]}, self.now))
        if rec.get("mx"):
            out.append(Observation("lab", name, "dns_mx", {"hosts": rec["mx"]}, self.now))
        return out

    def resolve(self, name: str) -> Iterable[Observation]:
        rec = (self.w.get("dns") or {}).get(name.lower())
        if rec is None:
            return [Observation("lab", name, "dns_nxdomain", {}, self.now)]
        out = []
        if rec.get("cname"):
            out.append(Observation("lab", name, "dns_cname", {"target": rec["cname"]}, self.now))
        if rec.get("a"):
            out.append(Observation("lab", name, "dns_a", {"ips": sorted(rec["a"])}, self.now))
        return out


class LabRegistry(LabWorld):
    def lookup(self, query: str) -> Iterable[Observation]:
        try:
            ip = ipaddress.ip_address(query)
        except ValueError:
            d = (self.w.get("rdap_domain") or {}).get(query)
            if d is None:
                return [Observation("lab", query, "rdap_domain", {"found": False}, self.now)]
            return [Observation("lab", query, "rdap_domain", {
                "found": True, "registrant": d.get("registrant"), "registered": d.get("registered"),
                "redacted": d.get("registrant") is None, "registrar": d.get("registrar"),
                "expires": d.get("expires"), "status": sorted(d.get("status", [])),
                "dnssec": bool(d.get("dnssec"))}, self.now)]
        for net in self.w.get("rdap_ip", []):
            if ip in ipaddress.ip_network(net["cidr"]):
                return [Observation("lab", query, "rdap_ip", {
                    "found": True, "org": net["org"], "network_name": net["name"],
                    "cidrs": [net["cidr"]]}, self.now)]
        return [Observation("lab", query, "rdap_ip", {"found": False}, self.now)]


class LabScanIndex(LabWorld):
    """Mimics Shodan InternetDB's fields for lab IPs."""

    def host(self, ip: str) -> Iterable[Observation]:
        from .internetdb import parse_internetdb

        data = (self.w.get("scan_index") or {}).get(ip)
        return [Observation("lab", o.subject, o.signal, o.payload, self.now)
                for o in parse_internetdb(ip, data, self.now)]


class LabTlsProbe(LabWorld):
    """Handshake results for lab hosts, as the real TlsProbe would report them."""

    simulated = True     # only the hosts listed under 'tls' in world.yaml have a TLS result

    def inspect(self, host: str) -> Iterable[Observation]:
        rec = (self.w.get("tls") or {}).get(host)
        if rec is None:
            return []                       # nothing listening on 443 in the lab world
        return [Observation("lab", host, "tls_handshake", dict(rec), self.now)]


class LabPivots(LabWorld):
    def related(self, host: str) -> Iterable[Observation]:
        return [Observation("lab", p["found"], f"pivot_{p['kind']}",
                            {"from": p["from"], "kind": p["kind"], "ip": p.get("ip"), "detail": p.get("detail")},
                            self.now)
                for p in self.w.get("pivots", []) if p["from"] == host]


class NoPivots:
    """Real pivot search (favicon/logo) needs a paid Shodan or Censys key.
    Without one, pivots are skipped and listed as a coverage gap."""

    def related(self, host: str) -> Iterable[Observation]:
        from ..net import SourceUnavailable

        raise SourceUnavailable("no Shodan/Censys search key configured")


class LabHttpProbe(LabWorld):
    """Serves recorded responses for lab hosts (decoys imitate banners only)."""

    def fetch(self, host: str) -> Iterable[Observation]:
        r = (self.w.get("http") or {}).get(host)
        if r is None:
            return [Observation("lab", host, "http_unreachable", {"error": "no response"}, self.now)]
        return [Observation("lab", host, "http_response", {
            "status": r.get("status", 200), "headers": {k.lower(): v for k, v in (r.get("headers") or {}).items()},
            "title": r.get("title"), "path": r.get("path", "/"), "scripts": r.get("scripts", [])}, self.now)]


class LabLookalikes(LabWorld):
    """Lookalike variants that 'exist' in the lab, plus some that don't (checked and dropped)."""

    def candidates(self, brand: str) -> Iterable[str]:
        return list((self.w.get("lookalikes") or {}).get(brand, []))
