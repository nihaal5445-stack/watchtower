"""RDAP (the successor to WHOIS) for IP blocks and domains. Passive: queries registries."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, Iterable

from ..net import HttpSource
from ..ports import Observation

REDACTED_MARKERS = ("redacted", "privacy", "data protected", "not disclosed", "withheld", "domains by proxy",
                    "whoisguard", "contact privacy", "perfect privacy", "statutory masking")


def _vcard_name(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not (isinstance(vcard, list) and len(vcard) == 2):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] in ("fn", "org"):
            val = item[3]
            return " ".join(val) if isinstance(val, list) else str(val)
    return None


def _entity_by_role(entities: list[dict[str, Any]], roles: tuple[str, ...]) -> str | None:
    for role in roles:
        for e in entities or []:
            if role in (e.get("roles") or []):
                name = _vcard_name(e)
                if name:
                    return name
            nested = _entity_by_role(e.get("entities") or [], (role,))
            if nested:
                return nested
    return None


def parse_rdap_ip(ip: str, data: dict[str, Any] | None, now: datetime) -> list[Observation]:
    if not data:
        return [Observation("rdap", ip, "rdap_ip", {"found": False}, now)]
    cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in data.get("cidr0_cidrs", [])
             if (c.get('v4prefix') or c.get('v6prefix')) and c.get('length') is not None]
    if not cidrs and data.get("startAddress") and data.get("endAddress"):
        try:
            nets = ipaddress.summarize_address_range(ipaddress.ip_address(data["startAddress"]),
                                                     ipaddress.ip_address(data["endAddress"]))
            cidrs = [str(n) for n in nets]
        except ValueError:
            pass
    org = _entity_by_role(data.get("entities", []), ("registrant", "administrative", "technical"))
    return [Observation("rdap", ip, "rdap_ip", {
        "found": True, "org": org, "network_name": data.get("name"), "handle": data.get("handle"),
        "cidrs": cidrs, "country": data.get("country"),
    }, now)]


def parse_rdap_domain(domain: str, data: dict[str, Any] | None, now: datetime) -> list[Observation]:
    if not data:
        return [Observation("rdap", domain, "rdap_domain", {"found": False}, now)]
    registrant = _entity_by_role(data.get("entities", []), ("registrant",))
    redacted = registrant is None or any(m in registrant.lower() for m in REDACTED_MARKERS)
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    return [Observation("rdap", domain, "rdap_domain", {
        "found": True,
        "registrant": None if redacted else registrant,
        "redacted": redacted,
        "registrar": _entity_by_role(data.get("entities", []), ("registrar",)),
        "registered": events.get("registration"),
        "expires": events.get("expiration"),
        "nameservers": sorted(n.get("ldhName", "").lower() for n in data.get("nameservers", [])),
        "status": sorted(data.get("status", [])),
        "dnssec": bool((data.get("secureDNS") or {}).get("delegationSigned")),
    }, now)]


class RdapRegistry:
    def __init__(self, http: HttpSource | None = None, base: str = "https://rdap.org") -> None:
        self.http = http or HttpSource("rdap", min_interval_s=1.0)
        self.base = base.rstrip("/")

    def lookup(self, query: str) -> Iterable[Observation]:
        now = datetime.now(timezone.utc)
        try:
            ipaddress.ip_address(query)
            return parse_rdap_ip(query, self.http.get_json(f"{self.base}/ip/{query}"), now)
        except ValueError:
            return parse_rdap_domain(query, self.http.get_json(f"{self.base}/domain/{query}"), now)
