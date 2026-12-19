"""Shodan InternetDB: free, no API key, read-only.

Returns what Shodan's own scanners already saw on an IP: open ports, CPE
product identifiers, reverse-DNS hostnames, tags and Shodan's CVE guesses.
We query Shodan, never the target, so this is passive.

InternetDB's CVE list is a CPE-based guess. We store it as evidence but our
own version check decides applicability.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

from ..net import HttpSource
from ..ports import Observation


def parse_internetdb(ip: str, data: dict[str, Any] | None, now: datetime) -> list[Observation]:
    if not data or "ports" not in data:
        return [Observation("internetdb", ip, "scan_none", {}, now)]
    return [Observation("internetdb", ip, "scan_ports", {
        "ports": sorted(data.get("ports", [])),
        "cpes": data.get("cpes", []),
        "hostnames": [h.lower() for h in data.get("hostnames", [])],
        "tags": data.get("tags", []),
        "shodan_cve_guesses": data.get("vulns", []),
    }, now)]


class InternetDB:
    def __init__(self, http: HttpSource | None = None) -> None:
        self.http = http or HttpSource("internetdb", min_interval_s=1.0, timeout_s=15.0)

    def host(self, ip: str) -> Iterable[Observation]:
        return parse_internetdb(ip, self.http.get_json(f"https://internetdb.shodan.io/{ip}"),
                                datetime.now(timezone.utc))
