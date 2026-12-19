"""Second certificate-log source (SSLMate Cert Spotter) and a fallback chain.

crt.sh is free but often overloaded. The fallback tries each source in turn
(chain of responsibility) and records which one answered.
"""
from __future__ import annotations

import urllib.parse
from datetime import datetime, timezone
from typing import Any, Iterable

from ..net import HttpSource, SourceUnavailable
from ..ports import CertificateLog, Observation
from .crtsh import parse_crtsh


def parse_certspotter(domain: str, issuances: list[dict[str, Any]] | None, now: datetime) -> list[Observation]:
    # Reshape into crt.sh-style rows so one parser applies the same cleaning rules.
    rows = [{"id": i.get("id"), "issuer_name": (i.get("issuer") or {}).get("friendly_name") or "unknown",
             "name_value": "\n".join(i.get("dns_names", [])), "not_before": i.get("not_before"),
             "not_after": i.get("not_after")} for i in issuances or []]
    return [Observation("certspotter", o.subject, o.signal, o.payload, now) for o in parse_crtsh(domain, rows, now)]


class CertSpotterLog:
    """Unauthenticated access is rate-limited; an API key raises the limit."""

    label = "Cert Spotter"

    def __init__(self, http: HttpSource | None = None, max_pages: int = 10) -> None:
        self.http = http or HttpSource("certspotter", min_interval_s=2.0)
        self.max_pages = max_pages

    def names_for(self, domain: str) -> Iterable[Observation]:
        rows: list[dict[str, Any]] = []
        after = None
        capped = False
        for page_no in range(self.max_pages):
            q = {"domain": domain, "include_subdomains": "true", "expand": ["dns_names", "issuer"]}
            if after:
                q["after"] = after
            page = self.http.get_json("https://api.certspotter.com/v1/issuances?" + urllib.parse.urlencode(q, doseq=True))
            if not page:
                break
            rows += page
            after = page[-1].get("id")
            capped = page_no == self.max_pages - 1
        now = datetime.now(timezone.utc)
        out = parse_certspotter(domain, rows, now)
        # Cert Spotter lists current (unexpired) certificates: no history, so stale names can't be found.
        out.append(Observation("certspotter", domain, "cert_history_unavailable",
                               {"reason": "Cert Spotter lists current certificates only"}, now))
        if capped:
            out.append(Observation("certspotter", domain, "cert_pages_capped",
                                   {"pages": self.max_pages, "rows": len(rows)}, now))
        return out


class FallbackCertificateLog:
    def __init__(self, *sources: CertificateLog) -> None:
        self.sources = sources
        self.used: dict[str, str] = {}

    def names_for(self, domain: str) -> Iterable[Observation]:
        errors = []
        for src in self.sources:
            try:
                result = list(src.names_for(domain))
                self.used[domain] = getattr(src, "label", type(src).__name__)
                return result
            except SourceUnavailable as e:
                errors.append(str(e))
        raise SourceUnavailable("all certificate logs failed: " + "; ".join(errors))
