"""Scope-gated HTTP probe (ACTIVE).

One ordinary HTTPS GET to "/", like a browser's first request: no crawling,
no payloads, no login attempts, redirects recorded but not followed. It runs
only for hosts inside an approved scope; the pipeline enforces that before
calling it, and this adapter refuses on its own as a second guard.
"""
from __future__ import annotations

import re
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Callable, Iterable

from ..net import USER_AGENT, SourceUnavailable
from ..ports import Observation

KEEP_HEADERS = {"server", "x-powered-by", "x-jenkins", "x-grafana-version", "location", "content-type",
                "strict-transport-security", "content-security-policy", "x-frame-options"}
MAX_BODY = 65_536


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # record the redirect, don't follow it
        return None


def _scripts(body: str) -> list[dict[str, str | None]]:
    """External scripts on the page: src and Subresource Integrity hash, if any."""
    out = []
    for tag in re.findall(r"<script\b[^>]*>", body, re.I):
        src = re.search(r'\bsrc\s*=\s*["\']([^"\']+)', tag, re.I)
        if not src:
            continue
        integ = re.search(r'\bintegrity\s*=\s*["\']([^"\']+)', tag, re.I)
        out.append({"src": src.group(1), "integrity": integ.group(1) if integ else None})
    return out[:50]


def _title(body: str) -> str | None:
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else None


class HttpProbe:
    def __init__(self, allowed: Callable[[str], bool], timeout: float = 10.0) -> None:
        self.allowed = allowed
        self.timeout = timeout
        ctx = ssl.create_default_context()
        self._opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))

    def fetch(self, host: str) -> Iterable[Observation]:
        if not self.allowed(host):
            raise SourceUnavailable(f"active check refused: {host} is outside the approved scope")
        now = datetime.now(timezone.utc)
        req = urllib.request.Request(f"https://{host}/", headers={"User-Agent": USER_AGENT})
        try:
            resp = self._opener.open(req, timeout=self.timeout)
            status, headers, body = resp.status, resp.headers, resp.read(MAX_BODY).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:   # 3xx (not followed), 4xx, 5xx still carry headers
            status, headers, body = e.code, e.headers, (e.read(MAX_BODY) or b"").decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return [Observation("http", host, "http_unreachable", {"error": str(e)[:200]}, now)]
        kept = {k.lower(): v for k, v in headers.items() if k.lower() in KEEP_HEADERS}
        return [Observation("http", host, "http_response", {
            "status": status, "headers": kept, "title": _title(body), "path": "/", "scripts": _scripts(body),
        }, now)]
