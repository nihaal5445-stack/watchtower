"""Polite HTTP for public data sources: timeouts, retries with backoff,
per-source rate limit and a circuit breaker.

crt.sh and free RDAP endpoints time out under load. When a source keeps
failing, the breaker opens and the pipeline records "source unavailable"
instead of hammering it or silently returning nothing.
"""
from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

USER_AGENT = "Watchtower-EASM/0.1 (passive research; contact via repository)"


class SourceUnavailable(Exception):
    """Raised when a source is down or its circuit is open. Callers record the gap."""


@dataclass
class CircuitBreaker:
    failure_threshold: int = 3
    cooldown_s: float = 300.0
    clock: Callable[[], float] = time.monotonic
    failures: int = 0
    opened_at: float | None = None

    def allow(self) -> bool:
        if self.opened_at is None:
            return True
        if self.clock() - self.opened_at >= self.cooldown_s:
            return True  # half-open: let one request try
        return False

    def success(self) -> None:
        self.failures, self.opened_at = 0, None

    def failure(self) -> None:
        self.failures += 1
        if self.failures >= self.failure_threshold:
            self.opened_at = self.clock()


@dataclass
class HttpSource:
    name: str
    min_interval_s: float = 1.0
    timeout_s: float = 30.0
    retries: int = 3
    breaker: CircuitBreaker = field(default_factory=CircuitBreaker)
    sleep: Callable[[float], None] = time.sleep
    opener: Callable[..., Any] = urllib.request.urlopen
    headers: dict[str, str] = field(default_factory=dict)
    _last: float = 0.0

    def get_json(self, url: str) -> Any:
        if not self.breaker.allow():
            raise SourceUnavailable(f"{self.name}: circuit open")
        last_err: Exception | None = None
        for attempt in range(self.retries):
            wait = self.min_interval_s - (time.monotonic() - self._last)
            if wait > 0:
                self.sleep(wait)
            self._last = time.monotonic()
            try:
                req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json",
                                                          **self.headers})
                with self.opener(req, timeout=self.timeout_s) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace"))
                self.breaker.success()
                return data
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    self.breaker.success()
                    return None          # "no record" is an answer, not a failure
                last_err = e
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as e:
                last_err = e
            self.sleep(min(30.0, 2 ** attempt + random.random()))
        self.breaker.failure()
        raise SourceUnavailable(f"{self.name}: {last_err}")
