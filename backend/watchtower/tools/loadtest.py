"""Small load test for a Watchtower server. Standard library only, so it runs anywhere Python 3.9+ does
(CloudShell, the server itself, a laptop).

  python3 loadtest.py --url https://xxxx.cloudfront.net --mode viewer      # through CloudFront, one viewer
  python3 loadtest.py --url http://127.0.0.1:8000 --mode capacity          # on the server, straight to the API

The token is read from --token, else $WATCHTOWER_API_TOKEN. It is never printed.

viewer:   what one analyst gets through CloudFront: a steady 5 requests/s for 30 s, then a burst
          of 60 at once that the per-viewer rate limit (10/s, burst 40) should partly refuse with 429.
capacity: what the API itself sustains: closed-loop runs at 1, 5, 10 and 20 concurrent clients.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

# what the dashboard asks for, weighted roughly as a person clicking around would
MIX = [
    ("/api/health", 1),
    ("/api/scans/latest", 3),
    ("/api/scans/latest/findings", 3),
    ("/api/scans/latest/findings/F1", 3),
    ("/api/scans/latest/assets", 2),
    ("/api/scans/latest/vendors", 2),
    ("/api/alerts", 1),
]
PATHS = [p for p, w in MIX for _ in range(w)]


class Client:
    def __init__(self, base: str, token: str, origin_secret: str | None, timeout: float = 20.0) -> None:
        self.base, self.timeout = base.rstrip("/"), timeout
        self.headers = {"Authorization": f"Bearer {token}", "User-Agent": "watchtower-loadtest"}
        if origin_secret:
            self.headers["X-Origin-Verify"] = origin_secret

    def get(self, path: str) -> tuple[int, float, int]:
        req = urllib.request.Request(self.base + path, headers=self.headers)
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                size = len(r.read())
                return r.status, (time.perf_counter() - t0) * 1000, size
        except urllib.error.HTTPError as e:
            e.read()
            return e.code, (time.perf_counter() - t0) * 1000, 0
        except Exception:  # noqa: BLE001 - timeouts, resets: counted as errors
            return 0, (time.perf_counter() - t0) * 1000, 0


def pct(xs: list[float], p: float) -> float:
    if not xs:
        return 0.0
    xs = sorted(xs)
    k = min(len(xs) - 1, max(0, round(p / 100 * (len(xs) - 1))))
    return xs[k]


def summarise(name: str, results: list[tuple[int, float, int]], seconds: float) -> dict:
    ok = [ms for code, ms, _ in results if code == 200]
    codes = Counter(code for code, _, _ in results)
    out = {
        "phase": name, "requests": len(results), "seconds": round(seconds, 1),
        "throughput_rps": round(len(results) / seconds, 1) if seconds else 0,
        "ok": codes.get(200, 0), "rate_limited_429": codes.get(429, 0),
        "errors": sum(n for c, n in codes.items() if c not in (200, 429)),
        "p50_ms": round(pct(ok, 50), 1), "p95_ms": round(pct(ok, 95), 1), "p99_ms": round(pct(ok, 99), 1),
        "mean_ms": round(statistics.fmean(ok), 1) if ok else 0.0,
        "codes": dict(sorted(codes.items())),
    }
    print(f"  {name:28} {out['requests']:5} req  {out['throughput_rps']:6} req/s  "
          f"p50 {out['p50_ms']:6} ms  p95 {out['p95_ms']:6} ms  p99 {out['p99_ms']:6} ms  "
          f"ok {out['ok']}  429 {out['rate_limited_429']}  errors {out['errors']}")
    return out


def steady(c: Client, rps: float, seconds: float) -> list[tuple[int, float, int]]:
    """Open loop: one request every 1/rps seconds, each on its own thread (does not slow down if the server does)."""
    results, lock, threads = [], threading.Lock(), []
    gap, start, i = 1.0 / rps, time.perf_counter(), 0

    def one(path: str) -> None:
        r = c.get(path)
        with lock:
            results.append(r)

    while time.perf_counter() - start < seconds:
        t = threading.Thread(target=one, args=(PATHS[i % len(PATHS)],))
        t.start()
        threads.append(t)
        i += 1
        time.sleep(max(0.0, start + i * gap - time.perf_counter()))
    for t in threads:
        t.join()
    return results


def closed_loop(c: Client, workers: int, seconds: float) -> tuple[list[tuple[int, float, int]], float]:
    """Each worker sends its next request as soon as the last one returns."""
    results, lock = [], threading.Lock()
    stop = time.perf_counter() + seconds

    def worker(w: int) -> None:
        i = w
        while time.perf_counter() < stop:
            r = c.get(PATHS[i % len(PATHS)])
            i += workers
            with lock:
                results.append(r)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(workers) as pool:
        list(pool.map(worker, range(workers)))
    return results, time.perf_counter() - t0


def burst(c: Client, n: int) -> tuple[list[tuple[int, float, int]], float]:
    t0 = time.perf_counter()
    with ThreadPoolExecutor(n) as pool:
        res = list(pool.map(lambda i: c.get(PATHS[i % len(PATHS)]), range(n)))
    return res, time.perf_counter() - t0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True)
    ap.add_argument("--mode", choices=["viewer", "capacity"], default="viewer")
    ap.add_argument("--token", default=os.environ.get("WATCHTOWER_API_TOKEN", ""))
    ap.add_argument("--origin-secret", default=os.environ.get("ORIGIN_VERIFY"),
                    help="only when testing nginx directly on the server")
    ap.add_argument("--seconds", type=float, default=30)
    ap.add_argument("--json", metavar="FILE", help="also write the results as JSON")
    a = ap.parse_args()
    if not a.token:
        ap.error("no token: pass --token or set WATCHTOWER_API_TOKEN")

    c = Client(a.url, a.token, a.origin_secret)
    code, ms, _ = c.get("/api/scans/latest")
    if code != 200:
        print(f"server not ready: GET /api/scans/latest returned {code or 'no response'}")
        return 1
    print(f"warm-up ok ({ms:.0f} ms). Mode: {a.mode}. Requests mix: {', '.join(p for p, _ in MIX)}")
    report = {"url": a.url, "mode": a.mode, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "phases": []}
    if a.mode == "viewer":
        t0 = time.perf_counter()
        res = steady(c, 5, a.seconds)
        report["phases"].append(summarise("steady 5 req/s", res, time.perf_counter() - t0))
        time.sleep(6)                         # let the rate-limit bucket refill
        res, secs = burst(c, 60)
        report["phases"].append(summarise("burst of 60 at once", res, secs))
    else:
        for n in (1, 5, 10, 20):
            res, secs = closed_loop(c, n, a.seconds)
            report["phases"].append(summarise(f"{n} concurrent clients", res, secs))
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(report, fh, indent=1)
        print(f"results written to {a.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
