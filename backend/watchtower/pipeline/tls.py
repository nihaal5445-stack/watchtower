"""TLS / post-quantum readiness (ACTIVE: a handshake is a connection to the server).

Runs only on owned hosts (confirmed or probable) that have an address and sit inside
the approved active-check scope. With no approval, nothing is sent and the report says
so in its gaps: that is the AU default until the bank gives written permission.
"""
from __future__ import annotations

from typing import Any

from ..domain import fingerprints as fp
from ..domain.tls import grade
from ..net import SourceUnavailable
from .discovery import DiscoveryPipeline

OWNED = {"confirmed", "probable"}


class TlsStage:
    def __init__(self, pipeline: DiscoveryPipeline, probe: Any) -> None:
        self.p, self.probe = pipeline, probe
        self.summary: dict[str, Any] = {"checked": 0, "no_answer": 0, "skipped_scope": 0,
                                        "by_status": {}}

    def run(self) -> None:
        if self.probe is None:
            return
        hosts = [a for a in self.p.assets.values()
                 if a.kind == "hostname" and a.ips and a.verdict and a.verdict.status.value in OWNED
                 and not a.value.startswith("*.")]
        allowed = [a for a in hosts if self.p.t.active_allowed(a.value)]
        self.summary["skipped_scope"] = len(hosts) - len(allowed)
        if not allowed:
            if hosts:
                self.p.gaps.append(f"TLS / post-quantum readiness not checked on {len(hosts)} owned hosts: "
                                   f"a handshake is an active check and needs written permission")
            return
        self.p.progress(f"tls: checking {len(allowed)} hosts (handshake only)")
        for a in sorted(allowed, key=lambda x: x.value):
            try:
                obs = list(self.probe.inspect(a.value))
            except (SourceUnavailable, OSError):
                obs = []
            if not obs:
                self.summary["no_answer"] += 1
                continue
            o = obs[0]
            self.p._record(a, o)
            g = grade(o.payload)
            a.tls = g
            self.summary["checked"] += 1
            self.summary["by_status"][g["status"]] = self.summary["by_status"].get(g["status"], 0) + 1
            if g["status"] == "not_ready":
                self._exposure(a, "pqc_not_ready", g["why"])
            elif g["status"] == "stopgap":
                self._exposure(a, "pqc_stopgap", g["why"])
            if g["weak_certificate"]:
                self._exposure(a, "weak_certificate", "; ".join(g["weak_certificate"]))
        if self.summary["no_answer"] and getattr(self.probe, "simulated", False):
            self.p.progress(f"tls: lab simulates TLS on {self.summary['checked']} hosts; "
                            f"{self.summary['no_answer']} others have no simulated TLS")
        elif self.summary["no_answer"]:
            self.p.gaps.append(f"TLS: {self.summary['no_answer']} of {len(allowed)} in-scope hosts gave no "
                               f"TLS answer on port 443")
        if self.summary["skipped_scope"]:
            self.p.gaps.append(f"TLS: {self.summary['skipped_scope']} owned hosts outside the active-check "
                               f"scope were not checked")

    def _exposure(self, a, kind: str, why: str) -> None:
        if any(e.kind == kind for e in a.exposures):
            return
        a.exposures.append(fp.Exposure(kind, why))
        self.p.bus.publish("exposure.found", {"tenant": self.p.t.id, "asset": a.key, "kind": kind})
