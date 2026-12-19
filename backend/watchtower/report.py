"""Turn a finished pipeline run into one JSON-safe snapshot.

The CLI (--json), the API and the dashboard all read this one shape, so what the
dashboard shows is exactly what the rules decided. Nothing here re-scores anything.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .domain import compliance

SNAPSHOT_VERSION = 1


def _iso(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).isoformat() if dt else None


def _asset(a: Any) -> dict[str, Any]:
    v = a.verdict
    return {
        "key": a.key, "kind": a.kind, "value": a.value,
        "ownership": v.status.value if v else "unknown", "score": v.score if v else 0,
        "signals": v.counted if v else [], "ownership_reason": v.reason if v else "",
        "contested_by": v.contested_by if v else [],
        "ips": a.ips, "cname": a.cname, "operator": a.operator,
        "network": a.network, "network_category": a.network_category,
        "found_via": a.found_via, "flags": sorted(a.flags),
        "environment": a.environment, "function": a.function, "function_why": a.function_why,
        "function_suggestion": a.function_suggestion,
        "software": [{"product": h.product, "version": h.version, "confidence": h.confidence,
                      "source": h.source, "detail": h.detail, "distro": h.distro}
                     for h in a.software.values()],
        "exposures": [{"kind": e.kind, "why": e.why} for e in a.exposures],
        "http_title": (a.http or {}).get("title"),
        "ports": sorted((a.scan or {}).get("ports", []) or []),
        "vendor": a.vendor, "lookalike": a.lookalike or None, "tls": a.tls,
        "evidence_ids": a.evidence_ids,
    }


def _finding(i: int, f: Any, profile: str | None = None) -> dict[str, Any]:
    r = f.risk
    return {
        "id": f"F{i}", "key": f.key, "asset_key": f.asset_key, "kind": f.kind, "title": f.title,
        "score": r.score, "queue": r.queue.value, "queue_reason": r.reason, "unknowns": r.unknowns,
        "factors": {n: {"level": x.level, "points": round(x.points, 1), "unknown": x.unknown, "why": x.why}
                    for n, x in r.factors.items()},
        "applicability": f.applicability, "cve": f.cve, "product": f.product, "version": f.version,
        "why": f.why, "evidence_ids": f.evidence_ids,
        "explanation": f.explanation, "explanation_source": f.explanation_source,
        "compliance": compliance.tags_for(f.kind, profile),
    }


def snapshot(p: Any, *, mode: str, started: datetime | None = None, finished: datetime | None = None,
             include_evidence: bool = True) -> dict[str, Any]:
    assets = list(p.assets.values())
    findings = p.assess.sorted() if getattr(p, "assess", None) else []
    tenant_assets = [a for a in assets if a.kind != "zone" and not a.vendor and "lookalike" not in a.flags]
    zones = [a for a in assets if a.kind == "zone"]
    looks = [a for a in assets if "lookalike" in a.flags]
    ok, broken = p.store.verify_chain(p.t.id)
    records = p.store.all(p.t.id)
    model = getattr(p, "ai_model", None)
    profile = getattr(p.t, "compliance_profile", None)

    snap: dict[str, Any] = {
        "version": SNAPSHOT_VERSION,
        "meta": {
            "tenant": p.t.id, "name": getattr(p.t, "name", p.t.id), "domains": list(p.t.domains),
            "mode": mode, "started": _iso(started), "finished": _iso(finished),
            "duration_s": round((finished - started).total_seconds(), 1) if started and finished else None,
            "active_scope": getattr(p.t, "active_scope", "none"),
            "certificate_source": dict(getattr(p.certs, "used", {}) or {}),
            "learned_orgs": list(p.learned_orgs),
            "model": getattr(model, "name", None) if model else None,
            "model_id": getattr(model, "model", None) if model else None,
        },
        "summary": {
            "assets": len(tenant_assets),
            "ownership": dict(Counter(a.verdict.status.value for a in tenant_assets if a.verdict)),
            "hosts": sum(1 for a in tenant_assets if a.kind == "hostname"),
            "ips": sum(1 for a in tenant_assets if a.kind == "ip"),
            "non_production": sum(1 for a in tenant_assets if a.environment == "non_production"),
            "zones": len(zones), "lookalikes": len(looks), "vendors": len(p.vendors),
            "findings": len(findings), "queues": dict(Counter(f.risk.queue.value for f in findings)),
            "top_score": findings[0].risk.score if findings else 0,
        },
        "assets": [_asset(a) for a in sorted(tenant_assets, key=lambda x: (x.kind, x.value))],
        "zones": [_asset(a) for a in sorted(zones, key=lambda x: x.value)],
        "lookalikes": [_asset(a) for a in sorted(looks, key=lambda x: x.value)],
        "vendor_systems": [_asset(a) for a in sorted(assets, key=lambda x: x.value) if a.vendor],
        "vendors": [{"name": n, "domain": v.domain, "category": v.category, "platform": v.platform,
                     "found_via": sorted(v.found_via)} for n, v in sorted(p.vendors.items())],
        "vendor_links": [{"from": l.from_key, "vendor": l.vendor, "to": l.to_key, "type": l.link_type,
                          "strength": l.strength, "detail": l.detail, "evidence_ids": l.evidence_ids}
                         for l in p.vendor_links],
        "findings": [_finding(i + 1, f, profile) for i, f in enumerate(findings)],
        "gaps": list(p.gaps) + ([f"{len(p.wildcards)} live wildcard certificates hide the host names under "
                                 f"their zones"] if p.wildcards else []),
        "evidence": {"count": len(records), "chain_intact": ok, "broken_at": broken},
        "ai": None,
        "evaluation": None,
    }
    st = getattr(p, "tls_stage", None)
    snap["tls"] = None if st is None else {
        **st.summary,
        "hosts": [{"host": a.value, **a.tls} for a in sorted(p.assets.values(), key=lambda x: x.value)
                  if getattr(a, "tls", None)],
    }
    snap["meta"]["compliance_profile"] = profile
    snap["compliance"] = compliance.summary(snap["findings"], profile)
    if snap["compliance"] is not None:
        reg = getattr(p, "regulatory", None)
        snap["compliance"]["checks"] = dict(reg.checked) if reg else {}
    if getattr(p, "ai_stats", None):
        snap["ai"] = {**p.ai_stats, "rejections": list(getattr(p, "ai_rejections", []))[:50],
                      "calls": getattr(model, "calls", 0), "cache_hits": getattr(model, "cache_hits", 0),
                      "tokens": getattr(model, "tokens", 0)}
    if include_evidence:
        snap["evidence"]["records"] = [
            {"id": r.id, "asset_key": r.asset_key, "source": r.source, "subject": r.subject, "signal": r.signal,
             "payload": r.payload, "observed_at": r.observed_at, "prev_hash": r.prev_hash, "hash": r.hash}
            for r in records]
    return snap


def lab_evaluation(p: Any) -> dict[str, Any]:
    from .evaluation import evaluate, evaluate_findings

    e = evaluate(p.assets)
    fr = evaluate_findings(p.assess.sorted(), set(p.assets))
    return {
        "attribution_precision": e.precision, "attribution_recall": e.recall,
        "status": [e.status_match, e.status_total], "traps": [e.traps_rejected, e.traps_total],
        "coverage": e.coverage, "flags": [e.flag_hits, e.flag_checks],
        "environment": [e.env_ok, e.env_total], "function": [e.fn_ok, e.fn_total],
        "software": [e.sw_ok, e.sw_total], "tls": [e.tls_ok, e.tls_total],
        "exposures": {"precision": e.exposure_precision, "recall": e.exposure_recall,
                      "correct": e.exp_tp, "false": e.exp_fp, "missed": e.exp_fn},
        "findings": [fr.ok, fr.checks],
        "lines": e.lines() + fr.lines(),
    }
