"""Command line.

  python -m watchtower.cli discover --tenant demo-bank --lab     # synthetic lab
  python -m watchtower.cli discover --domain example.org         # quick live passive run
"""
from __future__ import annotations

import argparse
import sys

from .bus import InMemoryBus
from .evaluation import evaluate
from .evidence import InMemoryEvidenceStore
from .pipeline.discovery import DiscoveryPipeline
from .tenant import Tenant, adhoc_tenant, load_tenant


def build_pipeline(tenant: Tenant | str, lab: bool) -> DiscoveryPipeline:
    p, _ = build(tenant, lab)
    return p


def build(tenant: Tenant | str, lab: bool, max_names: int | None = None, progress=None, drift: bool = False):
    if isinstance(tenant, str):
        tenant = load_tenant(tenant)
    if lab:
        from .adapters.lab import LabCertificateLog, LabPivots, LabRegistry, LabResolver, LabScanIndex, load_world

        from .adapters.lab import LabHttpProbe

        w = load_world(drift=drift)
        certs, dns, rdap, scan, piv = LabCertificateLog(w), LabResolver(w), LabRegistry(w), LabScanIndex(w), LabPivots(w)
        probe = LabHttpProbe(w)
        from .adapters.lab import LabTlsProbe

        tls = LabTlsProbe(w)
    else:
        from .adapters.certspotter import CertSpotterLog, FallbackCertificateLog
        from .adapters.crtsh import CrtShLog
        from .adapters.dns import SystemResolver
        from .adapters.internetdb import InternetDB
        from .adapters.lab import NoPivots
        from .adapters.rdap import RdapRegistry

        from .adapters.http_probe import HttpProbe

        certs = FallbackCertificateLog(CrtShLog(), CertSpotterLog())
        dns, rdap, scan, piv = SystemResolver(), RdapRegistry(), InternetDB(), NoPivots()
        probe = HttpProbe(allowed=tenant.active_allowed)
        from .adapters.tls_probe import TlsProbe

        tls = TlsProbe(allowed=tenant.active_allowed)
    p = DiscoveryPipeline(tenant, certs, dns, rdap, InMemoryEvidenceStore(), InMemoryBus(), scan, piv,
                          max_names=max_names, progress=progress)
    p.tls_probe = tls
    return p, probe


def run_all(tenant: Tenant | str, lab: bool, max_names: int | None = None, progress=None,
            vulns: bool = True, lookalikes: bool = True, ai: bool = True,
            real_ai: bool = False, drift: bool = False) -> DiscoveryPipeline:
    from .pipeline.assess import AssessStage
    from .pipeline.fingerprint import FingerprintStage
    from .vulns import VulnIntel

    p, probe = build(tenant, lab, max_names, progress, drift=drift)
    p.lab_drift = bool(lab and drift)
    p.run()
    FingerprintStage(p, probe).run()
    from .pipeline.domains import DomainStage
    from .pipeline.vendors import VendorCatalog, VendorStage

    extra = None
    if lab:
        from .adapters.lab import load_world

        extra = load_world(drift=drift).get("vendor_catalog", [])
    VendorStage(p, VendorCatalog.load(extra)).run()
    DomainStage(p).run()
    from .pipeline.regulatory import RegulatoryStage

    p.regulatory = RegulatoryStage(p)
    p.regulatory.run()
    from .pipeline.tls import TlsStage

    p.tls_stage = TlsStage(p, getattr(p, "tls_probe", None))
    p.tls_stage.run()
    from .pipeline.lookalikes import LookalikeStage, PermutationSource

    if lab:
        from .adapters.lab import LabLookalikes

        looks = LabLookalikes()
    else:
        endings = sorted({d.split(".", 1)[1] if d.count(".") > 1 else d.split(".")[-1] for d in p.t.domains}
                         | {"com", "in", "co.in", "net"})
        looks = PermutationSource(endings)
    if lookalikes:
        stage = LookalikeStage(p, looks)
        if not lab:
            from .adapters.crtsh import CrtShLog
            from .net import HttpSource

            # lookalikes get one fast live-certificate query each, no retries, no history
            stage.quick_certs = CrtShLog(HttpSource("crt.sh quick", min_interval_s=2.0, timeout_s=15.0, retries=1),
                                         HttpSource("crt.sh skip", timeout_s=0.001, retries=1))
        stage.run()
    intel = None
    if vulns:
        from .adapters.feeds import LabFeeds, PublicFeeds

        intel = VulnIntel(LabFeeds() if lab else PublicFeeds())
    p.assess = AssessStage(p, intel)
    p.assess.run()
    p.ai_stats = None
    if ai:
        from .ai.models import model_from_env
        from .ai.tasks import AIStage

        if lab and not real_ai:
            from .ai.lab import lab_model

            model = lab_model()          # scripted and deliberately gullible: tests the verifier
        else:
            model = model_from_env()     # LLM_PROVIDER + key from the environment, never from code
        stage = AIStage(p, model)
        p.ai_stats = stage.run()
        p.ai_rejections = stage.rejections
        p.ai_model = model
    return p


def _print_vendors(p) -> None:
    if not p.vendors:
        return
    print(f"\nVENDORS ({len(p.vendors)})")
    for name, v in sorted(p.vendors.items()):
        links = [l for l in p.vendor_links if l.vendor == name]
        systems = [a for a in p.assets.values() if a.vendor == name and a.kind == "hostname"]
        exposed = [f"{a.value} ({', '.join(f'{h.product} {h.version or ''}'.strip() for h in a.software.values())})"
                   for a in systems if a.software]
        print(f"  {name} [{v.category}] via {', '.join(sorted(v.found_via))}")
        for l in links:
            print(f"    {l.link_type:13} {l.strength:9} {l.detail}")
        if exposed:
            print(f"    exposed systems: {'; '.join(exposed)}")


def _print_findings(findings) -> None:
    if not findings:
        print("\nFindings: none")
        return
    print(f"\nFINDINGS ({len(findings)})")
    print(f"{'QUEUE':14} {'SCORE':>5}  {'ASSET':34} {'WHAT':44} STATUS")
    for f in findings:
        status = (f.applicability or "").replace("_", " ")
        unknown = f" [unknown: {', '.join(f.risk.unknowns)}]" if f.risk.unknowns else ""
        print(f"{f.risk.queue.value:14} {f.risk.score:>5}  {f.asset_key[:34]:34} {f.title[:44]:44} "
              f"{status if f.kind in ('vulnerability', 'vendor_path') else ''}{unknown}")


def _print_explanations(findings) -> None:
    print("\nEXPLANATIONS")
    for f in findings:
        if not f.explanation:
            continue
        tag = "AI, verified" if f.explanation_source == "ai_verified" else "template"
        print(f"  [{f.risk.score:>3} {f.risk.queue.value}] {f.title} on {f.asset_key} ({tag})")
        print(f"      {f.explanation}")


def _notes(a) -> str:
    n = [f"{h.product}{' ' + h.version if h.version else ''}{' [' + h.distro + ']' if h.distro else ''} ({h.confidence})"
         for h in a.software.values() if h.source != "port"]
    n += [f"EXPOSED:{e.kind}" for e in a.exposures]
    n += sorted(a.flags)
    if a.operator:
        n.append(f"operated by {a.operator}")
    if a.network:
        n.append(f"hosted on {a.network} ({a.network_category})")
    if a.cname:
        n.append(f"cname {a.cname}")
    if a.found_via not in ("certificate log", "dns"):
        n.append(f"via {a.found_via}")
    if getattr(a, "function_suggestion", None):
        n.append(f"function: {a.function_suggestion}")
    return ", ".join(n)


def _zone_group(zone: str, seed: str) -> str:
    """Group a zone by the label just under the seed: x.y.sandbox.google.com -> sandbox.google.com."""
    rest = zone[: -len(seed)].rstrip(".") if zone.endswith(seed) else zone
    return f"{rest.split('.')[-1]}.{seed}" if rest else seed


def _zones_summary(p) -> None:
    from collections import Counter

    zones = [a for a in p.assets.values() if a.kind == "zone" and a.verdict and a.verdict.status.value == "confirmed"]
    live = [z for z in zones if "cert_expired" not in z.flags]
    if not zones:
        return
    nonprod = [z for z in live if z.environment == "non_production"]
    groups = Counter(_zone_group(z.value, p.t.seed_domain_of(z.value) or "") for z in live)
    print(f"\nWildcard zones: {len(live)} live ({len(nonprod)} non-production), {len(zones) - len(live)} expired")
    if groups:
        print("  largest groups: " + ", ".join(f"{g} ({n})" for g, n in groups.most_common(6)))
    for z in sorted(nonprod, key=lambda z: z.value)[:10]:
        print(f"  NON-PROD zone *.{z.value}")
    if len(nonprod) > 10:
        print(f"  ... and {len(nonprod) - 10} more non-production zones")


def cmd_discover(args: argparse.Namespace) -> int:
    import time

    start = time.monotonic()

    def progress(msg: str) -> None:
        print(f"  [{time.monotonic() - start:5.0f}s] {msg}", file=sys.stderr, flush=True)

    print("Running discovery and fingerprinting...", file=sys.stderr)
    looks = args.lookalikes if args.lookalikes is not None else not args.domain
    if args.real_ai:
        from .ai.models import model_from_env

        if model_from_env().name == "none":
            print("--real-ai: no model configured. Set LLM_PROVIDER=openai, OPENAI_API_KEY and "
                  "OPENAI_MODEL_SMALL in ~/.watchtower.env", file=sys.stderr)
            return 2
    from datetime import datetime, timezone

    started = datetime.now(timezone.utc)
    p = run_all(adhoc_tenant(args.domain) if args.domain else args.tenant, lab=bool(args.lab),
                max_names=args.max_names, progress=progress, lookalikes=looks, real_ai=args.real_ai)
    finished = datetime.now(timezone.utc)
    progress("done")
    assets = p.assets

    print(f"{'ASSET':38} {'OWNERSHIP':10} {'SCORE':>5}  {'ENV':8} {'FUNCTION':18} NOTES")
    for a in sorted((x for x in assets.values() if x.kind != "zone" and not x.vendor and "lookalike" not in x.flags),
                    key=lambda x: (x.kind, x.value)):
        env = {"production": "prod", "non_production": "NON-PROD"}.get(a.environment, "-")
        print(f"{a.key:38} {a.verdict.status.value:10} {a.verdict.score:>5}  {env:8} {a.function[:18]:18} {_notes(a)}")

    _zones_summary(p)
    looks = [a for a in assets.values() if "lookalike" in a.flags]
    if looks:
        print(f"\nLOOKALIKE DOMAINS ({len(looks)})")
        for a in sorted(looks, key=lambda x: x.value):
            print(f"  {a.value:34} {a.function:11} {a.function_why}")
    _print_vendors(p)
    _print_findings(p.assess.sorted())
    used = getattr(p.certs, "used", {})
    if used:
        print("\nCertificate source: " + ", ".join(f"{d} from {src}" for d, src in used.items()))
    if p.learned_orgs:
        print("Organisation learned from registration: " + ", ".join(p.learned_orgs))
    ok, broken = p.store.verify_chain(p.t.id)
    print(f"\n{len(assets)} assets, {len(p.store.all(p.t.id))} evidence records, "
          f"chain {'intact' if ok else f'BROKEN at record {broken}'}")
    if p.ai_stats:
        st = p.ai_stats
        print(f"AI explanations: {st['explained_ai']} verified, {st['explained_template']} template "
              f"({st['sentences_rejected']} sentences rejected, {st['compromised_blocked']} injected answers blocked); "
              f"function suggestions: {st['suggestions']}; model calls {p.ai_model.calls}, "
              f"cache hits {p.ai_model.cache_hits}, tokens {p.ai_model.tokens} [model: {p.ai_model.name}"
              f"{' ' + p.ai_model.model if p.ai_model.model else ''}]")
        for r in p.ai_rejections[:5]:
            print(f"  verifier: {r}")
    if p.gaps or p.wildcards:
        print("What we didn't see:")
        for g in p.gaps:
            print(f"  - {g}")
        if p.wildcards:
            print(f"  - {len(p.wildcards)} live wildcard certificates hide the host names under their zones "
                  f"(zones listed above; full list in evidence)")
    if args.explanations:
        _print_explanations(p.assess.sorted())
    if args.json:
        import json

        from .report import lab_evaluation, snapshot

        mode = "lab" + ("+real-ai" if args.real_ai else "") if args.lab else "passive"
        snap = snapshot(p, mode=mode, started=started, finished=finished)
        if args.lab:
            snap["evaluation"] = lab_evaluation(p)
        with open(args.json, "w") as fh:
            json.dump(snap, fh, indent=1, default=str)
        print(f"\nSnapshot written to {args.json} (load it in the dashboard)")
    if args.lab:
        print("\nEvaluation against lab answer key:")
        from .evaluation import evaluate_findings

        for line in evaluate(assets).lines() + evaluate_findings(p.assess.sorted(), set(assets)).lines():
            print(f"  {line}")
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    p = run_all(args.tenant, lab=True, progress=lambda m: None)
    for f in p.assess.sorted():
        if args.asset in f.asset_key and (not args.cve or f.cve == args.cve):
            print(f"{f.title} on {f.asset_key}: score {f.risk.score}, queue {f.risk.queue.value}")
            print(f"  queue reason: {f.risk.reason}")
            for name, fac in f.risk.factors.items():
                print(f"  {name:12} level {fac.level} -> {fac.points:4.1f} pts  {fac.why}")
            for w in f.why:
                print(f"  - {w}")
            print(f"  evidence ids: {f.evidence_ids}")
            if f.explanation:
                print(f"  explanation ({f.explanation_source}): {f.explanation}")
    return 0


def cmd_kev_replay(args: argparse.Namespace) -> int:
    from .adapters.feeds import LabFeeds

    p = run_all(args.tenant, lab=True, progress=lambda m: None)
    entry = LabFeeds().d["replay"][args.cve]
    print(f"New KEV entry arrives: {args.cve} ({entry['vulnerabilityName']})")
    new, secs = p.assess.on_new_kev(args.cve, entry)
    print(f"Checked the whole inventory in {secs * 1000:.1f} ms: {len(new)} affected asset(s)")
    _print_findings(new)
    return 0


def main(argv: list[str] | None = None) -> int:
    from .envfile import load_env

    used = load_env()
    if used:
        print(f"Settings loaded from {used}", file=sys.stderr)
    ap = argparse.ArgumentParser(prog="watchtower")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("discover", help="discover and attribute assets")
    g = d.add_mutually_exclusive_group(required=True)
    g.add_argument("--tenant", help="tenant id from config/tenants/")
    g.add_argument("--domain", help="quick passive run on one domain (no config needed)")
    d.add_argument("--lab", action="store_true", help="use synthetic lab sources (with --tenant)")
    d.add_argument("--max-names", type=int, default=300,
                   help="analyse at most this many hostnames (most recently certified first); "
                        "default 300, 0 = no limit")
    d.add_argument("--lookalikes", dest="lookalikes", action="store_true", default=None,
                   help="search for lookalike domains (default: on for tenants, off for --domain)")
    d.add_argument("--no-lookalikes", dest="lookalikes", action="store_false")
    d.add_argument("--real-ai", action="store_true",
                   help="use the configured model (LLM_PROVIDER) for explanations, also in lab runs")
    d.add_argument("--explanations", action="store_true", help="print each finding's explanation")
    d.add_argument("--json", metavar="FILE", help="write the full run as a JSON snapshot (for the dashboard)")
    d.set_defaults(fn=cmd_discover)
    k = sub.add_parser("kev-replay", help="lab: replay a new KEV entry and time the 'are we affected?' check")
    k.add_argument("--tenant", default="demo-bank")
    k.add_argument("--cve", default="LAB-2026-0001")
    k.set_defaults(fn=cmd_kev_replay)
    e = sub.add_parser("explain", help="lab: show how a finding's score was built")
    e.add_argument("--tenant", default="demo-bank")
    e.add_argument("asset")
    e.add_argument("--cve")
    e.set_defaults(fn=cmd_explain)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
