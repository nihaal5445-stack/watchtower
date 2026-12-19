"""Score pipeline output against the lab answer key.

"Owned" means Confirmed or Probable: both are treated as the tenant's, but
Probable findings route to Verify & fix instead of Fix.

Reported numbers (evaluation page and deck):
  attribution precision  of assets we called the tenant's, how many really are
  attribution recall     of the tenant's assets in the key, how many we called the tenant's
  status accuracy        exact status match (confirmed vs probable vs not ours)
  discovery coverage     of all key assets, how many we found at all (by stage)
  traps rejected         weak-evidence look-alikes correctly NOT attributed
  flag accuracy          dangling CNAMEs, stale names, operators, CDN hosting
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .domain.ownership import Ownership

KEY = Path(__file__).resolve().parents[2] / "lab" / "answer_key.yaml"
OWNED = {"confirmed", "probable"}
# Exposure kinds the pipeline can raise so far (others arrive with later stages)
MEASURABLE_EXPOSURES = {"non_production_exposed", "exposed_api_docs", "exposed_admin_panel",
                        "exposed_remote_admin", "exposed_database", "legacy_still_serving",
                        "non_production_zone", "third_party_script_no_sri", "domain_lapse_risk",
                        "domain_no_transfer_lock", "email_dmarc_missing", "email_dmarc_not_enforced",
                        "regulated_domain_missing",
                        "pqc_not_ready", "pqc_stopgap", "weak_certificate"}


@dataclass
class EvalReport:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    status_match: int = 0
    status_total: int = 0
    traps_total: int = 0
    traps_rejected: int = 0
    key_assets: int = 0
    found: int = 0
    not_found: list[str] = field(default_factory=list)
    wrong: list[str] = field(default_factory=list)
    flag_checks: int = 0
    flag_hits: int = 0
    flag_misses: list[str] = field(default_factory=list)
    env_ok: int = 0
    env_total: int = 0
    fn_ok: int = 0
    fn_total: int = 0
    sw_ok: int = 0
    sw_total: int = 0
    tls_ok: int = 0
    tls_total: int = 0
    exp_tp: int = 0
    exp_fp: int = 0
    exp_fn: int = 0
    label_misses: list[str] = field(default_factory=list)

    @property
    def exposure_precision(self) -> float:
        return self.exp_tp / (self.exp_tp + self.exp_fp) if self.exp_tp + self.exp_fp else 1.0

    @property
    def exposure_recall(self) -> float:
        return self.exp_tp / (self.exp_tp + self.exp_fn) if self.exp_tp + self.exp_fn else 1.0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 1.0

    @property
    def coverage(self) -> float:
        return self.found / self.key_assets if self.key_assets else 0.0

    def lines(self) -> list[str]:
        out = [
            f"Attribution precision: {self.precision:.0%} ({self.tp} correct, {self.fp} wrongly claimed)",
            f"Attribution recall:    {self.recall:.0%} ({self.tp} of {self.tp + self.fn} tenant assets attributed)",
            f"Status accuracy:       {self.status_match} of {self.status_total} found assets have the exact expected status",
            f"Traps rejected:        {self.traps_rejected} of {self.traps_total} look-alikes found were correctly not claimed",
            f"Discovery coverage:    {self.coverage:.0%} ({self.found} of {self.key_assets} key assets found so far)",
            f"Flags:                 {self.flag_hits} of {self.flag_checks} correct",
            f"Environment labels:    {self.env_ok} of {self.env_total} correct",
            f"Function labels:       {self.fn_ok} of {self.fn_total} correct (rules; AI suggestions are shown separately and never scored)",
            f"Software + version:    {self.sw_ok} of {self.sw_total} correct",
            f"TLS readiness:         {self.tls_ok} of {self.tls_total} correct (ready / stopgap / not ready)",
            f"Exposures:             precision {self.exposure_precision:.0%}, recall {self.exposure_recall:.0%} "
            f"({self.exp_tp} correct, {self.exp_fp} false, {self.exp_fn} missed)",
        ]
        out += [f"  label miss: {m}" for m in self.label_misses]
        out += [f"  wrong: {w}" for w in self.wrong]
        out += [f"  flag missed: {m}" for m in self.flag_misses]
        return out


def _status(a: Any) -> str:
    return a.verdict.status.value if a and a.verdict else "missing"


def evaluate(assets: dict[str, Any], key_path: Path = KEY) -> EvalReport:
    key = yaml.safe_load(open(key_path))
    rep = EvalReport()
    for entry in key["assets"]:
        if entry.get("host"):
            label, a = entry["host"], assets.get(f"host:{entry['host']}")
        elif entry.get("zone"):
            label, a = f"*.{entry['zone']}", assets.get(f"zone:{entry['zone']}")
        else:
            label, a = entry["ip"], assets.get(f"ip:{entry['ip']}")
        exp = entry["expect"]
        expected = exp["ownership"]
        rep.key_assets += 1
        exp_owned = expected in OWNED

        if a is None:
            rep.not_found.append(label)
            if exp_owned:
                rep.fn += 1
            continue
        rep.found += 1
        got = _status(a)
        got_owned = got in OWNED

        if exp_owned and got_owned:
            rep.tp += 1
        elif got_owned:
            rep.fp += 1
            rep.wrong.append(f"{label}: we said {got}, key says {expected}")
        elif exp_owned:
            rep.fn += 1
            rep.wrong.append(f"{label}: we said {got}, key says {expected}")

        if expected == "not_ours":
            rep.traps_total += 1
            if not got_owned:
                rep.traps_rejected += 1
        rep.status_total += 1
        if got == expected or (expected in ("not_ours", "third_party") and not got_owned):
            rep.status_match += 1

        checks = []
        if exp.get("flag"):
            checks.append((exp["flag"] in a.flags, f"expected flag {exp['flag']}, got {sorted(a.flags)}"))
        if exp.get("operator"):
            checks.append((a.operator == exp["operator"], f"expected operator {exp['operator']}, got {a.operator}"))
        if exp.get("vendor"):
            from .providers import normalise_org

            checks.append((normalise_org(a.vendor) == normalise_org(exp["vendor"]),
                           f"expected vendor {exp['vendor']}, got {a.vendor}"))
        if exp.get("network"):
            checks.append((a.network == exp["network"] and not a.operator,
                           f"expected hosted on {exp['network']}, got network={a.network} operator={a.operator}"))
        _labels(rep, label, exp, a)
        for ok, msg in checks:
            rep.flag_checks += 1
            if ok:
                rep.flag_hits += 1
            else:
                rep.flag_misses.append(f"{label}: {msg}")
    return rep


def _labels(rep: EvalReport, label: str, exp: dict[str, Any], a: Any) -> None:
    if exp["ownership"] == "third_party" and exp.get("product"):
        rep.sw_total += 1
        hit = a.software.get(exp["product"])
        if hit and (not exp.get("version") or hit.version == str(exp["version"])):
            rep.sw_ok += 1
        else:
            rep.label_misses.append(f"{label}: vendor software {sorted(a.software)}, key {exp['product']}")
    if exp["ownership"] not in OWNED:
        return
    if "env" in exp:
        rep.env_total += 1
        if a.environment == exp["env"]:
            rep.env_ok += 1
        else:
            rep.label_misses.append(f"{label}: env {a.environment}, key {exp['env']}")
    if "function" in exp:
        rep.fn_total += 1
        if a.function == exp["function"]:
            rep.fn_ok += 1
        else:
            rep.label_misses.append(f"{label}: function '{a.function}', key '{exp['function']}'")
    if exp.get("product"):
        rep.sw_total += 1
        hit = a.software.get(exp["product"])
        if hit and (not exp.get("version") or hit.version == str(exp["version"])):
            rep.sw_ok += 1
        else:
            rep.label_misses.append(f"{label}: software {sorted(a.software)}, key {exp['product']} {exp.get('version', '')}")
    if "tls" in exp:
        rep.tls_total += 1
        got_tls = (getattr(a, "tls", None) or {}).get("status")
        if got_tls == exp["tls"]:
            rep.tls_ok += 1
        else:
            rep.label_misses.append(f"{label}: tls {got_tls}, key {exp['tls']}")
    expected = exp.get("finding") or []
    expected = set(expected if isinstance(expected, list) else [expected]) & MEASURABLE_EXPOSURES
    got = {e.kind for e in a.exposures} & MEASURABLE_EXPOSURES
    rep.exp_tp += len(got & expected)
    rep.exp_fp += len(got - expected)
    rep.exp_fn += len(expected - got)
    for k in got - expected:
        rep.label_misses.append(f"{label}: raised {k}, not expected")
    for k in expected - got:
        rep.label_misses.append(f"{label}: missed {k}")


@dataclass
class FindingsReport:
    checks: int = 0
    ok: int = 0
    misses: list[str] = field(default_factory=list)
    pending: list[str] = field(default_factory=list)

    def lines(self) -> list[str]:
        out = [f"Findings vs key:       {self.ok} of {self.checks} expectations met "
               f"(right CVE, right status, right queue, fixed CVEs not raised)"]
        out += [f"  finding miss: {m}" for m in self.misses]
        if self.pending:
            out.append(f"  not yet discoverable (later stages): {', '.join(self.pending)}")
        return out


def evaluate_findings(findings: list[Any], found: set[str] | None = None, key_path: Path = KEY) -> FindingsReport:
    key = yaml.safe_load(open(key_path))
    by_asset: dict[str, list[Any]] = {}
    for f in findings:
        by_asset.setdefault(f.asset_key, []).append(f)
    rep = FindingsReport()

    def expect(ok: bool, msg: str) -> None:
        rep.checks += 1
        if ok:
            rep.ok += 1
        else:
            rep.misses.append(msg)

    for entry in key["assets"]:
        exp = entry["expect"]
        akey = f"host:{entry['host']}" if entry.get("host") else (
            f"zone:{entry['zone']}" if entry.get("zone") else f"ip:{entry['ip']}")
        fs = by_asset.get(akey, [])
        kind = exp.get("finding")
        if found is not None and akey not in found and (exp.get("cve") or kind == "dangling_dns"):
            rep.pending.append(akey.split(":", 1)[1])
            continue
        if exp.get("cve"):
            match = [f for f in fs if f.cve == exp["cve"]]
            want = {"kev_vulnerability": "affected", "version_unknown_kev_product": "version_unknown"}.get(kind)
            expect(bool(match) and (not want or match[0].applicability == want),
                   f"{akey}: expected {exp['cve']} as {want}, got {[(f.cve, f.applicability) for f in fs]}")
            if match and exp.get("queue"):
                expect(match[0].risk.queue.value == exp["queue"],
                       f"{akey}: {exp['cve']} queue {match[0].risk.queue.value}, key {exp['queue']}")
        elif kind in ("lookalike_phishing", "lookalike_parked"):
            match = [f for f in fs if f.kind == kind]
            expect(bool(match), f"{akey}: expected {kind}")
            if match and exp.get("queue"):
                expect(match[0].risk.queue.value == exp["queue"],
                       f"{akey}: {kind} queue {match[0].risk.queue.value}, key {exp['queue']}")
        elif exp["ownership"] == "not_ours" and not kind:
            expect(not fs, f"{akey}: raised {[f.kind for f in fs]} on a domain that is not a threat")
        elif kind == "dangling_dns":
            match = [f for f in fs if f.kind == "dangling_dns"]
            expect(bool(match), f"{akey}: expected a takeover finding")
            if match and exp.get("queue"):
                expect(match[0].risk.queue.value == exp["queue"],
                       f"{akey}: takeover queue {match[0].risk.queue.value}, key {exp['queue']}")
        for bad in exp.get("not_cve", []):
            expect(not any(f.cve == bad for f in fs), f"{akey}: {bad} raised although the version fixes it")
    for vp in key.get("vendor_paths", []):
        page = f"host:{vp['from']}"
        paths = [f for f in by_asset.get(page, []) if f.kind == "vendor_path"]
        if vp.get("expect") == "none":
            expect(not [f for f in paths if vp.get("vendor", "") in f.title],
                   f"{page}: unexpected vendor path for {vp.get('vendor')}")
            continue
        match = [f for f in paths if f.cve == vp.get("cve")]
        expect(bool(match), f"{page}: expected vendor path with {vp.get('cve')}")
        if match:
            expect(match[0].risk.score == vp["expect_score"] and match[0].risk.queue.value == vp["expect_queue"],
                   f"{page}: vendor path {match[0].risk.score}/{match[0].risk.queue.value}, "
                   f"key {vp['expect_score']}/{vp['expect_queue']}")
    return rep
