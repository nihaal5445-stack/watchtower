"""Regulatory references for findings (India: RBI and CERT-In).

Rules decide the finding; this table only says which published requirement the
finding is evidence against, so a bank's compliance team can file it. It is a
mapping for triage, not a legal opinion, and a finding is not by itself a breach.

Paragraph numbers are given only where they were checked against the published
text (the Small Finance Bank directions, as updated on 1 Oct 2026). The commercial
bank profile names sections only. Re-check before quoting in an audit.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

NOTE = ("Mapping for triage, not a legal opinion. A finding is evidence against a control, "
        "not a determination that the bank is in breach.")


@dataclass(frozen=True)
class Document:
    key: str
    body: str           # 'RBI' | 'CERT-In'
    title: str
    number: str
    date: str
    url: str


DOCS = {
    "sfb-cyber": Document(
        "sfb-cyber", "RBI",
        "RBI (Small Finance Banks - Cybersecurity, Technology: Risk, Resilience and Assurance Framework) Directions, 2026",
        "RBI/DoS/2026-27/419", "2026-07-31",
        "https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=13634"),
    "cb-cyber": Document(
        "cb-cyber", "RBI",
        "RBI (Commercial Banks - Cybersecurity, Technology: Risk, Resilience and Assurance Framework) Directions, 2026",
        "RBI/DoS/2026-27/410", "2026-07-31",
        "https://rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=13643"),
    "sfb-outsourcing": Document(
        "sfb-outsourcing", "RBI", "RBI (Small Finance Banks - Managing Risks in Outsourcing) Directions, 2025",
        "RBI/DOR/2025-26/202", "2025",
        "https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=13107"),
    "cb-outsourcing": Document(
        "cb-outsourcing", "RBI", "RBI (Commercial Banks - Managing Risks in Outsourcing) Directions, 2025",
        "RBI/DOR/2025-26/171", "2025",
        "https://rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=13139"),
    "bank-in": Document(
        "bank-in", "RBI", "Circular: Migration to '.bank.in' domain",
        "RBI/2025-26/28", "2025-04-22",
        "https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=12837"),
    "certin-pqc": Document(
        "certin-pqc", "CERT-In",
        "CERT-In Advisory: Advancing Cryptographic Security in the Era of AI and Quantum Computing",
        "CIAD-2026-0063", "2026-12-04",
        "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST02&VLCODE=CIAD-2026-0063"),
    "certin-2022": Document(
        "certin-2022", "CERT-In", "CERT-In Directions under section 70B(6) of the IT Act, 2000",
        "IT Act s.70B(6)", "2022-04-28",
        "https://pib.gov.in/PressReleasePage.aspx?PRID=1820904"),
}

# control key -> (topic, what it asks in plain words, {profile: (doc key, where)})
CONTROLS: dict[str, tuple[str, str, dict[str, tuple[str, str]]]] = {
    "inventory": (
        "Inventory of information assets",
        "keep an up-to-date inventory of information assets, marked by business criticality",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-A, para 46"), "rbi-commercial": ("cb-cyber", "Ch. V-A")}),
    "emergency_patch": (
        "Emergency patching",
        "patch actively exploited or widely reported critical vulnerabilities quickly, under an emergency process",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-D, para 57"), "rbi-commercial": ("cb-cyber", "Ch. V-D")}),
    "patch": (
        "Patch, vulnerability and change management",
        "a documented, risk-based patching and change process",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-K, paras 97-102"), "rbi-commercial": ("cb-cyber", "Ch. V-K")}),
    "vapt": (
        "Vulnerability assessment and penetration testing",
        "regular VA/PT of critical and internet-facing systems; critical and DMZ systems with customer "
        "interfaces at least every 6 months (VA) and 12 months (PT)",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-W, paras 148, 150"), "rbi-commercial": ("cb-cyber", "Ch. V-W")}),
    "secure_config": (
        "Secure configuration",
        "documented baseline security configuration for every device type, reviewed periodically",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-G, paras 65-66"), "rbi-commercial": ("cb-cyber", "Ch. V-G")}),
    "network": (
        "Network management and boundary defence",
        "layered boundary defences (firewall, DMZ, IPS/IDS) with traffic filtering",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-H, para 76"), "rbi-commercial": ("cb-cyber", "Ch. V-H")}),
    "app_sec": (
        "Application security",
        "test web and mobile applications through their life cycle, and VA/PT internet-facing applications",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-I para 85; Ch. V-W para 149"), "rbi-commercial": ("cb-cyber", "Ch. V-I")}),
    "third_party": (
        "Third-party arrangements",
        "assess and monitor the risk from vendors and their supply chain",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-Q, paras 125-134"), "rbi-commercial": ("cb-cyber", "Ch. V-Q")}),
    "outsourcing": (
        "Outsourcing of IT services",
        "monitor and control the security of outsourced IT services",
        {"rbi-sfb": ("sfb-outsourcing", "Ch. IV"), "rbi-commercial": ("cb-outsourcing", "Ch. IV, E.3")}),
    "crypto": (
        "Cryptographic controls",
        "strong key lengths, algorithms and cipher suites; nothing deprecated or insecure",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-R, para 139"), "rbi-commercial": ("cb-cyber", "Ch. V-R")}),
    "certin_pqc": (
        "Post-quantum migration",
        "TLS 1.3 with hybrid post-quantum key exchange on public-facing services; P-384 as the interim",
        {"rbi-sfb": ("certin-pqc", "advisory"), "rbi-commercial": ("certin-pqc", "advisory")}),
    "secure_mail": (
        "Secure mail and messaging",
        "prevent spoofing and look-alike domain abuse; implement DMARC on email domains",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-O, paras 116, 119"), "rbi-commercial": ("cb-cyber", "Ch. V-O")}),
    "anti_phishing": (
        "Anti-phishing",
        "use anti-phishing services to find and take down phishing sites and rogue apps",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-V, para 147"), "rbi-commercial": ("cb-cyber", "Ch. V-V")}),
    "incident_report": (
        "Cyber incident reporting",
        "if confirmed as an incident: report to RBI (DAKSH) within 6 hours of detection and notify CERT-In",
        {"rbi-sfb": ("sfb-cyber", "Ch. V-Z, para 181"), "rbi-commercial": ("cb-cyber", "Ch. V-Z")}),
    "certin_report": (
        "CERT-In incident reporting",
        "phishing attacks are among the incidents to report to CERT-In within 6 hours of noticing them",
        {"rbi-sfb": ("certin-2022", "para (ii), Annexure I"), "rbi-commercial": ("certin-2022", "para (ii), Annexure I")}),
    "bank_in": (
        "Exclusive '.bank.in' domain",
        "migrate the bank's domains to '.bank.in'; the deadline was 31 October 2025",
        {"rbi-sfb": ("bank-in", "para 3"), "rbi-commercial": ("bank-in", "para 3")}),
}

# Controls that only apply if a person confirms an incident: shown as a check, not a gap.
REPORT_CHECKS = {"incident_report", "certin_report"}

KIND_CONTROLS: dict[str, list[str]] = {
    "vulnerability": ["emergency_patch", "patch", "vapt"],
    "vendor_path": ["third_party", "outsourcing", "patch"],
    "third_party_script_no_sri": ["third_party", "app_sec"],
    "exposed_database": ["network", "secure_config"],
    "exposed_remote_admin": ["network", "secure_config"],
    "exposed_admin_panel": ["secure_config", "network"],
    "exposed_api_docs": ["app_sec", "secure_config"],
    "non_production_exposed": ["network", "secure_config", "inventory"],
    "non_production_zone": ["inventory"],
    "legacy_still_serving": ["inventory", "bank_in"],
    "dangling_dns": ["inventory", "anti_phishing"],
    "domain_lapse_risk": ["inventory", "anti_phishing"],
    "domain_no_transfer_lock": ["inventory", "secure_config"],
    "lookalike_phishing": ["anti_phishing", "secure_mail", "incident_report", "certin_report"],
    "lookalike_parked": ["anti_phishing", "secure_mail"],
    "lookalike_suspicious": ["anti_phishing", "secure_mail"],
    "email_dmarc_missing": ["secure_mail"],
    "email_dmarc_not_enforced": ["secure_mail"],
    "regulated_domain_missing": ["bank_in"],
    "pqc_not_ready": ["crypto", "certin_pqc"],
    "pqc_stopgap": ["crypto", "certin_pqc"],
    "weak_certificate": ["crypto"],
}

PROFILES = ("rbi-sfb", "rbi-commercial")


def tags_for(kind: str, profile: str | None) -> list[dict[str, Any]]:
    """The references a finding kind maps to under a profile. Empty when no profile is set."""
    if profile not in PROFILES:
        return []
    out = []
    for c in KIND_CONTROLS.get(kind, ["inventory"]):
        topic, asks, where = CONTROLS[c]
        doc_key, place = where[profile]
        d = DOCS[doc_key]
        out.append({
            "control": c, "topic": topic, "asks": asks, "body": d.body, "document": d.title,
            "number": d.number, "where": place, "url": d.url,
            "type": "report_check" if c in REPORT_CHECKS else "control",
        })
    return out


def summary(findings: list[dict[str, Any]], profile: str | None) -> dict[str, Any] | None:
    """Group finding ids by control, for the regulatory view and the report."""
    if profile not in PROFILES:
        return None
    by: dict[str, dict[str, Any]] = {}
    for f in findings:
        for t in f.get("compliance", []):
            row = by.setdefault(t["control"], {k: t[k] for k in
                                               ("control", "topic", "asks", "body", "document", "number",
                                                "where", "url", "type")} | {"findings": []})
            row["findings"].append(f["id"])
    order = list(CONTROLS)
    controls = sorted(by.values(), key=lambda r: (r["type"] != "control", order.index(r["control"])))
    return {"profile": profile, "note": NOTE, "controls": controls,
            "documents": [vars(DOCS[k]) for k in sorted({DOCS_BY_NUMBER[c["number"]] for c in controls})]}


DOCS_BY_NUMBER = {d.number: k for k, d in DOCS.items()}
