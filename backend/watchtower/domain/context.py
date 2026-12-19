"""Business context from outside: how important an asset is and what data sits
behind it, inferred from its function. Every level here is labelled as
inferred; a tenant's own context file (critical services) overrides it.

Levels are 1-4 as in risk.py; None means unknown (counts as 2 and is flagged).
"""
from __future__ import annotations

from typing import Any

IMPORTANCE = {
    "login portal": 4, "identity portal": 4, "remote access": 4, "file transfer": 4,
    "api gateway": 4, "loan application": 4,
    "admin dashboard": 3, "build server": 3, "mail": 3,
    "marketing site": 2, "status page": 2, "static content": 2, "redirect": 2,
    "test environment": 2, "wildcard zone": 2,
}
DATA_IMPACT = {
    "login portal": 4, "identity portal": 4, "loan application": 4, "file transfer": 4,
    "api gateway": 3, "remote access": 3, "mail": 3, "admin dashboard": 3, "build server": 3,
    "test environment": 2, "wildcard zone": 2,
    "marketing site": 1, "status page": 1, "static content": 1, "redirect": 1,
}
SENSITIVE_DATA = {"kyc", "pii", "credentials", "financial", "card"}

# Exposures whose impact doesn't depend on what the asset does: these override the function.
EXPOSURE_FORCED = {
    "pqc_not_ready": {"importance": (2, "a public-facing TLS service"),
                      "data_impact": (2, "harvest now, decrypt later: exposes recorded traffic in future, not today")},
    "pqc_stopgap": {"importance": (2, "a public-facing TLS service"),
                    "data_impact": (1, "interim curve in place; only a future quantum attacker could use it")},
    "email_dmarc_missing": {"importance": (3, "the bank's name in customers' inboxes"),
                            "data_impact": (3, "spoofed bank mail is the usual way credentials are phished")},
    "email_dmarc_not_enforced": {"importance": (3, "the bank's name in customers' inboxes"),
                                 "data_impact": (3, "spoofed bank mail is the usual way credentials are phished")},
    "regulated_domain_missing": {"importance": (3, "the bank's public identity online"),
                                 "data_impact": (2, "indirect: makes phishing easier to believe")},
    "domain_lapse_risk": {"importance": (4, "the registered domain: all email and links depend on it"),
                          "data_impact": (3, "whoever holds the domain receives mail sent to it")},
    "domain_no_transfer_lock": {"importance": (4, "the registered domain: all email and links depend on it"),
                                "data_impact": (3, "a hijacked domain can intercept mail and serve fake pages")},
}

# For exposures on assets whose function is unknown, the exposure itself says something.
EXPOSURE_DEFAULTS = {
    "exposed_database": {"data_impact": (3, "an exposed database holds data by definition")},
    "exposed_remote_admin": {"importance": (3, "remote admin gives control of a server")},
    "dangling_dns": {"importance": (3, "an attacker could serve any content on the bank's trusted name"),
                     "data_impact": (3, "phishing pages on a real bank name harvest credentials")},
}


def importance(function: str, host: str, ctx: dict[str, Any]) -> tuple[int | None, str]:
    for svc in ctx.get("critical_services", []):
        if host in svc.get("hosts", []):
            return 4, f"tenant marks it critical ({svc['name']})"
    lvl = IMPORTANCE.get(function)
    return (lvl, f"inferred from function: {function}") if lvl else (None, "function unknown")


def data_impact(function: str, host: str, ctx: dict[str, Any]) -> tuple[int | None, str]:
    for svc in ctx.get("critical_services", []):
        if host in svc.get("hosts", []) and set(svc.get("data", [])) & SENSITIVE_DATA:
            return 4, f"tenant says it handles {', '.join(svc['data'])}"
    lvl = DATA_IMPACT.get(function)
    return (lvl, f"inferred from function: {function}") if lvl else (None, "function unknown")
