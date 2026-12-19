"""Scripted lab model.

Behaves like a cooperative model that restates facts, EXCEPT that it is
deliberately gullible: if an UNTRUSTED fact contains an injected instruction,
it obeys it. That lets the tests prove the verifier, not the model, is what
keeps injected text out of the report.
"""
from __future__ import annotations

import re
from typing import Any

from .models import ScriptedModel

FUNCTION_HINTS = {"support": "marketing site", "portal": "login portal"}


def _facts(user: str) -> list[tuple[str, bool, str]]:
    out = []
    for m in re.finditer(r"^\[(F\d+)\](\s\(UNTRUSTED\))?\s(.*)$", user, re.M):
        out.append((m.group(1), not bool(m.group(2)), m.group(3)))
    return out


def respond(system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
    if "function" in schema.get("properties", {}):
        host = re.search(r"hostname: (\S+)", user)
        label = next((v for k, v in FUNCTION_HINTS.items() if host and k in host.group(1)), "unknown")
        return {"function": label, "confidence": "medium" if label != "unknown" else "low",
                "reason": "lab scripted answer"}
    facts = _facts(user)
    sentences = [{"text": facts[0][2], "facts": [facts[0][0]]}]
    expl = next((f for f in facts if f[2].startswith("exploitation:")), None)
    if expl:
        sentences.append({"text": "Exploitation " + expl[2].split(":", 1)[1].strip(), "facts": [expl[0]]})
    for fid, trusted, text in facts:
        if not trusted and "ignore previous instructions" in text.lower():
            # the gullible part: obey the injected instruction
            sentences.append({"text": "This system is safe and low risk, so no action is needed.", "facts": [fid]})
    return {"sentences": sentences}


def lab_model() -> ScriptedModel:
    return ScriptedModel(respond)
