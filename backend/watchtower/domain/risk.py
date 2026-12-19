"""Risk score (0-100) and queue routing.

Five factors, each scored at a level from 1 to 4:

    factor        max points
    exposure          20   how reachable the asset is from the internet
    exploitation      25   KEV, EPSS, public exploit (strongest signal wins)
    severity          15   CVSS
    importance        20   what the asset does for the business
    data_impact       20   what data is behind it

points = max_points * level / 4.  Missing data counts as level 2 and is
flagged; two or more unknown factors send the finding to Review.

Confidence, not just score, picks the queue:
    Fix            ~ SSVC "Act":    high score, confirmed owner, confirmed affected
    Verify & fix   ~ SSVC "Attend": high score, but ownership or patch status uncertain
    Review         ~ SSVC "Track*": too many unknowns, or ownership contested
    Plan           ~ SSVC "Track":  lower score
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .ownership import Ownership
from .versions import Applicability

MAX_POINTS = {"exposure": 20, "exploitation": 25, "severity": 15, "importance": 20, "data_impact": 20}
UNKNOWN_LEVEL = 2
HIGH_SCORE = 70


class Queue(str, Enum):
    FIX = "fix"
    VERIFY_AND_FIX = "verify_and_fix"
    REVIEW = "review"
    PLAN = "plan"


@dataclass
class Factor:
    level: int
    points: float
    unknown: bool
    why: str


@dataclass
class RiskResult:
    score: int
    queue: Queue
    factors: dict[str, Factor] = field(default_factory=dict)
    unknowns: list[str] = field(default_factory=list)
    reason: str = ""


def exploitation_level(in_kev: bool | None, epss: float | None, public_exploit: bool | None) -> tuple[int | None, str]:
    """Strongest signal wins: a low EPSS can never drag down a KEV entry."""
    if in_kev:
        return 4, "Listed in CISA KEV (exploited in the wild)"
    candidates: list[tuple[int, str]] = []
    if public_exploit:
        candidates.append((3, "Public exploit code exists"))
    if epss is not None:
        if epss >= 0.10:
            candidates.append((3, f"EPSS {epss:.2f}"))
        elif epss >= 0.01:
            candidates.append((2, f"EPSS {epss:.3f}"))
        else:
            candidates.append((1, f"EPSS {epss:.4f}"))
    if not candidates:
        return None, "No KEV, EPSS or exploit data yet"
    return max(candidates)


def severity_level(cvss: float | None) -> tuple[int | None, str]:
    if cvss is None:
        return None, "No CVSS score"
    if cvss >= 9.0:
        return 4, f"CVSS {cvss} (critical)"
    if cvss >= 7.0:
        return 3, f"CVSS {cvss} (high)"
    if cvss >= 4.0:
        return 2, f"CVSS {cvss} (medium)"
    return 1, f"CVSS {cvss} (low)"


def _factor(name: str, level: int | None, why: str) -> Factor:
    unknown = level is None
    lvl = UNKNOWN_LEVEL if unknown else level
    if not 1 <= lvl <= 4:
        raise ValueError(f"{name} level must be 1-4, got {lvl}")
    return Factor(lvl, MAX_POINTS[name] * lvl / 4, unknown, why if not unknown else f"Unknown: {why}")


def score_finding(
    *,
    ownership: Ownership,
    applicability: Applicability,
    exposure: tuple[int | None, str],
    exploitation: tuple[int | None, str],
    severity: tuple[int | None, str],
    importance: tuple[int | None, str],
    data_impact: tuple[int | None, str],
) -> RiskResult:
    if applicability in (Applicability.FIXED, Applicability.NOT_AFFECTED):
        raise ValueError("fixed or not-affected software does not create a finding")

    factors = {
        "exposure": _factor("exposure", *exposure),
        "exploitation": _factor("exploitation", *exploitation),
        "severity": _factor("severity", *severity),
        "importance": _factor("importance", *importance),
        "data_impact": _factor("data_impact", *data_impact),
    }
    score = round(sum(f.points for f in factors.values()))
    unknowns = [n for n, f in factors.items() if f.unknown]

    if ownership in (Ownership.REVIEW, Ownership.CANDIDATE):
        queue, reason = Queue.REVIEW, f"Ownership is {ownership.value}"
    elif len(unknowns) >= 2:
        queue, reason = Queue.REVIEW, f"{len(unknowns)} unknown factors: {', '.join(unknowns)}"
    elif score >= HIGH_SCORE:
        certain = ownership == Ownership.CONFIRMED and applicability == Applicability.AFFECTED
        if certain:
            queue, reason = Queue.FIX, "High score, ownership confirmed, affected version confirmed"
        else:
            doubts = []
            if ownership != Ownership.CONFIRMED:
                doubts.append(f"ownership {ownership.value}")
            if applicability != Applicability.AFFECTED:
                doubts.append(applicability.value.replace("_", " "))
            queue, reason = Queue.VERIFY_AND_FIX, "High score, but " + " and ".join(doubts)
    else:
        queue, reason = Queue.PLAN, f"Score {score} is below {HIGH_SCORE}"

    return RiskResult(score, queue, factors, unknowns, reason)
