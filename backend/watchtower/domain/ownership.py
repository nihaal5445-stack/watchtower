"""Ownership scoring: is this asset really the tenant's?

Pure rules, no I/O. Same evidence in -> same verdict out, so every answer
can be repeated and audited.

Rules
- Each signal type counts once, however many times it is observed.
- Confirmed needs >= 80 points AND at least one strong signal.
- Without a strong signal the best possible status is Probable.
- Any evidence pointing to a different owner sends the asset to Review.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Ownership(str, Enum):
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    CANDIDATE = "candidate"
    REVIEW = "review"


@dataclass(frozen=True)
class SignalRule:
    points: int
    strong: bool
    description: str


SIGNALS: dict[str, SignalRule] = {
    # strong: can establish ownership
    "asset_list":     SignalRule(60, True,  "Listed in the tenant's own asset inventory"),
    "own_domain":     SignalRule(50, True,  "Hostname is under a tenant seed domain"),
    "own_ip_block":   SignalRule(40, True,  "IP is inside an IP block registered to the tenant"),
    # supporting
    "cert_or_registration": SignalRule(30, False, "Certificate SAN or domain registration names the tenant"),
    "linked_id":      SignalRule(15, False, "Shares a tracking ID or is linked from a confirmed asset"),
    "logo":           SignalRule(10, False, "Shows the tenant's logo or favicon"),
    "shared_cdn":     SignalRule(5,  False, "Same CDN account as a confirmed asset"),
}

CONFIRMED_AT = 80
PROBABLE_AT = 40


@dataclass(frozen=True)
class Signal:
    type: str
    evidence_id: int
    contradicts: bool = False      # True when the evidence names a different owner
    other_owner: str | None = None


@dataclass
class OwnershipVerdict:
    status: Ownership
    score: int
    counted: list[str] = field(default_factory=list)
    has_strong: bool = False
    contested_by: list[str] = field(default_factory=list)
    reason: str = ""


def score_ownership(signals: list[Signal]) -> OwnershipVerdict:
    unknown = [s.type for s in signals if s.type not in SIGNALS]
    if unknown:
        raise ValueError(f"unknown signal types: {unknown}")

    contested = sorted({s.other_owner or "unknown" for s in signals if s.contradicts})
    supporting = [s for s in signals if not s.contradicts]

    counted = sorted({s.type for s in supporting})          # each type once
    score = sum(SIGNALS[t].points for t in counted)
    has_strong = any(SIGNALS[t].strong for t in counted)

    if contested:
        return OwnershipVerdict(Ownership.REVIEW, score, counted, has_strong, contested,
                                "Evidence points to another owner; a human must decide")
    if score >= CONFIRMED_AT and has_strong:
        return OwnershipVerdict(Ownership.CONFIRMED, score, counted, has_strong,
                                reason=f"{score} points including a strong signal")
    if score >= PROBABLE_AT:
        why = "no strong signal, capped at Probable" if score >= CONFIRMED_AT else f"{score} points"
        return OwnershipVerdict(Ownership.PROBABLE, score, counted, has_strong, reason=why)
    return OwnershipVerdict(Ownership.CANDIDATE, score, counted, has_strong,
                            reason=f"only {score} points")
