import pytest

from watchtower.domain.ownership import Ownership, Signal, score_ownership


def test_own_domain_plus_certificate_is_confirmed():
    v = score_ownership([Signal("own_domain", 1), Signal("cert_or_registration", 2)])
    assert v.status == Ownership.CONFIRMED
    assert v.score == 80


def test_each_signal_type_counts_once():
    # Two certificates are still one evidence type: 30 + 15 + 10 + 5 = 60, not 90.
    v = score_ownership([
        Signal("cert_or_registration", 1), Signal("cert_or_registration", 2),
        Signal("linked_id", 3), Signal("logo", 4), Signal("shared_cdn", 5),
    ])
    assert v.score == 60
    assert v.status == Ownership.PROBABLE


def test_high_score_without_strong_signal_is_capped_at_probable():
    weak = [Signal(t, i) for i, t in enumerate(["cert_or_registration", "linked_id", "logo", "shared_cdn"])]
    v = score_ownership(weak)
    assert not v.has_strong
    assert v.status == Ownership.PROBABLE


def test_favicon_alone_never_confirms():
    v = score_ownership([Signal("logo", 1)])
    assert v.status == Ownership.CANDIDATE


def test_contradicting_evidence_goes_to_review():
    v = score_ownership([
        Signal("own_domain", 1), Signal("cert_or_registration", 2),
        Signal("cert_or_registration", 3, contradicts=True, other_owner="msp-provider.example"),
    ])
    assert v.status == Ownership.REVIEW
    assert v.contested_by == ["msp-provider.example"]


def test_unknown_signal_type_is_rejected():
    with pytest.raises(ValueError):
        score_ownership([Signal("vibes", 1)])
