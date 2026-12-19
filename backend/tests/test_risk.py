import pytest

from watchtower.domain.ownership import Ownership
from watchtower.domain.risk import Queue, exploitation_level, score_finding, severity_level
from watchtower.domain.versions import Applicability


def demo_finding(**overrides):
    args = dict(
        ownership=Ownership.CONFIRMED,
        applicability=Applicability.AFFECTED,
        exposure=(4, "Internet-facing build server"),
        exploitation=exploitation_level(True, 0.94, True),
        severity=severity_level(9.8),
        importance=(3, "Serves a script to the customer loan page"),
        data_impact=(3, "Linked page collects KYC data; this asset's link is inferred"),
    )
    args.update(overrides)
    return score_finding(**args)


def test_demo_jenkins_scores_90_and_goes_to_fix():
    r = demo_finding()
    assert r.score == 90
    assert r.queue == Queue.FIX


def test_kev_is_never_dragged_down_by_low_epss():
    level, _ = exploitation_level(True, 0.02, False)
    assert level == 4


def test_missing_data_counts_as_level_2_and_is_flagged():
    r = demo_finding(severity=severity_level(None))
    assert r.factors["severity"].level == 2
    assert r.unknowns == ["severity"]


def test_two_unknowns_go_to_review():
    r = demo_finding(severity=severity_level(None), exploitation=exploitation_level(None, None, None))
    assert r.queue == Queue.REVIEW


def test_unknown_patch_status_goes_to_verify_not_fix():
    r = demo_finding(applicability=Applicability.IN_RANGE_PATCH_UNKNOWN)
    assert r.queue == Queue.VERIFY_AND_FIX


def test_probable_owner_goes_to_verify():
    r = demo_finding(ownership=Ownership.PROBABLE)
    assert r.queue == Queue.VERIFY_AND_FIX


def test_contested_owner_goes_to_review_even_with_high_score():
    r = demo_finding(ownership=Ownership.REVIEW)
    assert r.queue == Queue.REVIEW


def test_low_score_goes_to_plan():
    r = demo_finding(exposure=(1, "x"), exploitation=(1, "x"), severity=(1, "x"),
                     importance=(1, "x"), data_impact=(1, "x"))
    assert r.score == 25
    assert r.queue == Queue.PLAN


def test_fixed_software_does_not_create_a_finding():
    with pytest.raises(ValueError):
        demo_finding(applicability=Applicability.FIXED)
