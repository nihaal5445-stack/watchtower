from watchtower.domain.versions import AffectedRange, Applicability, check

# CVE-2024-23897 (Jenkins): LTS fixed in 2.426.3, weekly fixed in 2.442.
JENKINS = [AffectedRange("lts", fixed="2.426.3"), AffectedRange("weekly", fixed="2.442")]


def test_jenkins_lts_2_426_2_is_affected():
    assert check("jenkins", "2.426.2", JENKINS).applicability == Applicability.AFFECTED


def test_jenkins_lts_2_426_3_is_fixed():
    assert check("jenkins", "2.426.3", JENKINS).applicability == Applicability.FIXED


def test_jenkins_weekly_2_441_is_affected_despite_being_above_lts_fix():
    # The trap: 2.441 > 2.426.3 numerically, but it is on the weekly line.
    assert check("jenkins", "2.441", JENKINS).applicability == Applicability.AFFECTED


def test_jenkins_weekly_2_442_is_fixed():
    assert check("jenkins", "2.442", JENKINS).applicability == Applicability.FIXED


def test_missing_version_is_unknown_not_safe():
    assert check("ivanti", None, JENKINS).applicability == Applicability.VERSION_UNKNOWN


def test_distro_build_in_range_is_patch_unknown():
    r = check("curl", "7.81.0", [AffectedRange(fixed="7.88.0")], distro_packaged=True)
    assert r.applicability == Applicability.IN_RANGE_PATCH_UNKNOWN


def test_vex_not_affected_wins():
    r = check("jenkins", "2.426.2", JENKINS, vex_status="not_affected")
    assert r.applicability == Applicability.NOT_AFFECTED


def test_below_introduced_is_not_affected():
    r = check("product", "1.0", [AffectedRange(introduced="2.0", fixed="2.5")])
    assert r.applicability == Applicability.NOT_AFFECTED


def test_no_range_for_release_line_is_unknown():
    r = check("jenkins", "2.426.2", [AffectedRange("weekly", fixed="2.442")])
    assert r.applicability == Applicability.VERSION_UNKNOWN
