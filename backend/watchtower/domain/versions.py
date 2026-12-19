"""Version applicability: does this CVE apply to the software we saw?

Two of the three parts of the flaw check live here:
  1. the maker's affected range (per release line), and
  2. signs of a deployed fix (VEX statement, distro-packaged build).
Part 3, attack signals (KEV, EPSS), is scored in risk.py.

A version banner in range is a lead, not a verdict. When a distribution may
have backported the fix, the answer is "in range, patch status unknown".
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable

from packaging.version import InvalidVersion, Version


class Applicability(str, Enum):
    AFFECTED = "affected"
    FIXED = "fixed"
    IN_RANGE_PATCH_UNKNOWN = "in_range_patch_unknown"
    VERSION_UNKNOWN = "version_unknown"
    NOT_AFFECTED = "not_affected"


@dataclass(frozen=True)
class AffectedRange:
    """Versions >= introduced and < fixed are affected, within one release line."""
    branch: str = "default"
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None   # use when no fix exists: versions <= last_affected


@dataclass(frozen=True)
class Result:
    applicability: Applicability
    reason: str


def _jenkins_branch(v: str) -> str:
    # LTS releases have three parts (2.426.3); weekly releases have two (2.442).
    return "lts" if v.count(".") >= 2 else "weekly"


BRANCH_CLASSIFIERS: dict[str, Callable[[str], str]] = {
    "jenkins": _jenkins_branch,
}


def _branch(product: str, version: str) -> str:
    fn = BRANCH_CLASSIFIERS.get(product.lower())
    return fn(version) if fn else "default"


def check(
    product: str,
    version: str | None,
    ranges: list[AffectedRange],
    *,
    vex_status: str | None = None,       # 'not_affected' | 'fixed' from a VEX/CSAF statement
    distro_packaged: bool = False,       # banner suggests a Linux distro build (possible backport)
) -> Result:
    if vex_status == "not_affected":
        return Result(Applicability.NOT_AFFECTED, "Vendor VEX statement says not affected")
    if vex_status == "fixed":
        return Result(Applicability.FIXED, "Vendor VEX statement says fixed")

    if not version:
        return Result(Applicability.VERSION_UNKNOWN, "Product seen but version not visible")
    try:
        v = Version(version)
    except InvalidVersion:
        return Result(Applicability.VERSION_UNKNOWN, f"Unparseable version '{version}'")

    branch = _branch(product, version)
    line = [r for r in ranges if r.branch == branch]
    if not line:
        return Result(Applicability.VERSION_UNKNOWN, f"No affected range published for the {branch} line")

    for r in line:
        if r.introduced and v < Version(r.introduced):
            continue
        if r.fixed and v >= Version(r.fixed):
            continue
        if r.last_affected and v > Version(r.last_affected):
            continue
        if not (r.fixed or r.last_affected):
            continue  # malformed range: refuse to guess
        if distro_packaged:
            return Result(Applicability.IN_RANGE_PATCH_UNKNOWN,
                          f"{version} is in the affected {branch} range, but a distro build may carry a backported fix")
        bound = f"fixed in {r.fixed}" if r.fixed else f"affected up to {r.last_affected}"
        return Result(Applicability.AFFECTED, f"{version} is in the affected {branch} range ({bound})")

    passed_fix = [r.fixed for r in line if r.fixed and v >= Version(r.fixed)]
    if passed_fix:
        return Result(Applicability.FIXED, f"{version} is at or above the {branch} fix ({', '.join(passed_fix)})")
    return Result(Applicability.NOT_AFFECTED, f"{version} is outside the affected {branch} range")
