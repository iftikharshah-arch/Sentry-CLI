"""
Version matching -- CVE_CORRELATION.md section 4.

Binding requirement: "use a standard semver/version-comparison library
rather than hand-rolled string comparison." Uses `packaging.version`
(the same library pip itself uses for dependency resolution) rather
than a hand-rolled comparator, per that requirement.

Deliberately isolated in its own module with zero I/O -- this is the
one piece of the CVE engine that's pure logic and can be fully
unit/live-tested without a network call, unlike nvd_client.py /
circl_client.py / correlator.py.
"""

import re
from dataclasses import dataclass
from enum import StrEnum

from packaging.version import InvalidVersion, Version


class MatchQuality(StrEnum):
    EXACT = "exact"
    IN_RANGE = "in_range"
    OUT_OF_RANGE = "out_of_range"
    UNPARSEABLE = "unparseable"


@dataclass(frozen=True)
class VersionRange:
    """
    Mirrors NVD's CPE match version-range fields (versionStartIncluding
    / versionStartExcluding / versionEndIncluding / versionEndExcluding).
    All fields optional -- NVD entries commonly specify only some of
    them (e.g. only an end-exclusive bound meaning "all versions before X").
    """

    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None
    exact_version: str | None = None  # CPE match with a literal version component, not a range


# Vendor-specific suffixes that aren't PEP440-comparable but ARE
# well-known, common enough to be worth stripping before giving up --
# e.g. service_scanner's real-enumeration probes produce OpenSSH's
# "9.2p1" (Debian/Ubuntu patch-level suffix) and MySQL's "8.0.34-log"
# (build-tag suffix) verbatim from the wire. This is a deliberate,
# narrow allowlist, not a general "strip anything non-numeric" hack:
# NVD's own CPE version field for these products typically doesn't
# carry the vendor patch-letter/build-tag either, so stripping it is
# arguably a MORE correct alignment with what NVD's range bounds look
# like, not a lossy approximation. Genuinely ambiguous or unrecognized
# suffixes still fall through to UNPARSEABLE below, per
# CVE_CORRELATION.md section 4's "should not attempt a numeric
# comparison" instruction -- this does not relax that for anything
# outside this specific, named pattern.
_KNOWN_SUFFIX_RE = re.compile(r"^(\d+(?:\.\d+)*)(?:p\d+|-log|-debug|-community|-enterprise)$", re.IGNORECASE)


def try_parse_version(raw: str) -> Version | None:
    """
    Returns a parsed Version, or None if `raw` doesn't conform to a
    comparable format (CVE_CORRELATION.md section 4: "if the version ...
    doesn't conform to a comparable format ... the correlator should
    not attempt a numeric comparison"). Tries the raw string first;
    falls back to stripping a known vendor suffix (see _KNOWN_SUFFIX_RE)
    only if the raw string itself doesn't parse.
    """
    try:
        return Version(raw)
    except InvalidVersion:
        pass

    m = _KNOWN_SUFFIX_RE.match(raw.strip())
    if m:
        try:
            return Version(m.group(1))
        except InvalidVersion:
            return None
    return None


def check_version_against_range(detected_version: str, version_range: VersionRange) -> MatchQuality:
    """
    Core version-matching decision per CVE_CORRELATION.md section 4.
    Returns UNPARSEABLE (not an exception) if either the detected
    version or a range bound can't be parsed -- callers must not
    silently guess at ordering, per the spec's explicit instruction.
    """
    detected = try_parse_version(detected_version)
    if detected is None:
        return MatchQuality.UNPARSEABLE

    if version_range.exact_version is not None:
        exact = try_parse_version(version_range.exact_version)
        if exact is None:
            return MatchQuality.UNPARSEABLE
        return MatchQuality.EXACT if detected == exact else MatchQuality.OUT_OF_RANGE

    bounds = [
        version_range.start_including,
        version_range.start_excluding,
        version_range.end_including,
        version_range.end_excluding,
    ]
    if all(b is None for b in bounds):
        # No range information at all -- nothing to compare against.
        return MatchQuality.UNPARSEABLE

    # Parse each bound exactly once via try_parse_version (which may
    # strip a known vendor suffix, e.g. "9.2p1" -> Version("9.2")) and
    # reuse the parsed result below. Previously this loop validated
    # bounds with try_parse_version() but the comparisons below re-parsed
    # the same raw strings with the bare Version() constructor, which
    # raises InvalidVersion on exactly the suffixed strings this loop
    # had just accepted as parseable (e.g. start_including="9.2p1").
    # That uncaught exception propagated out of the correlator into the
    # orchestrator's broad `except Exception` around the whole CVE
    # correlation step, discarding CVE results for every technology in
    # the scan -- not just the one with the malformed bound.
    parsed_bounds: dict[str, Version | None] = {}
    for bound_name, bound_value in (
        ("start_including", version_range.start_including),
        ("start_excluding", version_range.start_excluding),
        ("end_including", version_range.end_including),
        ("end_excluding", version_range.end_excluding),
    ):
        if bound_value is None:
            continue
        parsed = try_parse_version(bound_value)
        if parsed is None:
            return MatchQuality.UNPARSEABLE
        parsed_bounds[bound_name] = parsed

    if "start_including" in parsed_bounds and detected < parsed_bounds["start_including"]:
        return MatchQuality.OUT_OF_RANGE
    if "start_excluding" in parsed_bounds and detected <= parsed_bounds["start_excluding"]:
        return MatchQuality.OUT_OF_RANGE
    if "end_including" in parsed_bounds and detected > parsed_bounds["end_including"]:
        return MatchQuality.OUT_OF_RANGE
    if "end_excluding" in parsed_bounds and detected >= parsed_bounds["end_excluding"]:
        return MatchQuality.OUT_OF_RANGE

    return MatchQuality.IN_RANGE
