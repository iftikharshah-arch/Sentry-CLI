"""
Tests for app/services/cve_intelligence/version_matching.py.

Zero I/O, only depends on `packaging` -- genuinely executed live in
the sandbox during development (see CLAUDE_B_STATUS_REPORT.md-style
transcript in the corresponding PR/session notes), not just written.
"""

from app.services.cve_intelligence.version_matching import (
    MatchQuality,
    VersionRange,
    check_version_against_range,
    try_parse_version,
)


class TestVersionMatching:
    def test_exact_match(self):
        r = VersionRange(exact_version="1.18.0")
        assert check_version_against_range("1.18.0", r) == MatchQuality.EXACT

    def test_exact_mismatch(self):
        r = VersionRange(exact_version="1.18.0")
        assert check_version_against_range("1.18.1", r) == MatchQuality.OUT_OF_RANGE

    def test_in_range_end_exclusive(self):
        r = VersionRange(end_excluding="1.19.0")
        assert check_version_against_range("1.18.0", r) == MatchQuality.IN_RANGE

    def test_out_of_range(self):
        r = VersionRange(end_excluding="1.19.0")
        assert check_version_against_range("1.20.0", r) == MatchQuality.OUT_OF_RANGE

    def test_combined_start_and_end_bounds(self):
        r = VersionRange(start_including="1.15.0", end_excluding="1.19.0")
        assert check_version_against_range("1.17.5", r) == MatchQuality.IN_RANGE
        assert check_version_against_range("1.14.9", r) == MatchQuality.OUT_OF_RANGE
        assert check_version_against_range("1.19.0", r) == MatchQuality.OUT_OF_RANGE

    def test_numeric_not_lexical_ordering(self):
        """The classic bug this module exists to prevent: naive string
        comparison would say '1.9' > '1.10', which is wrong."""
        r = VersionRange(end_excluding="1.10.0")
        assert check_version_against_range("1.9.0", r) == MatchQuality.IN_RANGE
        assert check_version_against_range("1.10.0", r) == MatchQuality.OUT_OF_RANGE

    def test_unparseable_detected_version(self):
        r = VersionRange(end_excluding="1.10.0")
        assert check_version_against_range("nightly-build-xyz", r) == MatchQuality.UNPARSEABLE

    def test_unparseable_bound(self):
        r = VersionRange(end_excluding="not-a-version")
        assert check_version_against_range("1.5.0", r) == MatchQuality.UNPARSEABLE

    def test_empty_range_is_unparseable(self):
        r = VersionRange()
        assert check_version_against_range("1.5.0", r) == MatchQuality.UNPARSEABLE

    def test_try_parse_version_valid(self):
        assert try_parse_version("1.2.3") is not None

    def test_try_parse_version_invalid(self):
        assert try_parse_version("not-a-version-at-all!!!") is None

    def test_suffixed_bound_does_not_raise_and_compares_correctly(self):
        """Regression test: a range bound carrying a known vendor suffix
        (e.g. OpenSSH's 'p1' patch-level, as seen in the wild in some
        NVD CPE match entries) must not crash. Previously,
        check_version_against_range validated bounds via
        try_parse_version() (which strips known suffixes) but then
        re-parsed the SAME raw strings with the bare Version()
        constructor for the actual comparison -- raising InvalidVersion
        on exactly the strings the validation step had just accepted.
        That uncaught exception propagated out of the correlator into
        the orchestrator's broad except-Exception around the whole CVE
        correlation step (see orchestrator.py's try/except around
        cve_correlator.correlate()), discarding CVE results for every
        technology in the scan, not just the one with the suffixed
        bound."""
        r = VersionRange(start_including="9.2p1", end_excluding="9.8p1")
        assert check_version_against_range("9.5p1", r) == MatchQuality.IN_RANGE
        assert check_version_against_range("9.1p1", r) == MatchQuality.OUT_OF_RANGE
        # end_excluding: the boundary value itself must be excluded.
        assert check_version_against_range("9.8p1", r) == MatchQuality.OUT_OF_RANGE

    def test_suffixed_end_including_bound_is_inclusive(self):
        r = VersionRange(end_including="8.0.34-log")
        assert check_version_against_range("8.0.34-log", r) == MatchQuality.IN_RANGE
        assert check_version_against_range("8.0.35-log", r) == MatchQuality.OUT_OF_RANGE
