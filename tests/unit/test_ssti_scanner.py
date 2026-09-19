"""Unit tests for app/engine/scanners/ssti_scanner.py.

[TIER 2 -- REASONED, NOT EXECUTED, NEEDS TIER 1 RE-VERIFICATION]
This sandbox has no network access and `httpx`/`pytest` are not
installed, so these tests were written by hand-tracing
ssti_scanner.py's control flow against the httpx.MockTransport pattern
already established by tests/unit/test_sqli_xss_scanners.py and
tests/unit/test_ssrf_scanner.py -- they were never actually run. See
HANDOFF_claude2_ssti_xxe_deserialization.md for the full disclosure
and exactly what would need to happen in a Tier 1 environment to
confirm these pass as written.

`_rand_operand` is monkeypatched to a fixed value in every test so the
payload/expected-product pairs are deterministic and predictable in
the mock handlers below, instead of a fresh random 23-88 value per
scan (ssti_scanner.py randomizes this in production specifically to
avoid a WAF/cache special-casing a famous constant like 49 -- see its
own docstring -- which is correct production behavior but makes
black-box testing nondeterministic unless pinned here).
"""

import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.ssti_scanner import SSTIScanner


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


def _configure(monkeypatch, handler, fixed_operand=7):
    import app.engine.scanners.ssti_scanner as mod

    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)
    monkeypatch.setattr(mod, "_rand_operand", lambda: fixed_operand)
    return mod


# With _rand_operand pinned to 7, every dialect uses a=7, b=7 -> product 49.
# Exact payload strings (verified by hand against ssti_scanner.py's `specs`
# dict and str.format behavior):
#   jinja2_twig_nunjucks_django: "{{7*7}}"
#   erb_ruby_slim:               "<%= 7*7 %>"
#   freemarker:                  "${7*7}"
#   smarty:                      "{7*7}"
#   razor_dotnet:                "@(7*7)"
#   velocity:                    "#set($vscanx=7*7)$vscanx"


class TestSSTIScannerTruePositive:
    @pytest.mark.asyncio
    async def test_single_dialect_evaluated_and_reproduced_is_reported(self, monkeypatch):
        """Only the Jinja2-family payload is evaluated server-side; every
        other dialect's payload is reflected verbatim (the common, non-SSTI
        case) and must NOT be reported."""

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            if value == "{{7*7}}":
                return httpx.Response(200, text="<html>Result: 49</html>")
            return httpx.Response(200, text=f"<html>Query: {value}</html>")

        _configure(monkeypatch, handler)
        result = await SSTIScanner().run(_context())

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.category == "ssti_indicator"
        assert finding.manual_verification_required is True
        assert finding.confidence == "medium"
        assert "jinja2_twig_nunjucks_django" in finding.evidence
        # Only the evaluating dialect should appear in confirmed_indicators --
        # every other dialect's payload was reflected verbatim, not evaluated.
        confirmed_labels = [c["engine_family"] for c in result.raw_data["confirmed_indicators"]]
        assert confirmed_labels == ["jinja2_twig_nunjucks_django"]
        assert result.raw_data["verification_status"] == "possible_reproduced"
        assert result.raw_data["probe_failed_dialects"] == []

    @pytest.mark.asyncio
    async def test_multiple_dialects_evaluated_are_all_named(self, monkeypatch):
        """If more than one engine syntax evaluates, the finding should name
        all of them rather than only the first."""
        evaluating_payloads = {"{{7*7}}", "@(7*7)"}

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            if value in evaluating_payloads:
                return httpx.Response(200, text="<html>Result: 49</html>")
            return httpx.Response(200, text=f"<html>Query: {value}</html>")

        _configure(monkeypatch, handler)
        result = await SSTIScanner().run(_context())

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert "jinja2_twig_nunjucks_django" in finding.evidence
        assert "razor_dotnet" in finding.evidence
        assert "2 reproducible" in result.summary
        assert "jinja2_twig_nunjucks_django" in result.summary
        assert "razor_dotnet" in result.summary


class TestSSTIScannerFalsePositiveGuards:
    @pytest.mark.asyncio
    async def test_pure_reflection_produces_no_finding(self, monkeypatch):
        """The overwhelmingly common non-vulnerable case: the app echoes
        whatever was submitted, verbatim, for every parameter value."""

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            return httpx.Response(200, text=f"<html>You searched for: {value}</html>")

        _configure(monkeypatch, handler)
        result = await SSTIScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["verification_status"] == "not_detected"
        assert result.raw_data["confirmed_indicators"] == []

    @pytest.mark.asyncio
    async def test_result_not_reproduced_on_second_request_is_not_reported(self, monkeypatch):
        """A response that looks evaluated on the first probe but not on the
        immediate repeat (e.g. a flaky/cached/inconsistent backend) must not
        be reported -- the module explicitly requires reproduction."""
        call_count = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            if value == "{{7*7}}":
                call_count["n"] += 1
                if call_count["n"] == 1:
                    return httpx.Response(200, text="<html>Result: 49</html>")
                return httpx.Response(200, text="<html>Query: {{7*7}}</html>")
            return httpx.Response(200, text=f"<html>Query: {value}</html>")

        _configure(monkeypatch, handler)
        result = await SSTIScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["confirmed_indicators"] == []

    @pytest.mark.asyncio
    async def test_product_already_present_in_control_response_skips_that_dialect(self, monkeypatch):
        """If the unmodified baseline already happens to contain the exact
        product string (e.g. the app coincidentally displays '49' on every
        page, a page counter, a percentage, etc.), that dialect must be
        skipped rather than risk attributing a coincidental match to the
        probe."""

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            if value in ("vscan-control-7f3d", "ordinary-search-term"):
                return httpx.Response(200, text="<html>49 items in stock</html>")
            if value == "{{7*7}}":
                return httpx.Response(200, text="<html>Result: 49</html>")
            return httpx.Response(200, text=f"<html>Query: {value}</html>")

        _configure(monkeypatch, handler)
        result = await SSTIScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["dialects_tested"] == 6
        # every dialect's product is 49 (fixed operand 7*7), and "49" is in
        # the control blob for every one of them, so all 6 are skipped --
        # none should appear in confirmed_indicators or probe_failed_dialects.
        assert result.raw_data["confirmed_indicators"] == []
        assert result.raw_data["probe_failed_dialects"] == []


class TestSSTIScannerBaselineAndFailureHandling:
    @pytest.mark.asyncio
    async def test_no_baseline_available_is_reported_as_skipped_not_clean(self, monkeypatch):
        """If both control requests fail at the network level, the module
        must report that it could not establish a baseline -- not silently
        report 'not_detected' as if it had tested and found nothing."""

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("simulated network failure", request=request)

        _configure(monkeypatch, handler)
        result = await SSTIScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["verification_status"] == "not_tested_no_baseline"
        assert result.raw_data["controls_collected"] == 0
        assert "skipped" in result.summary.lower()

    @pytest.mark.asyncio
    async def test_probe_network_failure_is_distinguished_from_clean_result(self, monkeypatch):
        """FIXED per this handoff: previously, if the control requests
        succeeded but every dialect probe then failed at the network level
        (safe_get returning None), the module silently reported
        verification_status='not_detected' -- identical to a genuinely
        clean scan. That's the exact false-negative-via-swallowed-failure
        pattern the shared preamble's rule 5 warns about: a reader has no
        way to tell 'we checked and it's clean' from 'we never actually
        checked'. This test locks in the fix: probe failures must be
        surfaced distinctly."""

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            if value in ("vscan-control-7f3d", "ordinary-search-term"):
                return httpx.Response(200, text=f"<html>Query: {value}</html>")
            raise httpx.ConnectError("simulated network failure", request=request)

        _configure(monkeypatch, handler)
        result = await SSTIScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["controls_collected"] == 2
        assert len(result.raw_data["probe_failed_dialects"]) == 6
        assert result.raw_data["verification_status"] == "not_tested_probe_errors"
        assert "NOT a confirmed-clean result" in result.summary

    @pytest.mark.asyncio
    async def test_partial_probe_failure_does_not_block_a_real_finding(self, monkeypatch):
        """If one dialect's request fails at the network level but another
        dialect's evaluates and reproduces cleanly, the real finding must
        still surface -- a single flaky dialect shouldn't mask a confirmed
        one."""

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            if value in ("vscan-control-7f3d", "ordinary-search-term"):
                return httpx.Response(200, text=f"<html>Query: {value}</html>")
            if value == "{{7*7}}":
                return httpx.Response(200, text="<html>Result: 49</html>")
            if value == "<%= 7*7 %>":
                raise httpx.ConnectError("simulated network failure", request=request)
            return httpx.Response(200, text=f"<html>Query: {value}</html>")

        _configure(monkeypatch, handler)
        result = await SSTIScanner().run(_context())

        assert len(result.findings) == 1
        assert "jinja2_twig_nunjucks_django" in result.findings[0].evidence
        assert result.raw_data["probe_failed_dialects"] == ["erb_ruby_slim"]
        assert result.raw_data["verification_status"] == "possible_reproduced"


class TestSSTIScannerDeterminism:
    @pytest.mark.asyncio
    async def test_five_runs_against_static_target_are_identical(self, monkeypatch):
        """Ground rule 4: run at least 5 times against a static target and
        confirm identical findings run-to-run (aside from timestamps/scan
        IDs, neither of which this module emits)."""

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            if value == "{{7*7}}":
                return httpx.Response(200, text="<html>Result: 49</html>")
            return httpx.Response(200, text=f"<html>Query: {value}</html>")

        _configure(monkeypatch, handler)

        summaries = []
        finding_counts = []
        for _ in range(5):
            result = await SSTIScanner().run(_context())
            summaries.append(result.summary)
            finding_counts.append(len(result.findings))

        assert len(set(summaries)) == 1, "non-deterministic summary across identical runs"
        assert len(set(finding_counts)) == 1, "non-deterministic finding count across identical runs"
        assert finding_counts[0] == 1
