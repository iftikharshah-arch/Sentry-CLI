"""Replacement for the original combined tests.

The previous XSS positive fixture returned the attack payload for every request,
including controls. That behavior is static-page contamination, not proof that
the supplied parameter was reflected.

Gatekeeper Phase 2 update: xss_scanner.py now tests TWO payload shapes (body
context and attribute-breakout context, see that module's docstring for why
-- Claude #1 confirmed the old single-shape scanner had a real false
negative). Assertions below are updated for the new `per_context_results`
raw_data shape, and fixture handlers that reflect any value verbatim now
correctly produce findings for BOTH contexts (since both payload shapes
reflect and reproduce identically against a naively-reflecting target) --
this is the two-context coverage working as intended, not a test bug.
"""

import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.sqli_scanner import SQLiScanner
from app.engine.scanners.xss_scanner import XSSScanner


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


def _configure(monkeypatch, module, handler):
    monkeypatch.setattr(
        module, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )
    monkeypatch.setattr(module, "revalidate_before_connect", async_noop_revalidate)


class TestSQLiScannerCompatibility:
    @pytest.mark.asyncio
    async def test_reproduced_sql_error_signature_is_reported(self, monkeypatch):
        import app.engine.scanners.sqli_scanner as mod

        def handler(request: httpx.Request) -> httpx.Response:
            if "'" in request.url.params.get("id", ""):
                return httpx.Response(500, text="You have an error in your SQL syntax near quote")
            return httpx.Response(200, text="<html>normal baseline response</html>")

        _configure(monkeypatch, mod, handler)
        result = await SQLiScanner().run(_context())
        assert len(result.findings) == 1
        assert result.findings[0].category == "sqli_indicator"

    @pytest.mark.asyncio
    async def test_boolean_only_injection_with_no_error_string_is_reported_at_lower_confidence(self, monkeypatch):
        """Regression test for the false negative Claude #1 confirmed:
        `1' OR '1'='1` returning more rows than a normal lookup, with zero
        error signature involved, used to be silently discarded."""
        import app.engine.scanners.sqli_scanner as mod

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("id", "")
            if value == "1' OR '1'='1":
                return httpx.Response(200, text="Results: [('1', 'widget'), ('2', 'gadget')]")
            if value == "1' AND '1'='2":
                return httpx.Response(200, text="Results: []")
            # Controls and the plain error-probe values all look like a
            # normal single-row lookup -- no error signature anywhere, so
            # the pre-existing error-based path must NOT fire here.
            return httpx.Response(200, text="Results: [('1', 'widget')]")

        _configure(monkeypatch, mod, handler)
        result = await SQLiScanner().run(_context())

        assert len(result.findings) == 1
        assert result.findings[0].category == "sqli_indicator_boolean_based"
        assert result.findings[0].confidence == "low"
        assert result.raw_data["boolean_differential_indicator"] is not None
        assert result.raw_data["verified_indicators"] == []  # error-based path correctly did not fire

    @pytest.mark.asyncio
    async def test_target_that_never_answers_probes_is_inconclusive_not_clean(self, monkeypatch):
        """Regression test for the silent-failure bug Claude #1 confirmed:
        a target that answers controls but drops every probe used to be
        reported identically to a genuinely clean, fully-tested target."""
        import app.engine.scanners.sqli_scanner as mod

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("id", "")
            if value in ("vscan-control-18473", "42"):
                return httpx.Response(200, text="<html>normal baseline response</html>")
            raise httpx.TimeoutException("simulated stalled probe", request=request)

        _configure(monkeypatch, mod, handler)
        result = await SQLiScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["verification_status"] == "inconclusive_target_unresponsive"
        assert result.raw_data["probes_answered"] < result.raw_data["probes_attempted"]


class TestXSSScanner:
    @pytest.mark.asyncio
    async def test_reproduced_inline_script_context_is_possible_xss(self, monkeypatch):
        import app.engine.scanners.xss_scanner as mod

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=f"<html><body>Results: {value}</body></html>",
            )

        _configure(monkeypatch, mod, handler)
        result = await XSSScanner().run(_context())

        # A naively-reflecting target reproduces BOTH payload shapes (body
        # and attribute-breakout both land as real <script> elements here).
        assert len(result.findings) == 2
        categories = {f.category for f in result.findings}
        assert categories == {"xss_indicator", "xss_indicator_attribute_context"}
        assert all(f.severity == "medium" for f in result.findings)
        assert result.raw_data["per_context_results"]["body"]["reproduced"] is True
        assert result.raw_data["per_context_results"]["attribute_breakout"]["reproduced"] is True

    @pytest.mark.asyncio
    async def test_static_payload_present_in_controls_is_suppressed(self, monkeypatch):
        import app.engine.scanners.xss_scanner as mod

        # Patch the nonce so this fixture can deliberately contaminate controls.
        monkeypatch.setattr(mod.secrets, "token_hex", lambda size: "knownnonce")
        static = '<script>window.__vscan_xss_marker="knownnonce"</script>'

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"content-type": "text/html"}, text=f"<html>{static}</html>")

        _configure(monkeypatch, mod, handler)
        result = await XSSScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["per_context_results"]["body"]["control_contaminated"] is True
        assert result.raw_data["per_context_results"]["attribute_breakout"]["control_contaminated"] is True

    @pytest.mark.asyncio
    async def test_html_encoded_reflection_is_not_executable_context(self, monkeypatch):
        import app.engine.scanners.xss_scanner as mod

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "").replace("<", "&lt;").replace(">", "&gt;")
            return httpx.Response(200, headers={"content-type": "text/html"}, text=f"<html>{value}</html>")

        _configure(monkeypatch, mod, handler)
        result = await XSSScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_json_reflection_is_not_xss(self, monkeypatch):
        import app.engine.scanners.xss_scanner as mod

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            return httpx.Response(200, headers={"content-type": "application/json"}, json={"value": value})

        _configure(monkeypatch, mod, handler)
        result = await XSSScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_csp_that_blocks_inline_script_reduces_severity(self, monkeypatch):
        import app.engine.scanners.xss_scanner as mod

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            return httpx.Response(
                200,
                headers={"content-type": "text/html", "content-security-policy": "script-src 'self'"},
                text=f"<html><body>{value}</body></html>",
            )

        _configure(monkeypatch, mod, handler)
        result = await XSSScanner().run(_context())

        assert len(result.findings) == 2  # both contexts reproduce against this naive reflector
        assert all(f.severity == "low" for f in result.findings)
        assert all("inline CSP blocked: true" in (f.evidence or "") for f in result.findings)

    @pytest.mark.asyncio
    async def test_non_reproducible_reflection_is_suppressed(self, monkeypatch):
        import app.engine.scanners.xss_scanner as mod

        # Track reproduction attempts PER context label (body vs.
        # attribute-breakout) so this fixture genuinely stops reflecting
        # after the first attempt for BOTH payload shapes independently --
        # not just the one that happens to start with "<script>".
        seen_probe_values: set[str] = set()

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("q", "")
            is_probe = "<script>" in value and "window.__vscan_xss_marker" in value
            if is_probe:
                if value in seen_probe_values:
                    value = ""  # second request for this exact probe: suppress reflection
                else:
                    seen_probe_values.add(value)
            return httpx.Response(200, headers={"content-type": "text/html"}, text=f"<html>{value}</html>")

        _configure(monkeypatch, mod, handler)
        result = await XSSScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["per_context_results"]["body"]["reproduced"] is False
        assert result.raw_data["per_context_results"]["attribute_breakout"]["reproduced"] is False
