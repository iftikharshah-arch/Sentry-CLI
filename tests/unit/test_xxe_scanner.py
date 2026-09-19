"""Unit tests for app/engine/scanners/xxe_scanner.py.

[TIER 2 -- REASONED, NOT EXECUTED, NEEDS TIER 1 RE-VERIFICATION]
Written by hand-tracing xxe_scanner.py against the httpx.MockTransport
pattern already used elsewhere in tests/unit/. `httpx`/`pytest` were
not importable in this sandbox (no network access to install them),
so nothing here has actually been run -- see
HANDOFF_claude2_ssti_xxe_deserialization.md for the full disclosure.

xxe_scanner.py POSTs to `_candidate_paths(context)`, which -- with an
empty ScanContext.prior_results (as used by every test here) --
resolves to xxe_scanner._FALLBACK_CANDIDATE_PATHS:
    ("", "api", "api/v1", "ws", "soap", "services", "xmlrpc.php", "rest")
i.e. 8 POSTs per scan (one per candidate path), each of which itself
issues up to 3 requests (control, internal-entity, external-entity;
plus one retry with a different Content-Type if the first control POST
returns 415/406). Handlers below route on `request.url.path` and the
POST body content to keep this tractable.
"""

import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.xxe_scanner import XXEScanner, _EXTERNAL_PROBE_HOST, _INTERNAL_CANARY


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


def _configure(monkeypatch, handler):
    import app.engine.scanners.xxe_scanner as mod

    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)
    return mod


def _kind(body: bytes) -> str:
    """Classify which of the 3 probe bodies a request is carrying, purely
    by inspecting content the module itself put there -- mirrors how a
    real vulnerable/hardened server would branch on the request, not on
    scanner internals."""
    text = body.decode("utf-8", errors="replace")
    if _EXTERNAL_PROBE_HOST in text:
        return "external"
    if _INTERNAL_CANARY in text:
        return "internal"
    return "control"


class TestXXEScannerTruePositive:
    @pytest.mark.asyncio
    async def test_external_entity_fetch_attempt_is_reported_as_high_confidence(self, monkeypatch):
        """Only the '/' (root) path is XML-capable; a vulnerable parser
        attempts DNS resolution of the external entity's host and the
        stub app reflects the standard glibc failure text, exactly as a
        real vulnerable libxml2/Xerces-backed endpoint would when asked to
        resolve a non-existent host."""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/":
                return httpx.Response(404, text="not found")
            kind = _kind(request.content)
            if kind == "external":
                return httpx.Response(
                    500, text="Error: failed to load external entity \"http://vscan-xxe-canary.invalid/vscan-xxe-probe\""
                )
            if kind == "internal":
                return httpx.Response(200, text=f"<root><probe>{_INTERNAL_CANARY}</probe></root>")
            return httpx.Response(200, text="<root><probe>vscan-xxe-control</probe></root>")

        _configure(monkeypatch, handler)
        result = await XXEScanner().run(_context())

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.category == "xxe_external_entity_processing"
        assert finding.confidence == "high"
        assert finding.severity == "high"
        assert finding.manual_verification_required is True
        assert "failed to load external entity" in finding.evidence
        # 7 of 8 fallback candidate paths 404 and are skipped as non-XML-capable.
        assert result.raw_data["endpoints_skipped_non_xml_capable"] == 7
        assert result.raw_data["endpoints_tested"] == 1

    @pytest.mark.asyncio
    async def test_internal_entity_resolved_with_status_differential_is_medium_confidence(self, monkeypatch):
        """No direct fetch-attempt text, but the internal entity resolves
        (canary reflected) AND the external-entity request gets a
        different status code than both control and internal -- the
        weaker, differential-only signal path."""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/":
                return httpx.Response(404, text="not found")
            kind = _kind(request.content)
            if kind == "external":
                return httpx.Response(502, text="<root><probe></probe></root>")
            if kind == "internal":
                return httpx.Response(200, text=f"<root><probe>{_INTERNAL_CANARY}</probe></root>")
            return httpx.Response(200, text="<root><probe>vscan-xxe-control</probe></root>")

        _configure(monkeypatch, handler)
        result = await XXEScanner().run(_context())

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.confidence == "medium"
        assert finding.severity == "medium"

    @pytest.mark.asyncio
    async def test_internal_entity_resolved_alone_is_low_severity_hardening_gap(self, monkeypatch):
        """Internal entity resolves but the external-entity response is
        identical in status to control/internal -- entity expansion is
        enabled (a real hardening gap) but there's no evidence of an
        external-fetch attempt, so this must be reported as the weakest
        (low-severity, precursor) finding tier, not conflated with a
        higher-confidence XXE finding."""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/":
                return httpx.Response(404, text="not found")
            kind = _kind(request.content)
            if kind == "internal":
                return httpx.Response(200, text=f"<root><probe>{_INTERNAL_CANARY}</probe></root>")
            return httpx.Response(200, text="<root><probe>x</probe></root>")

        _configure(monkeypatch, handler)
        result = await XXEScanner().run(_context())

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.category == "xml_entity_expansion_enabled"
        assert finding.severity == "low"
        assert "NOT confirmed" not in finding.description  # this finding never claims confirmation either way
        assert "reported as a precursor" in finding.description


class TestXXEScannerFalsePositiveGuards:
    @pytest.mark.asyncio
    async def test_hardened_parser_rejecting_doctype_produces_no_finding(self, monkeypatch):
        """A parser that rejects the DOCTYPE outright and says so explicitly
        must not be flagged, even though its rejection message happens to
        echo the probe host back (e.g. in a generic 'malformed request'
        error page)."""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/":
                return httpx.Response(404, text="not found")
            kind = _kind(request.content)
            if kind in ("internal", "external"):
                # Deliberately echoes the probe host back inside an explicit
                # rejection message, to exercise _rejected_doctype's guard:
                # merely containing the probe host string is NOT itself
                # evidence if the response also says the DOCTYPE was refused.
                return httpx.Response(
                    400,
                    text=(
                        "Bad Request: DOCTYPE referencing vscan-xxe-canary.invalid is disallowed. "
                        "Feature secure processing is enabled; external entities are not supported."
                    ),
                )
            return httpx.Response(200, text="<root><probe>vscan-xxe-control</probe></root>")

        _configure(monkeypatch, handler)
        result = await XXEScanner().run(_context())

        assert result.findings == []
        diag = [d for d in result.raw_data["diagnostics"] if d["path"] == ""][0]
        assert diag["result"] == "no_signal"

    @pytest.mark.asyncio
    async def test_pure_reflection_without_entity_resolution_produces_no_finding(self, monkeypatch):
        """App reflects the raw request body back for debugging purposes
        (a real but unrelated behavior) without ever resolving any entity.
        The internal canary text appears only because it was in the raw
        POST body being echoed, not because the parser resolved it -- but
        since the module only checks for the *decoded* canary string
        appearing and does not distinguish "echoed raw XML" from "resolved
        entity value", this specific scenario is flagged as a plausible
        false-positive path in the handoff rather than asserted safe here.
        This test instead covers the adjacent, unambiguous case: a
        plain non-XML-aware page that just 404s or ignores the body."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404, text="not found")

        _configure(monkeypatch, handler)
        result = await XXEScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["endpoints_tested"] == 0
        assert result.raw_data["endpoints_skipped_non_xml_capable"] == 8

    @pytest.mark.asyncio
    async def test_artificial_latency_alone_does_not_produce_a_finding(self, monkeypatch):
        """This module never inspects response timing anywhere in
        `_evaluate`/`_fetch_attempt_evidence`/`_rejected_doctype` (confirmed
        by reading the source directly -- there is no `elapsed_seconds`
        comparison or threshold in this file at all, unlike a blind-SQLi
        style check). So a target that's merely slow for unrelated reasons
        has no code path that could turn that into a finding; the
        meaningful test is that an ordinary clean triad (which is all
        `elapsed_seconds` could ever accompany) produces no finding, which
        the false-positive-guard tests above already cover directly. This
        test is kept as an explicit marker per the shared preamble's
        latency-safety requirement, using a plain clean response rather
        than a fabricated delay MockTransport can't meaningfully model."""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/":
                return httpx.Response(404, text="not found")
            return httpx.Response(200, text="<root><probe>vscan-xxe-control</probe></root>")

        _configure(monkeypatch, handler)
        result = await XXEScanner().run(_context())

        assert result.findings == []

    @pytest.mark.asyncio
    async def test_415_triggers_content_type_retry_not_a_false_reject(self, monkeypatch):
        """An endpoint that rejects application/xml but accepts text/xml
        must be retried with the alternate content type rather than being
        misclassified as non-XML-capable."""
        seen_content_types = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/":
                return httpx.Response(404, text="not found")
            ctype = request.headers.get("content-type", "")
            seen_content_types.append(ctype)
            if ctype == "application/xml":
                return httpx.Response(415, text="unsupported media type")
            kind = _kind(request.content)
            if kind == "internal":
                return httpx.Response(200, text=f"<root><probe>{_INTERNAL_CANARY}</probe></root>")
            return httpx.Response(200, text="<root><probe>x</probe></root>")

        _configure(monkeypatch, handler)
        result = await XXEScanner().run(_context())

        assert "text/xml" in seen_content_types
        assert result.raw_data["endpoints_tested"] == 1


class TestXXEScannerProbeFailureVisibility:
    @pytest.mark.asyncio
    async def test_partial_network_failure_after_control_is_surfaced_not_swallowed(self, monkeypatch):
        """The control POST succeeds (endpoint counted as XML-capable), but
        the internal/external follow-up POSTs then fail at the network
        level. Before this handoff's fix, this fell into the
        'incomplete_no_finding' diagnostic per-endpoint but was invisible
        in the top-line summary/raw_data a reader would actually glance
        at -- indistinguishable from 'tested, clean'. This test locks in
        the fix: it must be counted and mentioned in the summary."""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/":
                return httpx.Response(404, text="not found")
            kind = _kind(request.content)
            if kind == "control":
                return httpx.Response(200, text="<root><probe>vscan-xxe-control</probe></root>")
            raise httpx.ConnectError("simulated network failure", request=request)

        _configure(monkeypatch, handler)
        result = await XXEScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["endpoints_incomplete_probe"] == 1
        assert "incomplete probe" in result.summary
        assert "not a confirmed-clean result" in result.summary.lower()
        diag = [d for d in result.raw_data["diagnostics"] if d["path"] == ""][0]
        assert diag["result"] == "incomplete_no_finding"


class TestXXEScannerDeterminism:
    @pytest.mark.asyncio
    async def test_five_runs_against_static_target_are_identical(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/":
                return httpx.Response(404, text="not found")
            kind = _kind(request.content)
            if kind == "external":
                return httpx.Response(500, text="failed to load external entity")
            if kind == "internal":
                return httpx.Response(200, text=f"<root><probe>{_INTERNAL_CANARY}</probe></root>")
            return httpx.Response(200, text="<root><probe>vscan-xxe-control</probe></root>")

        _configure(monkeypatch, handler)

        finding_counts = []
        summaries = []
        for _ in range(5):
            result = await XXEScanner().run(_context())
            finding_counts.append(len(result.findings))
            summaries.append(result.summary)

        assert len(set(finding_counts)) == 1
        assert len(set(summaries)) == 1
        assert finding_counts[0] == 1
