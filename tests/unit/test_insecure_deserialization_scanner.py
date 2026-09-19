"""Unit tests for app/engine/scanners/insecure_deserialization_scanner.py.

[TIER 2 -- REASONED, NOT EXECUTED, NEEDS TIER 1 RE-VERIFICATION]
Written by hand-tracing the module against the httpx.MockTransport
pattern used elsewhere in tests/unit/. `httpx`/`pytest` were not
importable in this sandbox (no network access), so nothing here has
actually been run -- see
HANDOFF_claude2_ssti_xxe_deserialization.md for the full disclosure.

The module inspects `/` first (as `baseline`), then up to
`_MAX_PAGES_INSPECTED - 1` additional paths drawn from
`context.prior_results` (empty in every test here, so no extra pages
are inspected unless a test populates prior_results itself). Indicators
come from the `Set-Cookie` header and `<input type=hidden>` fields on
each inspected page.
"""

import base64

import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ModuleStatus, ScanContext
from app.engine.scanners.insecure_deserialization_scanner import InsecureDeserializationScanner


def _context(prior_results=None):
    return ScanContext(
        target_value="example.com",
        target_type="domain",
        resolved_ip="93.184.216.34",
        prior_results=prior_results or {},
    )


def _configure(monkeypatch, handler):
    import app.engine.scanners.insecure_deserialization_scanner as mod

    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)
    return mod


# A real Java native-serialization stream: STREAM_MAGIC (AC ED) +
# STREAM_VERSION (00 05) + a minimal valid TC_STRING object, so the
# byte pattern is genuinely well-formed, not an arbitrary blob that
# happens to start with the right 4 bytes.
_JAVA_STREAM = b"\xac\xed\x00\x05\x74\x00\x03abc"
_JAVA_STREAM_B64 = base64.b64encode(_JAVA_STREAM).decode("ascii")

_PHP_SESSION_VALUE = 'a:2:{i:0;s:5:"admin";i:1;b:1;}'


class TestDeserializationScannerJavaTruePositive:
    @pytest.mark.asyncio
    async def test_java_cookie_with_corroborating_error_signature_is_reported(self, monkeypatch):
        """Cookie decodes to Java STREAM_MAGIC; replaying the corrupted
        value produces a genuine ObjectInputStream-family exception
        string -- the strongest available black-box signal without
        sending an actual gadget chain."""

        def handler(request: httpx.Request) -> httpx.Response:
            cookie = request.headers.get("cookie", "")
            if "JSESSIONID=" in cookie and cookie.split("JSESSIONID=", 1)[1] != _JAVA_STREAM_B64:
                # This is the corrupted-replay probe request.
                return httpx.Response(
                    500, text="java.io.StreamCorruptedException: invalid stream header"
                )
            return httpx.Response(
                200,
                headers={"set-cookie": f"JSESSIONID={_JAVA_STREAM_B64}; Path=/"},
                text="<html>welcome</html>",
            )

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        matches = [f for f in result.findings if f.root_cause_key == "insecure_deserialization_java_native"]
        assert len(matches) == 1
        finding = matches[0]
        assert finding.verification_status == "suspected"
        assert finding.confidence == "medium"
        assert finding.severity == "medium"  # not Shiro-named cookie -> medium, not high
        assert finding.manual_verification_required is True
        assert "StreamCorruptedException" in finding.evidence

    @pytest.mark.asyncio
    async def test_shiro_style_cookie_name_raises_severity_to_high(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            cookie = request.headers.get("cookie", "")
            if "rememberMe=" in cookie and cookie.split("rememberMe=", 1)[1] != _JAVA_STREAM_B64:
                return httpx.Response(500, text="java.io.OptionalDataException")
            return httpx.Response(
                200,
                headers={"set-cookie": f"rememberMe={_JAVA_STREAM_B64}; Path=/"},
                text="<html>welcome</html>",
            )

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        matches = [f for f in result.findings if f.root_cause_key == "insecure_deserialization_java_native"]
        assert len(matches) == 1
        assert matches[0].severity == "high"
        assert "Shiro" in matches[0].description


class TestDeserializationScannerPHPTruePositive:
    @pytest.mark.asyncio
    async def test_php_cookie_with_corroborating_error_is_reported(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            cookie = request.headers.get("cookie", "")
            if "session_data=" in cookie and cookie.split("session_data=", 1)[1] != _PHP_SESSION_VALUE:
                return httpx.Response(200, text="Notice: unserialize(): Error at offset 3 of 30 bytes")
            return httpx.Response(
                200,
                headers={"set-cookie": f"session_data={_PHP_SESSION_VALUE}; Path=/"},
                text="<html>welcome</html>",
            )

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        matches = [f for f in result.findings if f.root_cause_key == "insecure_deserialization_php"]
        assert len(matches) == 1
        assert matches[0].verification_status == "suspected"
        assert matches[0].confidence == "medium"
        assert "unserialize" in matches[0].evidence.lower()


class TestDeserializationScannerPassiveOnly:
    @pytest.mark.asyncio
    async def test_dotnet_binaryformatter_cookie_is_passive_only_never_actively_probed(self, monkeypatch):
        """No active replay is attempted for .NET BinaryFormatter -- confirm
        the module reports it purely as a low-severity passive indicator
        and never sends a second, cookie-modified request for it."""
        dotnet_value = "AAEAAAD/////AQAAAAAAAAAEAQAAAA=="
        request_count = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            request_count["n"] += 1
            return httpx.Response(
                200,
                headers={"set-cookie": f"AppState={dotnet_value}; Path=/"},
                text="<html>welcome</html>",
            )

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        matches = [f for f in result.findings if f.root_cause_key == "insecure_deserialization_dotnet_binaryformatter"]
        assert len(matches) == 1
        assert matches[0].severity == "low"
        assert matches[0].verification_status == "unverified_indicator"
        assert "no safe" in matches[0].description.lower() or "no active" in matches[0].description.lower()
        # Only the single baseline GET to "/" -- no corrupted-replay probe.
        assert request_count["n"] == 1

    @pytest.mark.asyncio
    async def test_python_pickle_cookie_is_passive_only_never_actively_probed(self, monkeypatch):
        pickle_bytes = b"\x80\x04\x95\x00\x00\x00\x00\x00\x00\x00\x00\x8c\x03abc\x94."
        pickle_b64 = base64.b64encode(pickle_bytes).decode("ascii")
        request_count = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            request_count["n"] += 1
            return httpx.Response(
                200,
                headers={"set-cookie": f"state={pickle_b64}; Path=/"},
                text="<html>welcome</html>",
            )

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        matches = [f for f in result.findings if f.root_cause_key == "insecure_deserialization_python_pickle"]
        assert len(matches) == 1
        assert matches[0].severity == "low"
        assert request_count["n"] == 1


class TestDeserializationScannerFalsePositiveGuards:
    @pytest.mark.asyncio
    async def test_ordinary_opaque_cookie_produces_no_finding(self, monkeypatch):
        """A cookie that's just an opaque random session token (the
        overwhelmingly common case) must not be misclassified as any
        serialization format."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"set-cookie": "sessionid=9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c; Path=/"},
                text="<html>welcome</html>",
            )

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["indicators"] == []

    @pytest.mark.asyncio
    async def test_short_base64_looking_value_is_not_misclassified(self, monkeypatch):
        """_classify requires len(value) >= 8; short values (e.g. a 4-digit
        numeric cookie encoded coincidentally) must not slip through."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, headers={"set-cookie": "counter=Mg==; Path=/"}, text="<html>hi</html>"
            )

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        assert result.findings == []

    @pytest.mark.asyncio
    async def test_active_probe_producing_generic_error_does_not_upgrade_confidence(self, monkeypatch):
        """The corrupted-replay probe gets a response, but it's a generic
        500/'internal server error' page -- not one of the specific
        deserialization-library error signatures. Must fall back to the
        passive-only finding, not claim corroboration it doesn't have."""

        def handler(request: httpx.Request) -> httpx.Response:
            cookie = request.headers.get("cookie", "")
            if "JSESSIONID=" in cookie and cookie.split("JSESSIONID=", 1)[1] != _JAVA_STREAM_B64:
                return httpx.Response(500, text="Internal Server Error")
            return httpx.Response(
                200,
                headers={"set-cookie": f"JSESSIONID={_JAVA_STREAM_B64}; Path=/"},
                text="<html>welcome</html>",
            )

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        matches = [f for f in result.findings if f.root_cause_key == "insecure_deserialization_java_native"]
        assert len(matches) == 1
        assert matches[0].verification_status == "unverified_indicator"
        assert matches[0].confidence == "low"
        assert "no deserialization-specific" in matches[0].description

    @pytest.mark.asyncio
    async def test_probe_network_failure_degrades_gracefully_to_passive_finding(self, monkeypatch):
        """Unlike ssti_scanner.py's pre-fix behavior, this module's design
        already handles a failed active probe correctly: if the
        corrupted-replay request fails at the network level, it falls back
        to the passive (magic-byte-only) finding rather than silently
        reporting nothing at all. This test documents and locks in that
        this correct behavior actually holds."""

        def handler(request: httpx.Request) -> httpx.Response:
            cookie = request.headers.get("cookie", "")
            if "JSESSIONID=" in cookie and cookie.split("JSESSIONID=", 1)[1] != _JAVA_STREAM_B64:
                raise httpx.ConnectError("simulated network failure", request=request)
            return httpx.Response(
                200,
                headers={"set-cookie": f"JSESSIONID={_JAVA_STREAM_B64}; Path=/"},
                text="<html>welcome</html>",
            )

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        matches = [f for f in result.findings if f.root_cause_key == "insecure_deserialization_java_native"]
        assert len(matches) == 1
        # Downgraded to the honest passive-only claim, not silently dropped.
        assert matches[0].verification_status == "unverified_indicator"
        active_probe_records = [p for p in result.raw_data["active_probes"] if p["format"] == "java_native"]
        assert active_probe_records[0]["result"] == "no_response"


class TestDeserializationScannerHiddenFields:
    @pytest.mark.asyncio
    async def test_php_serialized_hidden_field_gets_no_active_probe(self, monkeypatch):
        """Hidden form fields can't be safely replayed with a GET-only
        scanner (there's no cookie channel to swap), so PHP/Java
        indicators found there must be passive-only, never actively
        probed."""

        def handler(request: httpx.Request) -> httpx.Response:
            # _PHP_SESSION_VALUE contains embedded double quotes (PHP's
            # serialize() string-length grammar), so the attribute itself
            # must be single-quoted here or the HTML would be malformed
            # and the extraction regex wouldn't match what a real browser
            # (or this module's own regex) would parse as the value.
            return httpx.Response(
                200,
                text=(
                    "<html><form>"
                    f"<input type='hidden' name='__state' value='{_PHP_SESSION_VALUE}'>"
                    "</form></html>"
                ),
            )

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        matches = [f for f in result.findings if f.root_cause_key == "insecure_deserialization_php"]
        assert len(matches) == 1
        assert matches[0].verification_status == "unverified_indicator"
        assert matches[0].parameter_name == "__state"
        assert "form field" in matches[0].description
        assert result.raw_data["active_probes"] == []


class TestDeserializationScannerUnreachableTarget:
    @pytest.mark.asyncio
    async def test_unreachable_baseline_reports_no_findings_not_a_crash(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("simulated network failure", request=request)

        _configure(monkeypatch, handler)
        result = await InsecureDeserializationScanner().run(_context())

        assert result.status == ModuleStatus.SUCCESS
        assert result.findings == []
        assert "No HTTP service reachable" in result.summary


class TestDeserializationScannerDeterminism:
    @pytest.mark.asyncio
    async def test_five_runs_against_static_target_are_identical(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            cookie = request.headers.get("cookie", "")
            if "JSESSIONID=" in cookie and cookie.split("JSESSIONID=", 1)[1] != _JAVA_STREAM_B64:
                return httpx.Response(500, text="java.io.StreamCorruptedException")
            return httpx.Response(
                200,
                headers={"set-cookie": f"JSESSIONID={_JAVA_STREAM_B64}; Path=/"},
                text="<html>welcome</html>",
            )

        _configure(monkeypatch, handler)

        finding_counts = []
        summaries = []
        for _ in range(5):
            result = await InsecureDeserializationScanner().run(_context())
            finding_counts.append(len(result.findings))
            summaries.append(result.summary)

        assert len(set(finding_counts)) == 1
        assert len(set(summaries)) == 1
        assert finding_counts[0] == 1
