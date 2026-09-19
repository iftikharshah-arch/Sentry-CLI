import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.ssrf_scanner import SSRFScanner


def _context(prior_results=None):
    return ScanContext(
        target_value="example.com",
        target_type="domain",
        resolved_ip="93.184.216.34",
        prior_results=prior_results or {},
    )


def _configure(monkeypatch, handler):
    import app.engine.scanners.ssrf_scanner as mod
    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


class TestSSRFScanner:
    @pytest.mark.asyncio
    async def test_reproducibly_live_reflection_is_confirmed(self, monkeypatch):
        uuids = iter(["11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"])

        def handler(request):
            value = request.url.params.get("url")
            if value == "https://httpbin.org/uuid":
                return httpx.Response(200, json={"uuid": next(uuids)})
            return httpx.Response(200, text="ordinary page")

        _configure(monkeypatch, handler)
        result = await SSRFScanner().run(_context())

        matches = [f for f in result.findings if f.parameter_name == "url"]
        assert len(matches) == 1
        assert matches[0].verification_status == "confirmed"
        assert matches[0].confidence == "high"
        assert matches[0].manual_verification_required is False

    @pytest.mark.asyncio
    async def test_scanner_never_directly_requests_probe_host(self, monkeypatch):
        def handler(request):
            if request.url.host == "httpbin.org":
                raise AssertionError("scanner must never connect to the probe host directly")
            return httpx.Response(200, text="ordinary page")

        _configure(monkeypatch, handler)
        result = await SSRFScanner().run(_context())
        assert result.status.value == "success"

    @pytest.mark.asyncio
    async def test_static_echo_of_submitted_url_is_not_confirmed(self, monkeypatch):
        # App merely reflects the submitted URL text verbatim -- no UUID
        # pattern is present in "https://httpbin.org/uuid" itself, so
        # this must NOT be treated as evidence.
        def handler(request):
            value = request.url.params.get("url", "")
            if value:
                return httpx.Response(200, text=f"You submitted: {value}")
            return httpx.Response(200, text="ordinary page")

        _configure(monkeypatch, handler)
        result = await SSRFScanner().run(_context())
        content_findings = [f for f in result.findings if f.detection_method and "Non-blind" in f.detection_method]
        assert content_findings == []

    @pytest.mark.asyncio
    async def test_static_repeated_value_is_downgraded_to_potential(self, monkeypatch):
        # Same UUID both times -- e.g. cached response. Should be
        # reported as potential/medium, never confirmed/high.
        def handler(request):
            value = request.url.params.get("url")
            if value == "https://httpbin.org/uuid":
                return httpx.Response(200, json={"uuid": "33333333-3333-3333-3333-333333333333"})
            return httpx.Response(200, text="ordinary page")

        _configure(monkeypatch, handler)
        result = await SSRFScanner().run(_context())
        matches = [f for f in result.findings if f.parameter_name == "url"]
        assert len(matches) == 1
        assert matches[0].verification_status == "potential"
        assert matches[0].confidence == "medium"
        assert matches[0].manual_verification_required is True

    @pytest.mark.asyncio
    async def test_baseline_uuid_is_not_treated_as_evidence(self, monkeypatch):
        # The page always contains this UUID regardless of input --
        # must be excluded via the baseline check.
        baseline_uuid = "44444444-4444-4444-4444-444444444444"

        def handler(request):
            return httpx.Response(200, text=f"build-id: {baseline_uuid}")

        _configure(monkeypatch, handler)
        result = await SSRFScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_clean_target_has_no_findings(self, monkeypatch):
        _configure(monkeypatch, lambda request: httpx.Response(200, text="ordinary page"))
        result = await SSRFScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_uses_prior_results_discovered_endpoints(self, monkeypatch):
        seen_paths = set()

        def handler(request):
            seen_paths.add(request.url.path)
            return httpx.Response(200, text="ordinary page")

        _configure(monkeypatch, handler)
        prior = {
            "directory_scanner": type(
                "R", (), {"raw_data": {"found": [{"path": "api/webhook"}]}}
            )(),
        }
        await SSRFScanner().run(_context(prior_results=prior))
        assert "/api/webhook" in seen_paths

    @pytest.mark.asyncio
    async def test_never_constructs_private_or_metadata_probe_values(self, monkeypatch):
        forbidden_substrings = ("169.254.169.254", "metadata.google", "127.0.0.1", "localhost", "10.0.0", "192.168.")
        seen_values = []

        def handler(request):
            for value in request.url.params.values():
                seen_values.append(value)
            return httpx.Response(200, text="ordinary page")

        _configure(monkeypatch, handler)
        await SSRFScanner().run(_context())
        for value in seen_values:
            for forbidden in forbidden_substrings:
                assert forbidden not in value
