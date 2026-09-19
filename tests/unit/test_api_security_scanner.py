import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ModuleStatus, ScanContext
from app.engine.scanners.api_security_scanner import APISecurityScanner


def _mock_client(path_responses: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path.lstrip("/")
        if path in path_responses:
            status, headers, body = path_responses[path]
            return httpx.Response(status, headers=headers, text=body)
        return httpx.Response(404, headers={"content-type": "text/html"}, text="Not Found")

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


class TestAPISecurityScanner:
    @pytest.mark.asyncio
    async def test_valid_openapi_document_is_reported_as_informational(self, monkeypatch):
        import app.engine.scanners.api_security_scanner as mod

        document = '{"openapi":"3.0.0","info":{"title":"Example","version":"1"},"paths":{"/users":{}}}'
        monkeypatch.setattr(
            mod,
            "make_client",
            lambda: _mock_client({"swagger.json": (200, {"content-type": "application/json"}, document)}),
        )
        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        result = await APISecurityScanner().run(_context())
        doc_findings = [f for f in result.findings if f.category == "exposed_api_documentation"]

        assert result.status == ModuleStatus.SUCCESS
        assert len(doc_findings) == 1
        assert doc_findings[0].severity == "info"
        assert "paths=1" in doc_findings[0].evidence

    @pytest.mark.asyncio
    async def test_rejects_200_html_fallback_for_every_api_path(self, monkeypatch):
        import app.engine.scanners.api_security_scanner as mod

        fallback = "<html><head><title>University</title></head><body>Welcome to WordPress</body></html>"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"content-type": "text/html"}, text=fallback)

        monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        result = await APISecurityScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["rejected_soft_404_count"] == len(result.raw_data["checked_doc_paths"])

    @pytest.mark.asyncio
    async def test_rejects_json_without_openapi_structure(self, monkeypatch):
        import app.engine.scanners.api_security_scanner as mod

        monkeypatch.setattr(
            mod,
            "make_client",
            lambda: _mock_client({"openapi.json": (200, {"content-type": "application/json"}, '{"message":"hello"}')}),
        )
        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        result = await APISecurityScanner().run(_context())

        assert not any(f.category == "exposed_api_documentation" for f in result.findings)
        assert result.raw_data["rejected_invalid_response_count"] == 1

    @pytest.mark.asyncio
    async def test_graphql_requires_protocol_consistent_json_response(self, monkeypatch):
        import app.engine.scanners.api_security_scanner as mod

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/graphql" and request.url.params.get("query") == "{__typename}":
                return httpx.Response(
                    200, headers={"content-type": "application/json"}, text='{"data":{"__typename":"Query"}}'
                )
            return httpx.Response(404, text="Not Found")

        monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        result = await APISecurityScanner().run(_context())
        graphql = [f for f in result.findings if "GraphQL" in f.title]

        assert len(graphql) == 1
        assert "__typename=Query" in graphql[0].evidence

    @pytest.mark.asyncio
    async def test_graphql_html_page_is_not_endpoint_evidence(self, monkeypatch):
        import app.engine.scanners.api_security_scanner as mod

        monkeypatch.setattr(
            mod,
            "make_client",
            lambda: _mock_client({"graphql": (200, {"content-type": "text/html"}, "<html>GraphQL</html>")}),
        )
        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        result = await APISecurityScanner().run(_context())
        assert not any("GraphQL" in f.title for f in result.findings)

    @pytest.mark.asyncio
    async def test_python_traceback_in_error_page_is_reported(self, monkeypatch):
        import app.engine.scanners.api_security_scanner as mod

        def handler(request: httpx.Request) -> httpx.Response:
            if "this-path-should-not-exist" in str(request.url):
                return httpx.Response(
                    500,
                    text='Traceback (most recent call last):\n  File "/app/main.py", line 10\nKeyError',
                )
            return httpx.Response(404, text="Not Found")

        monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        result = await APISecurityScanner().run(_context())
        disclosure = [f for f in result.findings if f.category == "information_disclosure_error_page"]

        assert len(disclosure) == 1
        assert "Python traceback" in disclosure[0].evidence

    @pytest.mark.asyncio
    async def test_no_findings_when_nothing_exposed(self, monkeypatch):
        import app.engine.scanners.api_security_scanner as mod

        monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: _mock_client({}))
        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        result = await APISecurityScanner().run(_context())
        assert result.findings == []
