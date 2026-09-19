import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.directory_scanner import DirectoryScanner


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


def _configure(monkeypatch, handler):
    import app.config.settings as settings_mod
    import app.engine.scanners.directory_scanner as mod

    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)
    settings = settings_mod.Settings(
        JWT_SECRET_KEY="test", DIRECTORY_SCANNER_DELAY_SECONDS=0.0, DIRECTORY_SCANNER_CONCURRENCY=10
    )
    monkeypatch.setattr(mod, "get_settings", lambda: settings)


class TestDirectoryScanner:
    @pytest.mark.asyncio
    async def test_records_distinct_accessible_and_forbidden_paths_without_findings(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/admin":
                return httpx.Response(200, text="admin login")
            if request.url.path == "/backup":
                return httpx.Response(403, text="backup access forbidden")
            return httpx.Response(404, text="not found")

        _configure(monkeypatch, handler)
        result = await DirectoryScanner().run(_context())
        by_path = {entry["path"]: entry for entry in result.raw_data["found"]}

        assert by_path["admin"]["classification"] == "accessible"
        assert by_path["backup"]["classification"] == "access_forbidden"
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_suppresses_200_soft_404_for_every_path(self, monkeypatch):
        fallback = "<html><title>University</title><body>Page not found</body></html>"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"content-type": "text/html"}, text=fallback)

        _configure(monkeypatch, handler)
        result = await DirectoryScanner().run(_context())

        assert result.raw_data["found"] == []
        assert result.raw_data["suppressed_baseline_matches"] == result.raw_data["checked_count"]

    @pytest.mark.asyncio
    async def test_suppresses_blanket_403_waf_response(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(403, text="Request blocked by security policy")

        _configure(monkeypatch, handler)
        result = await DirectoryScanner().run(_context())
        assert result.raw_data["found"] == []

    @pytest.mark.asyncio
    async def test_confirms_structured_directory_listing_twice(self, monkeypatch):
        listing = """
        <html><head><title>Index of /backup</title></head><body>
        <h1>Index of /backup</h1>
        <a href="../">Parent Directory</a>
        <a href="one.sql">one.sql</a> 12-Jan-2026 10 KB
        <a href="two.zip">two.zip</a> 13-Jan-2026 2 MB
        </body></html>
        """

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/backup":
                return httpx.Response(200, headers={"content-type": "text/html"}, text=listing)
            return httpx.Response(404, text="not found")

        _configure(monkeypatch, handler)
        result = await DirectoryScanner().run(_context())

        assert len(result.findings) == 1
        assert result.findings[0].category == "directory_listing_enabled"
        assert result.raw_data["directory_listings"][0]["verification_status"] == "reproduced"

    @pytest.mark.asyncio
    async def test_index_of_phrase_without_listing_structure_is_not_finding(self, monkeypatch):
        article = "<html><title>Index of / examples</title><body>Documentation article</body></html>"

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/docs":
                return httpx.Response(200, headers={"content-type": "text/html"}, text=article)
            return httpx.Response(404, text="not found")

        _configure(monkeypatch, handler)
        result = await DirectoryScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_catch_all_redirect_is_suppressed(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"location": "/login"})

        _configure(monkeypatch, handler)
        result = await DirectoryScanner().run(_context())
        assert result.raw_data["found"] == []
