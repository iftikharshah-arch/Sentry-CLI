import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.robots_scanner import RobotsScanner


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


def _configure(monkeypatch, status=200, body="", content_type="text/plain"):
    import app.engine.scanners.robots_scanner as mod
    def handler(request):
        return httpx.Response(status, headers={"content-type": content_type}, text=body)
    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


class TestRobotsScanner:
    @pytest.mark.asyncio
    async def test_sensitive_names_are_inventory_not_findings(self, monkeypatch):
        body = "User-agent: *\nDisallow: /admin\nDisallow: /.env\nDisallow: /public\n"
        _configure(monkeypatch, body=body)
        result = await RobotsScanner().run(_context())

        assert result.raw_data["interesting_paths"] == ["/admin", "/.env"]
        assert result.raw_data["interesting_paths_classification"] == "informational_inventory_only"
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_disallow_does_not_claim_path_exists(self, monkeypatch):
        _configure(monkeypatch, body="User-agent: *\nDisallow: /database.sql\n")
        result = await RobotsScanner().run(_context())
        assert result.raw_data["interesting_paths"] == ["/database.sql"]
        assert "accessible" not in result.summary.lower()
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_200_html_fallback_is_not_valid_robots(self, monkeypatch):
        _configure(monkeypatch, body="<html><body>Home page</body></html>", content_type="text/html")
        result = await RobotsScanner().run(_context())
        assert result.raw_data["found"] is False
        assert result.raw_data["rejected_reason"] == "response_not_valid_robots_text"

    @pytest.mark.asyncio
    async def test_plain_text_without_user_agent_is_rejected(self, monkeypatch):
        _configure(monkeypatch, body="This is ordinary text")
        result = await RobotsScanner().run(_context())
        assert result.raw_data["found"] is False

    @pytest.mark.asyncio
    async def test_comments_and_allow_sitemap_are_parsed(self, monkeypatch):
        body = (
            "# policy\nUser-agent: *\nDisallow: /tmp # comment\n"
            "Allow: /tmp/public\nSitemap: https://example.com/sitemap.xml\n"
        )
        _configure(monkeypatch, body=body)
        result = await RobotsScanner().run(_context())
        assert result.raw_data["disallowed_paths"] == ["/tmp"]
        assert result.raw_data["allowed_paths"] == ["/tmp/public"]
        assert result.raw_data["sitemaps"] == ["https://example.com/sitemap.xml"]

    @pytest.mark.asyncio
    async def test_missing_robots(self, monkeypatch):
        _configure(monkeypatch, status=404)
        result = await RobotsScanner().run(_context())
        assert result.raw_data["found"] is False
