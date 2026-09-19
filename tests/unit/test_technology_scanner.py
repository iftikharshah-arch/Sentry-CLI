import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.technology_scanner import TechnologyScanner


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


def _configure(monkeypatch, headers=None, body="<html></html>"):
    import app.engine.scanners.technology_scanner as mod

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers=headers or {}, text=body)

    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


class TestTechnologyScanner:
    @pytest.mark.asyncio
    async def test_server_header_has_provenance_but_is_not_alone_cve_eligible(self, monkeypatch):
        _configure(monkeypatch, {"server": "nginx/1.18.0"})
        result = await TechnologyScanner().run(_context())
        nginx = next(t for t in result.raw_data["technologies"] if t["name"] == "nginx")

        assert nginx["version"] == "1.18.0"
        assert nginx["confidence"] == "medium"
        assert nginx["sources"] == ["server_header"]
        assert nginx["cve_eligible"] is False

    @pytest.mark.asyncio
    async def test_two_wordpress_markers_raise_confidence(self, monkeypatch):
        body = '<link href="/wp-content/a.css"><script src="/wp-includes/b.js"></script>'
        _configure(monkeypatch, body=body)
        result = await TechnologyScanner().run(_context())
        wordpress = next(t for t in result.raw_data["technologies"] if t["name"] == "WordPress")

        assert wordpress["confidence"] == "high"
        assert len(wordpress["signals"]) == 2
        assert wordpress["cve_eligible"] is False  # no version was observed

    @pytest.mark.asyncio
    async def test_single_body_substring_is_low_confidence_candidate(self, monkeypatch):
        _configure(monkeypatch, body='<link href="/wp-content/a.css">')
        result = await TechnologyScanner().run(_context())
        wordpress = next(t for t in result.raw_data["technologies"] if t["name"] == "WordPress")
        assert wordpress["confidence"] == "low"

    @pytest.mark.asyncio
    async def test_generic_csrf_cookie_does_not_claim_django(self, monkeypatch):
        _configure(monkeypatch, {"set-cookie": "csrftoken=abc; Path=/"})
        result = await TechnologyScanner().run(_context())
        assert not any(t["name"] == "Django" for t in result.raw_data["technologies"])

    @pytest.mark.asyncio
    async def test_cookie_name_is_exact_not_substring(self, monkeypatch):
        _configure(monkeypatch, {"set-cookie": "myphpsessidbackup=value; Path=/"})
        result = await TechnologyScanner().run(_context())
        assert not any(t["name"] == "PHP" for t in result.raw_data["technologies"])

    @pytest.mark.asyncio
    async def test_exact_php_session_cookie_is_candidate(self, monkeypatch):
        _configure(monkeypatch, {"set-cookie": "PHPSESSID=value; Path=/"})
        result = await TechnologyScanner().run(_context())
        php = next(t for t in result.raw_data["technologies"] if t["name"] == "PHP")
        assert php["confidence"] == "low"
        assert php["version"] is None

    @pytest.mark.asyncio
    async def test_jquery_requires_script_or_link_asset_shape(self, monkeypatch):
        _configure(monkeypatch, body='<p>Documentation mentions jquery-3.6.0 but loads nothing.</p>')
        result = await TechnologyScanner().run(_context())
        assert not any(t["name"] == "jQuery" for t in result.raw_data["technologies"])

    @pytest.mark.asyncio
    async def test_jquery_asset_version_is_medium_not_cve_eligible(self, monkeypatch):
        _configure(monkeypatch, body='<script src="/js/jquery-3.6.0.min.js"></script>')
        result = await TechnologyScanner().run(_context())
        jquery = next(t for t in result.raw_data["technologies"] if t["name"] == "jQuery")
        assert jquery["version"] == "3.6.0"
        assert jquery["confidence"] == "medium"
        assert jquery["cve_eligible"] is False

    @pytest.mark.asyncio
    async def test_no_signatures_is_empty(self, monkeypatch):
        _configure(monkeypatch)
        result = await TechnologyScanner().run(_context())
        assert result.raw_data["technologies"] == []
