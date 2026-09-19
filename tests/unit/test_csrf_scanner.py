import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext
from app.engine.scanners.csrf_scanner import CSRFScanner


def _context(prior_results=None):
    return ScanContext(
        target_value="example.com",
        target_type="domain",
        resolved_ip="93.184.216.34",
        prior_results=prior_results or {},
    )


def _configure(monkeypatch, handler):
    import app.engine.scanners.csrf_scanner as mod

    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


_VULNERABLE_FORM = (
    '<html><body><form method="POST" action="/transfer">'
    '<input type="text" name="amount">'
    '<input type="hidden" name="to_account">'
    "</form></body></html>"
)

_PROTECTED_FORM = (
    '<html><body><form method="post" action="/transfer">'
    '<input type="hidden" name="csrf_token" value="abc123">'
    '<input type="text" name="amount">'
    "</form></body></html>"
)


class TestCSRFScanner:
    @pytest.mark.asyncio
    async def test_post_form_without_token_is_flagged(self, monkeypatch):
        def handler(request):
            return httpx.Response(200, headers={"content-type": "text/html", "set-cookie": "sessionid=abc; Path=/"}, text=_VULNERABLE_FORM)

        _configure(monkeypatch, handler)
        result = await CSRFScanner().run(_context())

        assert result.status == ModuleStatus.SUCCESS
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.category == "csrf_protection_missing"
        assert finding.severity == "medium"
        assert finding.verification_status == "unverified"
        assert finding.manual_verification_required is True
        assert finding.affected_url == "https://example.com/transfer"

    @pytest.mark.asyncio
    async def test_samesite_strict_cookie_lowers_severity(self, monkeypatch):
        def handler(request):
            return httpx.Response(
                200,
                headers={"content-type": "text/html", "set-cookie": "sessionid=abc; Path=/; SameSite=Strict"},
                text=_VULNERABLE_FORM,
            )

        _configure(monkeypatch, handler)
        result = await CSRFScanner().run(_context())

        assert len(result.findings) == 1
        assert result.findings[0].severity == "low"
        assert result.findings[0].confidence == "low"

    @pytest.mark.asyncio
    async def test_form_with_token_field_is_not_flagged(self, monkeypatch):
        def handler(request):
            return httpx.Response(200, headers={"content-type": "text/html"}, text=_PROTECTED_FORM)

        _configure(monkeypatch, handler)
        result = await CSRFScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["post_forms_seen"] == 1

    @pytest.mark.asyncio
    async def test_get_form_is_ignored(self, monkeypatch):
        html = '<html><body><form method="get" action="/search"><input name="q"></form></body></html>'

        def handler(request):
            return httpx.Response(200, headers={"content-type": "text/html"}, text=html)

        _configure(monkeypatch, handler)
        result = await CSRFScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["post_forms_seen"] == 0

    @pytest.mark.asyncio
    async def test_self_closing_input_tags_are_parsed(self, monkeypatch):
        html = '<html><body><form method="post" action="/x"><input type="hidden" name="amount" /></form></body></html>'

        def handler(request):
            return httpx.Response(200, headers={"content-type": "text/html"}, text=html)

        _configure(monkeypatch, handler)
        result = await CSRFScanner().run(_context())

        assert len(result.findings) == 1

    @pytest.mark.asyncio
    async def test_malformed_html_does_not_crash(self, monkeypatch):
        html = '<html><body><form method="post" action="/x"><input type="hidden" name="amt"'

        def handler(request):
            return httpx.Response(200, headers={"content-type": "text/html"}, text=html)

        _configure(monkeypatch, handler)
        result = await CSRFScanner().run(_context())

        assert result.status == ModuleStatus.SUCCESS

    @pytest.mark.asyncio
    async def test_non_html_content_type_is_skipped(self, monkeypatch):
        def handler(request):
            return httpx.Response(200, headers={"content-type": "application/json"}, text="{}")

        _configure(monkeypatch, handler)
        result = await CSRFScanner().run(_context())

        assert result.raw_data["pages_checked"] == 0
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_reuses_directory_scanner_prior_results_for_extra_pages(self, monkeypatch):
        pages = {
            "/": "<html></html>",
            "/admin": '<html><body><form method="post" action="/admin/delete"><input name="id"></form></body></html>',
        }

        def handler(request):
            html = pages.get(request.url.path, "<html></html>")
            return httpx.Response(200, headers={"content-type": "text/html"}, text=html)

        _configure(monkeypatch, handler)
        prior = {
            "directory_scanner": ModuleResult(
                module_name="directory_scanner",
                status=ModuleStatus.SUCCESS,
                raw_data={"found": [{"path": "admin"}]},
            )
        }
        result = await CSRFScanner().run(_context(prior_results=prior))

        assert result.raw_data["pages_checked"] == 2
        assert len(result.findings) == 1
        assert result.findings[0].affected_url == "https://example.com/admin/delete"

    @pytest.mark.asyncio
    async def test_duplicate_action_across_pages_is_deduplicated(self, monkeypatch):
        html = '<html><body><form method="post" action="/transfer"><input name="amount"></form></body></html>'

        def handler(request):
            return httpx.Response(200, headers={"content-type": "text/html"}, text=html)

        _configure(monkeypatch, handler)
        prior = {
            "directory_scanner": ModuleResult(
                module_name="directory_scanner",
                status=ModuleStatus.SUCCESS,
                raw_data={"found": [{"path": "page2"}]},
            )
        }
        result = await CSRFScanner().run(_context(prior_results=prior))

        # Same action URL appears on both pages -- must be reported once.
        assert len(result.findings) == 1
