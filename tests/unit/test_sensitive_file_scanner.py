import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.sensitive_file_scanner import SensitiveFileScanner


def _configure(monkeypatch, handler):
    import app.config.settings as settings_mod
    import app.engine.scanners.sensitive_file_scanner as mod

    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)
    fast_settings = settings_mod.Settings(
        JWT_SECRET_KEY="test", DIRECTORY_SCANNER_DELAY_SECONDS=0.0, DIRECTORY_SCANNER_CONCURRENCY=10
    )
    monkeypatch.setattr(mod, "get_settings", lambda: fast_settings)


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


class TestSensitiveFileScanner:
    @pytest.mark.asyncio
    async def test_confirms_file_only_after_signature_and_repeat_request(self, monkeypatch):
        env_requests = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal env_requests
            if str(request.url).endswith("/.env"):
                env_requests += 1
                return httpx.Response(200, text="DB_PASSWORD=supersecret123\nAPP_ENV=production\n")
            return httpx.Response(404, text="Not found")

        _configure(monkeypatch, handler)
        result = await SensitiveFileScanner().run(_context())

        assert env_requests == 2
        assert len(result.findings) == 1
        assert result.findings[0].title == "Sensitive file exposure confirmed: .env"
        assert "environment-assignment structure" in result.findings[0].evidence
        assert "supersecret123" not in result.findings[0].evidence
        assert "supersecret123" not in result.findings[0].description
        assert "supersecret123" not in str(result.raw_data)

    @pytest.mark.asyncio
    async def test_suppresses_200_soft_404_responses(self, monkeypatch):
        fallback = "<html><head><title>University</title></head><body>Page not found</body></html>"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"content-type": "text/html"}, text=fallback)

        _configure(monkeypatch, handler)
        result = await SensitiveFileScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["found"] == []
        assert result.raw_data["rejected_soft_404_count"] == result.raw_data["checked_count"]

    @pytest.mark.asyncio
    async def test_rejects_200_html_even_when_it_differs_from_404_baseline(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            if "vscan-missing-" in str(request.url):
                return httpx.Response(404, text="Not found")
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<html>Home page</html>")

        _configure(monkeypatch, handler)
        result = await SensitiveFileScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["rejected_unverified_count"] == result.raw_data["checked_count"]

    @pytest.mark.asyncio
    async def test_rejects_non_reproducible_sensitive_response(self, monkeypatch):
        env_requests = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal env_requests
            if str(request.url).endswith("/.env"):
                env_requests += 1
                if env_requests == 1:
                    return httpx.Response(200, text="DB_PASSWORD=secret\nAPP_ENV=production\n")
                return httpx.Response(404, text="Not found")
            return httpx.Response(404, text="Not found")

        _configure(monkeypatch, handler)
        result = await SensitiveFileScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["rejected_unverified_count"] == 1

    @pytest.mark.asyncio
    async def test_rejects_status_200_without_file_signature(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            if "vscan-missing-" in str(request.url):
                return httpx.Response(404, text="Not found")
            return httpx.Response(200, text="ordinary text with no expected structure")

        _configure(monkeypatch, handler)
        result = await SensitiveFileScanner().run(_context())

        assert result.findings == []

    @pytest.mark.asyncio
    async def test_no_sensitive_files_found_produces_no_findings(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404)

        _configure(monkeypatch, handler)
        result = await SensitiveFileScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["found"] == []


class TestSensitiveFileScannerGitIndex:
    """
    Gatekeeper Phase 3 (HANDOFF_claude5_recon_fingerprinting.md section 2):
    regression tests for the confirmed dead-wordlist-entry gap. Before this
    fix, ".git/index" was probed on every scan but had no validator in
    _validate_content -- it could only ever end in "content_unverified",
    never "confirmed", no matter what the target returned. These tests
    exercise the new binary-signature validator directly, and confirm
    ".git/COMMIT_EDITMSG" (removed from SENSITIVE_FILES entirely -- see
    wordlists.py) is no longer probed at all.
    """

    @pytest.mark.asyncio
    async def test_real_git_index_signature_is_confirmed(self, monkeypatch):
        git_index_requests = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal git_index_requests
            if str(request.url).endswith("/.git/index"):
                git_index_requests += 1
                # Real git index files are binary; the leading "DIRC" magic
                # plus a plausible-looking binary tail is enough to exercise
                # the validator -- CappedResponse stores this as `text`
                # (decoded with errors="replace"), same as the existing
                # gzip-magic test elsewhere in this suite handles binary
                # bytes.
                body = "DIRC" + "\x00\x00\x00\x02" + "\x00\x00\x00\x05" + "\x00" * 60
                return httpx.Response(200, headers={"content-type": "application/octet-stream"}, text=body)
            return httpx.Response(404, text="Not found")

        _configure(monkeypatch, handler)
        result = await SensitiveFileScanner().run(_context())

        assert git_index_requests == 2
        matches = [f for f in result.findings if ".git/index" in f.title]
        assert len(matches) == 1
        assert "Git index binary signature" in matches[0].evidence
        assert matches[0].severity == "high"

    @pytest.mark.asyncio
    async def test_html_fallback_at_git_index_path_is_not_confirmed(self, monkeypatch):
        # A soft-404/catch-all page served at this path (no real .git
        # directory exposed) must not be mistaken for a real git index just
        # because the path guessed right and the server answered 200.
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("/.git/index"):
                return httpx.Response(200, headers={"content-type": "text/html"}, text="<html>Not Found</html>")
            return httpx.Response(404, text="Not found")

        _configure(monkeypatch, handler)
        result = await SensitiveFileScanner().run(_context())

        assert not any(".git/index" in f.title for f in result.findings)

    @pytest.mark.asyncio
    async def test_commit_editmsg_is_no_longer_probed(self, monkeypatch):
        requested_paths = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested_paths.append(str(request.url))
            return httpx.Response(404, text="Not found")

        _configure(monkeypatch, handler)
        await SensitiveFileScanner().run(_context())

        assert not any("COMMIT_EDITMSG" in path for path in requested_paths)
