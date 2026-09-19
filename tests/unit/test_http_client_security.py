from types import SimpleNamespace

import httpx
import pytest

import app.engine.scanners.http_client as shared_http
from app.engine.security.target_validation import TargetType, ValidatedTarget


@pytest.fixture
def safe_http(monkeypatch):
    async def validate(host: str) -> ValidatedTarget:
        return ValidatedTarget(host, TargetType.DOMAIN, "93.184.216.34")

    monkeypatch.setattr(shared_http, "revalidate_before_connect", validate)
    monkeypatch.setattr(
        shared_http,
        "get_settings",
        lambda: SimpleNamespace(
            SCANNER_HTTP_TIMEOUT_SECONDS=2,
            SCANNER_HTTP_MAX_RESPONSE_BYTES=8,
        ),
    )


@pytest.mark.asyncio
async def test_cross_origin_redirect_is_not_followed(safe_http):
    requested = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://127.0.0.1/admin"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await shared_http.safe_get(client, "https://public.example/start")

    assert result is None
    assert requested == ["https://public.example/start"]


@pytest.mark.asyncio
async def test_same_origin_redirect_is_revalidated_and_followed(safe_http, monkeypatch):
    validated = []

    async def validate(host: str) -> ValidatedTarget:
        validated.append(host)
        return ValidatedTarget(host, TargetType.DOMAIN, "93.184.216.34")

    monkeypatch.setattr(shared_http, "revalidate_before_connect", validate)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "/final"})
        return httpx.Response(200, content=b"ok")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await shared_http.safe_get(client, "https://public.example/start")

    assert result is not None and result.status_code == 200
    assert validated == ["public.example", "public.example"]


@pytest.mark.asyncio
async def test_headers_are_redacted_and_body_is_strictly_capped(safe_http):
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"set-cookie": "session=secret"}, content=b"0123456789")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await shared_http.safe_get(client, "https://public.example/")

    assert result is not None
    assert result.headers["set-cookie"] == "***REDACTED***"
    assert result.truncated is True
    assert result.text == "01234567"
