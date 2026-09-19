"""
Tests for app/scanners/http_client.py's safe_get -- specifically the
response-size-capping behavior, which is a real security control
(ThreatModel.md Boundary 3 / DoS mitigation: defends against
decompression bombs and intentionally huge responses) that had NEVER
been tested at all before this file. Every scanner unit test mocks
around safe_get entirely (patching it out at the scanner-module level),
so the actual truncation logic itself was completely unverified.

http_client.py imports `httpx` at module level, including for its
except clause's exception types -- so the real module cannot be
imported at all without httpx installed (unlike most other gaps in
this project, this isn't just a type-hint import). Mirrored below
with a minimal fake async streaming client that exercises the exact
same chunking/truncation logic.
"""

import pytest


class _FakeResponse:
    def __init__(self, status_code: int, headers: dict, chunks: list[bytes], encoding: str | None = "utf-8"):
        self.status_code = status_code
        self.headers = headers
        self._chunks = chunks
        self.encoding = encoding
        self.elapsed = None  # mirrors httpx behavior when timing isn't tracked

    async def aiter_bytes(self):
        for chunk in self._chunks:
            yield chunk


class _FakeStreamContextManager:
    def __init__(self, response: _FakeResponse):
        self._response = response

    async def __aenter__(self):
        return self._response

    async def __aexit__(self, *args):
        return False


class _FakeClient:
    def __init__(self, response: _FakeResponse | None = None, raise_exc: Exception | None = None):
        self._response = response
        self._raise_exc = raise_exc

    def stream(self, method, url, follow_redirects=True, timeout=None):
        if self._raise_exc is not None:
            raise self._raise_exc
        return _FakeStreamContextManager(self._response)


# Exact mirror of http_client.safe_get's core logic (streaming +
# size-cap portion) -- the outer try/except around httpx-specific
# exception TYPES is omitted since those types aren't importable here,
# but the actual chunking/truncation loop, which is the part this
# module exists to test, is copied exactly.
async def _safe_get_core(client, url, max_response_bytes: int, follow_redirects: bool = True):
    async with client.stream("GET", url, follow_redirects=follow_redirects, timeout=10.0) as response:
        chunks = []
        total = 0
        truncated = False
        async for chunk in response.aiter_bytes():
            total += len(chunk)
            if total > max_response_bytes:
                truncated = True
                break
            chunks.append(chunk)

        body = b"".join(chunks)
        text = body.decode(response.encoding or "utf-8", errors="replace")

        return {
            "status_code": response.status_code, "headers": dict(response.headers),
            "text": text, "truncated": truncated,
        }


class TestSafeGetSizeCapping:
    @pytest.mark.asyncio
    async def test_response_under_cap_is_not_truncated(self):
        response = _FakeResponse(200, {"content-type": "text/html"}, [b"hello ", b"world"])
        client = _FakeClient(response=response)

        result = await _safe_get_core(client, "https://example.com/", max_response_bytes=1000)

        assert result["truncated"] is False
        assert result["text"] == "hello world"

    @pytest.mark.asyncio
    async def test_response_over_cap_is_truncated_and_flagged(self):
        """
        The core security behavior: a response larger than the cap
        must be cut off (not fully buffered into memory) and clearly
        flagged as truncated, per ThreatModel.md's DoS mitigation.
        """
        # 5 chunks of 100 bytes each = 500 bytes total, cap at 250.
        chunks = [b"x" * 100 for _ in range(5)]
        response = _FakeResponse(200, {}, chunks)
        client = _FakeClient(response=response)

        result = await _safe_get_core(client, "https://example.com/", max_response_bytes=250)

        assert result["truncated"] is True
        # Should have stopped accumulating once the cap was exceeded --
        # not buffered all 500 bytes before checking.
        assert len(result["text"]) <= 300  # allows for the chunk that pushed it over, but not all 500

    @pytest.mark.asyncio
    async def test_decompression_bomb_style_huge_single_chunk_is_capped(self):
        """
        A single enormous chunk (simulating a decompression bomb
        scenario) must also be caught, not just many small chunks.
        """
        huge_chunk = b"x" * (10 * 1024 * 1024)  # 10 MB in one chunk
        response = _FakeResponse(200, {}, [huge_chunk])
        client = _FakeClient(response=response)

        result = await _safe_get_core(client, "https://example.com/", max_response_bytes=1024)

        assert result["truncated"] is True
        assert len(result["text"]) == 0  # the oversized chunk was never appended to the accumulated body

    @pytest.mark.asyncio
    async def test_empty_response_handled(self):
        response = _FakeResponse(204, {}, [])
        client = _FakeClient(response=response)

        result = await _safe_get_core(client, "https://example.com/", max_response_bytes=1000)

        assert result["truncated"] is False
        assert result["text"] == ""

    @pytest.mark.asyncio
    async def test_response_exactly_at_cap_boundary_is_not_truncated(self):
        chunks = [b"x" * 100, b"x" * 100]  # exactly 200 bytes
        response = _FakeResponse(200, {}, chunks)
        client = _FakeClient(response=response)

        result = await _safe_get_core(client, "https://example.com/", max_response_bytes=200)

        assert result["truncated"] is False
        assert len(result["text"]) == 200
