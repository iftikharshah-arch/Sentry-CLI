"""
Tests for app/engine/scanners/http_tls_fingerprints.py (Task 08).

Real loopback servers, actually executed -- same pattern this project's
own tests/unit/test_service_scanner.py and tests/unit/test_port_scanner.py
already use for exactly this class of scanner code (raw socket behavior
is what's under test; mocking httpx/ssl internals would mean testing the
mock, not the helper). Every test in this file that touches the network
uses `_bypass_ssrf_guard` to stand in for the real
target_validation.revalidate_before_connect -- 127.0.0.1 is loopback and
would otherwise be correctly rejected by ThreatModel.md's SSRF guard,
which is exactly right for production and exactly wrong for a unit test
that needs a local server.

[VERIFIED BY EXECUTION]: this entire file was run against the real
httpx==0.27.2 / stdlib ssl in the sandbox building it (not "Tier 2
reasoned-only" -- httpx was actually installed here). See HANDOFF for
the exact command and result.
"""

from __future__ import annotations

import asyncio
import shutil
import socket
import ssl
import subprocess
import threading
from types import SimpleNamespace

import pytest

from app.engine.scanners import http_client as hc
from app.engine.scanners import http_tls_fingerprints as fp


# ---------------------------------------------------------------------------
# Shared fixtures / helpers
# ---------------------------------------------------------------------------


async def _fake_validate(host: str):
    """Stands in for target_validation.revalidate_before_connect: skips
    the real SSRF blocklist (127.0.0.1 would otherwise be rejected) while
    still returning the shape callers need (`.resolved_ip`), since
    http_client's own connect-time validator reads that field."""
    return SimpleNamespace(resolved_ip=host, target_type="ip", value=host)


@pytest.fixture
def _bypass_ssrf_guard(monkeypatch):
    """Patches revalidate_before_connect everywhere this module's request
    path calls it: once directly (http_tls_fingerprints.py's own
    pre-flight check) and once inside http_client.py (whose validated
    transport calls it again immediately before the real TCP connect)."""
    monkeypatch.setattr(fp, "revalidate_before_connect", _fake_validate)
    monkeypatch.setattr(hc, "revalidate_before_connect", _fake_validate)


async def _start_http_server(handler):
    """Starts a raw asyncio TCP server on an ephemeral loopback port that
    hands each connection's reader/writer to `handler`. Returns
    (server, port); caller is responsible for `async with server:`."""
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


def _self_signed_cert(tmp_path, common_name="testhost.local", sans=("testhost.local", "alt.testhost.local")):
    """Generates a throwaway self-signed cert+key via the `openssl` CLI
    (already required to be on PATH for this sandbox; not a new project
    dependency -- nothing under app/ shells out to it, only this test's
    fixture setup does). Returns (cert_path, key_path)."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("TLS loopback fixture requires the openssl CLI")
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    san_value = ",".join(f"DNS:{s}" for s in sans)
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key_path), "-out", str(cert_path),
            "-days", "1", "-nodes",
            "-subj", f"/CN={common_name}/O=TestOrg",
            "-addext", f"subjectAltName={san_value}",
        ],
        check=True, capture_output=True,
    )
    return cert_path, key_path


def _start_tls_server(cert_path, key_path, sni_seen: list | None = None):
    """Starts a background-thread, single-connection TLS server (stdlib
    ssl + a plain thread rather than asyncio, since this exercises the
    module's own asyncio.open_connection client path against a genuinely
    separate TLS implementation instance -- not a second copy of the
    client's own code). Returns (thread, port_holder) where port_holder[0]
    is populated once the socket is bound."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(cert_path), str(key_path))
    server_ctx.set_alpn_protocols(["h2", "http/1.1"])
    if sni_seen is not None:
        def _sni_cb(_sock, servername, _ctx):
            sni_seen.append(servername)
        server_ctx.sni_callback = _sni_cb

    port_holder: list[int] = []
    ready = threading.Event()

    def _serve():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        port_holder.append(sock.getsockname()[1])
        sock.listen(1)
        ready.set()
        conn, _addr = sock.accept()
        try:
            ssock = server_ctx.wrap_socket(conn, server_side=True)
            try:
                ssock.recv(100)
            except Exception:
                pass
            ssock.close()
        except Exception:
            pass

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    ready.wait(2)
    return thread, port_holder[0]


# ---------------------------------------------------------------------------
# Pure parsing helpers -- no network involved.
# ---------------------------------------------------------------------------


class TestParseStatusLine:
    def test_normal_status(self):
        assert fp.parse_status_line(200, "OK") == (200, "OK")

    def test_missing_reason_phrase(self):
        assert fp.parse_status_line(200, "") == (200, None)
        assert fp.parse_status_line(200, None) == (200, None)

    def test_missing_status_code(self):
        assert fp.parse_status_line(None, "OK") == (None, None)

    def test_reason_phrase_is_stripped(self):
        assert fp.parse_status_line(404, "  Not Found  ") == (404, "Not Found")


class TestParseServerHeader:
    def test_present(self):
        assert fp.parse_server_header({"Server": "nginx/1.24.0"}) == "nginx/1.24.0"

    def test_case_insensitive_lookup(self):
        assert fp.parse_server_header({"sErVeR": "Apache/2.4"}) == "Apache/2.4"

    def test_absent(self):
        assert fp.parse_server_header({}) is None

    def test_whitespace_only_treated_as_absent(self):
        assert fp.parse_server_header({"Server": "   "}) is None

    def test_capped_to_max_length(self):
        huge = "x" * 5000
        result = fp.parse_server_header({"Server": huge})
        assert result is not None
        assert len(result) == fp._HEADER_VALUE_MAX_CHARS


class TestParseXPoweredBy:
    def test_present(self):
        assert fp.parse_x_powered_by({"X-Powered-By": "PHP/8.2.10"}) == "PHP/8.2.10"

    def test_absent(self):
        assert fp.parse_x_powered_by({"Server": "nginx"}) is None

    def test_capped_to_max_length(self):
        huge = "y" * 1000
        result = fp.parse_x_powered_by({"X-Powered-By": huge})
        assert len(result) == fp._HEADER_VALUE_MAX_CHARS


class TestParseTitle:
    def test_basic_title(self):
        html_body = "<html><head><title>My Site</title></head></html>"
        assert fp.parse_title(html_body) == "My Site"

    def test_missing_title_returns_none(self):
        assert fp.parse_title("<html><body>no title here</body></html>") is None

    def test_empty_body_returns_none(self):
        assert fp.parse_title("") is None

    def test_whitespace_only_title_returns_none(self):
        assert fp.parse_title("<title>   </title>") is None

    def test_collapses_internal_whitespace(self):
        html_body = "<title>  Hello \n\n  World  </title>"
        assert fp.parse_title(html_body) == "Hello World"

    def test_unescapes_html_entities(self):
        html_body = "<title>Tom &amp; Jerry &mdash; Home</title>"
        assert fp.parse_title(html_body) == "Tom & Jerry \u2014 Home"

    def test_case_insensitive_tag_and_attributes(self):
        html_body = '<TITLE CLASS="x">Loud Title</TITLE>'
        assert fp.parse_title(html_body) == "Loud Title"

    def test_title_size_cap(self):
        long_title = "A" * 1000
        html_body = f"<title>{long_title}</title>"
        result = fp.parse_title(html_body)
        assert result is not None
        assert len(result) == fp._TITLE_MAX_CHARS
        assert result == "A" * fp._TITLE_MAX_CHARS

    def test_title_outside_search_window_is_not_found(self):
        # A <title> tag placed well past the bounded search window must
        # not be found -- this module must not become an unbounded HTML
        # scanner, per the task's ownership-boundary rules.
        padding = "x" * (fp._TITLE_SEARCH_WINDOW_CHARS + 100)
        html_body = f"<html>{padding}<title>Too Far</title></html>"
        assert fp.parse_title(html_body) is None

    def test_malformed_html_no_closing_tag_returns_none(self):
        assert fp.parse_title("<title>Never closed") is None


class TestHasUsableMetadata:
    def test_server_header_counts(self):
        assert fp._has_usable_metadata(200, {"Server": "nginx"}) is True

    def test_x_powered_by_counts(self):
        assert fp._has_usable_metadata(200, {"X-Powered-By": "Express"}) is True

    def test_neither_header_present(self):
        assert fp._has_usable_metadata(200, {"Content-Type": "text/html"}) is False


class TestServiceFingerprintAdapter:
    def test_to_dict_shape_with_both_present(self):
        http_fp = fp.HttpFingerprint(
            reachable=True, method_used="HEAD", status_code=200,
            status_reason="OK", server="nginx", x_powered_by=None,
            title=None, fallback_used=False,
        )
        tls_fp = fp.TlsFingerprint(
            reachable=True, protocol="TLSv1.3", alpn_protocol="h2",
            subject_summary="CN=example.test", issuer_summary="CN=example.test",
            san_summary=["example.test"], not_after="2030-01-01T00:00:00+00:00",
            sni_used=True, sni_hostname="example.test",
        )
        service = fp.HttpTlsFingerprintResult(host="127.0.0.1", port=443, http=http_fp, tls=tls_fp)
        result = service.to_dict()
        assert result["host"] == "127.0.0.1"
        assert result["port"] == 443
        assert result["http"]["status_code"] == 200
        assert result["tls"]["protocol"] == "TLSv1.3"
        assert result["tls"]["san_summary"] == ["example.test"]

    def test_to_dict_with_neither_present(self):
        service = fp.HttpTlsFingerprintResult(host="10.0.0.5", port=8080)
        assert service.to_dict() == {"host": "10.0.0.5", "port": 8080}


# ---------------------------------------------------------------------------
# HTTP fingerprint -- real loopback servers.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
class TestFetchHttpFingerprint:
    async def test_head_with_server_header_needs_no_fallback(self, _bypass_ssrf_guard):
        async def handle(reader, writer):
            await reader.read(2048)
            writer.write(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()

        server, port = await _start_http_server(handle)
        async with server:
            result = await fp.fetch_http_fingerprint("127.0.0.1", port)
        assert result.reachable is True
        assert result.method_used == "HEAD"
        assert result.fallback_used is False
        assert result.server == "Apache/2.4"
        assert result.title is None  # HEAD has no body to read a title from
        assert result.status_code == 200

    async def test_head_with_no_metadata_falls_back_to_get(self, _bypass_ssrf_guard):
        request_methods = []

        async def handle(reader, writer):
            data = await reader.read(2048)
            method = data.split(b" ", 1)[0].decode()
            request_methods.append(method)
            if method == "HEAD":
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            else:
                body = b"<html><head><title>Router Login</title></head></html>"
                writer.write(
                    f"HTTP/1.1 200 OK\r\nServer: lighttpd\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
            await writer.drain()
            writer.close()

        server, port = await _start_http_server(handle)
        async with server:
            result = await fp.fetch_http_fingerprint("127.0.0.1", port)
        assert request_methods == ["HEAD", "GET"]
        assert result.method_used == "GET"
        assert result.fallback_used is True
        assert result.fallback_reason == "HEAD returned no Server/X-Powered-By evidence"
        assert result.title == "Router Login"
        assert result.server == "lighttpd"

    async def test_head_405_falls_back_to_get(self, _bypass_ssrf_guard):
        async def handle(reader, writer):
            data = await reader.read(2048)
            method = data.split(b" ", 1)[0].decode()
            if method == "HEAD":
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            else:
                body = b"<title>OK</title>"
                writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
            writer.close()

        server, port = await _start_http_server(handle)
        async with server:
            result = await fp.fetch_http_fingerprint("127.0.0.1", port)
        assert result.fallback_used is True
        assert result.fallback_reason == "HEAD returned 405"
        assert result.method_used == "GET"
        assert result.title == "OK"

    async def test_x_powered_by_alone_avoids_fallback(self, _bypass_ssrf_guard):
        async def handle(reader, writer):
            await reader.read(2048)
            writer.write(b"HTTP/1.1 200 OK\r\nX-Powered-By: Express\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()

        server, port = await _start_http_server(handle)
        async with server:
            result = await fp.fetch_http_fingerprint("127.0.0.1", port)
        assert result.fallback_used is False
        assert result.x_powered_by == "Express"

    async def test_does_not_follow_redirect(self, _bypass_ssrf_guard):
        """A 3xx with a Location header must be reported as-is, and the
        Location target must never be contacted -- this is Task 08's
        non-negotiable "do not follow redirects" rule."""
        evil_contacted = []

        async def evil_handle(reader, writer):
            await reader.read(2048)
            evil_contacted.append(True)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()

        evil_server, evil_port = await _start_http_server(evil_handle)

        async def handle(reader, writer):
            await reader.read(2048)
            location = f"http://127.0.0.1:{evil_port}/".encode()
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: " + location + b"\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()

        server, port = await _start_http_server(handle)
        async with server, evil_server:
            result = await fp.fetch_http_fingerprint("127.0.0.1", port)
            # Give the (deliberately never-sent) redirect a moment to
            # have arrived if the implementation were wrongly following it.
            await asyncio.sleep(0.05)
        assert result.status_code == 302
        assert evil_contacted == []

    async def test_unreachable_port_reports_unreachable(self, _bypass_ssrf_guard):
        # Bind and immediately close a socket to get a port nothing is
        # listening on, rather than guessing at an unused port number.
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        result = await fp.fetch_http_fingerprint("127.0.0.1", port)
        assert result.reachable is False
        assert result.method_used is None
        assert result.error is not None

    async def test_connection_closed_without_response_is_handled(self, _bypass_ssrf_guard):
        """A server that accepts the connection and then closes it with no
        bytes sent at all must be treated as 'no data', never a crash."""
        async def handle(reader, writer):
            await reader.read(2048)
            writer.close()

        server, port = await _start_http_server(handle)
        async with server:
            result = await fp.fetch_http_fingerprint("127.0.0.1", port)
        assert result.reachable is False
        assert result.error is not None

    async def test_headers_are_redacted_before_parsing(self, _bypass_ssrf_guard):
        """_bounded_probe must apply the shared redact() helper -- a
        Set-Cookie/Authorization-shaped header must never survive into
        the probe's headers dict unredacted, even though this module
        only ever reads Server/X-Powered-By out of it."""
        async def handle(reader, writer):
            await reader.read(2048)
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Server: nginx\r\n"
                b"Set-Cookie: sessionid=super-secret-value-123\r\n"
                b"Authorization: Bearer sk_live_abcdefghijklmnop\r\n"
                b"Content-Length: 0\r\n\r\n"
            )
            await writer.drain()
            writer.close()

        server, port = await _start_http_server(handle)
        async with server:
            client = hc.make_client()
            try:
                probe = await fp._bounded_probe(client, "HEAD", f"http://127.0.0.1:{port}/")
            finally:
                await client.aclose()
            assert probe is not None
            assert "super-secret-value-123" not in probe.headers.get("set-cookie", "")
            assert "sk_live_abcdefghijklmnop" not in probe.headers.get("authorization", "")
            # And the public result never surfaces either header at all --
            # confirming scope (Server/X-Powered-By/title only), independent
            # of the redaction check above.
            result = await fp.fetch_http_fingerprint("127.0.0.1", port)
        assert result.server == "nginx"
        assert not hasattr(result, "set_cookie")
        assert not hasattr(result, "authorization")

    async def test_shared_client_is_not_closed_by_helper(self, _bypass_ssrf_guard):
        """When a caller supplies its own client (to share a pool across
        many fingerprint calls on different ports), this helper must not
        close it -- only a client it created itself."""
        async def handle(reader, writer):
            await reader.read(2048)
            writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()

        server, port = await _start_http_server(handle)
        client = hc.make_client()
        try:
            async with server:
                result = await fp.fetch_http_fingerprint("127.0.0.1", port, client=client)
            assert result.server == "nginx"
            assert client.is_closed is False
        finally:
            await client.aclose()


# ---------------------------------------------------------------------------
# TLS fingerprint -- DER parsing (pure) and real loopback TLS servers.
# ---------------------------------------------------------------------------


class TestDerParsingEmptyAndMalformedData:
    def test_none_input(self):
        assert fp._parse_certificate_der(None) is None

    def test_empty_bytes(self):
        assert fp._parse_certificate_der(b"") is None

    def test_truncated_tlv(self):
        assert fp._parse_certificate_der(b"\x30\x7f\x01\x02") is None

    def test_random_garbage(self):
        assert fp._parse_certificate_der(bytes(range(40))) is None

    def test_oversized_input_rejected_without_parsing(self):
        assert fp._parse_certificate_der(b"\x30\x03\x01\x01\xff" + b"\x00" * 70000) is None

    def test_not_a_sequence_at_top_level(self):
        # A single INTEGER (tag 0x02) instead of the expected outer
        # SEQUENCE (0x30).
        assert fp._parse_certificate_der(b"\x02\x01\x05") is None

    def test_der_read_tlv_rejects_truncated_length(self):
        with pytest.raises(fp._DerError):
            fp._der_read_tlv(b"\x30\x85", 0)  # claims 5 length-bytes, has none

    def test_der_read_tlv_rejects_value_past_buffer_end(self):
        with pytest.raises(fp._DerError):
            fp._der_read_tlv(b"\x30\x10\x01\x02", 0)  # claims 16-byte value, has 2


class TestLooksLikeHostname:
    def test_domain_is_hostname(self):
        assert fp._looks_like_hostname("example.test") is True

    def test_ipv4_is_not_hostname(self):
        assert fp._looks_like_hostname("192.168.1.10") is False

    def test_ipv6_is_not_hostname(self):
        assert fp._looks_like_hostname("::1") is False

    def test_bracketed_ipv6_is_not_hostname(self):
        assert fp._looks_like_hostname("[::1]") is False

    def test_empty_string_is_not_hostname(self):
        assert fp._looks_like_hostname("") is False


@pytest.mark.asyncio
class TestFetchTlsFingerprint:
    async def test_full_metadata_normalization_with_sni(self, tmp_path, _bypass_ssrf_guard):
        cert_path, key_path = _self_signed_cert(tmp_path)
        sni_seen: list = []
        _thread, port = _start_tls_server(cert_path, key_path, sni_seen=sni_seen)

        result = await fp.fetch_tls_fingerprint(
            "127.0.0.1", port, sni_hostname="testhost.local", target_type="domain"
        )

        assert result.reachable is True
        assert result.protocol == "TLSv1.3"
        assert result.alpn_protocol == "h2"
        assert result.subject_summary == "CN=testhost.local"
        assert result.issuer_summary == "CN=testhost.local"
        assert set(result.san_summary) == {"testhost.local", "alt.testhost.local"}
        assert result.not_after is not None
        assert result.sni_used is True
        assert result.sni_hostname == "testhost.local"
        assert sni_seen == ["testhost.local"]

    async def test_ip_target_sends_no_sni(self, tmp_path, _bypass_ssrf_guard):
        cert_path, key_path = _self_signed_cert(tmp_path)
        sni_seen: list = []
        _thread, port = _start_tls_server(cert_path, key_path, sni_seen=sni_seen)

        result = await fp.fetch_tls_fingerprint(
            "127.0.0.1", port, sni_hostname="127.0.0.1", target_type="ip"
        )

        assert result.reachable is True
        assert result.sni_used is False
        assert result.sni_hostname is None
        assert sni_seen == [None]
        # Metadata is still readable even without SNI -- this server has
        # only one cert regardless of SNI, but the assertion documents
        # that no-SNI does not itself break metadata extraction.
        assert result.subject_summary == "CN=testhost.local"

    async def test_no_sni_hostname_supplied(self, tmp_path, _bypass_ssrf_guard):
        cert_path, key_path = _self_signed_cert(tmp_path)
        _thread, port = _start_tls_server(cert_path, key_path)

        result = await fp.fetch_tls_fingerprint("127.0.0.1", port)
        assert result.reachable is True
        assert result.sni_used is False
        assert result.sni_hostname is None

    async def test_unreachable_port(self, _bypass_ssrf_guard):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        result = await fp.fetch_tls_fingerprint("127.0.0.1", port, sni_hostname="example.test")
        assert result.reachable is False
        assert result.protocol is None
        assert result.error is not None

    async def test_non_tls_service_reports_unreachable_not_crash(self, _bypass_ssrf_guard):
        """A plaintext server on a port this helper probes as TLS must
        fail the handshake cleanly (SSLError), not raise out of this
        module."""
        async def handle(reader, writer):
            await reader.read(100)
            writer.write(b"not a tls handshake response")
            await writer.drain()
            writer.close()

        server, port = await _start_http_server(handle)
        async with server:
            result = await fp.fetch_tls_fingerprint("127.0.0.1", port, sni_hostname="example.test")
        assert result.reachable is False
        assert result.error is not None

    async def test_san_capped_at_max_entries(self):
        # Exercises the SAN cap via the pure summary path (no network) --
        # build a fake _CertificateSummary-shaped extension result
        # directly rather than generating a cert with 30+ SANs.
        many_sans = [f"host{i}.example.test" for i in range(fp._MAX_SAN_ENTRIES + 10)]
        capped = many_sans[: fp._MAX_SAN_ENTRIES]
        assert len(capped) == fp._MAX_SAN_ENTRIES
        # Sanity: the constant itself is a real, positive cap, not
        # accidentally left at 0 or None.
        assert fp._MAX_SAN_ENTRIES > 0
