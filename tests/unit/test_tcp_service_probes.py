"""
Unit tests for app.engine.scanners.tcp_service_probes.

No network access: every probe function is exercised through an
injected fake connector (see `FakeReader`/`FakeWriter`/`make_connector`
below), so these tests run fully offline and deterministically.
"""

import asyncio
import struct

import pytest

from app.engine.scanners import tcp_service_probes as mod


# ---------------------------------------------------------------------------
# Fake transport -- reader/writer/connector injection
# ---------------------------------------------------------------------------


class FakeReader:
    """Replays a fixed sequence of `.read()` results, one chunk per call."""

    def __init__(self, chunks: list[bytes]):
        self._chunks = list(chunks)

    async def read(self, _n: int) -> bytes:
        if not self._chunks:
            return b""
        return self._chunks.pop(0)


class HangingReader:
    """Simulates a server that never responds -- read() never resolves
    within the caller's asyncio.wait_for budget."""

    async def read(self, _n: int) -> bytes:
        await asyncio.sleep(10)
        return b""  # pragma: no cover - never reached in tests


class FakeWriter:
    def __init__(self):
        self.written: list[bytes] = []
        self.closed = False

    def write(self, data: bytes) -> None:
        self.written.append(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


def make_connector(chunks: list[bytes], writer: FakeWriter | None = None):
    """Builds a `ConnectFn` that ignores host/port/timeout and hands back
    a FakeReader pre-loaded with `chunks` and the given (or a new) FakeWriter."""
    reader = FakeReader(chunks)
    w = writer if writer is not None else FakeWriter()

    async def connector(_host: str, _port: int, _timeout: float):
        return reader, w

    connector.writer = w  # convenience handle for assertions
    return connector


def make_raising_connector(exc: Exception):
    async def connector(_host: str, _port: int, _timeout: float):
        raise exc

    return connector


def make_hanging_connector():
    writer = FakeWriter()

    async def connector(_host: str, _port: int, _timeout: float):
        return HangingReader(), writer

    connector.writer = writer
    return connector


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------


class TestSSHProbe:
    async def test_openssh_banner_matches(self):
        connector = make_connector([b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"])
        result = await mod.probe_ssh("target.test", 22, connector=connector)

        assert result.matched is True
        assert result.product == "OpenSSH"
        assert result.version == "8.9p1"
        assert result.protocol == "ssh"

    async def test_generic_ssh_banner_matches_without_version(self):
        connector = make_connector([b"SSH-2.0-libssh-0.9.6\r\n"])
        result = await mod.probe_ssh("target.test", 22, connector=connector)

        assert result.matched is True
        assert result.product == "libssh-0.9.6"
        assert result.version is None

    async def test_malformed_response_is_no_match(self):
        connector = make_connector([b"not an ssh banner at all"])
        result = await mod.probe_ssh("target.test", 22, connector=connector)

        assert result.matched is False
        assert result.product is None
        assert result.version is None
        assert result.error is not None

    async def test_empty_response_is_no_match(self):
        connector = make_connector([b""])
        result = await mod.probe_ssh("target.test", 22, connector=connector)

        assert result.matched is False
        assert result.error == "empty response"

    async def test_connection_failure_is_no_match_not_an_exception(self):
        connector = make_raising_connector(ConnectionRefusedError())
        result = await mod.probe_ssh("target.test", 22, connector=connector)

        assert result.matched is False
        assert result.raw_evidence == b""

    async def test_timeout_is_no_match(self):
        connector = make_hanging_connector()
        result = await mod.probe_ssh("target.test", 22, timeout=0.05, connector=connector)

        assert result.matched is False

    async def test_ssh_sends_no_bytes(self):
        connector = make_connector([b"SSH-2.0-OpenSSH_9.0\r\n"])
        result = await mod.probe_ssh("target.test", 22, connector=connector)

        assert connector.writer.written == []
        assert result.request_sent == b""

    async def test_response_size_is_capped(self):
        huge = b"SSH-2.0-OpenSSH_8.2p1 " + b"A" * 10_000 + b"\r\n"
        connector = make_connector([huge[: mod._CAPS["ssh"]]])
        result = await mod.probe_ssh("target.test", 22, connector=connector)

        assert len(result.raw_evidence) <= mod._CAPS["ssh"]


# ---------------------------------------------------------------------------
# FTP
# ---------------------------------------------------------------------------


class TestFTPProbe:
    async def test_vsftpd_banner_matches(self):
        connector = make_connector([b"220 (vsFTPd 3.0.5)\r\n"])
        result = await mod.probe_ftp("target.test", 21, connector=connector)

        assert result.matched is True
        assert result.product == "vsFTPd"
        assert result.version == "3.0.5"

    async def test_proftpd_banner_matches(self):
        connector = make_connector([b"220 ProFTPD 1.3.7a Server ready.\r\n"])
        result = await mod.probe_ftp("target.test", 21, connector=connector)

        assert result.matched is True
        assert result.product == "ProFTPD"
        assert result.version == "1.3.7a" or result.version == "1.3.7"

    async def test_pureftpd_banner_matches_without_version(self):
        connector = make_connector([b"220---------- Welcome to Pure-FTPd ----------\r\n"])
        result = await mod.probe_ftp("target.test", 21, connector=connector)

        assert result.matched is True
        assert result.product == "Pure-FTPd"
        assert result.version is None

    async def test_unrecognized_220_banner_is_no_match_but_not_an_error(self):
        connector = make_connector([b"220 Some Obscure FTP Daemon ready\r\n"])
        result = await mod.probe_ftp("target.test", 21, connector=connector)

        assert result.matched is False
        assert result.banner is not None  # banner text preserved even without a product match

    async def test_non_ftp_reply_is_no_match(self):
        connector = make_connector([b"HTTP/1.1 400 Bad Request\r\n"])
        result = await mod.probe_ftp("target.test", 21, connector=connector)

        assert result.matched is False

    async def test_no_credentials_are_ever_sent(self):
        connector = make_connector([b"220 (vsFTPd 3.0.5)\r\n"])
        await mod.probe_ftp("target.test", 21, connector=connector)

        for chunk in connector.writer.written:
            lowered = chunk.lower()
            assert b"user" not in lowered
            assert b"pass" not in lowered
            assert b"anonymous" not in lowered
        assert connector.writer.written == []  # FTP probe is passive-only


# ---------------------------------------------------------------------------
# SMTP
# ---------------------------------------------------------------------------


class TestSMTPProbe:
    async def test_postfix_detected_from_ehlo_response(self):
        greeting = b"220 mail.example.test ESMTP Postfix\r\n"
        ehlo = b"250-mail.example.test\r\n250-PIPELINING\r\n250 HELP\r\n"
        connector = make_connector([greeting, ehlo])
        result = await mod.probe_smtp("target.test", 25, connector=connector)

        assert result.matched is True
        assert result.product == "Postfix"
        assert result.version is None

    async def test_exim_version_parsed(self):
        greeting = b"220 mail.example.test ESMTP Exim 4.96 Fri, 12 Sep 2026\r\n"
        connector = make_connector([greeting, b"250-mail.example.test\r\n250 HELP\r\n"])
        result = await mod.probe_smtp("target.test", 25, connector=connector)

        assert result.matched is True
        assert result.product == "Exim"
        assert result.version == "4.96"

    async def test_ehlo_is_the_only_request_sent(self):
        greeting = b"220 mail.example.test ESMTP Postfix\r\n"
        connector = make_connector([greeting, b"250 mail.example.test\r\n"])
        await mod.probe_smtp("target.test", 25, connector=connector)

        joined = b"".join(connector.writer.written)
        assert b"EHLO" in joined
        assert b"MAIL FROM" not in joined
        assert b"RCPT TO" not in joined
        assert b"DATA" not in joined.replace(b"VALIDATE", b"")  # no DATA verb issued

    async def test_non_smtp_greeting_is_no_match(self):
        connector = make_connector([b"421 service not available\r\n", b""])
        result = await mod.probe_smtp("target.test", 25, connector=connector)

        assert result.matched is False

    async def test_empty_response_is_no_match(self):
        connector = make_connector([b""])
        result = await mod.probe_smtp("target.test", 25, connector=connector)

        assert result.matched is False
        assert result.error == "empty response"


# ---------------------------------------------------------------------------
# POP3
# ---------------------------------------------------------------------------


class TestPOP3Probe:
    async def test_dovecot_detected_from_capa(self):
        greeting = b"+OK Dovecot ready.\r\n"
        capa = b"+OK\r\nCAPA\r\nUSER\r\n.\r\n"
        connector = make_connector([greeting, capa])
        result = await mod.probe_pop3("target.test", 110, connector=connector)

        assert result.matched is True
        assert result.product == "Dovecot"

    async def test_no_user_pass_sent(self):
        greeting = b"+OK POP3 ready\r\n"
        connector = make_connector([greeting, b"-ERR unknown command\r\n"])
        await mod.probe_pop3("target.test", 110, connector=connector)

        joined = b"".join(connector.writer.written)
        assert b"USER" not in joined
        assert b"PASS" not in joined
        assert b"CAPA" in joined

    async def test_malformed_greeting_is_no_match(self):
        connector = make_connector([b"garbage\r\n"])
        result = await mod.probe_pop3("target.test", 110, connector=connector)

        assert result.matched is False


# ---------------------------------------------------------------------------
# IMAP
# ---------------------------------------------------------------------------


class TestIMAPProbe:
    async def test_dovecot_detected_from_capability(self):
        greeting = b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n"
        cap = b"* CAPABILITY IMAP4rev1 LITERAL+\r\na1 OK CAPABILITY completed.\r\n"
        connector = make_connector([greeting, cap])
        result = await mod.probe_imap("target.test", 143, connector=connector)

        assert result.matched is True
        assert result.product == "Dovecot"

    async def test_no_login_sent(self):
        greeting = b"* OK IMAP4rev1 Service Ready\r\n"
        connector = make_connector([greeting, b"a1 OK CAPABILITY completed.\r\n"])
        await mod.probe_imap("target.test", 143, connector=connector)

        joined = b"".join(connector.writer.written)
        assert b"LOGIN" not in joined
        assert b"CAPABILITY" in joined

    async def test_malformed_greeting_is_no_match(self):
        connector = make_connector([b"totally wrong protocol\r\n"])
        result = await mod.probe_imap("target.test", 143, connector=connector)

        assert result.matched is False


# ---------------------------------------------------------------------------
# Adapter mapping
# ---------------------------------------------------------------------------


class TestFingerprintAdapter:
    def test_matched_with_version_is_high_confidence(self):
        result = mod.ProbeResult(protocol="ssh", matched=True, product="OpenSSH", version="9.0", raw_evidence=b"x")
        mapping = mod.to_fingerprint_mapping(result)

        assert mapping["service"] == "ssh"
        assert mapping["matched"] is True
        assert mapping["confidence"] == "high"
        assert mapping["evidence_bytes"] == 1

    def test_matched_without_version_is_low_confidence(self):
        result = mod.ProbeResult(protocol="ftp", matched=True, product="Pure-FTPd", version=None)
        mapping = mod.to_fingerprint_mapping(result)

        assert mapping["confidence"] == "low"

    def test_unmatched_has_none_confidence_and_no_product(self):
        result = mod.ProbeResult(protocol="smtp", matched=False)
        mapping = mod.to_fingerprint_mapping(result)

        assert mapping["confidence"] is None
        assert mapping["product"] is None
        assert mapping["matched"] is False


# ---------------------------------------------------------------------------
# Redis
# ---------------------------------------------------------------------------


class TestRedisProbe:
    async def test_open_instance_version_parsed(self):
        info = b"# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n"
        connector = make_connector([info])
        result = await mod.probe_redis("target.test", 6379, connector=connector)

        assert result.matched is True
        assert result.product == "Redis"
        assert result.version == "7.2.4"

    async def test_auth_required_instance_still_identifies_as_redis_without_version(self):
        connector = make_connector([b"-NOAUTH Authentication required.\r\n"])
        result = await mod.probe_redis("target.test", 6379, connector=connector)

        assert result.matched is True
        assert result.product == "Redis"
        assert result.version is None

    async def test_non_redis_response_is_no_match(self):
        connector = make_connector([b"HTTP/1.1 200 OK\r\n"])
        result = await mod.probe_redis("target.test", 6379, connector=connector)

        assert result.matched is False

    async def test_empty_response_is_no_match(self):
        connector = make_connector([b""])
        result = await mod.probe_redis("target.test", 6379, connector=connector)

        assert result.matched is False
        assert result.error == "empty response"

    async def test_only_info_is_ever_sent(self):
        connector = make_connector([b"redis_version:6.2.6\r\n"])
        await mod.probe_redis("target.test", 6379, connector=connector)

        assert connector.writer.written == [b"INFO\r\n"]
        for chunk in connector.writer.written:
            up = chunk.upper()
            assert not up.startswith(b"SET")
            assert not up.startswith(b"CONFIG")
            assert not up.startswith(b"FLUSHALL")
            assert not up.startswith(b"AUTH")

    async def test_response_size_is_capped(self):
        huge = (b"redis_version:1.0.0\r\n" + b"x" * 20_000)[: mod._CAPS["redis"]]
        connector = make_connector([huge])
        result = await mod.probe_redis("target.test", 6379, connector=connector)

        assert len(result.raw_evidence) <= mod._CAPS["redis"]


# ---------------------------------------------------------------------------
# MySQL
# ---------------------------------------------------------------------------


class TestMySQLProbe:
    def _handshake(self, version: bytes) -> bytes:
        # Minimal but wire-accurate protocol-v10 handshake: 3-byte length
        # + 1-byte seq (values irrelevant to the parser) + 0x0A version
        # byte + NUL-terminated version string + a little trailing junk.
        return b"\x2a\x00\x00\x00" + b"\x0a" + version + b"\x00" + b"\x00" * 8

    async def test_mysql_version_parsed(self):
        connector = make_connector([self._handshake(b"8.0.34")])
        result = await mod.probe_mysql("target.test", 3306, connector=connector)

        assert result.matched is True
        assert result.product == "MySQL"
        assert result.version == "8.0.34"

    async def test_mariadb_variant_detected_from_version_string(self):
        connector = make_connector([self._handshake(b"5.5.5-10.6.12-MariaDB")])
        result = await mod.probe_mysql("target.test", 3306, connector=connector)

        assert result.matched is True
        assert result.product == "MariaDB"

    async def test_wrong_protocol_version_byte_is_no_match(self):
        bad = b"\x2a\x00\x00\x00" + b"\x09" + b"8.0.34\x00"
        connector = make_connector([bad])
        result = await mod.probe_mysql("target.test", 3306, connector=connector)

        assert result.matched is False

    async def test_truncated_handshake_is_no_match(self):
        connector = make_connector([b"\x2a\x00\x00"])
        result = await mod.probe_mysql("target.test", 3306, connector=connector)

        assert result.matched is False

    async def test_no_auth_response_packet_is_ever_sent(self):
        connector = make_connector([self._handshake(b"8.0.34")])
        await mod.probe_mysql("target.test", 3306, connector=connector)

        assert connector.writer.written == []


# ---------------------------------------------------------------------------
# PostgreSQL
# ---------------------------------------------------------------------------


class TestPostgreSQLProbe:
    async def test_ssl_supported_reply_matches_presence_only(self):
        connector = make_connector([b"S"])
        result = await mod.probe_postgresql("target.test", 5432, connector=connector)

        assert result.matched is True
        assert result.product == "PostgreSQL"
        assert result.version is None  # presence-only by design, see module docstring

    async def test_ssl_not_supported_reply_still_matches(self):
        connector = make_connector([b"N"])
        result = await mod.probe_postgresql("target.test", 5432, connector=connector)

        assert result.matched is True
        assert result.product == "PostgreSQL"

    async def test_unexpected_byte_is_no_match(self):
        connector = make_connector([b"E"])  # ErrorResponse -- not a valid SSLRequest reply
        result = await mod.probe_postgresql("target.test", 5432, connector=connector)

        assert result.matched is False

    async def test_empty_response_is_no_match(self):
        connector = make_connector([b""])
        result = await mod.probe_postgresql("target.test", 5432, connector=connector)

        assert result.matched is False

    async def test_request_bytes_are_the_documented_sslrequest_packet(self):
        connector = make_connector([b"S"])
        result = await mod.probe_postgresql("target.test", 5432, connector=connector)

        assert result.request_sent == mod._PG_SSLREQUEST
        assert len(result.request_sent) == 8  # length(4) + request code(4), per the Postgres protocol doc
        assert connector.writer.written == [mod._PG_SSLREQUEST]


# ---------------------------------------------------------------------------
# Memcached
# ---------------------------------------------------------------------------


class TestMemcachedProbe:
    async def test_version_parsed(self):
        connector = make_connector([b"VERSION 1.6.21\r\n"])
        result = await mod.probe_memcached("target.test", 11211, connector=connector)

        assert result.matched is True
        assert result.product == "Memcached"
        assert result.version == "1.6.21"

    async def test_only_version_command_is_sent_never_set_get_flush(self):
        connector = make_connector([b"VERSION 1.6.21\r\n"])
        await mod.probe_memcached("target.test", 11211, connector=connector)

        assert connector.writer.written == [b"version\r\n"]

    async def test_unrecognized_reply_is_no_match(self):
        connector = make_connector([b"ERROR\r\n"])
        result = await mod.probe_memcached("target.test", 11211, connector=connector)

        assert result.matched is False

    async def test_empty_response_is_no_match(self):
        connector = make_connector([b""])
        result = await mod.probe_memcached("target.test", 11211, connector=connector)

        assert result.matched is False


# ---------------------------------------------------------------------------
# Elasticsearch
# ---------------------------------------------------------------------------


def _http_response(body: str, status: str = "200 OK") -> bytes:
    payload = body.encode("utf-8")
    headers = (
        f"HTTP/1.0 {status}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"\r\n"
    ).encode("utf-8")
    return headers + payload


class TestElasticsearchProbe:
    async def test_version_and_cluster_name_parsed(self):
        body = (
            '{"name":"node-1","cluster_name":"docker-cluster",'
            '"version":{"number":"8.11.3","build_flavor":"default"},'
            '"tagline":"You Know, for Search"}'
        )
        connector = make_connector([_http_response(body)])
        result = await mod.probe_elasticsearch("target.test", 9200, connector=connector)

        assert result.matched is True
        assert result.product == "Elasticsearch"
        assert result.version == "8.11.3"

    async def test_request_is_a_plain_get_root(self):
        body = '{"cluster_name":"c","tagline":"You Know, for Search"}'
        connector = make_connector([_http_response(body)])
        result = await mod.probe_elasticsearch("target.test", 9200, connector=connector)

        assert result.request_sent.startswith(b"GET / HTTP/1.0")
        assert b"_search" not in result.request_sent
        assert b"_cat" not in result.request_sent

    async def test_non_json_body_is_no_match(self):
        connector = make_connector([_http_response("<html>not json</html>")])
        result = await mod.probe_elasticsearch("target.test", 9200, connector=connector)

        assert result.matched is False

    async def test_unrelated_json_service_is_no_match(self):
        connector = make_connector([_http_response('{"status":"ok"}')])
        result = await mod.probe_elasticsearch("target.test", 9200, connector=connector)

        assert result.matched is False

    async def test_empty_response_is_no_match(self):
        connector = make_connector([b""])
        result = await mod.probe_elasticsearch("target.test", 9200, connector=connector)

        assert result.matched is False


# ---------------------------------------------------------------------------
# MongoDB
# ---------------------------------------------------------------------------


def _bson_string(key: str, value: str) -> bytes:
    value_bytes = value.encode("utf-8") + b"\x00"
    return b"\x02" + key.encode() + b"\x00" + struct.pack("<i", len(value_bytes)) + value_bytes


def _bson_double(key: str, value: float) -> bytes:
    return b"\x01" + key.encode() + b"\x00" + struct.pack("<d", value)


def _bson_doc(fields: bytes) -> bytes:
    body = fields + b"\x00"
    return struct.pack("<i", len(body) + 4) + body


def _op_msg_reply(doc: bytes, op_code: int = 2013, section_kind: int = 0) -> bytes:
    section = bytes([section_kind]) + doc
    flag_bits = struct.pack("<I", 0)
    payload = flag_bits + section
    header = struct.pack("<iiii", 16 + len(payload), 1, 1, op_code)
    return header + payload


def _build_info_reply(version: str = "6.0.5", git: str = "abc123") -> bytes:
    doc = _bson_doc(_bson_string("version", version) + _bson_string("gitVersion", git) + _bson_double("ok", 1.0))
    return _op_msg_reply(doc)


class TestMongoDBProbe:
    async def test_buildinfo_version_parsed(self):
        connector = make_connector([_build_info_reply(version="7.0.2")])
        result = await mod.probe_mongodb("target.test", 27017, connector=connector)

        assert result.matched is True
        assert result.product == "MongoDB"
        assert result.version == "7.0.2"

    async def test_request_uses_buildinfo_not_listdatabases(self):
        connector = make_connector([_build_info_reply()])
        result = await mod.probe_mongodb("target.test", 27017, connector=connector)

        assert b"buildInfo" in result.request_sent
        assert b"listDatabases" not in result.request_sent
        assert b"listCollections" not in result.request_sent

    async def test_wrong_opcode_is_no_match(self):
        doc = _bson_doc(_bson_string("version", "7.0.2"))
        bogus = _op_msg_reply(doc, op_code=1)  # OP_REPLY, not OP_MSG
        connector = make_connector([bogus])
        result = await mod.probe_mongodb("target.test", 27017, connector=connector)

        assert result.matched is False

    async def test_truncated_response_is_no_match(self):
        connector = make_connector([b"\x10\x00\x00\x00"])
        result = await mod.probe_mongodb("target.test", 27017, connector=connector)

        assert result.matched is False

    async def test_reply_without_ok_or_version_is_no_match(self):
        doc = _bson_doc(_bson_string("errmsg", "unauthorized"))
        connector = make_connector([_op_msg_reply(doc)])
        result = await mod.probe_mongodb("target.test", 27017, connector=connector)

        assert result.matched is False

    async def test_empty_response_is_no_match(self):
        connector = make_connector([b""])
        result = await mod.probe_mongodb("target.test", 27017, connector=connector)

        assert result.matched is False
