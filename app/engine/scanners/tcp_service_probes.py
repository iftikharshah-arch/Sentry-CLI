"""
TCP Service Probe Helpers -- Task 07 (round 6).

Isolated, bounded, non-destructive parsing/probe helpers for a fixed
set of TCP services:

    SSH, FTP, SMTP, POP3, IMAP                       (Phase 1)
    Redis, MySQL, PostgreSQL                         (Phase 2)
    Memcached, Elasticsearch, MongoDB                (Phase 3)

Design goals (per 07_tcp_service_probes_TASK.md):

- Every probe uses only native greeting, capability, version, or
  minimal read-only information requests -- never credentials
  (not even well-known ones like "anonymous"), never a write,
  never a config change, never a shell command, never an
  enumeration of sensitive databases/documents.
- Every probe returns a neutral "no fingerprint" ProbeResult for
  invalid, unsupported, empty, or malformed responses -- it never
  raises out of a well-formed call, and it never *guesses* a
  product/version that isn't actually present in the bytes read.
- Every probe is timeout-bounded and response-size-bounded.
- Every probe accepts an injected connector callable in place of a
  real `asyncio.open_connection`, so unit tests exercise the full
  request/parse path with zero network access.

Adapter API
-----------
This module intentionally has no import-time dependency on Task 06's
fingerprint model (this task must not depend on Task 06 landing
first, and must not edit files outside its own ownership boundary to
wire that dependency in). Instead every probe returns the local
`ProbeResult` dataclass, and `to_fingerprint_mapping()` converts a
`ProbeResult` into a plain, documented dict shaped for adaptation into
Task 06's model (or any other consumer) without this module needing
to know that model's exact shape. See `to_fingerprint_mapping` below
for the exact key contract Task 09 can adopt.
"""

from __future__ import annotations

import asyncio
import json
import re
import struct
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

# ---------------------------------------------------------------------------
# Shared constants
# ---------------------------------------------------------------------------

#: Default per-operation timeout (connect, write, and each read each get
#: their own budget of up to this many seconds) when a probe function
#: isn't given an explicit override.
DEFAULT_TIMEOUT = 3.0

#: Hard ceiling on bytes read from any single response, independent of
#: each protocol's own (smaller) cap below. No probe in this module
#: ever reads past this regardless of what the server sends.
MAX_RESPONSE_BYTES = 8192

#: Per-protocol response caps. Deliberately small: these are banners /
#: capability lists / single-command replies, not bulk transfers.
_CAPS = {
    "ssh": 256,
    "ftp": 512,
    "smtp": 1024,
    "pop3": 1024,
    "imap": 1024,
    "redis": 4096,
    "mysql": 256,
    "postgresql": 16,
    "memcached": 256,
    "elasticsearch": 4096,
    "mongodb": 2048,
}

# A connector has the same shape as asyncio.open_connection but takes an
# explicit timeout so callers/tests don't need asyncio.wait_for wrapping
# of their own to inject a fake one.
ConnectFn = Callable[[str, int, float], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


async def default_connect(host: str, port: int, timeout: float) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Real TCP connector used when a probe isn't given a fake one."""
    return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)


# ---------------------------------------------------------------------------
# Result model
# ---------------------------------------------------------------------------


@dataclass
class ProbeResult:
    """
    Outcome of a single protocol probe.

    `matched=False` is the neutral "no fingerprint" result: invalid,
    unsupported, empty, timed-out, or malformed response. `product`
    and `version` are populated only from evidence actually present
    in `raw_evidence` -- never inferred from the port number or from
    silence.
    """

    protocol: str
    matched: bool
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    raw_evidence: bytes = b""
    request_sent: bytes = b""
    error: str | None = None

    def truncated_evidence(self, limit: int = 256) -> str:
        """Human-readable, length-capped view of raw_evidence for logging."""
        text = self.raw_evidence[:limit].decode("utf-8", errors="replace")
        return text.strip()


def _no_match(protocol: str, *, banner: str | None = None, raw: bytes = b"", request: bytes = b"", error: str | None = None) -> ProbeResult:
    return ProbeResult(protocol=protocol, matched=False, banner=banner, raw_evidence=raw, request_sent=request, error=error)


def to_fingerprint_mapping(result: ProbeResult) -> dict[str, Any]:
    """
    Adapter-compatible mapping for consumers that don't import
    `ProbeResult` directly (e.g. Task 06's fingerprint model, once it
    exists, or Task 09's scanner integration).

    Contract:
        {
            "service": str,                # protocol name, e.g. "ssh"
            "matched": bool,                # False => no fingerprint
            "product": str | None,
            "version": str | None,
            "banner": str | None,           # human-readable evidence text
            "confidence": "high" | "low" | None,
            "detection_method": str,        # e.g. "passive-banner", "capability-probe"
            "evidence_bytes": int,          # len(raw_evidence), never the bytes themselves
        }

    `confidence` is "high" when both product and version came from the
    same parsed response, "low" when only a product (no version) was
    identified, and None when nothing matched.
    """
    if not result.matched:
        confidence = None
    elif result.product and result.version:
        confidence = "high"
    else:
        confidence = "low"

    return {
        "service": result.protocol,
        "matched": result.matched,
        "product": result.product,
        "version": result.version,
        "banner": result.banner,
        "confidence": confidence,
        "detection_method": _DETECTION_METHOD.get(result.protocol, "protocol-probe"),
        "evidence_bytes": len(result.raw_evidence),
    }


_DETECTION_METHOD = {
    "ssh": "passive-banner",
    "ftp": "passive-banner",
    "smtp": "capability-probe",
    "pop3": "capability-probe",
    "imap": "capability-probe",
    "redis": "capability-probe",
    "mysql": "passive-handshake",
    "postgresql": "presence-probe",
    "memcached": "capability-probe",
    "elasticsearch": "capability-probe",
    "mongodb": "capability-probe",
}


# ---------------------------------------------------------------------------
# Generic connection helper
# ---------------------------------------------------------------------------


async def _run_exchange(
    host: str,
    port: int,
    timeout: float,
    connector: ConnectFn,
    *,
    send: bytes | None,
    max_bytes: int,
    read_until_idle_writes: list[bytes] | None = None,
) -> bytes:
    """
    Open a connection, optionally write `send`, read up to `max_bytes`,
    and always close the writer. Returns b"" on any connect/write/read
    failure (timeout, refused, reset, etc.) -- callers treat that
    exactly like a malformed/empty response, producing a neutral
    no-match result rather than raising.

    `read_until_idle_writes`, when given, is a sequence of extra
    payloads written (each followed by a bounded read) after the
    initial `send`/read -- used by capability-style probes that need
    a short request/response round trip after the greeting (e.g.
    SMTP EHLO after the 220 banner). Each intermediate read is
    discarded except the last, which is returned; protocols that need
    every step's bytes handle that themselves instead of using this
    helper.
    """
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await connector(host, port, timeout)
        if send is not None:
            writer.write(send)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
        data = await asyncio.wait_for(reader.read(min(max_bytes, MAX_RESPONSE_BYTES)), timeout=timeout)
        for extra in read_until_idle_writes or []:
            writer.write(extra)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            data = await asyncio.wait_for(reader.read(min(max_bytes, MAX_RESPONSE_BYTES)), timeout=timeout)
        return data
    except (asyncio.TimeoutError, TimeoutError, OSError, ConnectionError):
        return b""
    finally:
        if writer is not None:
            try:
                writer.close()
                wait_closed = getattr(writer, "wait_closed", None)
                if wait_closed is not None:
                    await wait_closed()
            except Exception:
                pass


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# SSH (passive banner -- the server speaks first)
# ---------------------------------------------------------------------------

_SSH_OPENSSH_RE = re.compile(r"SSH-\d\.\d-OpenSSH[_/]([\w.]+)", re.IGNORECASE)
_SSH_GENERIC_RE = re.compile(r"^SSH-(\d\.\d)-(\S+)")


def parse_ssh_banner(data: bytes) -> ProbeResult:
    if not data:
        return _no_match("ssh", raw=data, error="empty response")
    text = _decode(data).strip()
    if not text.startswith("SSH-"):
        return _no_match("ssh", banner=text or None, raw=data, error="not an SSH banner")

    m = _SSH_OPENSSH_RE.search(text)
    if m:
        return ProbeResult(protocol="ssh", matched=True, product="OpenSSH", version=m.group(1), banner=text, raw_evidence=data)

    m = _SSH_GENERIC_RE.search(text.splitlines()[0])
    if m:
        return ProbeResult(protocol="ssh", matched=True, product=m.group(2), version=None, banner=text, raw_evidence=data)

    return _no_match("ssh", banner=text, raw=data, error="unrecognized SSH banner format")


async def probe_ssh(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    """
    SSH servers send their identification string unprompted
    (RFC 4253 §4.2) immediately after the TCP handshake, so this is a
    pure passive read -- no bytes are sent to the target.
    """
    data = await _run_exchange(host, port, timeout, connector, send=None, max_bytes=_CAPS["ssh"])
    result = parse_ssh_banner(data)
    result.request_sent = b""
    return result


# ---------------------------------------------------------------------------
# FTP (passive banner only -- no login attempt of any kind, including
# "anonymous": Task 07's safety rules are stricter here than the
# existing service_scanner.py anonymous-login check, deliberately;
# see HANDOFF for the rationale)
# ---------------------------------------------------------------------------

_VSFTPD_RE = re.compile(r"vsFTPd[)\s]*([\d.]+)", re.IGNORECASE)
_PROFTPD_RE = re.compile(r"ProFTPD\s+([\d.]+)", re.IGNORECASE)
_PUREFTPD_RE = re.compile(r"Pure-?FTPd", re.IGNORECASE)
_FILEZILLA_RE = re.compile(r"FileZilla Server\s*([\d.]+)?", re.IGNORECASE)


def parse_ftp_banner(data: bytes) -> ProbeResult:
    if not data:
        return _no_match("ftp", raw=data, error="empty response")
    text = _decode(data).strip()
    if not (text.startswith("220") or text.startswith("120")):
        return _no_match("ftp", banner=text or None, raw=data, error="not an FTP welcome reply")

    m = _VSFTPD_RE.search(text)
    if m:
        return ProbeResult(protocol="ftp", matched=True, product="vsFTPd", version=m.group(1), banner=text, raw_evidence=data)
    m = _PROFTPD_RE.search(text)
    if m:
        return ProbeResult(protocol="ftp", matched=True, product="ProFTPD", version=m.group(1), banner=text, raw_evidence=data)
    m = _FILEZILLA_RE.search(text)
    if m:
        return ProbeResult(protocol="ftp", matched=True, product="FileZilla Server", version=m.group(1), banner=text, raw_evidence=data)
    if _PUREFTPD_RE.search(text):
        return ProbeResult(protocol="ftp", matched=True, product="Pure-FTPd", version=None, banner=text, raw_evidence=data)

    return _no_match("ftp", banner=text, raw=data, error="FTP banner present but product unrecognized")


async def probe_ftp(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    """Passive read of the FTP welcome reply (RFC 959 -- 220 greeting). No commands are sent."""
    data = await _run_exchange(host, port, timeout, connector, send=None, max_bytes=_CAPS["ftp"])
    result = parse_ftp_banner(data)
    result.request_sent = b""
    return result


# ---------------------------------------------------------------------------
# SMTP (banner is passive; EHLO is an active but fully native,
# read-only capability request -- no MAIL FROM/RCPT TO/DATA is ever
# sent, so no message is ever queued or relayed)
# ---------------------------------------------------------------------------

_EXIM_RE = re.compile(r"Exim\s+([\d.]+)", re.IGNORECASE)
_POSTFIX_RE = re.compile(r"Postfix", re.IGNORECASE)
_SENDMAIL_RE = re.compile(r"Sendmail\s+([\d.]+)", re.IGNORECASE)
_MSEXCHANGE_RE = re.compile(r"Microsoft ESMTP MAIL Service", re.IGNORECASE)

_EHLO_REQUEST = b"EHLO tcp-service-probe.invalid\r\n"
_QUIT_REQUEST = b"QUIT\r\n"


def parse_smtp_response(greeting: bytes, ehlo_response: bytes) -> ProbeResult:
    combined = greeting + b"\n" + ehlo_response
    if not greeting:
        return _no_match("smtp", raw=combined, error="empty response")
    text = _decode(greeting).strip()
    if not text.startswith("220"):
        return _no_match("smtp", banner=text or None, raw=combined, error="not an SMTP greeting")

    ehlo_text = _decode(ehlo_response).strip()
    banner = (text + ("\n" + ehlo_text if ehlo_text else "")).strip()

    for source in (text, ehlo_text):
        m = _EXIM_RE.search(source)
        if m:
            return ProbeResult(protocol="smtp", matched=True, product="Exim", version=m.group(1), banner=banner, raw_evidence=combined)
        m = _SENDMAIL_RE.search(source)
        if m:
            return ProbeResult(protocol="smtp", matched=True, product="Sendmail", version=m.group(1), banner=banner, raw_evidence=combined)
        if _POSTFIX_RE.search(source):
            return ProbeResult(protocol="smtp", matched=True, product="Postfix", version=None, banner=banner, raw_evidence=combined)
        if _MSEXCHANGE_RE.search(source):
            return ProbeResult(protocol="smtp", matched=True, product="Microsoft Exchange", version=None, banner=banner, raw_evidence=combined)

    return _no_match("smtp", banner=banner, raw=combined, error="SMTP greeting present but product unrecognized")


async def probe_smtp(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await connector(host, port, timeout)
        greeting = await asyncio.wait_for(reader.read(_CAPS["smtp"]), timeout=timeout)
        ehlo_response = b""
        if greeting.strip().startswith(b"220"):
            writer.write(_EHLO_REQUEST)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            ehlo_response = await asyncio.wait_for(reader.read(_CAPS["smtp"]), timeout=timeout)
            # Close politely with QUIT rather than dropping the connection --
            # still no mail transaction verbs are ever sent.
            writer.write(_QUIT_REQUEST)
            try:
                await asyncio.wait_for(writer.drain(), timeout=timeout)
            except (asyncio.TimeoutError, TimeoutError, OSError, ConnectionError):
                pass
    except (asyncio.TimeoutError, TimeoutError, OSError, ConnectionError):
        return _no_match("smtp", raw=b"", request=_EHLO_REQUEST, error="connection/timeout failure")
    finally:
        if writer is not None:
            try:
                writer.close()
                wait_closed = getattr(writer, "wait_closed", None)
                if wait_closed is not None:
                    await wait_closed()
            except Exception:
                pass

    result = parse_smtp_response(greeting, ehlo_response)
    result.request_sent = _EHLO_REQUEST
    return result


# ---------------------------------------------------------------------------
# POP3 (banner is passive; CAPA is the standard, read-only capability
# command from RFC 2449 -- no USER/PASS is ever sent)
# ---------------------------------------------------------------------------

_DOVECOT_RE = re.compile(r"Dovecot", re.IGNORECASE)

_CAPA_REQUEST = b"CAPA\r\n"
_POP3_QUIT_REQUEST = b"QUIT\r\n"


def parse_pop3_response(greeting: bytes, capa_response: bytes) -> ProbeResult:
    combined = greeting + b"\n" + capa_response
    if not greeting:
        return _no_match("pop3", raw=combined, error="empty response")
    text = _decode(greeting).strip()
    if not text.startswith("+OK"):
        return _no_match("pop3", banner=text or None, raw=combined, error="not a POP3 +OK greeting")

    capa_text = _decode(capa_response).strip()
    banner = (text + ("\n" + capa_text if capa_text else "")).strip()

    for source in (text, capa_text):
        if _DOVECOT_RE.search(source):
            return ProbeResult(protocol="pop3", matched=True, product="Dovecot", version=None, banner=banner, raw_evidence=combined)

    return _no_match("pop3", banner=banner, raw=combined, error="POP3 greeting present but product unrecognized")


async def probe_pop3(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await connector(host, port, timeout)
        greeting = await asyncio.wait_for(reader.read(_CAPS["pop3"]), timeout=timeout)
        capa_response = b""
        if greeting.strip().startswith(b"+OK"):
            writer.write(_CAPA_REQUEST)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            capa_response = await asyncio.wait_for(reader.read(_CAPS["pop3"]), timeout=timeout)
            writer.write(_POP3_QUIT_REQUEST)
            try:
                await asyncio.wait_for(writer.drain(), timeout=timeout)
            except (asyncio.TimeoutError, TimeoutError, OSError, ConnectionError):
                pass
    except (asyncio.TimeoutError, TimeoutError, OSError, ConnectionError):
        return _no_match("pop3", raw=b"", request=_CAPA_REQUEST, error="connection/timeout failure")
    finally:
        if writer is not None:
            try:
                writer.close()
                wait_closed = getattr(writer, "wait_closed", None)
                if wait_closed is not None:
                    await wait_closed()
            except Exception:
                pass

    result = parse_pop3_response(greeting, capa_response)
    result.request_sent = _CAPA_REQUEST
    return result


# ---------------------------------------------------------------------------
# IMAP (banner is passive; CAPABILITY is the standard, read-only
# capability command from RFC 3501 -- no LOGIN is ever sent)
# ---------------------------------------------------------------------------

_CAPABILITY_REQUEST = b"a1 CAPABILITY\r\n"
_IMAP_LOGOUT_REQUEST = b"a2 LOGOUT\r\n"


def parse_imap_response(greeting: bytes, capability_response: bytes) -> ProbeResult:
    combined = greeting + b"\n" + capability_response
    if not greeting:
        return _no_match("imap", raw=combined, error="empty response")
    text = _decode(greeting).strip()
    if not text.startswith("* OK") and not text.startswith("* PREAUTH"):
        return _no_match("imap", banner=text or None, raw=combined, error="not an IMAP greeting")

    cap_text = _decode(capability_response).strip()
    banner = (text + ("\n" + cap_text if cap_text else "")).strip()

    for source in (text, cap_text):
        if _DOVECOT_RE.search(source):
            return ProbeResult(protocol="imap", matched=True, product="Dovecot", version=None, banner=banner, raw_evidence=combined)

    return _no_match("imap", banner=banner, raw=combined, error="IMAP greeting present but product unrecognized")


async def probe_imap(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await connector(host, port, timeout)
        greeting = await asyncio.wait_for(reader.read(_CAPS["imap"]), timeout=timeout)
        capability_response = b""
        stripped = greeting.strip()
        if stripped.startswith(b"* OK") or stripped.startswith(b"* PREAUTH"):
            writer.write(_CAPABILITY_REQUEST)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            capability_response = await asyncio.wait_for(reader.read(_CAPS["imap"]), timeout=timeout)
            writer.write(_IMAP_LOGOUT_REQUEST)
            try:
                await asyncio.wait_for(writer.drain(), timeout=timeout)
            except (asyncio.TimeoutError, TimeoutError, OSError, ConnectionError):
                pass
    except (asyncio.TimeoutError, TimeoutError, OSError, ConnectionError):
        return _no_match("imap", raw=b"", request=_CAPABILITY_REQUEST, error="connection/timeout failure")
    finally:
        if writer is not None:
            try:
                writer.close()
                wait_closed = getattr(writer, "wait_closed", None)
                if wait_closed is not None:
                    await wait_closed()
            except Exception:
                pass

    result = parse_imap_response(greeting, capability_response)
    result.request_sent = _CAPABILITY_REQUEST
    return result


# ---------------------------------------------------------------------------
# Redis (INFO -- a native, read-only server-info command; no AUTH, no SET/
# GET/FLUSHALL/CONFIG of any kind is ever sent)
# ---------------------------------------------------------------------------

_REDIS_VERSION_RE = re.compile(r"redis_version:(\S+)")
_REDIS_NOAUTH_RE = re.compile(r"^-NOAUTH", re.IGNORECASE)
_REDIS_ERR_RE = re.compile(r"^-ERR", re.IGNORECASE)

_REDIS_INFO_REQUEST = b"INFO\r\n"


def parse_redis_response(data: bytes) -> ProbeResult:
    if not data:
        return _no_match("redis", raw=data, error="empty response")
    text = _decode(data)
    banner = text.strip()[:256] or None

    m = _REDIS_VERSION_RE.search(text)
    if m:
        return ProbeResult(protocol="redis", matched=True, product="Redis", version=m.group(1), banner=banner, raw_evidence=data)

    if _REDIS_NOAUTH_RE.match(text.strip()):
        # A real Redis instance, just one that requires AUTH -- this is a
        # legitimate product identification (no version available without
        # authenticating, which this module never does).
        return ProbeResult(protocol="redis", matched=True, product="Redis", version=None, banner=banner, raw_evidence=data)

    if _REDIS_ERR_RE.match(text.strip()):
        # Some other RESP error (e.g. unknown command on an ACL-restricted
        # user) -- still identifies the server as Redis by protocol shape.
        return ProbeResult(protocol="redis", matched=True, product="Redis", version=None, banner=banner, raw_evidence=data)

    return _no_match("redis", banner=banner, raw=data, error="response not RESP/INFO-shaped")


async def probe_redis(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    """
    Sends Redis's inline-command form of INFO (no RESP array framing
    required -- Redis accepts a bare `INFO\\r\\n` line for exactly this
    kind of simple probe). INFO is read-only server/keyspace metadata;
    nothing is written, no key is read, no config is changed.
    """
    data = await _run_exchange(host, port, timeout, connector, send=_REDIS_INFO_REQUEST, max_bytes=_CAPS["redis"])
    result = parse_redis_response(data)
    result.request_sent = _REDIS_INFO_REQUEST
    return result


# ---------------------------------------------------------------------------
# MySQL (passive read of the initial protocol-v10 handshake packet --
# the server sends this unprompted; no auth response packet is ever
# sent back, so the handshake is never completed)
# ---------------------------------------------------------------------------


def parse_mysql_handshake(data: bytes) -> ProbeResult:
    """
    MySQL's initial handshake packet (protocol v10): a 3-byte
    little-endian payload length + 1-byte sequence id, then a 1-byte
    protocol-version (0x0A == 10), then a NUL-terminated server-version
    string, e.g. b"...\\n5.7.34-log\\x00...". Standard, documented wire
    format -- not a heuristic.
    """
    if len(data) < 6:
        return _no_match("mysql", raw=data, error="response too short for a handshake header")
    if data[4] != 10:
        return _no_match("mysql", raw=data, error="not protocol version 10")

    end = data.find(b"\x00", 5)
    if end == -1:
        return _no_match("mysql", raw=data, error="version string not NUL-terminated within response cap")

    version = data[5:end].decode("ascii", errors="replace").strip()
    if not version or not any(ch.isdigit() for ch in version):
        return _no_match("mysql", raw=data, error="version field empty or non-numeric")

    product = "MariaDB" if "mariadb" in version.lower() else "MySQL"
    return ProbeResult(protocol="mysql", matched=True, product=product, version=version, banner=version, raw_evidence=data)


async def probe_mysql(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    data = await _run_exchange(host, port, timeout, connector, send=None, max_bytes=_CAPS["mysql"])
    result = parse_mysql_handshake(data)
    result.request_sent = b""
    return result


# ---------------------------------------------------------------------------
# PostgreSQL (SSLRequest presence probe -- a standard, documented
# startup-phase packet; only a real Postgres server replies with a
# single 'S'/'N' byte. This is presence-only: Postgres doesn't expose
# its version without a real authenticated startup handshake, which
# is out of scope for a read-only probe, so version is always None.)
# ---------------------------------------------------------------------------

_PG_SSLREQUEST = struct.pack("!I", 8) + struct.pack("!I", 80877103)


def parse_postgres_response(data: bytes) -> ProbeResult:
    if not data:
        return _no_match("postgresql", raw=data, error="empty response")
    if data[:1] in (b"S", b"N"):
        return ProbeResult(protocol="postgresql", matched=True, product="PostgreSQL", version=None, banner=data[:1].decode("ascii"), raw_evidence=data)
    return _no_match("postgresql", raw=data, error="response byte not S/N -- not a PostgreSQL SSLRequest reply")


async def probe_postgresql(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    data = await _run_exchange(host, port, timeout, connector, send=_PG_SSLREQUEST, max_bytes=_CAPS["postgresql"])
    result = parse_postgres_response(data)
    result.request_sent = _PG_SSLREQUEST
    return result


# ---------------------------------------------------------------------------
# Memcached ("version" -- a native, read-only stats-style command; no
# "set"/"get"/"delete"/"flush_all" is ever sent, so no cache key is
# ever written, read, or evicted)
# ---------------------------------------------------------------------------

_MEMCACHED_VERSION_RE = re.compile(r"^VERSION\s+(\S+)", re.IGNORECASE)
_MEMCACHED_VERSION_REQUEST = b"version\r\n"


def parse_memcached_response(data: bytes) -> ProbeResult:
    if not data:
        return _no_match("memcached", raw=data, error="empty response")
    text = _decode(data).strip()
    m = _MEMCACHED_VERSION_RE.match(text)
    if m:
        return ProbeResult(protocol="memcached", matched=True, product="Memcached", version=m.group(1), banner=text, raw_evidence=data)
    return _no_match("memcached", banner=text or None, raw=data, error="response not a VERSION reply")


async def probe_memcached(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    data = await _run_exchange(host, port, timeout, connector, send=_MEMCACHED_VERSION_REQUEST, max_bytes=_CAPS["memcached"])
    result = parse_memcached_response(data)
    result.request_sent = _MEMCACHED_VERSION_REQUEST
    return result


# ---------------------------------------------------------------------------
# Elasticsearch (HTTP GET / -- the cluster-info root endpoint, a
# read-only document Elasticsearch itself designed for discovery; no
# _search, _cat, or index-scoped path is ever requested)
# ---------------------------------------------------------------------------

def _build_http_get(host: str, path: str = "/") -> bytes:
    return f"GET {path} HTTP/1.0\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n\r\n".encode()


def parse_elasticsearch_response(data: bytes) -> ProbeResult:
    if not data:
        return _no_match("elasticsearch", raw=data, error="empty response")
    text = _decode(data)
    if "\r\n\r\n" in text:
        _headers, _, body = text.partition("\r\n\r\n")
    else:
        body = text

    if not body.strip():
        return _no_match("elasticsearch", raw=data, error="no HTTP body in response")

    try:
        payload = json.loads(body)
    except ValueError:
        return _no_match("elasticsearch", banner=body.strip()[:256] or None, raw=data, error="body not valid JSON")

    if not isinstance(payload, dict):
        return _no_match("elasticsearch", raw=data, error="JSON body not an object")

    version_info = payload.get("version")
    cluster_name = payload.get("cluster_name")
    tagline = payload.get("tagline")

    if not isinstance(version_info, dict) and cluster_name is None and tagline is None:
        # Some other JSON HTTP service (or a non-ES JSON API on this
        # port) -- not enough evidence this is actually Elasticsearch.
        return _no_match("elasticsearch", raw=data, error="JSON body missing Elasticsearch root-endpoint fields")

    number = version_info.get("number") if isinstance(version_info, dict) else None
    banner_parts = [p for p in (cluster_name, tagline, number) if p]
    banner = " | ".join(str(p) for p in banner_parts) or None

    matched = bool(number) or tagline == "You Know, for Search"
    if not matched:
        return _no_match("elasticsearch", banner=banner, raw=data, error="response JSON lacks recognizable Elasticsearch markers")

    return ProbeResult(
        protocol="elasticsearch",
        matched=True,
        product="Elasticsearch",
        version=str(number) if number else None,
        banner=banner,
        raw_evidence=data,
    )


async def probe_elasticsearch(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    request = _build_http_get(host, "/")
    data = await _run_exchange(host, port, timeout, connector, send=request, max_bytes=_CAPS["elasticsearch"])
    result = parse_elasticsearch_response(data)
    result.request_sent = request
    return result


# ---------------------------------------------------------------------------
# MongoDB (OP_MSG "buildInfo" -- a native, read-only server-metadata
# command. Deliberately NOT "listDatabases": that enumerates database
# names, which Task 07's safety rules exclude even when auth is off;
# buildInfo returns only static build/version metadata, nothing about
# the target's actual data.)
# ---------------------------------------------------------------------------


def _bson_encode_cstring(s: str) -> bytes:
    return s.encode("utf-8") + b"\x00"


def _bson_encode_string(key: str, value: str) -> bytes:
    value_bytes = value.encode("utf-8") + b"\x00"
    return b"\x02" + _bson_encode_cstring(key) + struct.pack("<i", len(value_bytes)) + value_bytes


def _bson_encode_int32(key: str, value: int) -> bytes:
    return b"\x10" + _bson_encode_cstring(key) + struct.pack("<i", value)


def _bson_encode_document(fields: bytes) -> bytes:
    body = fields + b"\x00"
    return struct.pack("<i", len(body) + 4) + body


def _build_buildinfo_command() -> bytes:
    """
    Encodes the BSON document {"buildInfo": 1, "$db": "admin"} and
    wraps it in a minimal OP_MSG (MongoDB wire protocol opcode 2013)
    with a single body-kind (0) section -- the standard shape for any
    single-document MongoDB command.
    """
    doc = _bson_encode_document(_bson_encode_int32("buildInfo", 1) + _bson_encode_string("$db", "admin"))
    section = b"\x00" + doc  # kind 0 = body
    flag_bits = struct.pack("<I", 0)
    payload = flag_bits + section
    request_id = 1
    response_to = 0
    op_code = 2013  # OP_MSG
    header = struct.pack("<iiii", 16 + len(payload), request_id, response_to, op_code)
    return header + payload


def _bson_skip_or_read_value(data: bytes, offset: int, type_byte: int) -> tuple[Any, int]:
    """
    Reads (or, for types this module has no use for, skips) a single
    BSON value starting at `offset`. Returns (value_or_None, new_offset).
    Bounded strictly by len(data); raises IndexError/struct.error on a
    truncated buffer, which callers treat as "malformed -- no match".
    """
    if type_byte == 0x01:  # double
        return struct.unpack_from("<d", data, offset)[0], offset + 8
    if type_byte == 0x02:  # string
        length = struct.unpack_from("<i", data, offset)[0]
        start = offset + 4
        value = data[start : start + length - 1].decode("utf-8", errors="replace")
        return value, start + length
    if type_byte in (0x03, 0x04):  # embedded document or array
        length = struct.unpack_from("<i", data, offset)[0]
        return None, offset + length
    if type_byte == 0x05:  # binary
        length = struct.unpack_from("<i", data, offset)[0]
        return None, offset + 4 + 1 + length
    if type_byte == 0x07:  # ObjectId
        return None, offset + 12
    if type_byte == 0x08:  # boolean
        return bool(data[offset]), offset + 1
    if type_byte == 0x09:  # UTC datetime
        return None, offset + 8
    if type_byte == 0x0A:  # null
        return None, offset
    if type_byte == 0x10:  # int32
        return struct.unpack_from("<i", data, offset)[0], offset + 4
    if type_byte == 0x12:  # int64
        return struct.unpack_from("<q", data, offset)[0], offset + 8
    raise ValueError(f"unsupported BSON type 0x{type_byte:02x}")


def _bson_parse_toplevel(data: bytes) -> dict[str, Any]:
    """
    Minimal top-level BSON document parser: enough to pull scalar
    fields (string/int/bool/double) out of a MongoDB command reply
    without a general-purpose BSON library dependency. Nested
    documents/arrays/binary are skipped, not descended into -- this
    module only ever needs top-level fields from buildInfo's reply.
    """
    if len(data) < 5:
        raise ValueError("buffer too short to be a BSON document")
    total_length = struct.unpack_from("<i", data, 0)[0]
    if total_length <= 0 or total_length > len(data):
        raise ValueError("declared BSON document length exceeds buffer")

    fields: dict[str, Any] = {}
    offset = 4
    end = total_length - 1  # position of the trailing 0x00
    while offset < end:
        type_byte = data[offset]
        offset += 1
        if type_byte == 0x00:
            break
        name_end = data.index(b"\x00", offset)
        key = data[offset:name_end].decode("utf-8", errors="replace")
        offset = name_end + 1
        value, offset = _bson_skip_or_read_value(data, offset, type_byte)
        fields[key] = value
    return fields


def parse_mongodb_response(data: bytes) -> ProbeResult:
    if not data or len(data) < 21:  # 16-byte header + 4-byte flagBits + 1-byte section kind minimum
        return _no_match("mongodb", raw=data, error="response too short for an OP_MSG reply")

    op_code = struct.unpack_from("<i", data, 12)[0]
    if op_code != 2013:
        return _no_match("mongodb", raw=data, error="response opcode is not OP_MSG (2013)")

    section_kind = data[20]
    if section_kind != 0x00:
        return _no_match("mongodb", raw=data, error="unsupported OP_MSG section kind")

    try:
        fields = _bson_parse_toplevel(data[21:])
    except (ValueError, struct.error, IndexError):
        return _no_match("mongodb", raw=data, error="malformed BSON in OP_MSG body")

    ok = fields.get("ok")
    version = fields.get("version")
    if ok not in (1, 1.0) and version is None:
        return _no_match("mongodb", raw=data, error="reply missing buildInfo markers (ok/version)")

    banner_bits = []
    if isinstance(version, str):
        banner_bits.append(f"version={version}")
    git_version = fields.get("gitVersion")
    if isinstance(git_version, str):
        banner_bits.append(f"gitVersion={git_version}")
    banner = " ".join(banner_bits) or None

    return ProbeResult(
        protocol="mongodb",
        matched=True,
        product="MongoDB",
        version=version if isinstance(version, str) else None,
        banner=banner,
        raw_evidence=data,
    )


async def probe_mongodb(host: str, port: int, timeout: float = DEFAULT_TIMEOUT, *, connector: ConnectFn = default_connect) -> ProbeResult:
    request = _build_buildinfo_command()
    data = await _run_exchange(host, port, timeout, connector, send=request, max_bytes=_CAPS["mongodb"])
    result = parse_mongodb_response(data)
    result.request_sent = request
    return result

