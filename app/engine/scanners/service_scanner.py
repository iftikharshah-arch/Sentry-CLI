"""
Service Scanner -- SCAN_MANAGER.md section 6, module 3.

Per section 9: "service_scanner needs port_scanner's open-port list" --
that dependency is read via context.prior_results, not by importing
port_scanner directly.

Real enumeration, not just a passive banner read: some protocols speak
first unprompted (SSH, FTP, SMTP, POP3, IMAP, MySQL's initial
handshake) and a passive read works for those. Everything else waits
for the client to speak first (HTTP, Redis, PostgreSQL, RDP, SMB) or is
TLS-wrapped (443/8443/993/995, where a raw read just gets undecodable
handshake bytes) -- those need an active, protocol-appropriate probe.
TLS ports reuse tls_scanner.perform_tls_handshake rather than a second
handshake implementation.

Where a protocol doesn't expose a version without a much deeper
handshake than is proportionate here (PostgreSQL without real auth,
RDP, SMB), this reports the service as detected with version=None --
an honest gap, not a guessed value. Only entries with both a name AND
a version can be CVE-correlated (see raw_data["detected_technologies"]
below and CVECorrelator.correlate()'s own skip-if-missing behavior).
Real, non-destructive active checks (in the same spirit as
sqli_scanner/xss_scanner: real probe, real response, no data
extraction beyond minimal read-only metadata, no state change) are
also run here rather than as separate modules, since Finding rows
don't require a CVE link and service_scanner already has an open
connection to every relevant port:
- Unauthenticated Redis access: the existing INFO probe below already
  distinguishes this for free -- an instance requiring auth returns a
  NOAUTH error (no redis_version match), an open one returns real data.
- Anonymous FTP login: a single login attempt using the "anonymous"
  account, which is a protocol-native, standardized guest-access
  mechanism (RFC 1635) -- not a guess against a private credential.
- Unauthenticated MongoDB access: a read-only `listDatabases` command
  (OP_MSG wire protocol) against a MongoDB instance with auth disabled
  (the well-known "MongoDB apocalypse" misconfiguration) -- succeeds
  only if auth is genuinely off; an authenticated instance returns an
  Unauthorized error instead.

Deliberately NOT implemented here: credential-guessing against
discovered web admin panels (trying default username/password
combinations against arbitrary login forms). That's a materially
different risk category from the protocol-native checks above --
multiple credential attempts against a form is functionally an
authentication-guessing operation regardless of how "common" the
defaults are, not a single well-defined protocol handshake -- so it's
being treated the same way real exploit-PoC verification is: a scope/
policy decision worth an explicit conversation, not something to add
silently alongside these.
"""

import asyncio
import re
import socket
import struct
import unicodedata

from app.config.settings import get_settings
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_tls_fingerprints import fetch_http_fingerprint, fetch_tls_fingerprint
from app.engine.scanners.service_fingerprint import (
    Confidence,
    EvidenceType,
    ServiceFingerprint,
    fingerprints_to_raw_data,
    sanitize_evidence,
)
from app.engine.scanners.tcp_service_probes import (
    ProbeResult,
    probe_elasticsearch,
    probe_ftp,
    probe_imap,
    probe_memcached,
    probe_mongodb,
    probe_mysql,
    probe_pop3,
    probe_postgresql,
    probe_redis,
    probe_smtp,
    probe_ssh,
)
from app.engine.scanners.tls_scanner import perform_tls_handshake
from app.engine.security.target_validation import revalidate_before_connect

# Curated overrides for ports whose system-provided (/etc/services) label
# is technically correct but less recognizable than the common name --
# e.g. the system says "submission" for 587, we say "smtp-submission".
# Everything NOT in this table falls back to socket.getservbyport (see
# _guess_service below) rather than a hand-maintained list of ~1000
# entries, so the wider port range (SCANNER_PORT_SCAN_PORTS, now 1-1000)
# doesn't require ongoing manual upkeep here.
_WELL_KNOWN_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 587: "smtp-submission",
    993: "imaps", 995: "pop3s", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    6379: "redis", 8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}

_PASSIVE_PORTS = {21, 22, 23, 25, 110, 143, 587, 3306}
_TLS_PORTS = {443, 8443, 993, 995}
_HTTP_PORTS = {80, 3000, 5000, 5001, 8000, 8008, 8080, 8081, 8088, 8181, 8888, 9000, 9090}
_MAX_EVIDENCE_LENGTH = 512


def _sanitize_persisted_evidence(text: str | None) -> str | None:
    """Remove terminal/control characters, redact secrets, and bound stored evidence."""
    if not text:
        return None
    printable = "".join(
        char for char in text
        if char in ("\t", " ") or unicodedata.category(char)[0] != "C"
    ).strip()
    if not printable:
        return None
    return sanitize_evidence(printable[:_MAX_EVIDENCE_LENGTH])


def _confirmed_open_ports(port_result) -> list[int]:
    """Consume only the port scanner's validated, confirmed-open port contract."""
    if port_result is None or not hasattr(port_result, "raw_data"):
        return []
    raw_open = port_result.raw_data.get("open_ports", [])
    if not isinstance(raw_open, (list, tuple)):
        return []
    cleaned: list[int] = []
    seen: set[int] = set()
    for value in raw_open:
        if isinstance(value, bool):
            continue
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535 and port not in seen:
            seen.add(port)
            cleaned.append(port)
    return cleaned


_PROBES_BY_PORT = {
    21: probe_ftp,
    22: probe_ssh,
    25: probe_smtp,
    110: probe_pop3,
    143: probe_imap,
    587: probe_smtp,
    3306: probe_mysql,
    5432: probe_postgresql,
    6379: probe_redis,
    9200: probe_elasticsearch,
    11211: probe_memcached,
    27017: probe_mongodb,
}


def _http_product(server: str | None, powered_by: str | None) -> tuple[str, str | None] | None:
    value = server or powered_by
    if not value:
        return None
    match = _HTTP_SERVER_RE.search(value)
    if match:
        return match.group(1), match.group(2)
    product = value.split()[0].strip()
    return (product, None) if product else None


def _guess_service(port: int) -> str:
    if port in _WELL_KNOWN_PORTS:
        return _WELL_KNOWN_PORTS[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        # No entry for this port in /etc/services (or the runtime image
        # lacks the file entirely) -- same "unknown" behavior as before
        # this change, not a new failure mode.
        return "unknown"


# --- Version-extraction regexes (nmap-service-probes style: a small,
# curated signature table, not an attempt at exhaustive coverage) ---
_SSH_RE = re.compile(r"SSH-\d\.\d-OpenSSH[_/](\d+\.\d+\w*)", re.IGNORECASE)
_SSH_GENERIC_RE = re.compile(r"SSH-(\d\.\d)-(\S+)")
_VSFTPD_RE = re.compile(r"vsFTPd[)\s]*([\d.]+)", re.IGNORECASE)
_PROFTPD_RE = re.compile(r"ProFTPD\s+([\d.]+)", re.IGNORECASE)
_PUREFTPD_RE = re.compile(r"Pure-?FTPd", re.IGNORECASE)
_EXIM_RE = re.compile(r"Exim\s+([\d.]+)", re.IGNORECASE)
_POSTFIX_RE = re.compile(r"Postfix", re.IGNORECASE)
_DOVECOT_RE = re.compile(r"Dovecot", re.IGNORECASE)
_REDIS_VERSION_RE = re.compile(r"redis_version:(\S+)")
_HTTP_SERVER_RE = re.compile(r"([A-Za-z][\w.-]*)/([\d.]+)")


def _parse_ssh_banner(banner: str) -> tuple[str, str | None] | None:
    m = _SSH_RE.search(banner)
    if m:
        return "OpenSSH", m.group(1)
    m = _SSH_GENERIC_RE.search(banner)
    if m:
        return m.group(2), None
    return None


def _parse_ftp_banner(banner: str) -> tuple[str, str | None] | None:
    m = _VSFTPD_RE.search(banner)
    if m:
        return "vsFTPd", m.group(1)
    m = _PROFTPD_RE.search(banner)
    if m:
        return "ProFTPD", m.group(1)
    if _PUREFTPD_RE.search(banner):
        return "Pure-FTPd", None
    return None


def _parse_smtp_banner(banner: str) -> tuple[str, str | None] | None:
    m = _EXIM_RE.search(banner)
    if m:
        return "Exim", m.group(1)
    if _POSTFIX_RE.search(banner):
        return "Postfix", None  # Postfix deliberately omits its version in the banner by default
    return None


def _parse_imap_pop_banner(banner: str) -> tuple[str, str | None] | None:
    if _DOVECOT_RE.search(banner):
        return "Dovecot", None
    return None


def _parse_mysql_handshake(data: bytes) -> tuple[str, str | None] | None:
    """
    MySQL's initial handshake packet (protocol v10): a 3-byte length +
    1-byte sequence header, then a 1-byte protocol-version, then a
    NULL-terminated server-version string -- e.g. b"...\\n5.7.34-log\\x00...".
    Standard, documented wire format (not guesswork); this reads just
    enough to pull that version string out.
    """
    if len(data) < 6 or data[4] != 10:
        return None
    end = data.find(b"\x00", 5)
    if end == -1:
        return None
    version = data[5:end].decode("ascii", errors="replace").strip()
    if not version or not any(ch.isdigit() for ch in version):
        return None
    return "MySQL", version


async def _grab_passive_banner(host: str, port: int, timeout: float) -> tuple[str | None, bytes]:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            data = await asyncio.wait_for(reader.read(256), timeout=timeout)
            return data.decode("utf-8", errors="replace").strip() or None, data
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return None, b""


async def _probe_http(host: str, port: int, timeout: float) -> tuple[str | None, tuple[str, str | None] | None]:
    request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            writer.write(request)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return None, None

    text = data.decode("utf-8", errors="replace")
    banner = text.strip() or None
    for line in text.splitlines():
        if line.lower().startswith("server:"):
            m = _HTTP_SERVER_RE.search(line)
            if m:
                return banner, (m.group(1), m.group(2))
            return banner, (line.split(":", 1)[1].strip(), None)
    return banner, None


async def _probe_redis(host: str, port: int, timeout: float) -> tuple[str | None, tuple[str, str | None] | None]:
    # Inline command form (no RESP array framing needed) -- supported by
    # Redis specifically for cases like this (a plain-text probe).
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            writer.write(b"INFO\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return None, None

    text = data.decode("utf-8", errors="replace")
    banner = text.strip()[:256] or None
    m = _REDIS_VERSION_RE.search(text)
    if m:
        return banner, ("Redis", m.group(1))
    if text.startswith("+PONG") or "redis_version" in text.lower():
        return banner, ("Redis", None)
    return banner, None


async def _probe_postgres_presence(host: str, port: int, timeout: float) -> bool:
    """
    Sends a PostgreSQL SSLRequest packet (8 bytes: length=8, request
    code=80877103). Only a real PostgreSQL server replies with a single
    'S' (SSL supported) or 'N' (not supported) byte to this specific
    request -- a reliable presence signal. NOT a version signal: Postgres
    doesn't expose its version without a real authenticated startup
    handshake, which is out of scope for a presence probe.
    """
    packet = struct.pack("!I", 8) + struct.pack("!I", 80877103)
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            writer.write(packet)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(1), timeout=timeout)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return False
    return data in (b"S", b"N")


async def _probe_rdp_presence(host: str, port: int, timeout: float) -> bool:
    """
    Minimal X.224 Connection Request (RDP negotiation). A real RDP
    listener replies with an X.224 Connection Confirm (TPKT header
    0x03 0x00 ...) -- presence-only, no version: RDP's actual protocol
    version lives in a much deeper negotiation than this probe attempts.
    """
    cr = bytes([0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00])
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            writer.write(cr)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(4), timeout=timeout)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return False
    return len(data) >= 1 and data[0] == 0x03


async def _probe_smb_presence(host: str, port: int, timeout: float) -> bool:
    """
    Minimal SMB2 Negotiate Protocol Request. A real SMB2+ listener
    replies with a packet whose header starts with 0xFE 'SMB' --
    presence-only, no dialect/version parsing (a full SMB2 Negotiate
    Response is a nontrivial structure not worth parsing just to
    confirm what's already confirmed by the magic bytes).
    """
    header = bytes([0xFE, 0x53, 0x4D, 0x42])  # \xFE S M B
    negotiate = header + bytes(60)  # not a fully valid packet, just enough to elicit a response/rejection with the magic intact
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            writer.write(struct.pack("!I", len(negotiate)) + negotiate)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(8), timeout=timeout)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return False
    return b"\xfeSMB" in data or b"\xffSMB" in data


async def _probe_ftp_anonymous(host: str, port: int, timeout: float) -> bool:
    """
    Standard ftp-anon check (same technique nmap's ftp-anon.nse uses):
    a single login attempt with the "anonymous" account, which FTP
    defines as a protocol-native public/guest identity (RFC 1635) --
    not a guess against a private credential. 331 ("username okay, need
    password") followed by 230 ("login successful") confirms anonymous
    login is genuinely permitted.
    """
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            await asyncio.wait_for(reader.read(256), timeout=timeout)  # greeting banner, not needed here
            writer.write(b"USER anonymous\r\n")
            await writer.drain()
            user_resp = await asyncio.wait_for(reader.read(256), timeout=timeout)
            if not user_resp.startswith(b"331"):
                return False
            writer.write(b"PASS anonymous@example.com\r\n")
            await writer.drain()
            pass_resp = await asyncio.wait_for(reader.read(256), timeout=timeout)
            return pass_resp.startswith(b"230")
        finally:
            try:
                writer.write(b"QUIT\r\n")
                await writer.drain()
            except Exception:
                pass
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return False


def _bson_cstring(s: str) -> bytes:
    return s.encode("utf-8") + b"\x00"


def _bson_int32_elem(name: str, value: int) -> bytes:
    return b"\x10" + _bson_cstring(name) + struct.pack("<i", value)


def _bson_string_elem(name: str, value: str) -> bytes:
    val_bytes = value.encode("utf-8") + b"\x00"
    return b"\x02" + _bson_cstring(name) + struct.pack("<i", len(val_bytes)) + val_bytes


def _bson_document(elements: bytes) -> bytes:
    total_len = 4 + len(elements) + 1
    return struct.pack("<i", total_len) + elements + b"\x00"


async def _probe_mongo_unauth(host: str, port: int, timeout: float) -> bool:
    """
    Sends a `{listDatabases: 1, $db: "admin"}` command over the modern
    OP_MSG wire protocol (MongoDB 3.6+). This is the standard check
    (same one nmap's mongodb-databases.nse and Shodan-style scanners
    use) for the well-known "MongoDB apocalypse" misconfiguration --
    instances started with --auth disabled (long the MongoDB default,
    since changed upstream). A protected instance returns an
    Unauthorized error doc instead of a real database list, so this
    only returns True for a genuinely open instance, not merely a
    reachable one -- unlike the presence-only probes above (Postgres/
    RDP/SMB), this command itself requires read access to succeed, so
    success IS the finding, not just a signal to interpret further.

    Hand-rolls the tiny BSON document needed (no bson/pymongo
    dependency added for a two-field command document) via the
    standard, documented BSON wire format -- not guesswork.
    """
    command_doc = _bson_document(_bson_int32_elem("listDatabases", 1) + _bson_string_elem("$db", "admin"))
    body = struct.pack("<I", 0) + b"\x00" + command_doc  # flagBits=0, section payloadType=0, then the document
    header = struct.pack("<iiii", 16 + len(body), 1, 0, 2013)  # opCode 2013 == OP_MSG
    message = header + body

    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            writer.write(message)
            await writer.drain()
            response = await asyncio.wait_for(reader.read(8192), timeout=timeout)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return False

    # Not full BSON parsing -- a substring check against the known
    # response-shape field name, same pragmatic approach already used
    # for Redis's redis_version marker above.
    return b"databases" in response and b"Unauthorized" not in response


class ServiceScanner(ScannerModule):
    name = "service_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        settings = get_settings()
        timeout = settings.SCANNER_TCP_CONNECT_TIMEOUT_SECONDS
        host = context.resolved_ip

        port_result = context.prior_results.get("port_scanner")
        open_ports = _confirmed_open_ports(port_result)

        services: dict[str, dict] = {}
        detected_technologies: list[dict] = []
        service_fingerprints: list[ServiceFingerprint] = []
        findings: list[FindingCandidate] = []

        for port in open_ports:
            guessed = _guess_service(port)
            banner: str | None = None
            detected: tuple[str, str | None] | None = None
            extra: dict = {}
            fingerprint_evidence: str | None = None
            fingerprint_type = EvidenceType.PROTOCOL_RESPONSE

            protocol_result: ProbeResult | None = None
            probe = _PROBES_BY_PORT.get(port)
            if probe is not None:
                protocol_result = await probe(host, port, timeout)

            if port in _TLS_PORTS:
                tls_fingerprint = await fetch_tls_fingerprint(
                    host,
                    port,
                    sni_hostname=context.target_value if context.target_type == "domain" else None,
                    target_type=context.target_type,
                    timeout=timeout,
                )
                extra["tls_fingerprint"] = {
                    "reachable": tls_fingerprint.reachable,
                    "protocol": _sanitize_persisted_evidence(tls_fingerprint.protocol),
                    "alpn_protocol": _sanitize_persisted_evidence(tls_fingerprint.alpn_protocol),
                    "subject_summary": _sanitize_persisted_evidence(tls_fingerprint.subject_summary),
                    "issuer_summary": _sanitize_persisted_evidence(tls_fingerprint.issuer_summary),
                    "san_summary": [
                        value for value in (
                            _sanitize_persisted_evidence(item) for item in tls_fingerprint.san_summary
                        ) if value
                    ],
                    "not_after": _sanitize_persisted_evidence(tls_fingerprint.not_after),
                    "sni_used": tls_fingerprint.sni_used,
                }
                tls_result = await perform_tls_handshake(host, context.target_value, port, timeout)
                if tls_result.reachable and tls_result.cert_valid:
                    guessed = {443: "https", 8443: "https-alt", 993: "imaps", 995: "pop3s"}.get(port, guessed)
                    extra["tls_cert_cn"] = _sanitize_persisted_evidence(tls_result.cert_cn)
                    extra["tls_protocol"] = _sanitize_persisted_evidence(tls_result.protocol)
                    if port in (443, 8443):
                        http_result = await fetch_http_fingerprint(
                            context.target_value,
                            port,
                            use_tls=True,
                            context=context,
                        )
                        extra["http_fingerprint"] = {
                            "reachable": http_result.reachable,
                            "method": http_result.method_used,
                            "status_code": http_result.status_code,
                            "server": _sanitize_persisted_evidence(http_result.server),
                            "x_powered_by": _sanitize_persisted_evidence(http_result.x_powered_by),
                            "title": _sanitize_persisted_evidence(http_result.title),
                        }
                        detected = _http_product(http_result.server, http_result.x_powered_by)
                        fingerprint_evidence = http_result.server or http_result.x_powered_by
                        fingerprint_type = EvidenceType.HTTP_HEADER
                    # IMAPS/POP3S greet immediately after the TLS handshake,
                    # same as their plaintext counterparts -- reuse the same
                    # regexes against that post-handshake banner.
                    if port in (993, 995):
                        post_tls_banner = await self._read_after_tls(host, context.target_value, port, timeout)
                        if post_tls_banner:
                            banner = post_tls_banner
                            detected = _parse_imap_pop_banner(post_tls_banner)
                            fingerprint_evidence = post_tls_banner
                            fingerprint_type = EvidenceType.BANNER
            elif port in _HTTP_PORTS or guessed in ("http", "http-alt", "www"):
                http_result = await fetch_http_fingerprint(
                    context.target_value,
                    port,
                    context=context,
                )
                extra["http_fingerprint"] = {
                    "reachable": http_result.reachable,
                    "method": http_result.method_used,
                    "status_code": http_result.status_code,
                    "server": _sanitize_persisted_evidence(http_result.server),
                    "x_powered_by": _sanitize_persisted_evidence(http_result.x_powered_by),
                    "title": _sanitize_persisted_evidence(http_result.title),
                }
                detected = _http_product(http_result.server, http_result.x_powered_by)
                banner = http_result.server or http_result.x_powered_by
                fingerprint_evidence = banner
                fingerprint_type = EvidenceType.HTTP_HEADER
            elif protocol_result is not None:
                banner = protocol_result.banner or protocol_result.truncated_evidence()
                if protocol_result.matched and protocol_result.product:
                    detected = (protocol_result.product, protocol_result.version)
                    fingerprint_evidence = banner
                    fingerprint_type = (
                        EvidenceType.BANNER
                        if protocol_result.protocol in {"ssh", "ftp", "mysql"}
                        else EvidenceType.PROTOCOL_RESPONSE
                    )
                if port == 21:
                    if await _probe_ftp_anonymous(host, port, timeout):
                        extra["anonymous_login_allowed"] = True
                        findings.append(FindingCandidate(
                            category="anonymous_ftp_login",
                            title="Anonymous FTP login is permitted",
                            description=(
                                f"The FTP server on port {port} accepted a login using the "
                                "standard 'anonymous' account with no real credential. Depending "
                                "on what's exposed via this account, this can allow unauthorized "
                                "read (or in some configurations write) access to files on the "
                                "server."
                            ),
                            severity="medium",
                            evidence=f"USER anonymous / PASS ... -> 331 then 230 on {host}:{port}",
                        ))
                if port == 6379 and b"redis_version:" in protocol_result.raw_evidence.lower():
                    extra["unauthenticated_access"] = True
                    findings.append(FindingCandidate(
                        category="unauthenticated_redis_access",
                        title="Redis instance allows unauthenticated access",
                        description=(
                            f"The Redis instance on port {port} responded to an INFO command "
                            "with no authentication. An unauthenticated Redis instance "
                            "typically allows full read/write access to all stored data, and "
                            "in some configurations can be leveraged for remote code execution "
                            "(e.g. via CONFIG SET + module loading or writing a cron/SSH key "
                            "file) -- this is one of the most common real-world Redis "
                            "compromise vectors."
                        ),
                        severity="critical",
                        evidence=f"INFO command succeeded without AUTH on {host}:{port}",
                    ))
                if port == 27017 and await _probe_mongo_unauth(host, port, timeout):
                    extra["unauthenticated_access"] = True
                    findings.append(FindingCandidate(
                        category="unauthenticated_mongodb_access",
                        title="MongoDB instance allows unauthenticated access",
                        description=(
                            f"The MongoDB instance on port {port} answered a listDatabases "
                            "command with no authentication. This can allow an unauthenticated "
                            "party to read, modify, or delete server data."
                        ),
                        severity="critical",
                        evidence=f"listDatabases succeeded without authentication on {host}:{port}",
                    ))
            elif port == 3389 or guessed == "rdp":
                if await _probe_rdp_presence(host, port, timeout):
                    detected = ("RDP", None)
            elif port == 445 or guessed == "smb":
                if await _probe_smb_presence(host, port, timeout):
                    detected = ("SMB", None)
            else:
                # No specific probe for this port -- fall back to a
                # passive read (some unlisted services still speak
                # first) rather than skipping it entirely.
                banner, _raw = await _grab_passive_banner(host, port, timeout)

            detected_name = detected[0] if detected else None
            detected_version = detected[1] if detected else None
            sanitized_banner = _sanitize_persisted_evidence(banner)
            sanitized_fingerprint_evidence = _sanitize_persisted_evidence(fingerprint_evidence)

            entry = {
                "expected_service": guessed,
                "guessed_service": guessed,
                "banner": sanitized_banner,
                "detected_name": detected_name,
                "detected_version": detected_version,
                "verification_status": "confirmed" if detected else "unverified",
                "verification_evidence": (
                    "protocol-specific response matched" if detected
                    else "TCP connection accepted but expected protocol was not confirmed"
                ),
                "service_name_confirmed": detected is not None,
                **extra,
            }
            services[str(port)] = entry

            if detected_name:
                detected_technologies.append({"name": detected_name, "version": detected_version, "category": "service"})
                if sanitized_fingerprint_evidence:
                    service_fingerprints.append(ServiceFingerprint(
                        transport="tcp",
                        port=port,
                        service=detected_name,
                        version=detected_version,
                        evidence_type=fingerprint_type,
                        evidence_snippet=sanitized_fingerprint_evidence,
                        confidence=Confidence.HIGH if detected_version else Confidence.MEDIUM,
                    ))
                if context.report_detail:
                    version_label = f" {detected_version}" if detected_version else ""
                    await context.report_detail(f"Port {port}: {detected_name}{version_label} confirmed")
            elif sanitized_banner and context.report_detail:
                await context.report_detail(f"Port {port}: connection accepted, service unconfirmed ({guessed})")

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "services": services,
                "detected_technologies": detected_technologies,
                "service_fingerprints": fingerprints_to_raw_data(service_fingerprints),
            },
            summary=(
                f"Evaluated {len(services)} reproducibly open port(s), "
                f"confirmed {len(detected_technologies)} service identity/identities, "
                f"{len(findings)} active-check finding(s)."
            ),
            findings=findings,
        )

    @staticmethod
    async def _read_after_tls(host: str, sni_hostname: str, port: int, timeout: float) -> str | None:
        # Opens a fresh TLS connection (perform_tls_handshake's own
        # connection is already closed by the time it returns) purely to
        # read the protocol banner that follows the handshake -- a
        # second, cheap handshake rather than plumbing a live
        # reader/writer back out of perform_tls_handshake's return value
        # and complicating its contract for tls_scanner.py's own,
        # simpler use.
        import ssl as _ssl

        ssl_context = _ssl.create_default_context()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ssl_context, server_hostname=sni_hostname),
                timeout=timeout,
            )
        except (TimeoutError, OSError, asyncio.TimeoutError, _ssl.SSLError):
            return None
        try:
            data = await asyncio.wait_for(reader.read(256), timeout=timeout)
            return data.decode("utf-8", errors="replace").strip() or None
        except (TimeoutError, OSError, asyncio.TimeoutError):
            return None
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
