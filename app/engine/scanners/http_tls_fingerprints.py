"""
HTTP and TLS fingerprint helpers -- Task 08.

Scope (see 08_http_tls_fingerprints_TASK.md): reusable, narrowly-scoped
helpers for *service identification*, not a crawler, not a vulnerability
scanner, and not a second TLS assessment module. Concretely this module:

- sends exactly one bounded request per fingerprint call (HEAD /, with a
  minimal GET / fallback only when HEAD is unsupported or returned no
  usable identification metadata);
- never follows redirects (a 3xx is reported as-is, not chased);
- parses only a status line, `Server`, a bounded `X-Powered-By`, and a
  short HTML `<title>` -- no other headers, no body beyond that bounded
  title read, no cookies, no Authorization values, no query strings;
- normalizes already-negotiated TLS session data (protocol, ALPN,
  certificate subject/SAN/issuer summaries, expiry) without re-running
  tls_scanner's weak-protocol/weak-cipher/cert-trust assessment;
- never asserts a product or version without a returned header, banner,
  or certificate field as the evidence for that exact claim.

Task 06 context: this project snapshot does not contain a prior "Task 06"
fingerprint model to import (no such module/dataclass exists anywhere in
this codebase as of this task). Per the task instructions' fallback
("...or document a direct adapter"), `HttpTlsFingerprintResult` below is a
direct adapter: a single, stable, dict-serializable shape that Task 09
(or any future correlation/reporting step) can consume without needing
to know about `HttpFingerprint`/`TlsFingerprint` internals. See the
HANDOFF document for the full adapter contract.

Nothing in this module performs its own top-level timeout; callers
(scanner modules) are expected to run it inside their own per-module
timeout per base.ScannerModule's contract, same as every other module.
"""

from __future__ import annotations

import asyncio
import html
import ipaddress
import re
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config.settings import get_settings
from app.core.redaction import redact
from app.engine.scanners.http_client import make_client, throttle
from app.engine.security.target_validation import revalidate_before_connect

# ---------------------------------------------------------------------------
# Bounded-size limits. These are deliberately module-local constants rather
# than new settings fields -- they bound an already-capped
# (SCANNER_HTTP_MAX_RESPONSE_BYTES) response even further, specifically for
# the narrow fields this module extracts, and don't need to be
# operator-tunable the way the broader HTTP cap does.
# ---------------------------------------------------------------------------

# Server / X-Powered-By are single header values; a legitimate one is a
# short token like "nginx/1.24.0" or "PHP/8.2.10". Anything wildly longer
# than that is either a proxy concatenating multiple banners or an attempt
# to abuse this field -- truncated, never rejected outright, since a
# truncated-but-present value is still honest evidence of *something*.
_HEADER_VALUE_MAX_CHARS = 256

# <title> text is decorative, not data -- capped hard and never used for
# anything except a short display string.
_TITLE_MAX_CHARS = 200

# Only the first _TITLE_SEARCH_WINDOW characters of the (already
# SCANNER_HTTP_MAX_RESPONSE_BYTES-capped) body are even scanned for a
# <title> tag. A real <title> is always near the top of <head>; scanning
# further in would mean parsing arbitrary HTML depth for no benefit, which
# is exactly the "must not become a crawler" scope creep this task's
# ownership boundary rules out.
_TITLE_SEARCH_WINDOW_CHARS = 8192

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_WHITESPACE_RE = re.compile(r"\s+")

# Status codes that mean "HEAD itself isn't supported/informative here" --
# these, and only these, plus "no usable metadata at all", trigger the GET
# fallback. This list is intentionally short: it is not a general-purpose
# retry-on-any-4xx policy.
_HEAD_UNSUPPORTED_STATUSES = frozenset({405, 501})


@dataclass
class HttpFingerprint:
    """Normalized result of one bounded HTTP fingerprint probe."""

    reachable: bool
    method_used: str | None = None  # "HEAD" or "GET" -- None if unreachable
    status_code: int | None = None
    status_reason: str | None = None
    server: str | None = None
    x_powered_by: str | None = None
    title: str | None = None
    fallback_used: bool = False
    fallback_reason: str | None = None
    truncated: bool = False
    error: str | None = None


@dataclass
class TlsFingerprint:
    """Normalized, identification-only TLS session summary. Populated in
    the TLS section of this module (see fetch_tls_fingerprint)."""

    reachable: bool
    protocol: str | None = None
    alpn_protocol: str | None = None
    subject_summary: str | None = None
    issuer_summary: str | None = None
    san_summary: list[str] = field(default_factory=list)
    not_after: str | None = None
    sni_used: bool = False
    sni_hostname: str | None = None
    error: str | None = None


@dataclass
class HttpTlsFingerprintResult:
    """
    Direct adapter / unified shape for Task 09 and other consumers.

    Deliberately flat and dict-serializable (`to_dict`) rather than
    exposing HttpFingerprint/TlsFingerprint as nested dataclasses on the
    public contract -- callers outside this module should not need to
    import those two types just to read a field. See the HANDOFF doc's
    "Adapter contract for Task 09" section for field-by-field notes.
    """

    host: str
    port: int
    http: HttpFingerprint | None = None
    tls: TlsFingerprint | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"host": self.host, "port": self.port}
        if self.http is not None:
            result["http"] = {
                "reachable": self.http.reachable,
                "method_used": self.http.method_used,
                "status_code": self.http.status_code,
                "status_reason": self.http.status_reason,
                "server": self.http.server,
                "x_powered_by": self.http.x_powered_by,
                "title": self.http.title,
                "fallback_used": self.http.fallback_used,
                "fallback_reason": self.http.fallback_reason,
                "truncated": self.http.truncated,
                "error": self.http.error,
            }
        if self.tls is not None:
            result["tls"] = {
                "reachable": self.tls.reachable,
                "protocol": self.tls.protocol,
                "alpn_protocol": self.tls.alpn_protocol,
                "subject_summary": self.tls.subject_summary,
                "issuer_summary": self.tls.issuer_summary,
                "san_summary": list(self.tls.san_summary),
                "not_after": self.tls.not_after,
                "sni_used": self.tls.sni_used,
                "sni_hostname": self.tls.sni_hostname,
                "error": self.tls.error,
            }
        return result


# ---------------------------------------------------------------------------
# Header/title parsing -- pure functions, no I/O, easy to unit test in
# isolation from any network behavior.
# ---------------------------------------------------------------------------


def _header_get(headers: dict[str, str], name: str) -> str | None:
    """Case-insensitive header lookup. `headers` is expected to already be
    the redacted dict httpx/http_client hands back (dict keys preserve
    whatever casing the server sent, hence the manual lower() scan rather
    than assuming a canonical case)."""
    lname = name.lower()
    for key, value in headers.items():
        if key.lower() == lname:
            return value
    return None


def _cap_header_value(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    if len(value) > _HEADER_VALUE_MAX_CHARS:
        return value[:_HEADER_VALUE_MAX_CHARS]
    return value


def parse_status_line(status_code: int | None, status_reason: str | None) -> tuple[int | None, str | None]:
    """Normalizes a status code/reason pair. Kept as a standalone function
    (rather than inlined) so tests can exercise status-line handling,
    including the malformed/missing case, independently of any network
    fetch."""
    if status_code is None:
        return None, None
    reason = status_reason.strip() if status_reason else None
    return status_code, (reason or None)


def parse_server_header(headers: dict[str, str]) -> str | None:
    """Returns the bounded, verbatim `Server` header value, or None if
    absent. Never splits/interprets it into a product+version guess --
    that inference belongs to a scanner with room to say "unconfirmed",
    not to a shared helper whose callers may not all add that caveat."""
    return _cap_header_value(_header_get(headers, "server"))


def parse_x_powered_by(headers: dict[str, str]) -> str | None:
    """Returns the bounded, verbatim `X-Powered-By` header value, or None
    if absent. Same non-interpretation rule as parse_server_header."""
    return _cap_header_value(_header_get(headers, "x-powered-by"))


def parse_title(body_text: str) -> str | None:
    """Extracts a short, HTML-unescaped page title from (a bounded prefix
    of) a response body. Returns None for missing/empty/whitespace-only
    titles -- never an empty string, so callers can treat `None` as the
    single "nothing to report" sentinel."""
    if not body_text:
        return None
    window = body_text[:_TITLE_SEARCH_WINDOW_CHARS]
    match = _TITLE_RE.search(window)
    if not match:
        return None
    raw = html.unescape(match.group(1))
    collapsed = _WHITESPACE_RE.sub(" ", raw).strip()
    if not collapsed:
        return None
    if len(collapsed) > _TITLE_MAX_CHARS:
        collapsed = collapsed[:_TITLE_MAX_CHARS]
    return collapsed


def _has_usable_metadata(status_code: int, headers: dict[str, str]) -> bool:
    """Defines "HEAD provided no usable metadata" for the fallback
    decision: a Server or X-Powered-By header is present. A bare 200 with
    neither header is exactly the case the GET fallback exists for (some
    servers only add these on GET, and some strip them from HEAD
    entirely)."""
    return parse_server_header(headers) is not None or parse_x_powered_by(headers) is not None


# ---------------------------------------------------------------------------
# Bounded network calls.
# ---------------------------------------------------------------------------


@dataclass
class _RawProbe:
    method: str
    status_code: int
    status_reason: str | None
    headers: dict[str, str]
    body_text: str
    truncated: bool


async def _bounded_probe(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    context: Any = None,
) -> _RawProbe | None:
    """
    Sends exactly one HEAD or GET with no redirect-following (the
    non-negotiable rule from the task doc), a hard timeout, and a hard
    cap on bytes read -- mirroring http_client.safe_get's defensive
    posture, but generalized to HEAD (safe_get only sends GET) and
    without ever chasing a redirect regardless of caller-supplied flags,
    since a redirect target may be a different host/service entirely and
    this helper's job is to fingerprint the one URL it was given.

    Returns None on any network-level failure, timeout, or invalid URL --
    same "failed probe means no data, not a crash" contract as safe_get.
    """
    settings = get_settings()
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    await revalidate_before_connect(parsed.hostname)
    await throttle(context)

    try:
        async with client.stream(
            method,
            url,
            follow_redirects=False,
            timeout=settings.SCANNER_HTTP_TIMEOUT_SECONDS,
        ) as response:
            chunks: list[bytes] = []
            total = 0
            truncated = False
            async for chunk in response.aiter_bytes():
                remaining = settings.SCANNER_HTTP_MAX_RESPONSE_BYTES - total
                if remaining <= 0:
                    truncated = True
                    break
                if len(chunk) > remaining:
                    chunks.append(chunk[:remaining])
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)
            body = b"".join(chunks)
            text = body.decode(response.encoding or "utf-8", errors="replace")
            return _RawProbe(
                method=method,
                status_code=response.status_code,
                status_reason=response.reason_phrase or None,
                headers=redact(dict(response.headers)),
                body_text=text,
                truncated=truncated,
            )
    except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPError):
        return None


async def fetch_http_fingerprint(
    host: str,
    port: int,
    *,
    use_tls: bool = False,
    context: Any = None,
    client: httpx.AsyncClient | None = None,
) -> HttpFingerprint:
    """
    Bounded HTTP fingerprint: HEAD / first, falling back to a single
    minimal GET / only when HEAD's response status says HEAD itself
    isn't supported/informative (405/501) or when HEAD returned no
    Server/X-Powered-By evidence at all. Title extraction only ever
    happens on the GET path, since a HEAD response has no body to read a
    <title> out of.

    `client` lets a caller share one httpx.AsyncClient across multiple
    fingerprint calls (e.g. one per open port) rather than opening a new
    connection pool each time; when omitted, a short-lived client is
    created via http_client.make_client(context) and closed before
    returning.
    """
    scheme = "https" if use_tls else "http"
    try:
        parsed_host = ipaddress.ip_address(host.strip("[]"))
        url_host = f"[{parsed_host}]" if parsed_host.version == 6 else str(parsed_host)
    except ValueError:
        url_host = host
    url = f"{scheme}://{url_host}:{port}/"

    owns_client = client is None
    active_client = client if client is not None else make_client(context)
    try:
        head_probe = await _bounded_probe(active_client, "HEAD", url, context=context)
        if head_probe is None:
            return HttpFingerprint(reachable=False, error="No response to HEAD request.")

        needs_fallback = (
            head_probe.status_code in _HEAD_UNSUPPORTED_STATUSES
            or not _has_usable_metadata(head_probe.status_code, head_probe.headers)
        )
        if not needs_fallback:
            status_code, status_reason = parse_status_line(head_probe.status_code, head_probe.status_reason)
            return HttpFingerprint(
                reachable=True,
                method_used="HEAD",
                status_code=status_code,
                status_reason=status_reason,
                server=parse_server_header(head_probe.headers),
                x_powered_by=parse_x_powered_by(head_probe.headers),
                title=None,  # HEAD never has a body to read a title from
                fallback_used=False,
                truncated=head_probe.truncated,
            )

        fallback_reason = (
            f"HEAD returned {head_probe.status_code}"
            if head_probe.status_code in _HEAD_UNSUPPORTED_STATUSES
            else "HEAD returned no Server/X-Powered-By evidence"
        )
        get_probe = await _bounded_probe(active_client, "GET", url, context=context)
        if get_probe is None:
            # HEAD worked but the GET fallback didn't -- still report what
            # HEAD gave us rather than throwing the whole probe away.
            status_code, status_reason = parse_status_line(head_probe.status_code, head_probe.status_reason)
            return HttpFingerprint(
                reachable=True,
                method_used="HEAD",
                status_code=status_code,
                status_reason=status_reason,
                server=parse_server_header(head_probe.headers),
                x_powered_by=parse_x_powered_by(head_probe.headers),
                title=None,
                fallback_used=False,
                fallback_reason=fallback_reason + "; GET fallback also failed",
                truncated=head_probe.truncated,
            )

        status_code, status_reason = parse_status_line(get_probe.status_code, get_probe.status_reason)
        return HttpFingerprint(
            reachable=True,
            method_used="GET",
            status_code=status_code,
            status_reason=status_reason,
            server=parse_server_header(get_probe.headers),
            x_powered_by=parse_x_powered_by(get_probe.headers),
            title=parse_title(get_probe.body_text),
            fallback_used=True,
            fallback_reason=fallback_reason,
            truncated=get_probe.truncated,
        )
    finally:
        if owns_client:
            await active_client.aclose()


# ---------------------------------------------------------------------------
# TLS section.
#
# Design note on why this does its own handshake instead of calling
# tls_scanner.perform_tls_handshake:
#
# tls_scanner's handshake is a fully-verified one (ssl.create_default_context()
# with the default CERT_REQUIRED/check_hostname=True) -- correct for its job
# of *assessing* trust, but it means a self-signed or otherwise-untrusted
# cert (extremely common on the internal/lab-style targets this project's
# ThreatModel.md is scoped to) makes the handshake fail before any
# protocol/ALPN/certificate data is even available to read. This module's
# job is identification, not trust assessment, so it deliberately
# completes the handshake with verification disabled purely to read
# already-offered metadata off the wire -- it does not add, and must not
# be read as adding, any opinion about whether that cert should be
# trusted. That opinion is tls_scanner's alone; nothing here re-implements
# or contradicts its weak-protocol/weak-cipher/cert-trust findings.
#
# A second, narrow consequence of disabling verification: Python's
# `ssl.SSLSocket.getpeercert()` only populates its parsed dict when the
# handshake was verified (confirmed empirically -- see HANDOFF for the
# note) -- with verification disabled it returns `{}` even though the
# certificate was received. The only way to read subject/issuer/SAN/expiry
# without a second, real dependency (e.g. `cryptography`) is to read the
# raw DER bytes via `getpeercert(binary_form=True)` and decode exactly the
# handful of X.509 fields this module cares about -- see
# `_parse_certificate_der` below. This is a minimal, fixed-depth ASN.1/DER
# reader, not a general parser: it understands only Certificate ->
# TBSCertificate -> {issuer, validity, subject, extensions[subjectAltName]}
# and returns None for any field it cannot confidently read, rather than
# guessing.
# ---------------------------------------------------------------------------

# Hard ceiling on the DER blob this module will attempt to decode. A real
# leaf certificate is typically 1-3 KB; anything drastically larger is
# either an unusual cert chain artifact or an attempt to make the decoder
# do needless work, and is treated as "no data" rather than parsed.
_MAX_CERT_DER_BYTES = 65536

# Defensive ceiling on how many sibling TLV elements this module will read
# out of any single SEQUENCE/SET while walking the DER structure. A real
# certificate never has anywhere near this many entries in any of the
# fields this module reads (RDN sets, extension lists, SAN lists); this
# exists solely to bound worst-case work against a malformed/hostile
# certificate, not to accommodate any expected real input.
_MAX_DER_SIBLINGS = 256

_OID_COMMON_NAME = bytes.fromhex("550403")  # 2.5.4.3
_OID_SUBJECT_ALT_NAME = bytes.fromhex("551d11")  # 2.5.29.17

_ASN1_SEQUENCE = 0x30
_ASN1_SET = 0x31
_ASN1_OID = 0x06
_ASN1_UTCTIME = 0x17
_ASN1_GENERALIZEDTIME = 0x18
_ASN1_CONTEXT_EXTENSIONS = 0xA3  # [3] EXPLICIT, TBSCertificate.extensions
# GeneralName's dNSName choice: [2] IMPLICIT IA5String, i.e. context class
# (0x80) + constructed-bit unset (primitive) + tag number 2 -> 0x82.
_ASN1_GENERALNAME_DNSNAME = 0x82
# String types accepted for a Name attribute's value (commonName is
# DirectoryString: any of these in practice).
_ASN1_STRING_TAGS = frozenset({0x0C, 0x13, 0x14, 0x16, 0x1E})  # UTF8String,
# PrintableString, TeletexString, IA5String, BMPString (BMPString decoded
# best-effort as UTF-16BE below; the others as UTF-8/ASCII).


class _DerError(Exception):
    """Internal only -- signals "stop parsing this structure", never
    escapes a public function in this module."""


def _der_read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Reads one DER tag-length-value starting at `offset`. Returns
    (tag, value_bytes, next_offset). Only supports single-byte tags
    (sufficient for every tag this module looks for) and definite-form
    lengths (X.509 DER, never BER indefinite-length)."""
    if offset >= len(data):
        raise _DerError("truncated: no tag byte")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise _DerError("truncated: no length byte")
    length_byte = data[offset]
    offset += 1
    if length_byte & 0x80 == 0:
        length = length_byte
    else:
        num_bytes = length_byte & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise _DerError("truncated or indefinite length")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    value_end = offset + length
    if value_end > len(data):
        raise _DerError("value extends past end of buffer")
    return tag, data[offset:value_end], value_end


def _der_read_siblings(data: bytes) -> list[tuple[int, bytes]]:
    """Reads every top-level TLV within `data` in order. Used for the
    contents of a SEQUENCE/SET whose children are read positionally
    (TBSCertificate, Validity) or filtered by tag (extensions, SAN
    GeneralNames, RDN SET entries)."""
    children: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(data):
        if len(children) >= _MAX_DER_SIBLINGS:
            break
        tag, value, offset = _der_read_tlv(data, offset)
        children.append((tag, value))
    return children


def _decode_string_value(tag: int, value: bytes) -> str | None:
    if tag not in _ASN1_STRING_TAGS:
        return None
    try:
        if tag == 0x1E:  # BMPString -- UTF-16BE
            return value.decode("utf-16-be", errors="replace") or None
        return value.decode("utf-8", errors="replace") or None
    except (UnicodeDecodeError, LookupError):
        return None


def _common_name_from_name(name_der: bytes) -> str | None:
    """Name ::= SEQUENCE OF RDNSequence (SET OF AttributeTypeAndValue).
    Returns the first commonName (OID 2.5.4.3) attribute value found, or
    None if the Name has no commonName attribute."""
    try:
        rdns = _der_read_siblings(name_der)
    except _DerError:
        return None
    for rdn_tag, rdn_value in rdns:
        if rdn_tag != _ASN1_SET:
            continue
        try:
            attrs = _der_read_siblings(rdn_value)
        except _DerError:
            continue
        for attr_tag, attr_value in attrs:
            if attr_tag != _ASN1_SEQUENCE:
                continue
            try:
                parts = _der_read_siblings(attr_value)
            except _DerError:
                continue
            if len(parts) < 2:
                continue
            oid_tag, oid_value = parts[0]
            value_tag, value_value = parts[1]
            if oid_tag == _ASN1_OID and oid_value == _OID_COMMON_NAME:
                decoded = _decode_string_value(value_tag, value_value)
                if decoded:
                    return decoded
    return None


def _dns_sans_from_extensions(extensions_der: bytes) -> list[str]:
    """`extensions_der` is the value of TBSCertificate's [3] EXPLICIT
    Extensions wrapper -- i.e. one child, itself a SEQUENCE OF Extension.
    Returns every dNSName GeneralName inside the subjectAltName
    extension, capped at _MAX_DER_SIBLINGS entries; empty list if there
    is no subjectAltName extension or it has no dNSName entries."""
    try:
        wrapper_children = _der_read_siblings(extensions_der)
    except _DerError:
        return []
    if not wrapper_children:
        return []
    # [3] EXPLICIT means the outer A3 TLV's value is itself exactly one
    # TLV: the real "SEQUENCE OF Extension". _der_read_siblings on the
    # A3 value's bytes already reads that inner SEQUENCE as a single
    # (tag, value) pair rather than unwrapping it -- unwrap here.
    inner_tag, inner_value = wrapper_children[0]
    if inner_tag != _ASN1_SEQUENCE:
        return []
    try:
        extension_entries = _der_read_siblings(inner_value)
    except _DerError:
        return []

    for ext_tag, ext_value in extension_entries:
        if ext_tag != _ASN1_SEQUENCE:
            continue
        try:
            fields = _der_read_siblings(ext_value)
        except _DerError:
            continue
        if len(fields) < 2:
            continue
        oid_tag, oid_value = fields[0]
        if oid_tag != _ASN1_OID or oid_value != _OID_SUBJECT_ALT_NAME:
            continue
        # extnValue is an OCTET STRING (tag 0x04); it may be the second
        # or third field depending on whether the optional `critical`
        # BOOLEAN is present. Its content bytes are themselves a full
        # TLV -- the "SEQUENCE OF GeneralName" -- so it must be unwrapped
        # once (read as a single sibling) before reading ITS content as
        # the actual list of GeneralName entries.
        octet_string = fields[-1]
        _, octet_value = octet_string
        try:
            san_sequence_children = _der_read_siblings(octet_value)
        except _DerError:
            return []
        if not san_sequence_children:
            return []
        san_seq_tag, san_seq_value = san_sequence_children[0]
        if san_seq_tag != _ASN1_SEQUENCE:
            return []
        try:
            general_names = _der_read_siblings(san_seq_value)
        except _DerError:
            return []
        dns_names: list[str] = []
        for gn_tag, gn_value in general_names:
            if gn_tag == _ASN1_GENERALNAME_DNSNAME:
                try:
                    dns_names.append(gn_value.decode("ascii", errors="replace"))
                except LookupError:
                    continue
        return dns_names
    return []


def _not_after_from_validity(validity_der: bytes) -> str | None:
    """Validity ::= SEQUENCE { notBefore Time, notAfter Time }. Returns
    notAfter as an ISO-8601 UTC string, or None if it can't be read/
    parsed. Time is UTCTime (2-digit year, pre-2050 assumed per RFC 5280)
    or GeneralizedTime (4-digit year)."""
    try:
        children = _der_read_siblings(validity_der)
    except _DerError:
        return None
    if len(children) < 2:
        return None
    tag, value = children[1]
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError:
        return None
    try:
        if tag == _ASN1_UTCTIME:
            # YYMMDDHHMMSSZ -- RFC 5280 4.1.2.5.1: YY >= 50 => 19YY, else 20YY.
            dt = datetime.strptime(text, "%y%m%d%H%M%SZ")
            if dt.year < 1950:
                dt = dt.replace(year=dt.year + 100)
        elif tag == _ASN1_GENERALIZEDTIME:
            dt = datetime.strptime(text, "%Y%m%d%H%M%SZ")
        else:
            return None
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc).isoformat()


@dataclass
class _CertificateSummary:
    subject_cn: str | None
    issuer_cn: str | None
    san_dns_names: list[str]
    not_after: str | None


def _parse_certificate_der(der_bytes: bytes | None) -> _CertificateSummary | None:
    """
    Decodes exactly the fields this module reports from a DER-encoded
    X.509 certificate: subject/issuer commonName, subjectAltName DNS
    entries, and notAfter. Returns None (not a partially-filled object)
    when the outer Certificate/TBSCertificate structure itself can't be
    read at all; a TBSCertificate that DOES parse but is missing an
    optional field (e.g. no SAN extension) still returns a summary with
    that field as None/empty -- an honest "not present," not a parse
    failure.
    """
    if not der_bytes or len(der_bytes) > _MAX_CERT_DER_BYTES:
        return None
    try:
        cert_tag, cert_value, _ = _der_read_tlv(der_bytes, 0)
        if cert_tag != _ASN1_SEQUENCE:
            return None
        outer = _der_read_siblings(cert_value)
        if not outer:
            return None
        tbs_tag, tbs_value = outer[0]
        if tbs_tag != _ASN1_SEQUENCE:
            return None
        fields = _der_read_siblings(tbs_value)
    except _DerError:
        return None

    # TBSCertificate fields, in order, with the version field's presence
    # detected by its explicit [0] context tag rather than assumed.
    idx = 0
    if idx < len(fields) and fields[idx][0] == 0xA0:  # [0] version, optional
        idx += 1
    idx += 1  # serialNumber (INTEGER)
    idx += 1  # signature (AlgorithmIdentifier)
    if idx >= len(fields):
        return None
    issuer_tag, issuer_value = fields[idx]
    idx += 1
    if idx >= len(fields):
        return _CertificateSummary(
            subject_cn=None,
            issuer_cn=_common_name_from_name(issuer_value) if issuer_tag == _ASN1_SEQUENCE else None,
            san_dns_names=[],
            not_after=None,
        )
    validity_tag, validity_value = fields[idx]
    idx += 1
    if idx >= len(fields):
        return _CertificateSummary(
            subject_cn=None,
            issuer_cn=_common_name_from_name(issuer_value) if issuer_tag == _ASN1_SEQUENCE else None,
            san_dns_names=[],
            not_after=_not_after_from_validity(validity_value) if validity_tag == _ASN1_SEQUENCE else None,
        )
    subject_tag, subject_value = fields[idx]
    idx += 1
    # Remaining fields: subjectPublicKeyInfo (mandatory), then any of
    # [1] issuerUniqueID / [2] subjectUniqueID / [3] extensions
    # (all optional). Only extensions ([3], tag 0xA3) matters here.
    san_dns_names: list[str] = []
    for remaining_tag, remaining_value in fields[idx:]:
        if remaining_tag == _ASN1_CONTEXT_EXTENSIONS:
            san_dns_names = _dns_sans_from_extensions(remaining_value)
            break

    return _CertificateSummary(
        subject_cn=_common_name_from_name(subject_value) if subject_tag == _ASN1_SEQUENCE else None,
        issuer_cn=_common_name_from_name(issuer_value) if issuer_tag == _ASN1_SEQUENCE else None,
        san_dns_names=san_dns_names,
        not_after=_not_after_from_validity(validity_value) if validity_tag == _ASN1_SEQUENCE else None,
    )


# Cap on how many SAN DNS names get surfaced -- a fingerprint summary,
# not a full inventory; some certs (multi-tenant load balancers) list
# dozens to hundreds of names.
_MAX_SAN_ENTRIES = 25


def _summarize_subject(cn: str | None) -> str | None:
    if not cn:
        return None
    return f"CN={cn}"


def _looks_like_hostname(value: str) -> bool:
    """True for a DNS-style hostname; False for an IP literal (including
    bracketed IPv6) or an empty string. Used only to decide whether SNI
    should be sent -- SNI is a hostname-only TLS extension, and Python's
    ssl module already silently skips sending it for an IP `server_hostname`
    in recent versions, but that fallback isn't a documented cross-version
    contract, so this module makes the same decision explicitly rather
    than relying on it."""
    if not value:
        return False
    candidate = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    try:
        ipaddress.ip_address(candidate)
        return False
    except ValueError:
        return True


async def _perform_unverified_handshake(
    connect_host: str, sni_hostname: str | None, port: int, timeout: float
) -> tuple[str | None, str | None, bytes | None, str | None]:
    """
    Connects and completes a TLS handshake with certificate verification
    disabled, purely to read metadata that a verified handshake would
    withhold on any trust failure (see the module-level design note
    above). Returns (protocol, alpn_protocol, cert_der_bytes, error).
    `error` is set (and the other three None) only on a network-level
    failure (timeout/connection refused/reset) -- a completed handshake
    always returns a protocol string even if the cert itself turns out
    unparsable downstream.
    """
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE
    try:
        ssl_context.set_alpn_protocols(["h2", "http/1.1"])
    except NotImplementedError:  # pragma: no cover -- platform OpenSSL lacks ALPN
        pass

    writer = None
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                connect_host,
                port,
                ssl=ssl_context,
                server_hostname=sni_hostname,
            ),
            timeout=timeout,
        )
    except (TimeoutError, OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
        return None, None, None, str(exc)

    try:
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is None:
            return None, None, None, "TLS handshake did not expose an SSL object."
        protocol = ssl_object.version()
        alpn = ssl_object.selected_alpn_protocol()
        cert_der = ssl_object.getpeercert(binary_form=True)
        return protocol, alpn, cert_der, None
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def fetch_tls_fingerprint(
    host: str,
    port: int,
    *,
    sni_hostname: str | None = None,
    target_type: str | None = None,
    timeout: float | None = None,
) -> TlsFingerprint:
    """
    Bounded TLS metadata fingerprint: one handshake, no certificate-trust
    assessment (that remains tls_scanner's job -- see the module design
    note above). Returns negotiated protocol, ALPN, and -- when the
    certificate's DER encoding parses -- subject/issuer commonName
    summaries, SAN DNS names, and notAfter.

    SNI policy: `sni_hostname` is sent as the TLS SNI extension only when
    it looks like an actual DNS hostname (see `_looks_like_hostname`).
    This means:
    - a domain target (`target_type="domain"`, `sni_hostname=<that
      domain>`) gets real SNI, matching what a normal browser/client
      would send;
    - an IP-only target (`target_type="ip"`, or a domain target where the
      caller has nothing better than the resolved IP to pass) gets no SNI
      extension at all, rather than this module inventing a hostname that
      was never confirmed to resolve to this target or guessing that the
      literal IP string is an acceptable SNI value.
    `target_type` is accepted for callers that already have it on hand
    (e.g. ScanContext.target_type) but is advisory only -- the actual
    decision is `_looks_like_hostname(sni_hostname)`, so a caller that
    passes an IP string as `sni_hostname` gets the same safe no-SNI
    behavior regardless of what `target_type` says.
    """
    settings = get_settings()
    effective_timeout = timeout if timeout is not None else settings.SCANNER_TCP_CONNECT_TIMEOUT_SECONDS
    await revalidate_before_connect(host)

    effective_sni = sni_hostname if (sni_hostname and _looks_like_hostname(sni_hostname)) else None

    protocol, alpn, cert_der, error = await _perform_unverified_handshake(
        host, effective_sni, port, effective_timeout
    )
    if error is not None:
        return TlsFingerprint(reachable=False, error=error, sni_used=False)

    summary = _parse_certificate_der(cert_der)
    san_names = summary.san_dns_names[:_MAX_SAN_ENTRIES] if summary else []

    return TlsFingerprint(
        reachable=True,
        protocol=protocol,
        alpn_protocol=alpn,
        subject_summary=_summarize_subject(summary.subject_cn) if summary else None,
        issuer_summary=_summarize_subject(summary.issuer_cn) if summary else None,
        san_summary=san_names,
        not_after=summary.not_after if summary else None,
        sni_used=effective_sni is not None,
        sni_hostname=effective_sni,
    )
