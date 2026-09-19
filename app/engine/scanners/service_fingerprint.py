"""
Service-Fingerprint Evidence Model -- Task 06, round 6.

This module defines a small, reusable representation for a single piece
of service-identification evidence (a "fingerprint"): the transport/port
it was observed on, what it claims about the running service, what kind
of evidence backs that claim, and how confident that claim is.

This is deliberately a data model, not a new scanner. It does not open
sockets, make network calls, or replace service_scanner.py's existing
detection logic. It exists so that service_scanner.py (or any future
caller) has a single, well-tested place to construct fingerprint
evidence that:

  * can never assert a product/version from the port number alone,
  * never fabricates a CPE when the underlying evidence doesn't support
    one,
  * always stores evidence text in a sanitized, length-bounded form
    (secrets and oversized bodies are not written to raw_data), and
  * serializes to a plain mapping that can be attached to a module's
    existing `raw_data` dict as an additive key, without disturbing the
    `detected_technologies` shape that CVE correlation already reads
    from service_scanner (see service_scanner.py's raw_data assembly).

Phase 1 of this file establishes the vocabulary (EvidenceType,
Confidence), the ServiceFingerprint dataclass shape, and the
serialization contract. Sanitization/redaction and the CPE-candidate
policy are filled in fully in a later pass of this same file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional

# Maximum number of characters retained from any piece of raw evidence
# (banner text, a header value, a certificate subject, etc.) once it is
# stored on a fingerprint. Kept as a module-level constant so tests and
# any future caller can reference the exact bound instead of guessing.
MAX_EVIDENCE_LENGTH = 256

# Marker appended when evidence text is cut down to MAX_EVIDENCE_LENGTH,
# so a caller/reader can tell "this is genuinely short" apart from
# "this was truncated".
_TRUNCATION_MARKER = "...[truncated]"

# Placeholder written in place of any redacted secret/credential value.
_REDACTED = "[REDACTED]"

# HTTP headers that carry credentials/session material and must never
# be stored verbatim, regardless of evidence_type. Matched at the start
# of a line as "Header-Name:" (case-insensitive).
_SENSITIVE_HEADER_RE = re.compile(
    r"(?im)^[ \t]*(authorization|cookie|set-cookie)[ \t]*:[ \t]*.*$"
)


def _redact_sensitive_headers(match: "re.Match[str]") -> str:
    header_name = match.group(1)
    return f"{header_name}: {_REDACTED}"


# Inline "key=value" / "key: value" pairs that look like credentials or
# tokens, wherever they appear (not just in a recognized header line) --
# covers query strings, banners that echo a config value, etc.
_TOKEN_KEY_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    r"bearer|secret|password|passwd|pwd|session[_-]?id)\b"
    r"([ \t]*[:=][ \t]*)"
    r"([^\s,;&\"']+)"
)


def _redact_token_keys(match: "re.Match[str]") -> str:
    key, sep = match.group(1), match.group(2)
    return f"{key}{sep}{_REDACTED}"


# Bare bearer-token / JWT-shaped values that show up without a preceding
# "key=" label at all (e.g. an Authorization value already split onto
# its own token by a caller before it reaches this model).
_BEARER_VALUE_RE = re.compile(r"(?i)\bbearer[ \t]+[A-Za-z0-9._~+/=-]{8,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")


def sanitize_evidence(raw: str) -> str:
    """Redact secrets/credentials from raw evidence text and bound its length.

    Applied to every evidence_snippet before it is stored, regardless of
    which evidence_type it came from -- a banner can echo a config value
    just as easily as an HTTP response can echo a header.

    Order matters: header-line redaction runs first (it can safely
    consume an entire line including punctuation), then generic
    key=value / bearer / JWT redaction for anything that isn't part of
    a full header line, then length truncation runs last so the
    truncation marker is never itself cut off mid-word.
    """
    text = raw if raw is not None else ""
    text = _SENSITIVE_HEADER_RE.sub(_redact_sensitive_headers, text)
    text = _TOKEN_KEY_RE.sub(_redact_token_keys, text)
    text = _BEARER_VALUE_RE.sub(f"bearer {_REDACTED}", text)
    text = _JWT_RE.sub(_REDACTED, text)

    if len(text) > MAX_EVIDENCE_LENGTH:
        cut = MAX_EVIDENCE_LENGTH - len(_TRUNCATION_MARKER)
        cut = max(cut, 0)
        text = text[:cut].rstrip() + _TRUNCATION_MARKER

    return text


# Values that mean "we don't actually know this" -- if service/version
# equal one of these (case-insensitively), they cannot support a CPE
# candidate no matter what else is provided.
_UNKNOWN_VALUES = {"", "unknown", "none", "n/a", "na", "?"}


def _is_known_value(value: Optional[str]) -> bool:
    if value is None:
        return False
    return value.strip().lower() not in _UNKNOWN_VALUES


class EvidenceType(str, Enum):
    """What kind of observation a fingerprint's evidence snippet is."""

    BANNER = "banner"
    PROTOCOL_RESPONSE = "protocol_response"
    TLS_CERTIFICATE = "tls_certificate"
    HTTP_HEADER = "http_header"


class Confidence(str, Enum):
    """How strongly the evidence supports the service/version claim."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FingerprintValidationError(ValueError):
    """Raised when a ServiceFingerprint would violate a quality rule.

    A dedicated subclass (rather than a bare ValueError) so callers can
    catch fingerprint-specific rejections -- e.g. a port-only claim, an
    invalid confidence/evidence-type string, or a fabricated CPE --
    distinctly from ordinary argument errors.
    """


@dataclass(frozen=True)
class ServiceFingerprint:
    """A single piece of service-identification evidence.

    Fields
    ------
    transport:
        Transport-layer protocol the observation was made over, "tcp"
        or "udp".
    port:
        The port number the observation was made on (1-65535).
    service:
        The service/product name this evidence points to (e.g.
        "nginx", "openssh"). Required -- a fingerprint with no service
        claim isn't evidence of anything.
    version:
        Optional version string. None means "service identified,
        version genuinely unknown" -- an honest gap, not an omission
        to guess around.
    evidence_type:
        One of EvidenceType -- what kind of observation backs this
        claim.
    evidence_snippet:
        Sanitized, length-bounded text captured from the observation
        (see MAX_EVIDENCE_LENGTH and the redaction rules applied in
        __post_init__). Required and must be non-empty: a fingerprint
        must be backed by something actually observed, never inferred
        from the port number alone.
    confidence:
        One of Confidence.
    cpe:
        Optional CPE candidate string. Only ever populated when both
        `service` and `version` reflect real, non-generic evidence;
        see the CPE policy enforced in __post_init__.
    """

    transport: str
    port: int
    service: str
    evidence_type: EvidenceType
    evidence_snippet: str
    confidence: Confidence
    version: Optional[str] = None
    cpe: Optional[str] = None

    def __post_init__(self) -> None:
        self._validate_transport()
        self._validate_port()
        self._validate_service()
        self._coerce_evidence_type()
        self._coerce_confidence()
        self._sanitize_and_validate_evidence_snippet()
        self._normalize_version()
        self._enforce_cpe_policy()

    # -- individual field validators -------------------------------------

    # -- individual field validators -------------------------------------

    def _validate_transport(self) -> None:
        transport = (self.transport or "").strip().lower()
        if transport not in ("tcp", "udp"):
            raise FingerprintValidationError(
                f"transport must be 'tcp' or 'udp', got {self.transport!r}"
            )
        object.__setattr__(self, "transport", transport)

    def _validate_port(self) -> None:
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise FingerprintValidationError(f"port must be an int, got {self.port!r}")
        if not (1 <= self.port <= 65535):
            raise FingerprintValidationError(f"port out of range: {self.port!r}")

    def _validate_service(self) -> None:
        service = (self.service or "").strip()
        if not service:
            raise FingerprintValidationError("service must be a non-empty string")
        object.__setattr__(self, "service", service)

    def _coerce_evidence_type(self) -> None:
        if isinstance(self.evidence_type, EvidenceType):
            return
        try:
            object.__setattr__(self, "evidence_type", EvidenceType(self.evidence_type))
        except ValueError as exc:
            raise FingerprintValidationError(
                f"invalid evidence_type: {self.evidence_type!r}"
            ) from exc

    def _coerce_confidence(self) -> None:
        if isinstance(self.confidence, Confidence):
            return
        try:
            object.__setattr__(self, "confidence", Confidence(self.confidence))
        except ValueError as exc:
            raise FingerprintValidationError(
                f"invalid confidence: {self.confidence!r}"
            ) from exc

    def _sanitize_and_validate_evidence_snippet(self) -> None:
        # This is the "port alone must never create a fingerprint" rule
        # in enforced form: there must be some observed text backing
        # the claim, and whatever that text is, it is redacted and
        # length-bounded before it's allowed to live on the instance
        # (and therefore before it can ever reach raw_data/storage).
        if not (self.evidence_snippet and self.evidence_snippet.strip()):
            raise FingerprintValidationError(
                "evidence_snippet must be non-empty; a fingerprint cannot be "
                "based on the port number alone"
            )
        sanitized = sanitize_evidence(self.evidence_snippet)
        if not sanitized.strip():
            raise FingerprintValidationError(
                "evidence_snippet must contain content beyond what was redacted"
            )
        object.__setattr__(self, "evidence_snippet", sanitized)

    def _normalize_version(self) -> None:
        if self.version is None:
            return
        version = self.version.strip()
        object.__setattr__(self, "version", version or None)

    def _enforce_cpe_policy(self) -> None:
        if self.cpe is None:
            return
        cpe = self.cpe.strip()
        if not cpe:
            object.__setattr__(self, "cpe", None)
            return
        # A CPE candidate is only ever allowed when both the product
        # (service) and version are real, known evidence -- never a
        # guess anchored on the port number, and never filled in for
        # an unknown version. This is the "never fabricate a CPE" rule.
        if not (_is_known_value(self.service) and _is_known_value(self.version)):
            raise FingerprintValidationError(
                "cpe cannot be set without a known, non-generic service AND "
                "version; unknown product/version must remain unknown rather "
                "than fabricating a CPE"
            )
        object.__setattr__(self, "cpe", cpe)

    # -- serialization -----------------------------------------------------

    def to_raw_data(self) -> dict[str, Any]:
        """Serialize to a plain mapping suitable for a module's raw_data."""
        return {
            "transport": self.transport,
            "port": self.port,
            "service": self.service,
            "version": self.version,
            "evidence_type": self.evidence_type.value,
            "evidence_snippet": self.evidence_snippet,
            "confidence": self.confidence.value,
            "cpe": self.cpe,
        }

    @staticmethod
    def build_cpe_candidate(
        vendor: Optional[str], product: Optional[str], version: Optional[str]
    ) -> Optional[str]:
        """Build a CPE 2.3 candidate string, or None if evidence is insufficient.

        Deliberately conservative: returns None (never a placeholder
        CPE) unless `product` and `version` are both real, known
        values. `vendor` falls back to `product` when not supplied,
        matching common CPE practice for single-word product names --
        it is never invented beyond that.
        """
        if not (_is_known_value(product) and _is_known_value(version)):
            return None
        vendor_part = (vendor or product or "").strip().lower()
        product_part = (product or "").strip().lower()
        version_part = (version or "").strip().lower()
        if not vendor_part or not product_part or not version_part:
            return None

        def _cpe_escape(part: str) -> str:
            return re.sub(r"[\s:]+", "_", part)

        vendor_part = _cpe_escape(vendor_part)
        product_part = _cpe_escape(product_part)
        version_part = _cpe_escape(version_part)
        return f"cpe:2.3:a:{vendor_part}:{product_part}:{version_part}:*:*:*:*:*:*:*"


def fingerprints_to_raw_data(fingerprints: list[ServiceFingerprint]) -> list[dict[str, Any]]:
    """Serialize a list of fingerprints for attachment to a module's raw_data.

    Intended usage from a caller (e.g. service_scanner.py, in a future
    change outside this task's ownership boundary) is strictly
    additive::

        raw_data["service_fingerprints"] = fingerprints_to_raw_data(fps)

    This does not read or modify `raw_data["detected_technologies"]` or
    any other existing key -- it only defines the shape of a new,
    additive key.
    """
    return [fp.to_raw_data() for fp in fingerprints]
