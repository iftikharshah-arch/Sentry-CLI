"""
Tests for app/engine/scanners/service_fingerprint.py.

Pure data-model tests -- no network, no event loop needed. Covers the
task's required cases: valid and versionless fingerprints, mapping
serialization, evidence truncation, secret/header redaction, invalid
confidence/evidence-type handling, and rejection of a port-only
product/version claim (plus the related CPE-fabrication guard).
"""

import pytest

from app.engine.scanners.service_fingerprint import (
    MAX_EVIDENCE_LENGTH,
    Confidence,
    EvidenceType,
    FingerprintValidationError,
    ServiceFingerprint,
    fingerprints_to_raw_data,
    sanitize_evidence,
)


class TestValidFingerprints:
    def test_valid_fingerprint_with_version_and_cpe(self):
        fp = ServiceFingerprint(
            transport="tcp",
            port=22,
            service="openssh",
            version="9.6",
            evidence_type=EvidenceType.BANNER,
            evidence_snippet="SSH-2.0-OpenSSH_9.6",
            confidence=Confidence.HIGH,
            cpe="cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*",
        )
        assert fp.transport == "tcp"
        assert fp.port == 22
        assert fp.service == "openssh"
        assert fp.version == "9.6"
        assert fp.evidence_type is EvidenceType.BANNER
        assert fp.confidence is Confidence.HIGH
        assert fp.cpe == "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*"

    def test_transport_and_evidence_type_accept_plain_strings(self):
        # Callers building a fingerprint from raw scanner data shouldn't
        # need to import the enums just to pass matching string values.
        fp = ServiceFingerprint(
            transport="TCP",
            port=80,
            service="nginx",
            evidence_type="http_header",
            evidence_snippet="Server: nginx/1.18.0",
            confidence="medium",
        )
        assert fp.transport == "tcp"
        assert fp.evidence_type is EvidenceType.HTTP_HEADER
        assert fp.confidence is Confidence.MEDIUM

    def test_udp_transport_is_valid(self):
        fp = ServiceFingerprint(
            transport="udp",
            port=53,
            service="dns",
            evidence_type=EvidenceType.PROTOCOL_RESPONSE,
            evidence_snippet="DNS response with recursion flag set",
            confidence=Confidence.MEDIUM,
        )
        assert fp.transport == "udp"


class TestVersionlessFingerprints:
    def test_versionless_fingerprint_is_valid(self):
        fp = ServiceFingerprint(
            transport="tcp",
            port=5432,
            service="postgresql",
            evidence_type=EvidenceType.PROTOCOL_RESPONSE,
            evidence_snippet="received auth request from server",
            confidence=Confidence.MEDIUM,
        )
        assert fp.version is None
        assert fp.cpe is None

    def test_blank_version_string_normalizes_to_none(self):
        fp = ServiceFingerprint(
            transport="tcp",
            port=3389,
            service="rdp",
            version="   ",
            evidence_type=EvidenceType.PROTOCOL_RESPONSE,
            evidence_snippet="rdp negotiation response observed",
            confidence=Confidence.LOW,
        )
        assert fp.version is None


class TestSerialization:
    def test_to_raw_data_shape(self):
        fp = ServiceFingerprint(
            transport="tcp",
            port=443,
            service="nginx",
            version="1.24.0",
            evidence_type=EvidenceType.TLS_CERTIFICATE,
            evidence_snippet="CN=example.com",
            confidence=Confidence.HIGH,
            cpe="cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
        )
        mapping = fp.to_raw_data()
        assert mapping == {
            "transport": "tcp",
            "port": 443,
            "service": "nginx",
            "version": "1.24.0",
            "evidence_type": "tls_certificate",
            "evidence_snippet": "CN=example.com",
            "confidence": "high",
            "cpe": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
        }
        # Enum members must serialize to their plain string values, not
        # repr()'d enum instances -- this is what makes the mapping
        # "plain" and JSON-serializable for raw_data.
        assert isinstance(mapping["evidence_type"], str)
        assert isinstance(mapping["confidence"], str)

    def test_fingerprints_to_raw_data_is_additive_list(self):
        fp1 = ServiceFingerprint(
            transport="tcp",
            port=22,
            service="openssh",
            evidence_type=EvidenceType.BANNER,
            evidence_snippet="SSH-2.0-OpenSSH_8.9",
            confidence=Confidence.HIGH,
        )
        fp2 = ServiceFingerprint(
            transport="tcp",
            port=80,
            service="nginx",
            evidence_type=EvidenceType.HTTP_HEADER,
            evidence_snippet="Server: nginx",
            confidence=Confidence.MEDIUM,
        )
        serialized = fingerprints_to_raw_data([fp1, fp2])
        assert serialized == [fp1.to_raw_data(), fp2.to_raw_data()]

        # Attaching this to an existing raw_data dict must not disturb
        # an existing detected_technologies key.
        raw_data = {"services": [], "detected_technologies": [{"name": "nginx", "version": None}]}
        raw_data["service_fingerprints"] = serialized
        assert raw_data["detected_technologies"] == [{"name": "nginx", "version": None}]
        assert raw_data["service_fingerprints"] == serialized


class TestEvidenceTruncation:
    def test_long_evidence_is_truncated_to_max_length(self):
        long_banner = "A" * (MAX_EVIDENCE_LENGTH * 2)
        fp = ServiceFingerprint(
            transport="tcp",
            port=8080,
            service="http-alt",
            evidence_type=EvidenceType.BANNER,
            evidence_snippet=long_banner,
            confidence=Confidence.LOW,
        )
        assert len(fp.evidence_snippet) <= MAX_EVIDENCE_LENGTH
        assert fp.evidence_snippet.endswith("...[truncated]")

    def test_short_evidence_is_not_marked_truncated(self):
        fp = ServiceFingerprint(
            transport="tcp",
            port=8080,
            service="http-alt",
            evidence_type=EvidenceType.BANNER,
            evidence_snippet="short banner",
            confidence=Confidence.LOW,
        )
        assert fp.evidence_snippet == "short banner"
        assert "truncated" not in fp.evidence_snippet

    def test_sanitize_evidence_helper_matches_model_behavior(self):
        long_text = "B" * 1000
        assert sanitize_evidence(long_text) == (
            "B" * (MAX_EVIDENCE_LENGTH - len("...[truncated]")) + "...[truncated]"
        )
        assert len(sanitize_evidence(long_text)) == MAX_EVIDENCE_LENGTH


class TestSecretAndHeaderRedaction:
    def test_authorization_header_is_redacted(self):
        fp = ServiceFingerprint(
            transport="tcp",
            port=443,
            service="https",
            evidence_type=EvidenceType.HTTP_HEADER,
            evidence_snippet="Authorization: Bearer abcdef123456.token.value",
            confidence=Confidence.MEDIUM,
        )
        assert "abcdef123456" not in fp.evidence_snippet
        assert "[REDACTED]" in fp.evidence_snippet

    def test_cookie_and_set_cookie_headers_are_redacted(self):
        snippet = "Set-Cookie: session=verysecretvalue; HttpOnly\nCookie: id=abc123"
        fp = ServiceFingerprint(
            transport="tcp",
            port=80,
            service="http",
            evidence_type=EvidenceType.HTTP_HEADER,
            evidence_snippet=snippet,
            confidence=Confidence.LOW,
        )
        assert "verysecretvalue" not in fp.evidence_snippet
        assert "abc123" not in fp.evidence_snippet
        assert fp.evidence_snippet.count("[REDACTED]") == 2

    def test_non_sensitive_headers_are_preserved(self):
        fp = ServiceFingerprint(
            transport="tcp",
            port=80,
            service="nginx",
            evidence_type=EvidenceType.HTTP_HEADER,
            evidence_snippet="Server: nginx/1.18.0\nX-Powered-By: PHP/8.1",
            confidence=Confidence.MEDIUM,
        )
        assert "nginx/1.18.0" in fp.evidence_snippet
        assert "PHP/8.1" in fp.evidence_snippet

    def test_inline_token_like_key_value_is_redacted(self):
        fp = ServiceFingerprint(
            transport="tcp",
            port=8080,
            service="http-alt",
            evidence_type=EvidenceType.BANNER,
            evidence_snippet="debug config: api_key=ABCDEF123456 mode=verbose",
            confidence=Confidence.LOW,
        )
        assert "ABCDEF123456" not in fp.evidence_snippet
        assert "mode=verbose" in fp.evidence_snippet

    def test_jwt_like_value_is_redacted(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dQw4w9WgXcQ12345"
        fp = ServiceFingerprint(
            transport="tcp",
            port=443,
            service="https",
            evidence_type=EvidenceType.HTTP_HEADER,
            evidence_snippet=f"X-Debug-Token: {jwt}",
            confidence=Confidence.LOW,
        )
        assert jwt not in fp.evidence_snippet

    def test_evidence_that_is_entirely_a_secret_still_stores_a_placeholder(self):
        # Redaction never makes the stored snippet fully empty (which
        # would silently look like "no evidence") -- the header name
        # and the [REDACTED] placeholder remain so the record is
        # honest about *what* was observed without exposing its value.
        fp = ServiceFingerprint(
            transport="tcp",
            port=443,
            service="https",
            evidence_type=EvidenceType.HTTP_HEADER,
            evidence_snippet="Authorization: Bearer sometoken",
            confidence=Confidence.LOW,
        )
        assert "sometoken" not in fp.evidence_snippet
        assert fp.evidence_snippet == "Authorization: [REDACTED]"

    def test_evidence_that_sanitizes_to_nothing_is_rejected(self):
        # Whitespace-only input has nothing left to sanitize and is
        # rejected the same way empty evidence is -- see
        # TestPortOnlyClaimRejection for the direct empty-string case.
        with pytest.raises(FingerprintValidationError):
            ServiceFingerprint(
                transport="tcp",
                port=443,
                service="https",
                evidence_type=EvidenceType.HTTP_HEADER,
                evidence_snippet="   ",
                confidence=Confidence.LOW,
            )


class TestInvalidConfidenceAndEvidenceType:
    def test_invalid_confidence_string_raises(self):
        with pytest.raises(FingerprintValidationError):
            ServiceFingerprint(
                transport="tcp",
                port=22,
                service="ssh",
                evidence_type=EvidenceType.BANNER,
                evidence_snippet="SSH-2.0-OpenSSH_9.6",
                confidence="extreme",
            )

    def test_invalid_evidence_type_string_raises(self):
        with pytest.raises(FingerprintValidationError):
            ServiceFingerprint(
                transport="tcp",
                port=22,
                service="ssh",
                evidence_type="guess",
                evidence_snippet="SSH-2.0-OpenSSH_9.6",
                confidence=Confidence.LOW,
            )

    def test_invalid_transport_raises(self):
        with pytest.raises(FingerprintValidationError):
            ServiceFingerprint(
                transport="icmp",
                port=0,
                service="ping",
                evidence_type=EvidenceType.PROTOCOL_RESPONSE,
                evidence_snippet="echo reply received",
                confidence=Confidence.LOW,
            )

    def test_out_of_range_port_raises(self):
        with pytest.raises(FingerprintValidationError):
            ServiceFingerprint(
                transport="tcp",
                port=70000,
                service="ssh",
                evidence_type=EvidenceType.BANNER,
                evidence_snippet="SSH-2.0-OpenSSH_9.6",
                confidence=Confidence.LOW,
            )


class TestPortOnlyClaimRejection:
    def test_empty_evidence_snippet_is_rejected(self):
        with pytest.raises(FingerprintValidationError):
            ServiceFingerprint(
                transport="tcp",
                port=3306,
                service="mysql",
                version="8.0",
                evidence_type=EvidenceType.BANNER,
                evidence_snippet="",
                confidence=Confidence.HIGH,
            )

    def test_whitespace_only_evidence_snippet_is_rejected(self):
        with pytest.raises(FingerprintValidationError):
            ServiceFingerprint(
                transport="tcp",
                port=3306,
                service="mysql",
                version="8.0",
                evidence_type=EvidenceType.BANNER,
                evidence_snippet="   \n\t",
                confidence=Confidence.HIGH,
            )

    def test_missing_service_name_is_rejected(self):
        # A fingerprint claiming nothing about the service is not
        # meaningful evidence either.
        with pytest.raises(FingerprintValidationError):
            ServiceFingerprint(
                transport="tcp",
                port=22,
                service="",
                evidence_type=EvidenceType.BANNER,
                evidence_snippet="some banner text",
                confidence=Confidence.LOW,
            )


class TestCpeFabricationPolicy:
    def test_cpe_rejected_when_version_is_unknown(self):
        with pytest.raises(FingerprintValidationError):
            ServiceFingerprint(
                transport="tcp",
                port=3389,
                service="rdp",
                evidence_type=EvidenceType.PROTOCOL_RESPONSE,
                evidence_snippet="rdp negotiation response observed",
                confidence=Confidence.LOW,
                cpe="cpe:2.3:a:microsoft:rdp:1.0:*:*:*:*:*:*:*",
            )

    def test_cpe_rejected_when_service_is_generic_unknown(self):
        with pytest.raises(FingerprintValidationError):
            ServiceFingerprint(
                transport="tcp",
                port=12345,
                service="unknown",
                version="1.0",
                evidence_type=EvidenceType.BANNER,
                evidence_snippet="unrecognized banner text",
                confidence=Confidence.LOW,
                cpe="cpe:2.3:a:vendor:unknown:1.0:*:*:*:*:*:*:*",
            )

    def test_cpe_allowed_with_real_product_and_version_evidence(self):
        fp = ServiceFingerprint(
            transport="tcp",
            port=80,
            service="apache",
            version="2.4.58",
            evidence_type=EvidenceType.HTTP_HEADER,
            evidence_snippet="Server: Apache/2.4.58",
            confidence=Confidence.HIGH,
            cpe="cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*",
        )
        assert fp.cpe == "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"

    def test_build_cpe_candidate_returns_none_without_version(self):
        assert ServiceFingerprint.build_cpe_candidate("Apache", "httpd", None) is None

    def test_build_cpe_candidate_returns_none_for_unknown_product(self):
        assert ServiceFingerprint.build_cpe_candidate(None, "unknown", "1.0") is None

    def test_build_cpe_candidate_builds_expected_string(self):
        candidate = ServiceFingerprint.build_cpe_candidate("Apache", "HTTP Server", "2.4.58")
        assert candidate == "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"
