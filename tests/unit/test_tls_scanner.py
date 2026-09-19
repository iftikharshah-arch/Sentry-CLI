"""Focused regression tests for TLS evidence classification and protocol probes."""

import ssl
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.engine.scanners.tls_scanner import _certificate_failure, _probe_protocol


def _verification_error(code: int | None, message: str) -> ssl.SSLCertVerificationError:
    error = ssl.SSLCertVerificationError(message)
    error.verify_code = code
    error.verify_message = message
    return error


@pytest.mark.parametrize(
    ("code", "message", "expected"),
    [
        (10, "certificate has expired", "tls_certificate_expired"),
        (9, "certificate is not yet valid", "tls_certificate_not_yet_valid"),
        (62, "hostname mismatch", "tls_certificate_hostname_mismatch"),
        (18, "self-signed certificate", "tls_certificate_self_signed"),
        (20, "unable to get local issuer certificate", "tls_certificate_untrusted_chain"),
        (None, "unspecified verification failure", "tls_certificate_verification_failed"),
    ],
)
def test_certificate_failure_has_specific_category(code, message, expected):
    category, title, evidence, matched_by_code = _certificate_failure(_verification_error(code, message))
    assert category == expected
    assert title
    assert f"code={code!r}" in evidence
    assert matched_by_code is (code is not None)


@pytest.mark.asyncio
async def test_protocol_probe_requires_successful_tls_object():
    writer = MagicMock()
    writer.get_extra_info.return_value = MagicMock()
    writer.get_extra_info.return_value.version.return_value = "TLSv1.1"
    writer.wait_closed = AsyncMock()

    with patch("app.engine.scanners.tls_scanner.asyncio.open_connection", new=AsyncMock(return_value=(MagicMock(), writer))):
        assert await _probe_protocol(
            "192.0.2.10", "example.test", 443, 1.0, ssl.TLSVersion.TLSv1_1
        ) is True
    writer.close.assert_called_once()


@pytest.mark.asyncio
async def test_protocol_probe_treats_rejection_as_not_supported():
    with patch(
        "app.engine.scanners.tls_scanner.asyncio.open_connection",
        new=AsyncMock(side_effect=ssl.SSLError("unsupported protocol")),
    ):
        assert await _probe_protocol(
            "192.0.2.10", "example.test", 443, 1.0, ssl.TLSVersion.TLSv1
        ) is False
