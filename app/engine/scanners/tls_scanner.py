"""TLS certificate, protocol, and cipher validation with precise evidence."""

import asyncio
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone

from app.config.settings import get_settings
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.security.target_validation import revalidate_before_connect

_WEAK_CIPHER_SUBSTRINGS = ("RC4", "DES", "NULL", "EXPORT", "MD5", "ADH", "AECDH")
_PROTOCOL_PROBES = tuple(
    (label, version)
    for label, version in (
        ("TLSv1", getattr(ssl.TLSVersion, "TLSv1", None)),
        ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
    )
    if version is not None
)


def _is_weak_cipher(cipher_name: str) -> bool:
    upper = cipher_name.upper()
    return any(marker in upper for marker in _WEAK_CIPHER_SUBSTRINGS)


# Round 3 fix (Prompt 3): per-category severity, instead of a single
# uniform "high" for every certificate-verification-failure category.
#
# Rationale (documented per-category, same spirit as Round 1's SARIF
# severity->level mapping -- there's no single universally-correct
# mapping, so the reasoning is spelled out rather than asserted):
#
# - tls_certificate_expired: HIGH. A real, unambiguous, already-
#   happened failure with no interpretation needed -- the cert's
#   notAfter date is simply in the past.
# - tls_certificate_hostname_mismatch: HIGH. Classic MITM-relevant
#   misconfiguration -- the presented cert does not vouch for the
#   hostname actually being connected to.
# - tls_certificate_self_signed / tls_certificate_untrusted_chain:
#   MEDIUM, deliberately not HIGH. These are extremely common and
#   often EXPECTED on internal/private-network targets (internal CAs,
#   lab devices, RFC1918 IPs) -- conflating them with expired/
#   hostname-mismatch failures is exactly the "highest_severity looks
#   scarier than the evidence supports" problem this round's
#   motivating external review flagged.
# - tls_certificate_not_yet_valid: MEDIUM. Usually a clock-skew or
#   staging-cert issue, less immediately actionable than an outright
#   expiry.
# - tls_certificate_verification_failed (generic fallback): MEDIUM.
#   The category itself signals "we don't know exactly which failure
#   this is" (no verify_code/message matched a known pattern) -- the
#   unknown case must not silently default to the highest severity.
#
# Target-type-aware severity (e.g. treating self-signed/untrusted-chain
# even more leniently when context.resolved_ip is itself a private/
# RFC1918 address) was considered but deliberately NOT implemented in
# this pass -- the assignment allowed it only using data already on
# ScanContext, and the static MEDIUM default here already addresses the
# specific "looks scarier than the evidence supports" problem that
# motivated this fix. Adding target-type branching would be an easy
# follow-up (context.target_type/context.resolved_ip are both already
# available to run()) but isn't required to close the actual bug.
_CERT_FAILURE_SEVERITY: dict[str, str] = {
    "tls_certificate_expired": "high",
    "tls_certificate_hostname_mismatch": "high",
    "tls_certificate_self_signed": "medium",
    "tls_certificate_untrusted_chain": "medium",
    "tls_certificate_not_yet_valid": "medium",
    "tls_certificate_verification_failed": "medium",
}

# Categories whose classification came from OpenSSL's own numeric
# verify_code (authoritative) rather than only a string match against
# verify_message/str(exc) (a looser heuristic). Used to set `confidence`
# on the resulting finding -- see _certificate_failure's docstring.
_CODE_MATCHED_VERIFY_CODES: dict[str, frozenset[int]] = {
    "tls_certificate_expired": frozenset({10}),
    "tls_certificate_not_yet_valid": frozenset({9}),
    "tls_certificate_hostname_mismatch": frozenset({62}),
    "tls_certificate_self_signed": frozenset({18, 19}),
    "tls_certificate_untrusted_chain": frozenset({2, 20, 21}),
}


def _certificate_failure(exc: ssl.SSLCertVerificationError) -> tuple[str, str, str, bool]:
    """Return a precise category, title, safe evidence string, and
    whether the category was matched via OpenSSL's authoritative
    numeric verify_code (True) or only via a string match against the
    verification message (False) -- the caller uses this to set the
    resulting finding's `confidence` distinctly from the generic
    fallback case."""
    code = getattr(exc, "verify_code", None)
    message = (getattr(exc, "verify_message", None) or str(exc)).strip()
    lowered = message.lower()

    if code == 10 or "certificate has expired" in lowered:
        category = "tls_certificate_expired"
        title = "TLS certificate has expired"
    elif code == 9 or "not yet valid" in lowered:
        category = "tls_certificate_not_yet_valid"
        title = "TLS certificate is not yet valid"
    elif code == 62 or "hostname mismatch" in lowered or "ip address mismatch" in lowered:
        category = "tls_certificate_hostname_mismatch"
        title = "TLS certificate does not match the target hostname"
    elif code in {18, 19} or "self-signed certificate" in lowered:
        category = "tls_certificate_self_signed"
        title = "TLS certificate is self-signed or issued by an untrusted local CA"
    elif code in {2, 20, 21} or "unable to get local issuer" in lowered or "unable to verify" in lowered:
        category = "tls_certificate_untrusted_chain"
        title = "TLS certificate chain could not be validated"
    else:
        category = "tls_certificate_verification_failed"
        title = "TLS certificate verification failed"

    evidence = f"OpenSSL verification code={code!r}; reason={message or 'not supplied'}"
    matched_by_code = code is not None and code in _CODE_MATCHED_VERIFY_CODES.get(category, frozenset())
    return category, title, evidence, matched_by_code


@dataclass
class TLSHandshakeResult:
    reachable: bool
    cert_valid: bool | None = None
    protocol: str | None = None
    cipher: str | None = None
    cert: dict | None = None
    cert_cn: str | None = None
    cert_sans: list[str] | None = None
    error: str | None = None
    verification_code: int | None = None
    verification_message: str | None = None


def _cn_from_cert(cert: dict | None) -> str | None:
    if not cert:
        return None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


def _sans_from_cert(cert: dict | None) -> list[str] | None:
    if not cert:
        return None
    values = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
    return values or None


async def perform_tls_handshake(
    connect_host: str, sni_hostname: str, port: int, timeout: float
) -> TLSHandshakeResult:
    """Perform a normal, fully verified TLS handshake against the pinned IP."""
    ssl_context = ssl.create_default_context()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_host, port, ssl=ssl_context, server_hostname=sni_hostname),
            timeout=timeout,
        )
    except ssl.SSLCertVerificationError as exc:
        return TLSHandshakeResult(
            reachable=True,
            cert_valid=False,
            error=str(exc),
            verification_code=getattr(exc, "verify_code", None),
            verification_message=getattr(exc, "verify_message", None),
        )
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return TLSHandshakeResult(reachable=False)

    try:
        ssl_object = writer.get_extra_info("ssl_object")
        protocol = ssl_object.version() if ssl_object else None
        cipher = ssl_object.cipher() if ssl_object else None
        cert = ssl_object.getpeercert() if ssl_object else None
        return TLSHandshakeResult(
            reachable=True,
            cert_valid=True,
            protocol=protocol,
            cipher=cipher[0] if cipher else None,
            cert=cert,
            cert_cn=_cn_from_cert(cert),
            cert_sans=_sans_from_cert(cert),
        )
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def _probe_protocol(
    connect_host: str,
    sni_hostname: str,
    port: int,
    timeout: float,
    version: ssl.TLSVersion,
) -> bool:
    """Return True only when a handshake constrained to one version succeeds."""
    probe_context = ssl.create_default_context()
    probe_context.minimum_version = version
    probe_context.maximum_version = version
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                connect_host, port, ssl=probe_context, server_hostname=sni_hostname
            ),
            timeout=timeout,
        )
    except (ssl.SSLError, TimeoutError, OSError, asyncio.TimeoutError):
        return False
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        return bool(ssl_object and ssl_object.version())
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


class TLSScanner(ScannerModule):
    name = "tls_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        settings = get_settings()
        timeout = settings.SCANNER_TCP_CONNECT_TIMEOUT_SECONDS
        findings: list[FindingCandidate] = []

        result = await perform_tls_handshake(
            context.resolved_ip, context.target_value, 443, timeout
        )
        if not result.reachable:
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"reachable": False},
                summary="No TLS service reachable on port 443.",
            )

        if result.cert_valid is False:
            synthetic_error = ssl.SSLCertVerificationError(result.error or "verification failed")
            synthetic_error.verify_code = result.verification_code
            synthetic_error.verify_message = result.verification_message
            category, title, evidence, matched_by_code = _certificate_failure(synthetic_error)
            findings.append(
                FindingCandidate(
                    category=category,
                    title=title,
                    description=(
                        "A verified TLS handshake failed. The category reflects the specific "
                        "OpenSSL verification result; it is not evidence of a different TLS flaw."
                    ),
                    severity=_CERT_FAILURE_SEVERITY.get(category, "medium"),
                    evidence=evidence,
                    # We never obtained a verified TLS session on this
                    # path -- the classification is inferred from
                    # OpenSSL's own verify_code/verify_message, not
                    # from directly inspecting a live, trusted
                    # certificate. Distinct from the
                    # confirmed_by_verified_handshake findings below
                    # (weak protocol/cipher, expiry-on-success), which
                    # DID complete a verified handshake.
                    verification_status="confirmed_by_error_code",
                    # High confidence when OpenSSL's authoritative
                    # numeric verify_code matched this category
                    # directly; medium when the category was only
                    # reached via a looser string match against the
                    # verification message, or via the generic
                    # fallback category (which, by definition, matched
                    # neither a known code nor a known phrase).
                    confidence="high" if matched_by_code else "medium",
                    finding_type="misconfiguration",
                    detection_method="tls_handshake_certificate_verification_error_classification",
                )
            )
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={
                    "reachable": True,
                    "cert_valid": False,
                    "verification_code": result.verification_code,
                    "verification_message": result.verification_message,
                },
                summary=title + ".",
                findings=findings,
            )

        if context.report_detail:
            await context.report_detail(
                f"TLS handshake OK: {result.protocol}, cipher={result.cipher}"
            )

        not_after = result.cert.get("notAfter") if result.cert else None
        expiry_finding = self._check_expiry(not_after)
        if expiry_finding:
            findings.append(expiry_finding)
            if context.report_detail:
                await context.report_detail(expiry_finding.title)

        supported_weak_protocols: list[str] = []
        for label, version in _PROTOCOL_PROBES:
            if await _probe_protocol(
                context.resolved_ip, context.target_value, 443, timeout, version
            ):
                supported_weak_protocols.append(label)
                if context.report_detail:
                    await context.report_detail(f"Weak protocol accepted: {label}")
                findings.append(
                    FindingCandidate(
                        category="weak_tls_protocol",
                        title=f"Server accepted a version-constrained {label} handshake",
                        description=(
                            f"A separate client handshake restricted to {label} completed. "
                            "This directly confirms that the server accepts the deprecated protocol."
                        ),
                        severity="high",
                        evidence=f"Successful TLS handshake with minimum_version=maximum_version={label}",
                        # A separate, real handshake constrained to this
                        # exact version completed -- this is directly
                        # observed, not inferred from an error code.
                        # Distinct verification_status from the
                        # cert-verification-failure path above, per the
                        # assignment's explicit "should not use
                        # identical values" requirement.
                        verification_status="confirmed_by_verified_handshake",
                        confidence="high",
                        finding_type="misconfiguration",
                        detection_method="version_constrained_tls_handshake_probe",
                    )
                )

        if result.cipher and _is_weak_cipher(result.cipher):
            findings.append(
                FindingCandidate(
                    category="weak_tls_cipher_suite",
                    title=f"Verified client negotiated weak cipher: {result.cipher}",
                    description=(
                        "The cipher was observed on the successful, certificate-verified TLS "
                        "connection. This finding does not claim that every advertised cipher is usable."
                    ),
                    severity="high",
                    evidence=f"Verified handshake negotiated cipher={result.cipher}",
                    # Directly observed on the successful, certificate-
                    # verified connection -- same evidentiary category
                    # as the weak-protocol finding above, distinct from
                    # the inferred-from-error-code cert-failure path.
                    verification_status="confirmed_by_verified_handshake",
                    confidence="high",
                    finding_type="misconfiguration",
                    detection_method="verified_handshake_cipher_negotiation_observation",
                )
            )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
                raw_data={
                    "reachable": True,
                    "cert_valid": True,
                    "protocol": result.protocol,
                    "cipher": result.cipher,
                    "tls_evidence_scope": "one_verified_negotiated_session_plus_tlsv1_tlsv1_1_probes",
                    "tls_coverage_limitation": "This does not enumerate every supported TLS version or cipher suite.",
                "not_after": not_after,
                "confirmed_weak_protocols": supported_weak_protocols,
            },
            summary=f"Verified TLS handshake succeeded; negotiated protocol={result.protocol}.",
            findings=findings,
        )

    @staticmethod
    def _check_expiry(not_after: str | None) -> FindingCandidate | None:
        if not not_after:
            return None
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            return None
        if expiry < datetime.now(timezone.utc):
            return FindingCandidate(
                category="tls_certificate_expired",
                title="TLS certificate has expired",
                description=f"The certificate expired on {not_after}.",
                severity="high",
                evidence=f"Certificate notAfter={not_after}",
                # Reached via the SUCCESS path (a verified handshake
                # completed) -- the notAfter date was read directly off
                # a certificate object obtained from that verified
                # session, not inferred from an OpenSSL error code.
                # Same category as the failure-path finding above
                # (both represent the same real-world condition), but
                # a different evidentiary path, hence a different
                # verification_status.
                verification_status="confirmed_by_verified_handshake",
                confidence="high",
                finding_type="misconfiguration",
                detection_method="certificate_notafter_date_comparison",
            )
        return None
