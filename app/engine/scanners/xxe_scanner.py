"""Non-destructive XML External Entity (XXE) indicator scanner.

Scope and safety model (see HANDOFF_xxe.md for full detail):

* This module never reads local/sensitive files from the target (no
  ``file://`` payloads) and never targets internal/cloud-metadata
  infrastructure (no real, attacker-controlled SSRF callback host).
* The "external entity" probe points at ``vscan-xxe-canary.invalid``,
  a name under the IANA/RFC 2606 reserved ``.invalid`` TLD. That TLD
  is guaranteed to never resolve, so even if a vulnerable parser
  attempts to fetch it, no real host -- internal or external -- is
  ever contacted. Any signal we get comes from how the *target's own
  parser* reacts to attempting (and failing at the DNS stage) to
  resolve that name, not from data returned by a third party.
* Findings are evidence-based and differential: a raw XML POST body
  is never enough on its own. We compare a benign control body
  against an internal-entity body and an external-entity body sent to
  the same endpoint, and only report when there's a reproducible,
  distinguishing signal (entity expansion visible in the response, or
  a response that specifically differs in a way tied to the external
  URI). Ambiguous or single-shot signals are marked as suspected, not
  confirmed.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import httpx

from app.config.settings import get_settings
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, throttle, validate_http_url
from app.engine.security.target_validation import revalidate_before_connect

# RFC 2606 reserved TLD -- guaranteed non-resolvable, so this probe can
# never actually reach a real host, internal or external.
_EXTERNAL_PROBE_HOST = "vscan-xxe-canary.invalid"
_EXTERNAL_PROBE_URI = f"http://{_EXTERNAL_PROBE_HOST}/vscan-xxe-probe"

_INTERNAL_CANARY = "vscan-xxe-internal-7f3d1a"

_CONTROL_BODY = '<?xml version="1.0" encoding="UTF-8"?>\n<root><probe>vscan-xxe-control</probe></root>'

_INTERNAL_ENTITY_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    f'<!DOCTYPE root [ <!ENTITY vscan_ent "{_INTERNAL_CANARY}"> ]>\n'
    "<root><probe>&vscan_ent;</probe></root>"
)

_EXTERNAL_ENTITY_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    f'<!DOCTYPE root [ <!ENTITY vscan_ext SYSTEM "{_EXTERNAL_PROBE_URI}"> ]>\n'
    "<root><probe>&vscan_ext;</probe></root>"
)

# Rejection language a hardened parser/framework typically emits when it
# refuses to process a DOCTYPE/external entity at all. If this is present
# alongside our probe host, the parser looked at the doctype but declined
# to act on it -- that's a control working correctly, not a finding.
_REJECTION_SIGNATURES = (
    "not allowed",
    "disallow",
    "disabled",
    "prohibited",
    "forbidden entity",
    "external entities are not supported",
    "feature secure processing",
    "doctype is disallowed",
)

# Language indicating the parser actually attempted (and, since the host
# can never resolve, failed) to fetch the external URI -- i.e. it
# performed entity resolution rather than rejecting the DOCTYPE outright.
_FETCH_ATTEMPT_SIGNATURES = (
    "failed to load external entity",
    "could not resolve host",
    "name or service not known",
    "getaddrinfo failed",
    "unknown host",
    "no such host",
    "nodename nor servname",
    "temporary failure in name resolution",
    "connection refused",
)

_CANDIDATE_PATH_KEYWORDS = ("xml", "soap", "wsdl", "rpc", "api", "ws", "service", "rest")
_FALLBACK_CANDIDATE_PATHS = ("", "api", "api/v1", "ws", "soap", "services", "xmlrpc.php", "rest")
_MAX_ENDPOINTS = 8


@dataclass
class _ProbeOutcome:
    control: CappedResponse | None
    internal: CappedResponse | None
    external: CappedResponse | None


async def _safe_post(
    client: httpx.AsyncClient, url: str, *, body: str, content_type: str, context: "ScanContext | None" = None
) -> CappedResponse | None:
    """POST variant of http_client.safe_get -- same timeout/size-cap discipline.

    Kept local to this module (rather than added to the shared
    http_client helper) to avoid touching a file other parallel
    specialists may also be editing; the capping logic mirrors
    safe_get exactly.
    """
    settings = get_settings()
    await validate_http_url(url)
    await throttle(context)
    start = time.perf_counter()
    try:
        async with client.stream(
            "POST",
            url,
            content=body.encode("utf-8"),
            headers={"Content-Type": content_type},
            timeout=settings.SCANNER_HTTP_TIMEOUT_SECONDS,
        ) as response:
            chunks: list[bytes] = []
            total = 0
            truncated = False
            async for chunk in response.aiter_bytes():
                total += len(chunk)
                if total > settings.SCANNER_HTTP_MAX_RESPONSE_BYTES:
                    truncated = True
                    break
                chunks.append(chunk)
            body_bytes = b"".join(chunks)
            text = body_bytes.decode(response.encoding or "utf-8", errors="replace")
            return CappedResponse(
                status_code=response.status_code,
                headers=dict(response.headers),
                text=text,
                truncated=truncated,
                elapsed_seconds=time.perf_counter() - start,
            )
    except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPError):
        return None


def _candidate_paths(context: ScanContext) -> list[str]:
    """Reuse prior recon instead of re-discovering endpoints from scratch."""
    candidates: list[str] = []

    directory_result = context.prior_results.get("directory_scanner")
    if directory_result is not None:
        for entry in directory_result.raw_data.get("found", []):
            path = entry.get("path", "")
            if any(keyword in path.lower() for keyword in _CANDIDATE_PATH_KEYWORDS):
                candidates.append(path)

    api_result = context.prior_results.get("api_security_scanner")
    if api_result is not None:
        for entry in api_result.raw_data.get("exposed_docs", []):
            path = entry.get("path", "")
            if path:
                candidates.append(path)

    for path in _FALLBACK_CANDIDATE_PATHS:
        if path not in candidates:
            candidates.append(path)

    # Dedup while preserving order, cap request volume.
    seen: set[str] = set()
    deduped: list[str] = []
    for path in candidates:
        if path not in seen:
            seen.add(path)
            deduped.append(path)
    return deduped[:_MAX_ENDPOINTS]


def _content_type(response: CappedResponse) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _looks_like_xml_capable(response: CappedResponse | None) -> bool:
    """Reject endpoints that clearly don't process the body at all."""
    if response is None:
        return False
    if response.status_code in (404, 501):
        return False
    return True


def _rejected_doctype(response: CappedResponse) -> bool:
    lowered = response.text.lower()
    if _EXTERNAL_PROBE_HOST.lower() not in lowered and "doctype" not in lowered:
        return False
    return any(signature in lowered for signature in _REJECTION_SIGNATURES)


def _fetch_attempt_evidence(response: CappedResponse) -> str | None:
    lowered = response.text.lower()
    for signature in _FETCH_ATTEMPT_SIGNATURES:
        if signature in lowered:
            return f"response contains DNS/connection-failure text matching '{signature}'"
    if _EXTERNAL_PROBE_HOST.lower() in lowered and not _rejected_doctype(response):
        return f"response echoes probe URI '{_EXTERNAL_PROBE_URI}'"
    return None


async def _probe_endpoint(
    client: httpx.AsyncClient, base_url: str, path: str, context: "ScanContext | None" = None
) -> _ProbeOutcome | None:
    url = f"{base_url}/{path}" if path else base_url
    content_type = "application/xml"
    control = await _safe_post(client, url, body=_CONTROL_BODY, content_type=content_type, context=context)
    if not _looks_like_xml_capable(control):
        return None
    if control.status_code in (415, 406):
        content_type = "text/xml"
        control = await _safe_post(client, url, body=_CONTROL_BODY, content_type=content_type, context=context)
        if not _looks_like_xml_capable(control):
            return None
    internal = await _safe_post(client, url, body=_INTERNAL_ENTITY_BODY, content_type=content_type, context=context)
    external = await _safe_post(client, url, body=_EXTERNAL_ENTITY_BODY, content_type=content_type, context=context)
    return _ProbeOutcome(control=control, internal=internal, external=external)


def _evaluate(path: str, url: str, outcome: _ProbeOutcome) -> tuple[FindingCandidate | None, dict]:
    diag: dict = {"path": path, "url": url}

    if outcome.internal is None or outcome.external is None or outcome.control is None:
        diag["result"] = "incomplete_no_finding"
        return None, diag

    internal_resolved = _INTERNAL_CANARY in outcome.internal.text and _INTERNAL_CANARY not in outcome.control.text
    external_evidence = _fetch_attempt_evidence(outcome.external)
    external_status_differs = (
        outcome.external.status_code != outcome.internal.status_code
        or outcome.external.status_code != outcome.control.status_code
    )
    diag.update(
        internal_entity_resolved=internal_resolved,
        external_fetch_evidence=external_evidence,
        control_status=outcome.control.status_code,
        internal_status=outcome.internal.status_code,
        external_status=outcome.external.status_code,
    )

    if external_evidence is not None:
        finding = FindingCandidate(
            category="xxe_external_entity_processing",
            title=f"Possible XML External Entity (XXE) processing at {path or '/'}",
            description=(
                f"Submitting XML with a DOCTYPE declaring an external SYSTEM entity "
                f"pointing at a non-resolvable canary host ('{_EXTERNAL_PROBE_HOST}') produced a "
                f"response indicating the parser attempted to resolve/fetch that entity "
                f"({external_evidence}), rather than rejecting the DOCTYPE outright. This suggests "
                "external entity processing is enabled, which can typically be leveraged for "
                "server-side request forgery or local file disclosure. This scanner deliberately "
                "used a non-resolvable host and did not attempt file access, so exploitation impact "
                "is NOT confirmed -- manual verification is required."
            ),
            severity="high",
            confidence="high",
            verification_status="suspected",
            manual_verification_required=True,
            detection_method="differential_external_entity_probe",
            affected_url=url,
            evidence=(
                f"POST {url} with SYSTEM ENTITY -> '{_EXTERNAL_PROBE_URI}'; {external_evidence}; "
                f"control={outcome.control.status_code}, internal={outcome.internal.status_code}, "
                f"external={outcome.external.status_code}"
            ),
        )
        diag["result"] = "external_entity_fetch_evidence"
        return finding, diag

    if internal_resolved and external_status_differs:
        finding = FindingCandidate(
            category="xxe_external_entity_processing",
            title=f"Possible XML External Entity (XXE) processing at {path or '/'}",
            description=(
                "The endpoint resolved an internally-declared DOCTYPE general entity "
                f"(canary '{_INTERNAL_CANARY}' appeared in the response), confirming DTD/entity "
                "processing is enabled. Sending an otherwise-identical request with a SYSTEM "
                "external entity instead produced a different response than both the control and "
                "the internal-entity probe, consistent with the parser attempting external "
                "resolution. This is a behavioral indicator, not a confirmed exploit -- manual "
                "verification is required."
            ),
            severity="medium",
            confidence="medium",
            verification_status="suspected",
            manual_verification_required=True,
            detection_method="differential_external_entity_probe",
            affected_url=url,
            evidence=(
                f"POST {url}; internal entity resolved (canary reflected); "
                f"control={outcome.control.status_code}, internal={outcome.internal.status_code}, "
                f"external={outcome.external.status_code}"
            ),
        )
        diag["result"] = "internal_entity_plus_status_differential"
        return finding, diag

    if internal_resolved:
        finding = FindingCandidate(
            category="xml_entity_expansion_enabled",
            title=f"XML DOCTYPE/general-entity expansion enabled at {path or '/'}",
            description=(
                f"The endpoint resolved an internally-declared DOCTYPE general entity "
                f"(canary '{_INTERNAL_CANARY}' appeared in the response), which means the XML "
                "parser processes DOCTYPEs and entity declarations rather than rejecting them. "
                "No evidence of external entity resolution was observed in this scan, so this is "
                "reported as a precursor/hardening gap rather than confirmed XXE."
            ),
            severity="low",
            confidence="medium",
            verification_status="suspected",
            manual_verification_required=True,
            detection_method="internal_entity_probe",
            affected_url=url,
            evidence=f"POST {url}; internal entity canary reflected in response body",
        )
        diag["result"] = "internal_entity_only"
        return finding, diag

    diag["result"] = "no_signal"
    return None, diag


class XXEScanner(ScannerModule):
    name = "xxe_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        findings: list[FindingCandidate] = []
        diagnostics: list[dict] = []
        endpoints_tested = 0
        endpoints_skipped_non_xml = 0

        candidate_paths = _candidate_paths(context)

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)

            for path in candidate_paths:
                url = f"{base_url}/{path}" if path else base_url
                outcome = await _probe_endpoint(client, base_url, path, context=context)
                if outcome is None:
                    endpoints_skipped_non_xml += 1
                    continue
                endpoints_tested += 1
                finding, diag = _evaluate(path, url, outcome)
                diagnostics.append(diag)
                if finding is not None:
                    findings.append(finding)

        # diagnostics entries with result == "incomplete_no_finding" mean the
        # internal- or external-entity POST failed at the network level
        # after the control POST succeeded -- i.e. the probe never actually
        # ran to a conclusion. That's already recorded per-endpoint above,
        # but folding it silently into "no finding" here (with no top-line
        # visibility) is exactly the swallowed-failure pattern the shared
        # preamble's rule 5 calls out: a reader who only looks at the
        # summary/finding count would see "clean" when the honest answer is
        # "inconclusive for these endpoints."
        incomplete_probe_count = sum(1 for d in diagnostics if d.get("result") == "incomplete_no_finding")

        summary = (
            f"{endpoints_tested} endpoint(s) accepted an XML body; {len(findings)} XXE-related "
            f"finding(s); {endpoints_skipped_non_xml} candidate path(s) did not appear to process "
            "XML and were skipped."
        )
        if incomplete_probe_count:
            summary += (
                f" {incomplete_probe_count} endpoint(s) had an incomplete probe (internal/external "
                "entity request failed at the network level after the control succeeded) and could "
                "NOT be evaluated -- this is not a confirmed-clean result for those endpoints."
            )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "candidate_paths": candidate_paths,
                "endpoints_tested": endpoints_tested,
                "endpoints_skipped_non_xml_capable": endpoints_skipped_non_xml,
                "endpoints_incomplete_probe": incomplete_probe_count,
                "external_probe_uri": _EXTERNAL_PROBE_URI,
                "diagnostics": diagnostics,
            },
            summary=summary,
            findings=findings,
        )
