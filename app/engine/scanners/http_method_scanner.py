"""HTTP method inventory with non-destructive TRACE verification."""

from __future__ import annotations

import secrets

import httpx

from app.core.logging import get_logger
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import determine_base_url, make_client, throttle, validate_http_url
from app.engine.security.target_validation import revalidate_before_connect


logger = get_logger("app.engine.scanners.http_method")
_POTENTIALLY_RISKY = {"TRACE", "PUT", "DELETE", "CONNECT", "PATCH"}


class HTTPMethodScanner(ScannerModule):
    name = "http_method_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            try:
                await throttle(context)
                await validate_http_url(base_url + "/")
                options = await client.request("OPTIONS", base_url + "/", timeout=10.0, follow_redirects=False)
            except httpx.HTTPError as exc:
                logger.warning(
                    "http_method_options_request_failed",
                    extra={"target": context.target_value, "error": type(exc).__name__},
                )
                return ModuleResult(
                    module_name=self.name,
                    status=ModuleStatus.FAILURE,
                    raw_data={"advertised_methods": [], "request_failed": True, "error_type": type(exc).__name__},
                    summary="OPTIONS request failed; advertised methods could not be inventoried.",
                    error_message=type(exc).__name__,
                )

            allow_header = options.headers.get("allow", "")
            advertised = sorted({method.strip().upper() for method in allow_header.split(",") if method.strip()})
            advertised_risky = [method for method in advertised if method in _POTENTIALLY_RISKY]
            verification: dict[str, dict] = {}

            if context.report_detail:
                await context.report_detail(f"OPTIONS advertised methods: {', '.join(advertised) or 'none'}")

            # TRACE is read-only and can be verified safely. A status alone is
            # insufficient: require the unique header/request marker to be
            # reflected in a message/http response body.
            if "TRACE" in advertised:
                marker = f"vscan-trace-{secrets.token_hex(8)}"
                try:
                    await throttle(context)
                    await validate_http_url(base_url + "/")
                    trace = await client.request(
                        "TRACE",
                        base_url + "/",
                        headers={"X-VScan-Trace": marker, "Max-Forwards": "0"},
                        timeout=10.0,
                        follow_redirects=False,
                    )
                    body = trace.text[:65_536]
                    content_type = trace.headers.get("content-type", "").lower()
                    echoed = marker in body and (
                        "message/http" in content_type or "x-vscan-trace" in body.lower()
                    )
                    verification["TRACE"] = {
                        "status_code": trace.status_code,
                        "marker_echoed": echoed,
                        "verification_status": "confirmed" if echoed else "not_confirmed",
                    }
                    if echoed and context.report_detail:
                        await context.report_detail("TRACE method confirmed (marker echoed in response body)")
                except httpx.HTTPError as exc:
                    verification["TRACE"] = {
                        "verification_status": "probe_error",
                        "error_type": type(exc).__name__,
                    }

        findings: list[FindingCandidate] = []
        if verification.get("TRACE", {}).get("marker_echoed"):
            findings.append(
                FindingCandidate(
                    category="http_trace_enabled",
                    title="HTTP TRACE method confirmed",
                    description=(
                        "The server echoed a unique request header in its TRACE response, confirming "
                        "TRACE behavior. TRACE is rarely required for production applications and should "
                        "be disabled unless operationally necessary. This is a configuration finding; "
                        "cross-site tracing exploitability was not established."
                    ),
                    severity="low",
                    evidence=(
                        f"TRACE {base_url}/ with a unique X-VScan-Trace marker -> "
                        f"HTTP {verification['TRACE']['status_code']}; marker echoed=true"
                    ),
                    confidence="high",
                    verification_status="confirmed",
                    finding_type="configuration",
                    manual_verification_required=False,
                    detection_method="Non-destructive TRACE request with unique echo marker",
                    affected_url=base_url + "/",
                    root_cause_key="http_method_scanner:http_trace_enabled",
                )
            )

        unverified_advertised = [method for method in advertised_risky if method != "TRACE"]
        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "advertised_methods": advertised,
                "allowed_methods": advertised,  # compatibility alias
                "advertised_potentially_risky": advertised_risky,
                "unverified_advertised_methods": unverified_advertised,
                "method_verification": verification,
                "request_failed": False,
                "classification": "OPTIONS inventory is not execution proof",
            },
            summary=(
                f"OPTIONS advertised {len(advertised)} method(s); "
                f"TRACE {'confirmed' if verification.get('TRACE', {}).get('marker_echoed') else 'not confirmed'}; "
                f"{len(unverified_advertised)} potentially risky method(s) retained as unverified inventory."
            ),
            findings=findings,
        )
