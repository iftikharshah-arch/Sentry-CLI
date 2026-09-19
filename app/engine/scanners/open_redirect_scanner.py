"""Non-following, reproducible open-redirect verification."""

from __future__ import annotations

import secrets
from urllib.parse import urlencode, urlsplit

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect


_REDIRECT_PARAMS = ["redirect", "redirect_uri", "url", "next", "return", "returnUrl", "dest", "destination", "continue"]
_PROBE_URL = "https://open-redirect-probe.example.com/"
_PROBE_HOST = "open-redirect-probe.example.com"
_REDIRECT_CODES = {301, 302, 303, 307, 308}


def _request_url(base_url: str, parameter: str, value: str) -> str:
    return f"{base_url}/?{urlencode({parameter: value})}"


def _is_exact_external_probe(location: str | None, expected_path: str) -> bool:
    if not location:
        return False
    try:
        parsed = urlsplit(location.strip())
        port = parsed.port
    except ValueError:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.scheme.lower() != "https" or (parsed.hostname or "").lower() != _PROBE_HOST:
        return False
    if port not in (None, 443):
        return False
    return parsed.path == expected_path


class OpenRedirectScanner(ScannerModule):
    name = "open_redirect_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        verified: list[dict] = []

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            for parameter in _REDIRECT_PARAMS:
                token = secrets.token_hex(10)
                expected_path = f"/vscan-{token}"
                probe = f"{_PROBE_URL}vscan-{token}"
                control = f"/vscan-control-{token}"

                control_response = await safe_get(
                    client, _request_url(base_url, parameter, control), follow_redirects=False, context=context
                )
                control_location = control_response.headers.get("location") if control_response else None
                # Static/catch-all redirect to our host is contamination, not
                # evidence that the supplied external URL controlled Location.
                if control_response and control_response.status_code in _REDIRECT_CODES and _is_exact_external_probe(
                    control_location, expected_path
                ):
                    continue

                first = await safe_get(client, _request_url(base_url, parameter, probe), follow_redirects=False, context=context)
                if first is None or first.status_code not in _REDIRECT_CODES:
                    continue
                first_location = first.headers.get("location")
                if not _is_exact_external_probe(first_location, expected_path):
                    continue

                repeated = await safe_get(client, _request_url(base_url, parameter, probe), follow_redirects=False, context=context)
                if repeated is None or repeated.status_code not in _REDIRECT_CODES:
                    continue
                repeated_location = repeated.headers.get("location")
                if not _is_exact_external_probe(repeated_location, expected_path):
                    continue

                verified.append({
                    "parameter": parameter,
                    "status_codes": [first.status_code, repeated.status_code],
                    "location_scheme": "https",
                    "location_host": _PROBE_HOST,
                    "location_path": expected_path,
                    "control_status": control_response.status_code if control_response else None,
                    "control_location": control_location,
                    "verification_status": "confirmed",
                })
                if context.report_detail:
                    await context.report_detail(f"Open redirect confirmed via parameter '{parameter}'")

        findings = [
            FindingCandidate(
                category="open_redirect",
                title=f"Open redirect confirmed via '{item['parameter']}' parameter",
                description=(
                    f"A unique external HTTPS URL supplied through '{item['parameter']}' was returned "
                    "as the redirect destination on two requests. A relative control value did not "
                    "produce the same external destination. The scanner did not follow the redirect."
                ),
                severity="medium",
                evidence=(
                    f"Parameter={item['parameter']}; two redirect responses targeted "
                    f"https://{item['location_host']}{item['location_path']}; control did not"
                ),
                confidence="high",
                verification_status="confirmed",
                finding_type="vulnerability",
                manual_verification_required=False,
                detection_method="External URL injection with relative control and repeated Location validation",
                affected_url=base_url + "/",
                parameter_name=item["parameter"],
                request_evidence={"method": "GET", "parameter": item["parameter"], "probe_host": _PROBE_HOST},
                response_evidence={
                    "status_codes": item["status_codes"],
                    "location_host": item["location_host"],
                    "location_path": item["location_path"],
                },
                root_cause_key=f"open_redirect_scanner:{item['parameter']}",
            )
            for item in verified
        ]

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "checked_params": _REDIRECT_PARAMS,
                "verified_redirects": verified,
                "vulnerable_params": verified,  # compatibility alias
                "redirects_followed": False,
            },
            summary=f"{len(verified)} reproducible external redirect parameter(s) confirmed.",
            findings=findings,
        )
