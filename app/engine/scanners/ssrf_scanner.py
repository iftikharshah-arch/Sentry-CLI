"""Target-side Server-Side Request Forgery (SSRF) detection.

Distinct from `app.engine.security.target_validation`, which protects THIS
application's own outbound connections. This module instead asks: does
the SCANNED TARGET expose functionality that makes an outbound HTTP
request to an attacker-supplied URL on the target's behalf?

Detection strategy (safe, black-box, no OOB infrastructure required):

1. Content-based (non-blind) confirmation. A small set of common
   URL-accepting parameter names is tried against the base URL and a
   handful of endpoints already discovered by other scanners
   (`context.prior_results`). Each candidate is given a probe value
   pointing at a public, third-party test endpoint
   (`https://httpbin.org/uuid`) that returns a value chosen by THAT
   server, not by us or by the submitted URL text. If a UUID-shaped
   string appears in the target's response, and a second identical
   request produces a *different* UUID, that is strong evidence the
   target's server itself fetched the probe URL live on each request
   (rather than merely echoing the submitted URL string back, which
   would be static and would not change between requests). A baseline
   response is also checked to make sure the page doesn't already
   contain UUID-shaped content unrelated to any fetch.

2. Blind timing-based indicator (fallback only, small param subset).
   If no content reflection is found, a small number of
   high-signal parameters are probed with a slow-responding public
   endpoint (`https://httpbin.org/delay/6`) versus a fast control
   value, repeated once. A consistent, large timing delta is
   *suggestive* of a server-side fetch but is never treated as
   confirmed -- it is reported as a low-confidence, potential finding
   requiring manual verification.

Safety boundaries (binding, per project ThreatModel):
- Probe values only ever point at a single, fixed, public, benign
  third-party host (httpbin.org). This scanner NEVER constructs a
  probe value pointing at a private/loopback/link-local/multicast
  range or a cloud metadata address -- doing so would mean directing
  the target to actually reach internal/cloud infrastructure, which is
  explicitly out of scope for this detector.
- This scanner's own HTTP client only ever connects to the TARGET.
  It never itself makes a request to httpbin.org -- if the target is
  vulnerable, the target's server does that, not us.
- No destructive, state-changing, or authentication-bypassing probes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx

from app.engine.endpoint_inventory import crawler_paths
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect


# Public, third-party, benign test service. The scanner's own HTTP
# client never connects here directly (see module docstring) -- it is
# only ever placed inside a query-string value submitted to the
# TARGET. Kept as a single named constant so it is easy to find/swap
# (e.g. for a self-hosted OOB collaborator) without touching detection
# logic. See HANDOFF_ssrf.md "Known limitations" for the trade-offs of
# depending on a third-party service here.
_PROBE_HOST = "httpbin.org"
_UUID_PROBE_URL = f"https://{_PROBE_HOST}/uuid"
_DELAY_PROBE_URL = f"https://{_PROBE_HOST}/delay/6"

_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

# Common URL-accepting parameter names for webhook/callback/URL-fetch
# style functionality (avatar/image proxies, feed readers, link
# unfurlers, webhook registration, PDF/screenshot generators, etc.).
# Deliberately short -- SAFE_SCANNING / TOKEN_EFFICIENCY: kept in the
# same spirit as open_redirect_scanner's `_REDIRECT_PARAMS`.
_SSRF_PARAMS = [
    "url", "uri", "link", "src", "source", "target",
    "dest", "webhook", "callback", "feed", "avatar_url", "image_url",
]

# Timing phase only runs against this shorter, highest-signal subset,
# and only against the base URL, to bound total added scan time
# (each delay probe costs ~6s target-side).
_TIMING_PARAMS = ["url", "webhook", "callback", "feed", "avatar_url"]

_TIMING_CONTROL_VALUE = "vscan-timing-control"
_TIMING_DELTA_SECONDS = 4.0  # minimum extra latency vs. control to count as a signal
_TIMING_MIN_ABSOLUTE_SECONDS = 5.0  # and the delay probe itself must be genuinely slow

_MAX_DISCOVERED_ENDPOINTS = 3  # + base URL = 4 endpoints tested against _SSRF_PARAMS
_STATIC_ASSET_EXT = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map",
)


@dataclass(frozen=True)
class _Endpoint:
    path: str  # "" for base URL, otherwise a path segment with no leading slash


def _request_url(base_url: str, path: str, parameter: str, value: str) -> str:
    suffix = f"/{path}" if path else ""
    return f"{base_url}{suffix}?{urlencode({parameter: value})}"


def _discovered_endpoints(context: ScanContext) -> list[_Endpoint]:
    """
    Pull candidate endpoint paths already found by directory_scanner /
    api_security_scanner (context.prior_results) instead of
    rediscovering them. Filters out obvious static assets, which are
    very unlikely to contain URL-fetch functionality.
    """
    paths: list[str] = []

    directory_result = context.prior_results.get("directory_scanner")
    if directory_result is not None:
        for entry in directory_result.raw_data.get("found", []):
            path = entry.get("path") if isinstance(entry, dict) else None
            if path:
                paths.append(str(path).lstrip("/"))

    api_result = context.prior_results.get("api_security_scanner")
    if api_result is not None:
        for entry in api_result.raw_data.get("exposed_docs", []):
            path = entry.get("path") if isinstance(entry, dict) else None
            if path:
                paths.append(str(path).lstrip("/"))

    paths.extend(crawler_paths(context, _MAX_DISCOVERED_ENDPOINTS))

    seen: set[str] = set()
    endpoints: list[_Endpoint] = []
    for path in paths:
        if path in seen or path.lower().endswith(_STATIC_ASSET_EXT):
            continue
        seen.add(path)
        endpoints.append(_Endpoint(path=path))
        if len(endpoints) >= _MAX_DISCOVERED_ENDPOINTS:
            break

    return [_Endpoint(path="")] + endpoints


def _first_uuid(text: str) -> str | None:
    match = _UUID_RE.search(text)
    return match.group(0) if match else None


async def _confirm_content_reflection(
    client: httpx.AsyncClient, base_url: str, endpoint: _Endpoint, parameter: str, baseline_uuids: set[str],
    context: "ScanContext | None" = None,
) -> dict | None:
    """One (endpoint, parameter) combination. Returns evidence dict or None."""
    first = await safe_get(client, _request_url(base_url, endpoint.path, parameter, _UUID_PROBE_URL), context=context)
    if first is None or first.status_code != 200:
        return None
    first_uuid = _first_uuid(first.text)
    if first_uuid is None or first_uuid in baseline_uuids:
        return None

    # Reproduce with a second, independent request. If the target's
    # server is genuinely fetching the probe URL live, httpbin.org
    # returns a fresh UUID each time -- a static echo of the submitted
    # URL text would instead return the same value (or none) every
    # time, since "https://httpbin.org/uuid" itself contains no UUID.
    second = await safe_get(client, _request_url(base_url, endpoint.path, parameter, _UUID_PROBE_URL), context=context)
    if second is None or second.status_code != 200:
        return None
    second_uuid = _first_uuid(second.text)
    if second_uuid is None or second_uuid in baseline_uuids:
        return None

    reproducibly_live = second_uuid != first_uuid
    return {
        "endpoint": endpoint.path or "/",
        "parameter": parameter,
        "first_uuid": first_uuid,
        "second_uuid": second_uuid,
        "reproducibly_live": reproducibly_live,
        "status_codes": [first.status_code, second.status_code],
    }


async def _timing_indicator(
    client: httpx.AsyncClient, base_url: str, parameter: str, context: "ScanContext | None" = None
) -> dict | None:
    """Blind fallback: compare latency for a slow public endpoint vs. a control value."""
    control = await safe_get(client, _request_url(base_url, "", parameter, _TIMING_CONTROL_VALUE), context=context)
    if control is None:
        return None
    control_elapsed = control.elapsed_seconds

    delayed_runs: list[float] = []
    for _ in range(2):
        delayed = await safe_get(client, _request_url(base_url, "", parameter, _DELAY_PROBE_URL), context=context)
        if delayed is None:
            return None
        delayed_runs.append(delayed.elapsed_seconds)

    if all(
        elapsed >= _TIMING_MIN_ABSOLUTE_SECONDS and (elapsed - control_elapsed) >= _TIMING_DELTA_SECONDS
        for elapsed in delayed_runs
    ):
        return {
            "parameter": parameter,
            "control_elapsed_seconds": round(control_elapsed, 2),
            "delayed_elapsed_seconds": [round(v, 2) for v in delayed_runs],
        }
    return None


class SSRFScanner(ScannerModule):
    name = "ssrf_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        content_evidence: list[dict] = []
        potential_blind: list[dict] = []
        combos_tested = 0

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)

            # Baseline sanity check: make sure the base page doesn't
            # already contain UUID-shaped content unrelated to any
            # fetch, before treating a reflected UUID as evidence.
            baseline_response = await safe_get(client, base_url + "/", context=context)
            baseline_uuids: set[str] = set()
            if baseline_response is not None:
                baseline_uuids = set(_UUID_RE.findall(baseline_response.text))

            endpoints = _discovered_endpoints(context)
            for endpoint in endpoints:
                for parameter in _SSRF_PARAMS:
                    combos_tested += 1
                    evidence = await _confirm_content_reflection(client, base_url, endpoint, parameter, baseline_uuids, context=context)
                    if evidence is not None:
                        content_evidence.append(evidence)

            # Blind timing fallback only if content-based confirmation
            # found nothing -- avoids unnecessary extra target load
            # once we already have strong evidence (PARALLEL/TOKEN
            # EFFICIENCY: don't keep probing after the answer is known).
            if not content_evidence:
                for parameter in _TIMING_PARAMS:
                    indicator = await _timing_indicator(client, base_url, parameter, context=context)
                    if indicator is not None:
                        potential_blind.append(indicator)

        findings: list[FindingCandidate] = []

        for item in content_evidence:
            live = item["reproducibly_live"]
            findings.append(
                FindingCandidate(
                    category="ssrf",
                    title=f"Server-side request forgery via '{item['parameter']}' parameter",
                    description=(
                        f"The endpoint '{item['endpoint']}' accepted an attacker-supplied URL through "
                        f"the '{item['parameter']}' parameter and the response contained a value "
                        "generated by a third-party test server (not present in the submitted URL "
                        "text or in a baseline response), indicating the target fetched that URL "
                        "server-side and disclosed part of the response. "
                        + (
                            "The reflected value changed between two identical requests, confirming "
                            "the target fetched it live rather than returning cached/static content."
                            if live
                            else "The reflected value was identical across two requests, so live, "
                            "repeated fetching is not fully confirmed; treat as a strong indicator "
                            "pending manual verification."
                        )
                    ),
                    severity="high" if live else "medium",
                    evidence=(
                        f"Parameter={item['parameter']}; endpoint={item['endpoint']}; "
                        f"first_response_value={item['first_uuid']}; second_response_value={item['second_uuid']}; "
                        f"status_codes={item['status_codes']}"
                    ),
                    confidence="high" if live else "medium",
                    verification_status="confirmed" if live else "potential",
                    finding_type="vulnerability" if live else "potential_vulnerability",
                    manual_verification_required=not live,
                    detection_method=(
                        "Non-blind SSRF confirmation via third-party probe URL "
                        "(server-generated, non-attacker-controlled response content), "
                        "checked against a baseline response and reproduced across two requests."
                    ),
                    affected_url=f"{base_url}/{item['endpoint']}".rstrip("/") or base_url,
                    parameter_name=item["parameter"],
                    request_evidence={"method": "GET", "parameter": item["parameter"], "probe_url": _UUID_PROBE_URL},
                    response_evidence={
                        "first_value": item["first_uuid"],
                        "second_value": item["second_uuid"],
                        "status_codes": item["status_codes"],
                    },
                    root_cause_key=f"ssrf_scanner:{item['endpoint']}:{item['parameter']}",
                )
            )

        for item in potential_blind:
            findings.append(
                FindingCandidate(
                    category="ssrf",
                    title=f"Potential blind SSRF via '{item['parameter']}' parameter (timing indicator)",
                    description=(
                        f"Supplying a slow-responding public URL through the '{item['parameter']}' "
                        "parameter consistently increased response latency by a large, reproducible "
                        "margin compared to a control value, across two separate requests. This is a "
                        "blind, heuristic timing indicator only -- it suggests the server may be "
                        "making an outbound request based on this input, but does not confirm it "
                        "(latency differences can have unrelated causes). Manual verification is "
                        "required before treating this as a confirmed vulnerability."
                    ),
                    severity="medium",
                    evidence=(
                        f"Parameter={item['parameter']}; control_latency={item['control_elapsed_seconds']}s; "
                        f"delayed_probe_latencies={item['delayed_elapsed_seconds']}s "
                        f"(threshold: +{_TIMING_DELTA_SECONDS}s over control, >= {_TIMING_MIN_ABSOLUTE_SECONDS}s absolute)"
                    ),
                    confidence="low",
                    verification_status="potential",
                    finding_type="potential_vulnerability",
                    manual_verification_required=True,
                    detection_method="Blind SSRF timing indicator using a slow-responding public endpoint vs. control value",
                    affected_url=base_url,
                    parameter_name=item["parameter"],
                    request_evidence={"method": "GET", "parameter": item["parameter"], "probe_url": _DELAY_PROBE_URL},
                    response_evidence={
                        "control_elapsed_seconds": item["control_elapsed_seconds"],
                        "delayed_elapsed_seconds": item["delayed_elapsed_seconds"],
                    },
                    root_cause_key=f"ssrf_scanner:timing:{item['parameter']}",
                )
            )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "endpoints_tested": [e.path or "/" for e in endpoints],
                "params_tested": _SSRF_PARAMS,
                "combos_tested": combos_tested,
                "confirmed_reflections": content_evidence,
                "potential_blind_timing": potential_blind,
                "probe_host": _PROBE_HOST,
            },
            summary=(
                f"{len(content_evidence)} content-based SSRF indicator(s) "
                f"({sum(1 for c in content_evidence if c['reproducibly_live'])} reproducibly live), "
                f"{len(potential_blind)} blind timing indicator(s); {combos_tested} parameter/endpoint "
                "combination(s) tested."
            ),
            findings=findings,
        )
