"""GraphQL-specific checks: introspection exposure and a lightweight
query-depth-limiting absence probe.

Discovery reuses api_security_scanner.py's established GraphQL path
list rather than inventing a new one (see that module's ``API_DOC_PATHS``
import from wordlists.py): api_security_scanner.py already discovers
GraphQL endpoints (it sends ``{__typename}`` as a GET ``?query=`` probe
and validates the JSON shape) as part of its broader API-documentation
sweep, so this module filters that same shared list down to the
GraphQL-suffixed entries instead of hand-rolling a second, possibly
divergent, list. See KNOWN LIMITATIONS below for the two candidate
paths from this module's own prompt (``/graphql/console``,
``/v1/graphql``) that are not in that shared list and are therefore
not probed here.

This module does NOT import anything from api_security_scanner.py
itself (only from the shared wordlists.py it also reads) -- it does
its own request/response handling (POST with a JSON body, the
standard GraphQL transport) because its checks (introspection,
depth-limit absence) are a different validation shape than that
module's "is this a GraphQL endpoint at all" check.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

import httpx

from app.config.settings import get_settings
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, throttle, validate_http_url
from app.engine.scanners.wordlists import API_DOC_PATHS
from app.engine.security.target_validation import revalidate_before_connect

# Reuse api_security_scanner.py's discovery path list, filtered to the
# GraphQL-suffixed entries only, rather than maintaining a second,
# independent list that could silently diverge from it.
_GRAPHQL_DISCOVERY_PATHS = [p for p in API_DOC_PATHS if p.rstrip("/").endswith("graphql")]

_INTROSPECTION_QUERY = "{ __schema { types { name } } }"
_MAX_TYPE_NAMES = 30

# Fixed generic nested shape used for the depth probe when introspection
# didn't reveal a real type to nest against. 6 levels of self-referential
# field selection -- deliberately small/single-shot, not a load test.
_GENERIC_DEPTH_QUERY = (
    "{ __typename "
    "a: __schema { types { fields { type { fields { type { name } } } } } } }"
)

# Substrings commonly seen in server-side query-depth/complexity limiter
# rejection messages across popular GraphQL server implementations
# (graphql-ruby, graphene, Apollo Server depth-limit plugins, etc.).
# This is intentionally a small, conservative set -- a false negative
# here just means "no finding" (safe default), not a false HIGH claim.
_DEPTH_LIMIT_REJECTION_MARKERS = (
    "max depth",
    "maximum depth",
    "query is too deep",
    "query too deep",
    "depth limit",
    "exceeds maximum operation depth",
    "query complexity",
    "too complex",
)


@dataclass
class _IntrospectionResult:
    type_names: list[str]
    truncated_count: int


async def _safe_post_json(
    client: httpx.AsyncClient, url: str, *, payload: dict[str, Any], context: "ScanContext | None" = None
) -> CappedResponse | None:
    """POST-with-JSON-body variant of http_client.safe_get, kept local
    to this module (same pattern as xxe_scanner.py's ``_safe_post``) so
    no shared file outside this module's ownership needs to change.
    Same timeout/size-cap discipline as safe_get.
    """
    settings = get_settings()
    await validate_http_url(url)
    await throttle(context)
    start = time.perf_counter()
    try:
        async with client.stream(
            "POST",
            url,
            content=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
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
            body = b"".join(chunks)
            text = body.decode(response.encoding or "utf-8", errors="replace")
            return CappedResponse(
                status_code=response.status_code,
                headers=dict(response.headers),
                text=text,
                truncated=truncated,
                elapsed_seconds=time.perf_counter() - start,
            )
    except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPError):
        return None


def _extract_endpoint_url(response: CappedResponse | None) -> bool:
    """A discovered endpoint is one that returns a parseable GraphQL
    JSON envelope (a top-level ``data`` or ``errors`` key) to a POSTed
    query -- not just any 200. Mirrors api_security_scanner.py's own
    "structure, not status code" validation philosophy.
    """
    if response is None or response.truncated or response.status_code not in (200, 400):
        return False
    try:
        document = json.loads(response.text)
    except (json.JSONDecodeError, TypeError):
        return False
    return isinstance(document, dict) and ("data" in document or "errors" in document)


def parse_introspection_response(response: CappedResponse | None) -> _IntrospectionResult | None:
    """Pure function (no I/O) so it's directly unit-testable against
    synthetic CappedResponse instances. Returns None if the response
    doesn't contain real schema type data (introspection disabled/blocked).
    """
    if response is None or response.truncated or response.status_code != 200:
        return None
    try:
        document = json.loads(response.text)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(document, dict):
        return None
    data = document.get("data")
    if not isinstance(data, dict):
        return None
    schema = data.get("__schema")
    if not isinstance(schema, dict):
        return None
    types = schema.get("types")
    if not isinstance(types, list) or not types:
        return None
    names = [t["name"] for t in types if isinstance(t, dict) and isinstance(t.get("name"), str)]
    if not names:
        return None
    truncated_count = max(0, len(names) - _MAX_TYPE_NAMES)
    return _IntrospectionResult(type_names=names[:_MAX_TYPE_NAMES], truncated_count=truncated_count)


def depth_limit_appears_absent(response: CappedResponse | None) -> bool:
    """Pure function, directly unit-testable. True means "no apparent
    depth-limiting rejection was observed" -- i.e. the absence finding
    condition. False covers both "server rejected it" (limiter present)
    and "no usable response at all" (can't conclude anything, so no
    finding either way -- absence of evidence isn't evidence of absence).
    """
    if response is None or response.truncated:
        return False
    try:
        document = json.loads(response.text)
    except (json.JSONDecodeError, TypeError):
        return False
    if not isinstance(document, dict):
        return False

    lowered_errors = ""
    errors = document.get("errors")
    if isinstance(errors, list):
        lowered_errors = " ".join(
            str(e.get("message", "")) if isinstance(e, dict) else str(e) for e in errors
        ).lower()

    if any(marker in lowered_errors for marker in _DEPTH_LIMIT_REJECTION_MARKERS):
        return False  # a depth/complexity limiter rejected the query -- not absent

    # A normal-looking response (has "data", or has errors unrelated to
    # depth/complexity, e.g. a plain "cannot query field" schema error)
    # counts as "no depth-limiting rejection observed."
    return "data" in document or "errors" in document


class GraphQLScanner(ScannerModule):
    name = "graphql_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        findings: list[FindingCandidate] = []
        discovered_endpoint: str | None = None
        introspection_raw: dict[str, Any] | None = None
        depth_probe_raw: dict[str, Any] | None = None

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)

            for path in _GRAPHQL_DISCOVERY_PATHS:
                url = f"{base_url}/{path}"
                probe = await _safe_post_json(
                    client, url, payload={"query": "{__typename}"}, context=context
                )
                if _extract_endpoint_url(probe):
                    discovered_endpoint = url
                    break

            if discovered_endpoint is None:
                return ModuleResult(
                    module_name=self.name,
                    status=ModuleStatus.SUCCESS,
                    raw_data={"checked_paths": _GRAPHQL_DISCOVERY_PATHS, "endpoint_discovered": False},
                    summary="No GraphQL endpoint discovered; check not applicable.",
                    findings=[],
                )

            if context.report_detail:
                await context.report_detail(f"GraphQL endpoint discovered: {discovered_endpoint}")

            # --- Check 1: introspection ---
            introspection_response = await _safe_post_json(
                client, discovered_endpoint, payload={"query": _INTROSPECTION_QUERY}, context=context
            )
            introspection_result = parse_introspection_response(introspection_response)

            if introspection_result is not None:
                introspection_raw = {
                    "type_names_sample": introspection_result.type_names,
                    "additional_types_omitted": introspection_result.truncated_count,
                }
                if context.report_detail:
                    await context.report_detail(
                        f"GraphQL introspection enabled at {discovered_endpoint} "
                        f"({len(introspection_result.type_names)}+ types disclosed)"
                    )
                findings.append(
                    FindingCandidate(
                        category="graphql_introspection_enabled",
                        title="GraphQL introspection is enabled",
                        description=(
                            "The GraphQL endpoint answered the standard introspection query with real "
                            "schema data. Introspection being enabled isn't itself a vulnerability, but it "
                            "is a significant convenience for an attacker mapping the API's shape and is "
                            "broadly considered a should-be-disabled-in-production hardening practice, "
                            "not a direct exploit on its own."
                        ),
                        severity="medium",
                        evidence=(
                            f"POST {discovered_endpoint} with introspection query -> schema type names "
                            f"observed (sample: {', '.join(introspection_result.type_names[:10])}"
                            f"{'...' if introspection_result.truncated_count else ''})"
                        ),
                        affected_url=discovered_endpoint,
                        finding_type="graphql_introspection_enabled",
                        confidence="high",
                        verification_status="confirmed",
                        detection_method="introspection_query_response",
                    )
                )

            # --- Check 2: depth-limiting absence (single bounded probe) ---
            depth_query_type = introspection_result.type_names[0] if introspection_result else None
            depth_query = (
                f'{{ __type(name: "{depth_query_type}") {{ fields {{ type {{ fields {{ type {{ '
                f"fields {{ type {{ name }} }} }} }} }} }} }} }}"
                if depth_query_type
                else _GENERIC_DEPTH_QUERY
            )
            depth_response = await _safe_post_json(
                client, discovered_endpoint, payload={"query": depth_query}, context=context
            )
            depth_absent = depth_limit_appears_absent(depth_response)
            depth_probe_raw = {
                "query_used": depth_query,
                "response_status": depth_response.status_code if depth_response else None,
                "depth_limit_rejection_observed": (not depth_absent) if depth_response else None,
            }

            if depth_absent:
                if context.report_detail:
                    await context.report_detail(
                        f"GraphQL query at {discovered_endpoint} accepted a deeply-nested probe "
                        "with no depth-limit rejection observed"
                    )
                findings.append(
                    FindingCandidate(
                        category="graphql_depth_limit_absent",
                        title="Possible absence of GraphQL query depth limiting",
                        description=(
                            "A single, bounded, deeply-nested query was accepted without a depth- or "
                            "complexity-limiting rejection message. This is a possible absence of query "
                            "depth limiting, not confirmed exploitable without further, more thorough "
                            "testing -- a real depth/batching DoS attempt was deliberately not performed."
                        ),
                        severity="low",
                        evidence=f"POST {discovered_endpoint} with a 6-level nested query -> no depth-limit rejection in response",
                        affected_url=discovered_endpoint,
                        finding_type="graphql_depth_limit_absent",
                        confidence="low",
                        verification_status="suspected",
                        detection_method="single_bounded_depth_probe",
                    )
                )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "checked_paths": _GRAPHQL_DISCOVERY_PATHS,
                "endpoint_discovered": True,
                "endpoint_url": discovered_endpoint,
                "introspection": introspection_raw,
                "depth_probe": depth_probe_raw,
            },
            summary=(
                f"GraphQL endpoint found at {discovered_endpoint}; "
                f"introspection {'enabled' if introspection_raw else 'not enabled/blocked'}; "
                f"depth-limit rejection {'not observed' if depth_absent else 'observed or inconclusive'}."
            ),
            findings=findings,
        )
