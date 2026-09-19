"""Evidence-based API documentation and error-disclosure checks.

HTTP 200 and a broad ``text/*`` content type are not proof of an API
specification.  This module validates JSON/YAML structure, uses a harmless
GraphQL protocol query, and suppresses responses matching the site's soft-404
page before creating a finding.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from urllib.parse import quote

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.scanners.wordlists import API_DOC_PATHS
from app.engine.security.target_validation import revalidate_before_connect


_PROBE_404_PATH = "this-path-should-not-exist-vulnscanner-probe"
_GRAPHQL_QUERY = "{__typename}"

_DISCLOSURE_SIGNATURES = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python traceback"),
    (re.compile(r"django\.core\.exceptions|DEBUG\s*=\s*True", re.IGNORECASE), "Django debug page"),
    (re.compile(r"Werkzeug Debugger"), "Werkzeug debug page"),
    (re.compile(r"Whitelabel Error Page"), "Spring Boot default error page"),
    (re.compile(r"System\.Exception|\bat System\.[\w.]+\(", re.IGNORECASE), "ASP.NET stack trace"),
    (re.compile(r"Fatal error:.*on line \d+", re.IGNORECASE), "PHP fatal error with source line"),
    (re.compile(r"/(?:home|usr|var|Users)/[\w./-]+\.(?:py|php|rb|js|java)\b"), "server filesystem path"),
]

_DYNAMIC_RE = re.compile(r"(?:[0-9a-f]{16,}|\b\d{10,}\b|this-path-should-not-exist-[\w-]+)", re.I)
_OPENAPI_VERSION_RE = re.compile(r"^(?:openapi|swagger)\s*:\s*['\"]?[23](?:\.\d+){0,2}", re.M | re.I)
_YAML_PATHS_RE = re.compile(r"^paths\s*:\s*(?:\{\s*\})?\s*$", re.M)
_SWAGGER_UI_MARKERS = ("swagger-ui", "swaggerui", "swagger-ui-bundle.js")


@dataclass(frozen=True)
class _ValidatedEndpoint:
    kind: str
    evidence: str


def _content_type(response: CappedResponse) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _normalize(text: str) -> str:
    return " ".join(_DYNAMIC_RE.sub("<dynamic>", text.lower()).split())[:32_768]


def _matches_soft_404(response: CappedResponse, baseline: CappedResponse | None) -> bool:
    if baseline is None or not response.text or not baseline.text:
        return False
    candidate = _normalize(response.text)
    missing = _normalize(baseline.text)
    length_ratio = min(len(candidate), len(missing)) / max(len(candidate), len(missing), 1)
    similarity = SequenceMatcher(None, candidate, missing, autojunk=False).ratio()
    return _content_type(response) == _content_type(baseline) and length_ratio >= 0.90 and similarity >= 0.90


def _validate_openapi_response(response: CappedResponse) -> _ValidatedEndpoint | None:
    if response.truncated or not response.text:
        return None

    content_type = _content_type(response)
    if content_type in {"application/json", "application/openapi+json"} or response.text.lstrip().startswith("{"):
        try:
            document = json.loads(response.text)
        except (json.JSONDecodeError, TypeError):
            return None
        if not isinstance(document, dict):
            return None
        version = document.get("openapi") or document.get("swagger")
        paths = document.get("paths")
        if isinstance(version, str) and version.startswith(("2", "3")) and isinstance(paths, dict):
            return _ValidatedEndpoint("OpenAPI specification", f"version={version}; paths={len(paths)}")
        return None

    # Avoid a YAML dependency in the scanner runtime. These two top-level
    # keys are the minimum structural evidence; arbitrary text/plain is rejected.
    if content_type in {"application/yaml", "text/yaml", "application/x-yaml", "text/x-yaml", "text/plain"}:
        version = _OPENAPI_VERSION_RE.search(response.text)
        paths = _YAML_PATHS_RE.search(response.text)
        if version and paths:
            return _ValidatedEndpoint("OpenAPI YAML specification", version.group(0).strip())
        return None

    if content_type in {"text/html", "application/xhtml+xml"}:
        lowered = response.text.lower()
        if any(marker in lowered for marker in _SWAGGER_UI_MARKERS):
            return _ValidatedEndpoint("Swagger UI", "Swagger UI assets/markup present")
    return None


def _validate_graphql_response(response: CappedResponse) -> _ValidatedEndpoint | None:
    if response.truncated or response.status_code != 200:
        return None
    try:
        document = json.loads(response.text)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(document, dict) or not isinstance(document.get("data"), dict):
        return None
    typename = document["data"].get("__typename")
    if not isinstance(typename, str) or not typename:
        return None
    return _ValidatedEndpoint("GraphQL endpoint", f"__typename={typename}")


def _response_hash(response: CappedResponse) -> str:
    return hashlib.sha256(response.text.encode("utf-8", errors="replace")).hexdigest()


class APISecurityScanner(ScannerModule):
    name = "api_security_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        findings: list[FindingCandidate] = []
        exposed_docs: list[dict] = []
        rejected_soft_404 = 0
        rejected_invalid = 0

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            error_response = await safe_get(client, f"{base_url}/{_PROBE_404_PATH}", follow_redirects=False, context=context)

            for path in API_DOC_PATHS:
                is_graphql = path.rstrip("/").endswith("graphql")
                request_path = f"{path}?query={quote(_GRAPHQL_QUERY)}" if is_graphql else path
                response = await safe_get(client, f"{base_url}/{request_path}", follow_redirects=False, context=context)
                if response is None or response.status_code != 200:
                    continue
                if _matches_soft_404(response, error_response):
                    rejected_soft_404 += 1
                    continue

                validation = _validate_graphql_response(response) if is_graphql else _validate_openapi_response(response)
                if validation is None:
                    rejected_invalid += 1
                    continue

                entry = {
                    "path": path,
                    "status_code": response.status_code,
                    "content_type": _content_type(response),
                    "validated_kind": validation.kind,
                    "validation_evidence": validation.evidence,
                    "content_sha256": _response_hash(response),
                    "verification_status": "confirmed",
                }
                exposed_docs.append(entry)
                if context.report_detail:
                    await context.report_detail(f"Public {validation.kind} detected: /{path}")
                findings.append(
                    FindingCandidate(
                        category="exposed_api_documentation",
                        title=f"Public {validation.kind} detected: {path}",
                        description=(
                            f"'{path}' returned a response that was validated as {validation.kind} "
                            f"({validation.evidence}). Public API documentation is often intentional; "
                            "this is an informational exposure to review against deployment policy, "
                            "not proof of an exploitable vulnerability."
                        ),
                        severity="info",
                        evidence=(
                            f"GET {base_url}/{request_path} -> 200 OK; {validation.evidence}; "
                            f"SHA-256 {_response_hash(response)}"
                        ),
                    )
                )

            disclosure_matches: list[str] = []
            if error_response is not None:
                for pattern, label in _DISCLOSURE_SIGNATURES:
                    if pattern.search(error_response.text):
                        disclosure_matches.append(label)

            if disclosure_matches:
                if context.report_detail:
                    await context.report_detail(f"Verbose error page disclosure: {', '.join(disclosure_matches)}")
                findings.append(
                    FindingCandidate(
                        category="information_disclosure_error_page",
                        title="Verbose error page discloses internal details",
                        description=(
                            "A request for a randomized nonexistent resource returned repeatable "
                            f"debug/error evidence matching: {', '.join(disclosure_matches)}."
                        ),
                        severity="medium",
                        evidence=(
                            f"GET {base_url}/{_PROBE_404_PATH} -> HTTP {error_response.status_code}; "
                            f"matched {', '.join(disclosure_matches)}; SHA-256 {_response_hash(error_response)}"
                        ),
                    )
                )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "checked_doc_paths": API_DOC_PATHS,
                "exposed_docs": exposed_docs,
                "rejected_soft_404_count": rejected_soft_404,
                "rejected_invalid_response_count": rejected_invalid,
                "error_page_disclosure_signatures": disclosure_matches,
            },
            summary=(
                f"{len(exposed_docs)} validated public API endpoint(s); "
                f"{rejected_soft_404} soft-404 and {rejected_invalid} invalid response(s) suppressed; "
                f"{'verbose error page detected' if disclosure_matches else 'no error-page disclosure detected'}."
            ),
            findings=findings,
        )
