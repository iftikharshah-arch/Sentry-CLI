"""Security-header configuration review with deduplicated findings.

Missing defense-in-depth headers are configuration/best-practice observations,
not proof of an exploitable vulnerability. Clickjacking is represented once,
cookie attributes are parsed as attributes, and CORS requires two reflected
origins before arbitrary-origin behavior is asserted.
"""

from __future__ import annotations

import re

from app.engine.scanners.base import FindingCandidate, FindingLocation, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect


# X-Frame-Options is intentionally absent: framing protection is evaluated once
# by _check_clickjacking using both XFO and CSP frame-ancestors.
_EXPECTED_HEADERS = [
    ("content-security-policy", "info", "Content-Security-Policy not configured"),
    ("strict-transport-security", "low", "Strict-Transport-Security (HSTS) not configured"),
    ("x-content-type-options", "low", "X-Content-Type-Options not configured"),
    ("referrer-policy", "info", "Referrer-Policy not configured"),
    ("permissions-policy", "info", "Permissions-Policy not configured"),
]

_CSP_WEAK_PATTERNS = [
    (re.compile(r"(?:^|\s)'unsafe-inline'(?:\s|$)"), "unsafe-inline"),
    (re.compile(r"(?:^|\s)'unsafe-eval'(?:\s|$)"), "unsafe-eval"),
    (re.compile(r"(?:^|[\s;])\*(?:[\s;]|$)"), "wildcard source"),
]

_CORS_PROBE_ORIGINS = (
    "https://cors-probe-one.example.org",
    "https://cors-probe-two.example.net",
)

# Human-readable grouping labels for the summary line, keyed by
# FindingCandidate.category. Built FROM `findings` (see
# `_summarize_findings` below) rather than from a second,
# independently-maintained counter -- that divergence (the summary's
# stated count silently drifting from len(findings) once more than one
# check type fired) was this scanner's own confirmed bug. Two CORS
# categories intentionally share one label: both are "the CORS policy
# is misconfigured," just at different severities, and splitting them
# into two summary buckets would read as noise, not signal.
_CATEGORY_SUMMARY_LABELS = {
    "security_header_best_practice": "security-header best-practice observation(s)",
    "clickjacking_protection_missing": "framing-protection issue(s)",
    "weak_content_security_policy": "weak-CSP issue(s)",
    "insecure_cookie_flags": "cookie-flag issue(s)",
    "permissive_cors_policy": "CORS issue(s)",
    "cors_invalid_wildcard_credentials": "CORS issue(s)",
}


def _location(base_url: str) -> FindingLocation:
    return FindingLocation(kind="url", value=base_url + "/")


def _rule(category: str) -> str:
    return f"VULNSCAN-HTTP-{category.upper()}"


def _summarize_findings(findings: list[FindingCandidate]) -> str:
    """Build the module summary FROM the actual findings list -- fixes
    the bug where `summary` was derived from `missing` (a list only
    ever appended to by the missing-expected-header loop), so it
    silently understated the true count the moment any other check
    (cookie/clickjacking/CSP/CORS) fired alongside it. `len(findings)`
    is always the number this function's stated total sums to, by
    construction -- there is no second counter to drift out of sync.
    """
    if not findings:
        return "No security-header configuration issues found."

    counts: dict[str, int] = {}
    for finding in findings:
        label = _CATEGORY_SUMMARY_LABELS.get(finding.category, finding.category)
        counts[label] = counts.get(label, 0) + 1

    breakdown = ", ".join(f"{count} {label}" for label, count in counts.items())
    return f"{len(findings)} finding(s): {breakdown}."


def _check_clickjacking(headers: dict[str, str], base_url: str) -> FindingCandidate | None:
    csp = headers.get("content-security-policy", "").lower()
    xfo = headers.get("x-frame-options", "").strip().lower()
    has_frame_ancestors = "frame-ancestors" in csp
    has_valid_xfo = xfo in {"deny", "sameorigin"} or xfo.startswith("allow-from ")
    if has_frame_ancestors or has_valid_xfo:
        return None

    return FindingCandidate(
        category="clickjacking_protection_missing",
        title="Framing protection not configured",
        description=(
            f"The response from {base_url} has neither a valid X-Frame-Options value nor a CSP "
            "frame-ancestors directive. The page may be frameable by another origin. Actual "
            "clickjacking impact depends on whether the page contains sensitive state-changing "
            "actions and requires manual workflow verification."
        ),
        severity="low",
        evidence=f"GET {base_url}/ -> no valid X-Frame-Options and no CSP frame-ancestors directive",
        # Directly observed: a single real request's response headers
        # either contain a valid XFO/frame-ancestors value or they
        # don't -- there's nothing probabilistic about the absence
        # itself. `confidence` here is confidence in THAT OBSERVATION,
        # not confidence that the missing protection is exploitable
        # (that remains hedged in `description`, unchanged).
        finding_type="misconfiguration",
        confidence="high",
        verification_status="confirmed",
        detection_method="framing_protection_header_check",
    )


def _check_csp_quality(headers: dict[str, str], base_url: str) -> FindingCandidate | None:
    csp = headers.get("content-security-policy")
    if not csp:
        return None
    weak_hits = [label for pattern, label in _CSP_WEAK_PATTERNS if pattern.search(csp.lower())]
    if not weak_hits:
        return None
    return FindingCandidate(
        category="weak_content_security_policy",
        title="Content-Security-Policy contains permissive directives",
        description=(
            f"The CSP on {base_url} contains {', '.join(weak_hits)}. This weakens CSP as a "
            "defense-in-depth control but does not independently establish script injection."
        ),
        severity="low",
        evidence=f"Content-Security-Policy: {csp[:200]}",
        # The weak-pattern regex match is against the CSP header's
        # actual, real text -- directly observed, not inferred.
        finding_type="misconfiguration",
        confidence="high",
        verification_status="confirmed",
        detection_method="csp_directive_pattern_match",
    )


def _parse_cookie(cookie: str) -> tuple[str, set[str]]:
    parts = [part.strip() for part in cookie.split(";") if part.strip()]
    cookie_name = parts[0].split("=", 1)[0].strip().lower() if parts else ""
    attributes = {part.split("=", 1)[0].strip().lower() for part in parts[1:]}
    return cookie_name, attributes


def _check_cookie_security(headers: dict[str, str], base_url: str, cookie_metadata: list[dict[str, object]] | None = None) -> FindingCandidate | None:
    if cookie_metadata:
        first = cookie_metadata[0]
        cookie_name = str(first.get("name") or "")
        attributes = {str(item).lower() for item in (first.get("attributes") or [])}
    else:
        cookie = headers.get("set-cookie")
        if not cookie:
            return None
        cookie_name, attributes = _parse_cookie(cookie)
    missing = []
    if "secure" not in attributes:
        missing.append("Secure")
    if "httponly" not in attributes:
        missing.append("HttpOnly")
    if "samesite" not in attributes:
        missing.append("SameSite")
    if not missing:
        return None

    session_markers = ("session", "sessid", "auth", "token", "jwt", "sid")
    looks_like_session = any(marker in cookie_name for marker in session_markers)
    severity = "medium" if looks_like_session and {"secure", "httponly"} & set(m.lower() for m in missing) else "low"
    return FindingCandidate(
        category="insecure_cookie_flags",
        title=f"Cookie '{cookie_name or '(unnamed)'}' missing flag(s): {', '.join(missing)}",
        description=(
            f"A cookie set by {base_url} is missing {', '.join(missing)}. The scanner cannot "
            "confirm from this response alone whether the cookie authenticates a session. Only "
            "one collapsed Set-Cookie value was available for analysis."
        ),
        severity=severity,
        evidence=f"Set-Cookie attribute names observed for '{cookie_name}': {sorted(attributes)}",
        # Which attributes are present on the one collapsed Set-Cookie
        # value is a direct, real parse of that header -- confidence
        # is in THAT fact, not in whether the cookie is actually a
        # session cookie (the `looks_like_session` heuristic already
        # only affects `severity`, and `description` already hedges
        # this explicitly).
        finding_type="misconfiguration",
        confidence="high",
        verification_status="confirmed",
        detection_method="set_cookie_attribute_parsing",
    )


async def _check_cors(client, base_url: str, context: "ScanContext | None" = None) -> FindingCandidate | None:
    observations: list[tuple[str, str | None, bool]] = []
    for origin in _CORS_PROBE_ORIGINS:
        response = await safe_get(client, base_url + "/", follow_redirects=True, headers={"Origin": origin}, context=context)
        if response is None:
            return None
        acao = response.headers.get("access-control-allow-origin")
        credentials = (response.headers.get("access-control-allow-credentials") or "").strip().lower() == "true"
        observations.append((origin, acao, credentials))

    reflects_both = all(acao == origin for origin, acao, _credentials in observations)
    credentials_on_both = all(credentials for _origin, _acao, credentials in observations)
    wildcard = all(acao == "*" for _origin, acao, _credentials in observations)

    if reflects_both:
        severity = "high" if credentials_on_both else "low"
        impact = (
            "arbitrary origins are reflected and credentials are allowed; sensitive-response impact still requires endpoint verification"
            if credentials_on_both
            else "arbitrary origins are reflected without credentialed access"
        )
        return FindingCandidate(
            category="permissive_cors_policy",
            title="Arbitrary CORS origin reflection reproduced",
            description=(
                f"Two unrelated probe origins were reflected by {base_url}; {impact}. "
                "This verifies policy behavior, not that a sensitive authenticated endpoint was readable."
            ),
            severity=severity,
            evidence=(
                f"Origin probes {_CORS_PROBE_ORIGINS} were each returned in Access-Control-Allow-Origin; "
                f"credentials allowed on both: {str(credentials_on_both).lower()}"
            ),
            # This branch is the strongest CORS evidence this file
            # produces: TWO distinct, unrelated probe origins were
            # each independently reflected back -- reproduced
            # behavior, not a single-sample inference. `confidence`/
            # `verification_status` reflect that the REFLECTION
            # BEHAVIOR is confirmed; whether it's exploitable still
            # depends on endpoint sensitivity (already hedged in
            # `description`, unchanged).
            finding_type="confirmed_misconfiguration",
            confidence="high",
            verification_status="confirmed",
            detection_method="cross_origin_reflection_probe",
        )

    if wildcard and credentials_on_both:
        # Browsers reject credentialed CORS when ACAO is '*'. Keep the invalid
        # configuration visible without claiming cross-origin credential theft.
        return FindingCandidate(
            category="cors_invalid_wildcard_credentials",
            title="Invalid CORS wildcard-and-credentials combination",
            description=(
                "The server sends Access-Control-Allow-Origin: * together with credentials. "
                "Standards-compliant browsers reject credentialed access for this combination; "
                "treat this as a configuration observation, not a confirmed data-exposure vulnerability."
            ),
            severity="info",
            evidence="Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
            # A literal, directly-observed header combination (no
            # reflection reproduction needed here -- both values are
            # read straight off one response) -- but a weaker
            # *misconfiguration* claim than the reflects_both branch
            # above, since standards-compliant browsers already reject
            # this combination (per `description`), so it's flagged as
            # a plain "misconfiguration" rather than
            # "confirmed_misconfiguration".
            finding_type="misconfiguration",
            confidence="high",
            verification_status="confirmed",
            detection_method="cors_header_combination_inspection",
        )
    return None


class SecurityHeaderScanner(ScannerModule):
    name = "security_header_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            response = await safe_get(client, base_url + "/", context=context)
            if response is None:
                return ModuleResult(
                    module_name=self.name,
                    status=ModuleStatus.SUCCESS,
                    raw_data={"checked": False},
                    summary="No HTTP service reachable; security headers not checked.",
                )

            headers = {key.lower(): value for key, value in response.headers.items()}
            findings: list[FindingCandidate] = []
            missing: list[str] = []
            for header_name, severity, title in _EXPECTED_HEADERS:
                # HSTS has no effect over plain HTTP and must not be evaluated
                # as though the response were HTTPS.
                if header_name == "strict-transport-security" and not base_url.lower().startswith("https://"):
                    continue
                if header_name in headers:
                    continue
                missing.append(header_name)
                findings.append(
                    FindingCandidate(
                        category="security_header_best_practice",
                        title=title,
                        description=(
                            f"The response from {base_url} did not include '{header_name}'. This is a "
                            "defense-in-depth configuration observation, not proof of an exploitable vulnerability."
                        ),
                        severity=severity,
                        evidence=f"GET {base_url}/ -> '{header_name}' absent",
                        # The header's absence from one real response
                        # is directly observed and unambiguous --
                        # `confidence`/`verification_status` are about
                        # THAT fact, not about whether skipping this
                        # header constitutes a real risk on this
                        # target (still a best-practice observation,
                        # not upgraded to a confirmed vulnerability).
                        finding_type="best_practice",
                        confidence="high",
                        verification_status="confirmed",
                        detection_method="response_header_presence_check",
                    )
                )

            for check in (_check_clickjacking, _check_csp_quality):
                finding = check(headers, base_url)
                if finding is not None:
                    findings.append(finding)
            finding = _check_cookie_security(headers, base_url, response.cookie_metadata)
            if finding is not None:
                findings.append(finding)
            cors_finding = await _check_cors(client, base_url, context=context)
            if cors_finding is not None:
                findings.append(cors_finding)

            # Stable rule/location metadata is assigned centrally so every
            # header rule, including helper-produced rules, stays consistent.
            for finding in findings:
                finding.rule_id = finding.rule_id or _rule(finding.category)
                finding.rule_version = finding.rule_version or "1"
                finding.location = finding.location or _location(base_url)
                finding.affected_url = finding.affected_url or (base_url + "/")
                finding.lifecycle = finding.lifecycle or "observation"

            if context.report_detail:
                if missing:
                    await context.report_detail(f"Missing security header(s): {', '.join(missing)}")
                for finding in findings:
                    if finding.category != "security_header_best_practice":
                        await context.report_detail(f"{finding.title} ({finding.severity})")

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={"checked": True, "missing_headers": missing, "finding_class": "configuration"},
            summary=_summarize_findings(findings),
            findings=findings,
        )
