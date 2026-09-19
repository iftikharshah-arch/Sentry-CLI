"""Context-aware reflected-XSS indicator scanner.

Literal reflection alone is not XSS. A finding requires an HTML response, an
inline-script element created by the supplied payload, absence from two control
responses, and successful reproduction. This remains a non-executing heuristic;
browser execution is required before calling the vulnerability confirmed.

Gatekeeper Phase 2 change (see HANDOFF_claude1_injection_scanners.md and
HANDOFF_gatekeeper_phase2.md): Claude #1 confirmed a real false negative via
a genuinely vulnerable fixture (`attr_xss_server.py`, reflecting `q` into
`value="{q}"` unescaped) -- the old code only ever tried one payload shape
(a bare `<script>...</script>` body-context payload), which lands inertly
inside a quoted HTML attribute value and is never parsed as a real element.
An attribute-breakout payload (`">`  followed by a script tag) against that
same target WAS confirmed a real, exploitable reflected XSS by direct
`html.parser` inspection, but the scanner reported zero findings against
it. Fixed by trying both payload shapes -- body-context (unchanged) and
attribute-breakout (new) -- each with its own nonce, independently
contamination-checked and reproduced, exactly mirroring the existing
body-context probe's rigor rather than adding a weaker fast path.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from html.parser import HTMLParser
from app.engine.endpoint_inventory import preferred_query_endpoint, query_probe_url

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect


_PARAMETER = "q"
_CONTROL_VALUES = ("vscan-control-text", "ordinary-search-value")


class _ScriptContextParser(HTMLParser):
    def __init__(self, expected_script: str) -> None:
        super().__init__(convert_charrefs=True)
        self.expected_script = expected_script
        self.in_script = False
        self.executable_context_found = False

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() == "script":
            self.in_script = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self.in_script = False

    def handle_data(self, data: str) -> None:
        if self.in_script and self.expected_script in data:
            self.executable_context_found = True


def _content_type(response: CappedResponse) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _is_html_response(response: CappedResponse) -> bool:
    content_type = _content_type(response)
    if content_type in {"text/html", "application/xhtml+xml"}:
        return True
    # Some test/dev servers omit Content-Type. Accept only when the body has a
    # clear HTML document marker; explicit JSON/plain-text remains rejected.
    return not content_type and any(marker in response.text[:2_048].lower() for marker in ("<!doctype html", "<html"))


def _has_executable_script_context(response: CappedResponse, script_body: str) -> bool:
    if not _is_html_response(response) or response.truncated:
        return False
    parser = _ScriptContextParser(script_body)
    try:
        parser.feed(response.text)
        parser.close()
    except Exception:
        return False
    return parser.executable_context_found


def _inline_script_blocked_by_csp(response: CappedResponse) -> bool:
    csp = response.headers.get("content-security-policy", "").lower()
    if not csp:
        return False
    directives: dict[str, list[str]] = {}
    for raw_directive in csp.split(";"):
        parts = raw_directive.strip().split()
        if parts:
            directives[parts[0]] = parts[1:]
    sources = directives.get("script-src") or directives.get("default-src")
    if sources is None:
        return False
    if "'none'" in sources:
        return True
    # The injected script has no nonce/hash. A policy without unsafe-inline
    # blocks it even if scripts from trusted external origins are allowed.
    return "'unsafe-inline'" not in sources


def _fingerprint(response: CappedResponse) -> str:
    return hashlib.sha256(response.text.encode("utf-8", errors="replace")).hexdigest()


def _url(base_url: str, value: str) -> str:
    return query_probe_url(base_url, _PARAMETER, value)


@dataclass
class _PayloadShape:
    context_label: str
    category: str
    title: str
    # {nonce} is substituted in; kept as a template so each run gets a fresh
    # unique marker per module docstring's "unique nonce per attempt" pattern.
    payload_template: str
    context_description: str


_PAYLOAD_SHAPES = (
    _PayloadShape(
        context_label="body",
        category="xss_indicator",
        title="Possible reflected XSS in executable HTML context (unconfirmed)",
        payload_template='<script>window.__vscan_xss_marker="{nonce}"</script>',
        context_description="was parsed as an inline script element in the page body",
    ),
    _PayloadShape(
        context_label="attribute_breakout",
        category="xss_indicator_attribute_context",
        title="Possible reflected XSS via HTML attribute breakout (unconfirmed)",
        # Closes a double-quoted attribute value (the common real-world
        # reflection context for search/filter-style parameters echoed into
        # an <input value="..."> or similar) and opens a fresh script
        # element. If the target double-encodes or escapes the quote/angle
        # bracket, this lands inertly (same as the body payload would on a
        # properly-escaped target) -- that's the correct, intended outcome
        # for a hardened target, not a bug.
        payload_template='"><script>window.__vscan_xss_marker="{nonce}"</script>',
        context_description="broke out of a quoted HTML attribute and was parsed as a fresh inline script element",
    ),
)


class XSSScanner(ScannerModule):
    name = "xss_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        findings: list[FindingCandidate] = []
        per_context_results: dict[str, dict] = {}
        probes_attempted = 0
        probes_answered = 0

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            base_url = preferred_query_endpoint(context, _PARAMETER, base_url)
            controls: list[CappedResponse] = []
            for value in _CONTROL_VALUES:
                probes_attempted += 1
                response = await safe_get(client, _url(base_url, value), follow_redirects=False, context=context)
                if response is not None:
                    probes_answered += 1
                    controls.append(response)

            if not controls:
                return ModuleResult(
                    module_name=self.name,
                    status=ModuleStatus.SUCCESS,
                    raw_data={
                        "parameter": _PARAMETER,
                        "controls_collected": 0,
                        "probes_attempted": probes_attempted,
                        "probes_answered": probes_answered,
                        "verification_status": "not_tested_no_baseline",
                    },
                    summary="XSS indicator check skipped because no control response was available.",
                )

            any_reproduced = False
            for shape in _PAYLOAD_SHAPES:
                nonce = secrets.token_hex(12)
                script_body = f'window.__vscan_xss_marker="{nonce}"'
                payload = shape.payload_template.format(nonce=nonce)

                # If the unique payload/nonce is somehow already present in a
                # control response, attribution to this probe is impossible.
                control_contaminated = any(
                    payload in response.text or nonce in response.text for response in controls
                )

                probes_attempted += 1
                first = await safe_get(client, _url(base_url, payload), follow_redirects=False, context=context)
                if first is not None:
                    probes_answered += 1
                first_context = (
                    first is not None
                    and not control_contaminated
                    and _has_executable_script_context(first, script_body)
                )

                repeated = None
                reproduced = False
                if first_context:
                    probes_attempted += 1
                    repeated = await safe_get(client, _url(base_url, payload), follow_redirects=False, context=context)
                    if repeated is not None:
                        probes_answered += 1
                    reproduced = repeated is not None and _has_executable_script_context(repeated, script_body)

                per_context_results[shape.context_label] = {
                    "control_contaminated": control_contaminated,
                    "html_response": bool(first and _is_html_response(first)),
                    "executable_context": bool(first_context),
                    "reproduced": reproduced,
                }

                if reproduced and first is not None and repeated is not None:
                    any_reproduced = True
                    csp_blocked = bool(_inline_script_blocked_by_csp(first))
                    if context.report_detail:
                        await context.report_detail(
                            f"Reflected XSS indicator on parameter '{_PARAMETER}' ({shape.context_label} context): "
                            f"executable script context reproduced (CSP blocked: {str(csp_blocked).lower()})"
                        )
                    severity = "low" if csp_blocked else "medium"
                    csp_note = (
                        " The observed Content-Security-Policy appears to block this nonce-less inline script, "
                        "so exploitability is reduced but HTML injection still warrants review."
                        if csp_blocked
                        else " No effective inline-script CSP protection was observed."
                    )
                    findings.append(
                        FindingCandidate(
                            category=shape.category,
                            title=shape.title,
                            description=(
                                f"A unique payload submitted through parameter '{_PARAMETER}' {shape.context_description} "
                                "and reproduced on a second request. The payload was absent from two control responses. "
                                "The scanner did not execute JavaScript, so browser confirmation is required before "
                                f"treating this as confirmed XSS.{csp_note}"
                            ),
                            severity=severity,
                            evidence=(
                                f"Parameter: {_PARAMETER}; context: {shape.context_label}; unique nonce: {nonce}; "
                                f"executable script context reproduced; first SHA-256 {_fingerprint(first)}; "
                                f"repeat SHA-256 {_fingerprint(repeated)}; inline CSP blocked: {str(csp_blocked).lower()}"
                            ),
                        )
                    )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "parameter": _PARAMETER,
                "controls_collected": len(controls),
                "probes_attempted": probes_attempted,
                "probes_answered": probes_answered,
                "contexts_tested": [shape.context_label for shape in _PAYLOAD_SHAPES],
                "per_context_results": per_context_results,
                "verification_status": "possible_reproduced" if any_reproduced else "not_detected",
            },
            summary=(
                f"Reproducible reflected script context detected in: "
                f"{', '.join(c for c, r in per_context_results.items() if r['reproduced'])}; "
                "browser verification required."
                if any_reproduced
                else "No reproducible executable reflected-script context observed in any tested HTML context."
            ),
            findings=findings,
        )
