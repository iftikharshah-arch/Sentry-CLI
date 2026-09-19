"""CSRF Scanner -- passive/heuristic anti-CSRF-protection review for
state-changing (POST) HTML forms.

Scope and honesty note (see HANDOFF_csrf.md for the full writeup):
actually confirming CSRF requires forging and submitting a cross-origin
request against a discovered form and observing that the target
performs the state-changing action anyway. Doing that from a scanner
means submitting a real POST request with attacker-controlled data to
a target-owned endpoint -- indistinguishable from performing an actual
state change on the target's behalf, which the project's safe-scanning
rule (no destructive testing, no modifying target accounts) does not
permit.

This module is therefore *heuristic*, not a confirmed-exploit detector
like open_redirect_scanner: it looks for the absence of standard
anti-CSRF protections (a token-shaped hidden field; a SameSite cookie
attribute on the apparent session cookie) on discovered POST forms and
reports that as a "protection likely missing" observation -- never as
"CSRF confirmed." `confidence` and `verification_status` reflect this
honestly, and `manual_verification_required` is always True.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin

from app.engine.endpoint_inventory import crawler_paths
from app.engine.scanners.base import FindingCandidate, FindingLocation, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect

# Extra pages (beyond the homepage) pulled from directory_scanner's
# prior results, if available. Kept small: this module does its own
# best-effort page discovery, it is not a crawler.
_MAX_EXTRA_PAGES = 5
_MAX_FINDINGS = 10

_TOKEN_NAME_PATTERN = re.compile(
    r"csrf|xsrf|_token|authenticity_token|requestverificationtoken|anti[-_]?forgery|nonce",
    re.IGNORECASE,
)
_SESSION_COOKIE_MARKERS = ("session", "sessid", "auth", "token", "jwt", "sid")
_STRONG_SAMESITE_VALUES = {"strict", "lax"}


class _FormParser(HTMLParser):
    """Extracts <form method=post ...> blocks and their <input> fields.

    Handles both `<input ...>` and self-closing `<input ... />` --
    HTMLParser routes the latter through handle_startendtag, not
    handle_starttag, so both are overridden to the same handler.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._current: dict | None = None

    def _start(self, tag: str, attrs) -> None:
        tag = tag.lower()
        attrs_dict = {key.lower(): (value or "") for key, value in attrs}
        if tag == "form":
            self._current = {
                "method": (attrs_dict.get("method") or "get").strip().lower() or "get",
                "action": attrs_dict.get("action", ""),
                "inputs": [],
            }
        elif tag == "input" and self._current is not None:
            self._current["inputs"].append(
                {
                    "name": attrs_dict.get("name", ""),
                    "type": (attrs_dict.get("type") or "text").strip().lower() or "text",
                }
            )

    def handle_starttag(self, tag: str, attrs) -> None:
        self._start(tag, attrs)

    def handle_startendtag(self, tag: str, attrs) -> None:
        self._start(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def _content_type(response: CappedResponse) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _is_html_response(response: CappedResponse) -> bool:
    content_type = _content_type(response)
    if content_type in {"text/html", "application/xhtml+xml"}:
        return True
    return not content_type and any(
        marker in response.text[:2_048].lower() for marker in ("<!doctype html", "<html")
    )


def _has_token_field(form: dict) -> bool:
    for field in form["inputs"]:
        if field["type"] in {"hidden", "text"} and _TOKEN_NAME_PATTERN.search(field["name"] or ""):
            return True
    return False


def _session_cookie_samesite(headers: dict[str, str], cookie_metadata: list[dict[str, object]] | None = None) -> str | None:
    """Best-effort SameSite lookup for the apparent session cookie.

    Matches security_header_scanner's existing limitation: httpx's
    response.headers collapses multiple Set-Cookie headers, so only
    the last one observed is inspected here. Not a regression -- the
    same trade-off already accepted elsewhere in this codebase.
    """
    if cookie_metadata:
        for item in cookie_metadata:
            cookie_name = str(item.get("name") or "").lower()
            if not any(marker in cookie_name for marker in _SESSION_COOKIE_MARKERS):
                continue
            # Attribute tokens deliberately omit values. SameSite's value is
            # not secret, so accept only its normalized known token shape.
            attributes = {str(value).lower() for value in (item.get("attributes") or [])}
            for value in _STRONG_SAMESITE_VALUES:
                if f"samesite={value}" in attributes:
                    return value
        return None
    cookie = headers.get("set-cookie")
    if not cookie:
        return None
    parts = [part.strip() for part in cookie.split(";") if part.strip()]
    if not parts:
        return None
    cookie_name = parts[0].split("=", 1)[0].strip().lower()
    if not any(marker in cookie_name for marker in _SESSION_COOKIE_MARKERS):
        return None
    for part in parts[1:]:
        if part.lower().startswith("samesite="):
            return part.split("=", 1)[1].strip().lower()
    return None


def _extra_paths_from_prior_results(context: ScanContext) -> list[str]:
    directory_result = context.prior_results.get("directory_scanner")
    found = (directory_result.raw_data.get("found") or []) if directory_result is not None else []
    paths: list[str] = []
    for entry in found:
        path = entry.get("path") if isinstance(entry, dict) else None
        if path:
            paths.append(str(path).lstrip("/"))
        if len(paths) >= _MAX_EXTRA_PAGES:
            break
    for path in crawler_paths(context, _MAX_EXTRA_PAGES):
        if path not in paths:
            paths.append(path)
    return paths[:_MAX_EXTRA_PAGES]


class CSRFScanner(ScannerModule):
    name = "csrf_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        findings: list[FindingCandidate] = []
        flagged_actions: set[str] = set()
        pages_checked = 0
        forms_seen = 0

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            page_paths = [""] + _extra_paths_from_prior_results(context)

            for path in page_paths:
                page_url = f"{base_url}/{path}" if path else f"{base_url}/"
                response = await safe_get(client, page_url, context=context)
                if response is None or response.truncated or not _is_html_response(response):
                    continue
                pages_checked += 1

                parser = _FormParser()
                try:
                    parser.feed(response.text)
                except Exception:
                    # Malformed HTML from a hostile/broken target must not
                    # crash the module -- treat as "nothing parseable" and
                    # move on, consistent with safe_get's own failure model.
                    continue

                samesite = _session_cookie_samesite(response.headers, response.cookie_metadata)
                cookie_mitigates = samesite in _STRONG_SAMESITE_VALUES

                for form in parser.forms:
                    if form["method"] != "post":
                        continue
                    forms_seen += 1
                    if _has_token_field(form):
                        continue

                    action_url = urljoin(page_url, form["action"]) if form["action"] else page_url
                    dedupe_key = f"{action_url}|{form['method']}"
                    if dedupe_key in flagged_actions or len(findings) >= _MAX_FINDINGS:
                        continue
                    flagged_actions.add(dedupe_key)

                    severity = "low" if cookie_mitigates else "medium"
                    input_names = [f["name"] for f in form["inputs"] if f["name"]]

                    findings.append(
                        FindingCandidate(
                            category="csrf_protection_missing",
                            title=f"POST form at {action_url} has no anti-CSRF token field",
                            description=(
                                f"A form on {page_url} submits via POST to {action_url} and none of its "
                                "hidden/text fields matched common anti-CSRF token naming patterns "
                                "(csrf, xsrf, authenticity_token, requestverificationtoken, etc.). "
                                + (
                                    "The apparent session cookie does set a SameSite="
                                    f"{samesite} attribute, which provides meaningful mitigation "
                                    "against typical cross-site CSRF delivery even without a token."
                                    if cookie_mitigates
                                    else "No SameSite=Strict/Lax attribute was observed on the apparent "
                                    "session cookie to otherwise mitigate this."
                                )
                                + " This is a static/heuristic observation: the scanner did not attempt "
                                "to forge and submit a cross-origin request, so exploitability is not "
                                "confirmed and the form may be protected by a mechanism this scanner "
                                "cannot see from HTML alone (e.g. a custom-header check enforced "
                                "server-side)."
                            ),
                            severity=severity,
                            evidence=(
                                f"GET {page_url} -> <form method=post action=\"{form['action']}\"> "
                                f"with hidden/text field names {input_names}; "
                                f"session-cookie SameSite={samesite or 'absent'}"
                            ),
                            confidence="medium" if not cookie_mitigates else "low",
                            verification_status="unverified",
                            finding_type="potential_weakness",
                            manual_verification_required=True,
                            detection_method=(
                                "Static HTML form analysis for anti-CSRF token field naming patterns, "
                                "cross-checked against the SameSite attribute of the apparent session cookie"
                            ),
                            affected_url=action_url,
                            parameter_name=None,
                            request_evidence={"method": "GET", "page": page_url},
                            response_evidence={
                                "form_action": form["action"],
                                "form_method": form["method"],
                                "hidden_field_names": input_names,
                                "session_cookie_samesite": samesite,
                            },
                            root_cause_key=f"csrf_scanner:{dedupe_key}",
                            lifecycle="observation",
                            rule_id="VULNSCAN-WEB-CSRF-TOKEN-ABSENT",
                            rule_version="1",
                            location=FindingLocation(kind="url", value=action_url),
                        )
                    )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "pages_checked": pages_checked,
                "post_forms_seen": forms_seen,
                "forms_flagged": len(findings),
            },
            summary=(
                f"{len(findings)} POST form(s) without an apparent anti-CSRF token field, "
                f"out of {forms_seen} POST form(s) reviewed across {pages_checked} page(s)."
            ),
            findings=findings,
        )
