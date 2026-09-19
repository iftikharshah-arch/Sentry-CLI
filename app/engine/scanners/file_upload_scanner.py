"""Unrestricted file-upload scanner.

Discovers HTML forms containing an `<input type="file">` field and
submits ONE bounded, read-only probe per discovered form: a small,
inert plain-text file with a dangerous-looking extension and a
mismatched Content-Type, to observe whether the target enforces any
server-side file-type restriction on upload.

Safety model (see HANDOFF_cliD_file_upload.md for the full writeup):

* The uploaded file's CONTENT is always the literal ASCII marker
  string `_MARKER_PREFIX + <random token>` -- never anything that
  could be interpreted or executed as PHP/ASP/JSP/shell code, no
  matter what extension the server treats it as. See
  `_build_upload_payload` -- it is the single place this content is
  constructed, so this guarantee is easy to audit.
* The scanner never visits, requests, or otherwise interacts with any
  URL the server discloses for the uploaded file after the upload
  completes. Confirming code execution would require exactly that
  follow-on request and is explicitly out of scope (see KNOWN
  LIMITATIONS in the handoff) -- this module only characterizes
  whether the upload was *accepted* and *what the response revealed*,
  never whether the uploaded content can run.
* One probe per discovered form (bounded by `_MAX_FORMS`), no retries,
  no attempt to bypass a rejection with a second payload shape.
"""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin

import httpx

from app.config.settings import get_settings
from app.engine.endpoint_inventory import crawler_paths
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get, throttle, validate_http_url
from app.engine.security.target_validation import revalidate_before_connect

# Extra pages (beyond the homepage) pulled from directory_scanner's
# prior results, if available -- same bounded best-effort discovery
# pattern as csrf_scanner.py (Round 4 SHARED CONTEXT: reuse this
# pattern for consistency across this round's new modules).
_MAX_EXTRA_PAGES = 5
_MAX_FORMS = 5

# The uploaded file's content is ALWAYS exactly this marker string --
# plain ASCII, no PHP/ASP/JSP tags, no shell metacharacters, nothing
# that executes if a vulnerable server were to run it. Kept as a
# single literal template so it's trivially auditable.
_MARKER_PREFIX = "vulnscan-file-upload-test-"

# Filename/content-type combination sent with the probe: a dangerous-
# looking server-side extension paired with a mismatched, "looks like
# an image" Content-Type -- the classic bypass attempt this check is
# testing whether the target falls for. Kept as a single fixed pair
# (not a matrix of extensions) per the EFFICIENCY RULES -- this is a
# breadth check across forms, not an exhaustive bypass-technique
# fuzzer.
_PROBE_FILENAME = "test.php"
_PROBE_CONTENT_TYPE = "image/jpeg"
_PROBE_FIELD_NAME_FALLBACK = "file"

_DANGEROUS_EXTENSIONS = (".php", ".php3", ".php4", ".php5", ".phtml", ".asp", ".aspx", ".jsp", ".jspx", ".cgi")

_REJECTION_STATUS_CODES = {400, 403, 404, 405, 409, 413, 415, 422, 500, 501, 502, 503}
_REJECTION_PHRASES = (
    "not allowed",
    "invalid file",
    "file type",
    "not permitted",
    "unsupported file",
    "disallowed extension",
    "forbidden file type",
    "extension is not",
)


def _build_upload_payload() -> tuple[str, bytes]:
    """Returns (marker_string, content_bytes) -- the ONLY place the
    uploaded file's content is constructed. Plain text, nothing
    executable under any interpreter."""
    marker = f"{_MARKER_PREFIX}{secrets.token_hex(8)}"
    return marker, marker.encode("ascii")


class _UploadFormParser(HTMLParser):
    """Extracts <form ...> blocks that contain an <input type="file">,
    mirroring csrf_scanner.py's _FormParser shape/conventions for
    consistency across this round's new modules, scoped to this file
    only (not imported from csrf_scanner.py -- module isolation per
    SCAN_MANAGER.md section 9)."""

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
                "file_field": None,
            }
        elif tag == "input" and self._current is not None:
            input_type = (attrs_dict.get("type") or "text").strip().lower()
            if input_type == "file" and self._current["file_field"] is None:
                self._current["file_field"] = attrs_dict.get("name") or _PROBE_FIELD_NAME_FALLBACK

    def handle_starttag(self, tag: str, attrs) -> None:
        self._start(tag, attrs)

    def handle_startendtag(self, tag: str, attrs) -> None:
        self._start(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current is not None:
            if self._current["file_field"] is not None:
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


@dataclass
class _ClassifiedOutcome:
    outcome: str  # "accepted_url_disclosed" | "accepted_no_url" | "sanitized" | "rejected"
    disclosed_url: str | None
    note: str


def _classify_upload_response(
    *,
    status_code: int | None,
    response_text: str,
    response_headers: dict[str, str],
    sent_filename: str,
) -> _ClassifiedOutcome:
    """Pure function -- no I/O -- so it can be exercised directly with
    synthetic inputs. Given what the server sent back after the probe
    upload, decide whether the dangerous extension was accepted (and
    whether a fetchable URL was disclosed for it), sanitized, or
    rejected outright.
    """
    if status_code is None:
        return _ClassifiedOutcome("rejected", None, "no response (connection failure/timeout treated as refused)")

    lowered = response_text.lower()

    # Look for the sent filename itself (or its stem) reappearing
    # somewhere in the response body or a Location header -- the
    # common way an upload endpoint discloses where the file landed.
    stem = sent_filename.rsplit(".", 1)[0]
    location = response_headers.get("location", "")
    haystacks = (response_text, location)

    filename_pattern = re.compile(re.escape(sent_filename), re.IGNORECASE)
    disclosed_url: str | None = None
    url_like = re.compile(r"[\w\-./]*" + re.escape(sent_filename), re.IGNORECASE)
    for haystack in haystacks:
        if not haystack:
            continue
        match = url_like.search(haystack)
        if match:
            disclosed_url = match.group(0)
            break

    if disclosed_url is not None:
        # Same dangerous extension came back verbatim -> accepted as-is.
        return _ClassifiedOutcome(
            "accepted_url_disclosed", disclosed_url, "response disclosed a URL/path containing the uploaded filename verbatim"
        )

    # Filename stem present but with a DIFFERENT extension (or no
    # extension) -- the server renamed/coerced it, which is a defense
    # actually working, not a finding.
    renamed_pattern = re.compile(re.escape(stem) + r"[\w\-.]*", re.IGNORECASE)
    for haystack in haystacks:
        if not haystack:
            continue
        match = renamed_pattern.search(haystack)
        if match and match.group(0).lower() != sent_filename.lower():
            return _ClassifiedOutcome(
                "sanitized", None, f"server appears to have renamed/coerced the upload (observed: {match.group(0)!r})"
            )

    if status_code in _REJECTION_STATUS_CODES or any(phrase in lowered for phrase in _REJECTION_PHRASES):
        return _ClassifiedOutcome("rejected", None, f"server responded with status {status_code} / rejection-indicative text")

    if 200 <= status_code < 400:
        return _ClassifiedOutcome(
            "accepted_no_url", None, f"server responded with status {status_code} and no disclosed URL for the upload"
        )

    return _ClassifiedOutcome("rejected", None, f"unrecognized/ambiguous status {status_code} treated conservatively as no finding")


async def _safe_upload_post(
    client: httpx.AsyncClient,
    url: str,
    *,
    field_name: str,
    filename: str,
    content_type: str,
    content: bytes,
    context: "ScanContext | None" = None,
) -> CappedResponse | None:
    """POST-with-files variant of http_client.safe_get -- same
    timeout/size-cap discipline, kept local to this module for the
    same reason xxe_scanner.py's `_safe_post` is local (avoids
    touching the shared http_client.py file another parallel
    specialist may also be editing this round)."""
    settings = get_settings()
    await validate_http_url(url)
    await throttle(context)
    start = time.perf_counter()
    try:
        async with client.stream(
            "POST",
            url,
            files={field_name: (filename, content, content_type)},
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


class FileUploadScanner(ScannerModule):
    name = "file_upload_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        findings: list[FindingCandidate] = []
        probes: list[dict] = []
        pages_checked = 0
        forms_seen = 0
        forms_probed = 0

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            page_paths = [""] + _extra_paths_from_prior_results(context)

            for path in page_paths:
                if forms_probed >= _MAX_FORMS:
                    break
                page_url = f"{base_url}/{path}" if path else f"{base_url}/"
                response = await safe_get(client, page_url, context=context)
                if response is None or response.truncated or not _is_html_response(response):
                    continue
                pages_checked += 1

                parser = _UploadFormParser()
                try:
                    parser.feed(response.text)
                except Exception:
                    # Malformed HTML from a hostile/broken target must not
                    # crash the module -- treat as "nothing parseable."
                    continue

                for form in parser.forms:
                    if forms_probed >= _MAX_FORMS:
                        break
                    forms_seen += 1
                    action_url = urljoin(page_url, form["action"]) if form["action"] else page_url

                    marker, content = _build_upload_payload()
                    upload_response = await _safe_upload_post(
                        client,
                        action_url,
                        field_name=form["file_field"],
                        filename=_PROBE_FILENAME,
                        content_type=_PROBE_CONTENT_TYPE,
                        content=content,
                        context=context,
                    )
                    forms_probed += 1

                    classified = _classify_upload_response(
                        status_code=upload_response.status_code if upload_response else None,
                        response_text=upload_response.text if upload_response else "",
                        response_headers=upload_response.headers if upload_response else {},
                        sent_filename=_PROBE_FILENAME,
                    )

                    probe_record = {
                        "page": page_url,
                        "form_action": action_url,
                        "file_field": form["file_field"],
                        "sent_filename": _PROBE_FILENAME,
                        "sent_content_type": _PROBE_CONTENT_TYPE,
                        "marker": marker,
                        "status_code": upload_response.status_code if upload_response else None,
                        "outcome": classified.outcome,
                        "disclosed_url": classified.disclosed_url,
                        "note": classified.note,
                    }
                    probes.append(probe_record)

                    if classified.outcome in ("accepted_url_disclosed", "accepted_no_url"):
                        is_high = classified.outcome == "accepted_url_disclosed"
                        severity = "high" if is_high else "medium"
                        confidence = "high" if is_high else "medium"
                        findings.append(
                            FindingCandidate(
                                category="unrestricted_file_upload",
                                title=(
                                    f"Upload form at {action_url} accepted a "
                                    f"{_PROBE_FILENAME} file with no visible extension/type validation"
                                ),
                                description=(
                                    f"An upload form on {page_url} (field '{form['file_field']}', submitting to "
                                    f"{action_url}) accepted a file named {_PROBE_FILENAME} sent with Content-Type "
                                    f"{_PROBE_CONTENT_TYPE} -- an executable-adjacent extension paired with a "
                                    "mismatched, image-like MIME type -- without any observed rejection or "
                                    "renaming. "
                                    + (
                                        f"The response disclosed a resulting URL/path ({classified.disclosed_url}), "
                                        "which would let an attacker attempt to verify execution separately; this "
                                        "scanner did not visit that URL. "
                                        if is_high
                                        else "The response did not disclose a resulting URL for the uploaded file, "
                                        "so exploitability can't be independently gauged without further testing "
                                        "this scanner intentionally did not perform. "
                                    )
                                    + "This confirms the upload was accepted with this extension/type combination; "
                                    "it does not confirm the uploaded content can be executed by the server -- that "
                                    "would require a follow-on request this scanner deliberately does not make."
                                ),
                                severity=severity,
                                evidence=(
                                    f"POST {action_url} (multipart field '{form['file_field']}', filename="
                                    f"{_PROBE_FILENAME!r}, content-type={_PROBE_CONTENT_TYPE!r}) -> "
                                    f"HTTP {upload_response.status_code if upload_response else 'no-response'}; "
                                    f"{classified.note}"
                                ),
                                confidence=confidence,
                                verification_status="observed" if is_high else "unverified",
                                finding_type="confirmed_behavior" if is_high else "potential_weakness",
                                manual_verification_required=True,
                                detection_method=(
                                    "Bounded multipart file-upload probe: inert marker-text file sent with a "
                                    "dangerous extension and a mismatched Content-Type, response inspected for "
                                    "acceptance and URL disclosure"
                                ),
                                affected_url=action_url,
                                parameter_name=form["file_field"],
                                request_evidence={
                                    "method": "POST",
                                    "field_name": form["file_field"],
                                    "filename": _PROBE_FILENAME,
                                    "content_type": _PROBE_CONTENT_TYPE,
                                    "marker": marker,
                                },
                                response_evidence={
                                    "status_code": upload_response.status_code if upload_response else None,
                                    "disclosed_url": classified.disclosed_url,
                                },
                                root_cause_key=f"file_upload_scanner:{action_url}",
                            )
                        )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "pages_checked": pages_checked,
                "upload_forms_seen": forms_seen,
                "upload_forms_probed": forms_probed,
                "probes": probes,
            },
            summary=(
                f"{len(findings)} upload form(s) accepted a dangerous-extension file with no visible validation, "
                f"out of {forms_probed} upload form(s) probed ({forms_seen} discovered) across {pages_checked} page(s)."
            ),
            findings=findings,
        )
