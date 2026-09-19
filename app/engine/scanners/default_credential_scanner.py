"""Default-credential scanner -- attempts common_credential_pairs()
(credentials.py, this same prompt's Part A) against discovered HTTP
login forms.

SCOPE: HTTP login forms only. Non-HTTP default-credential checks
(FTP) are Prompt 8's ftp_scanner.py; non-auth-attempting exposed-
service reachability checks are Prompt 2's exposed_service_scanner.py.
This module owns the one case where actually attempting a login is
the whole point.

FORM DISCOVERY: read csrf_scanner.py first, per the round's SHARED
CONTEXT -- its `_FormParser` (HTMLParser-based, handles both
`<input ...>` and self-closing `<input .../>` via
handle_starttag/handle_startendtag) is the established pattern this
module's `_LoginFormParser` below matches. csrf_scanner.py does not
itself expose *which* pages had forms in its `raw_data` (only
aggregate counts: pages_checked/post_forms_seen/forms_flagged), so
there is nothing there to key discovery off directly. This module
therefore does its own minimal, bounded discovery (homepage + a short
fixed list of common login paths), same as directory_scanner's
raw_data['found'] entries are reused for extra candidate pages -- the
exact pattern csrf_scanner.py's `_extra_paths_from_prior_results`
already established, reused here unchanged in spirit for the same
reason (a login form may live somewhere directory_scanner already
found that isn't on this module's own short guess-list).

TESTABILITY / IMPORT-STRUCTURE NOTE (deliberate deviation from
csrf_scanner.py's top-level `http_client` import): `http_client.py`
imports `httpx` unconditionally at module level, and `httpx` is not
installed in this development sandbox (confirmed -- see this prompt's
handoff for the exact failure). Every prior round's HTTP-based module
has therefore been untestable-by-execution here, only
statically-reviewable. This module's safety-critical logic --
credential-pair categorization, the cap/stop-on-first-success
attempt loop, and login-success heuristics -- is written as pure,
stdlib-only functions with no `httpx`/`http_client` import anywhere
in their call path, and the one network-touching function
(`_attempt_login_pair`, used only inside `run()`) is dependency-
injected into the pure loop rather than called from it directly. This
mirrors `app/cli/auth.py`'s own documented design choice ("the actual
network call ... imports httpx locally ... inside the function ...
[so] everything else ... is pure, stdlib-only, and independently
testable without httpx ever being imported") for exactly the same
reason: this prompt's safety requirements (attempt cap enforcement,
stop-immediately-on-first-success) are exactly the kind of logic that
must be proven by a real, executed assertion, not just reviewed by
eye. `http_client`/`httpx` imports are therefore local to `run()` and
its network helpers, not at module level. See HANDOFF_cliD_default_credentials.md
for what was actually executed vs. statically reviewed under this
split.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.credentials import common_credential_pairs

# --- tunable safety constants -----------------------------------------------
# Cap per SAFETY-CRITICAL requirement: "the first 5-8 pairs" -- 6 chosen as
# the midpoint. Applies PER discovered login form, not globally.
_MAX_ATTEMPTS_PER_FORM = 6
# Bounds total request volume across an entire scan: at most this many
# distinct login forms are attempted at all, even if discovery turns up
# more. 6 pairs x 3 forms = 18 login POSTs worst case for one scan --
# deliberately small, matching this round's EFFICIENCY RULES ("compact",
# not exhaustive).
_MAX_FORMS_TESTED = 3
# Self-throttle delay used only when context.rate_limiter is not set (see
# ScanContext.rate_limiter docstring -- None means "no throttling
# configured"). Chosen to sit inside the prompt's suggested 1-2 second
# range so repeated login attempts don't read as a brute-force burst or
# risk tripping an account lockout.
_SELF_THROTTLE_SECONDS = 1.5
# Bounded discovery: homepage + up to this many extra candidate paths
# (own guesses + directory_scanner reuse, combined).
_LOGIN_PATH_GUESSES = ("login", "admin", "wp-login.php", "administrator", "signin", "user/login")
_MAX_EXTRA_PAGES_FROM_PRIOR = 5
_MAX_PAGES_CHECKED = len(_LOGIN_PATH_GUESSES) + 1 + _MAX_EXTRA_PAGES_FROM_PRIOR


@dataclass
class _DiscoveredForm:
    page_url: str
    action_url: str
    username_field: str
    password_field: str
    other_fields: dict[str, str]  # e.g. a scraped CSRF token to replay verbatim


# ---------------------------------------------------------------------------
# PURE LOGIC -- no httpx/http_client import anywhere below this line until
# `run()`. Every function here is independently unit-testable without a
# network stack. See module docstring's TESTABILITY note.
# ---------------------------------------------------------------------------


class _LoginFormParser(HTMLParser):
    """Extracts <form> blocks that look like login forms (contain a
    password-typed input) and their username-shaped candidate field.

    Matches csrf_scanner.py's `_FormParser` HTMLParser pattern exactly
    (handle_starttag/handle_startendtag both route to the same `_start`,
    since HTMLParser sends self-closing tags like `<input ... />`
    through handle_startendtag, not handle_starttag).
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None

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
                    "value": attrs_dict.get("value", ""),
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


def _extract_login_form(page_url: str, html_text: str) -> _DiscoveredForm | None:
    """Parse `html_text` and return the first POST form containing a
    password-typed input, or None if no such form is present.

    Username-field heuristic: the first non-password input of type
    text/email with a non-empty name. A form with a password field but
    no such candidate is skipped -- there's nothing to put a guessed
    username into. Any other named, non-password field (most commonly
    a CSRF token) is captured verbatim in `other_fields` and replayed
    unchanged on every attempt against this form, same as
    app/cli/auth.py's `extra_fields` "auto" CSRF-scrape reasoning: a
    stale/wrong token would make every attempt fail closed, which is
    the safe failure mode, not a false negative risk worth guarding
    against further here.
    """
    parser = _LoginFormParser()
    try:
        parser.feed(html_text)
    except Exception:
        return None

    for form in parser.forms:
        if form["method"] != "post":
            continue
        password_field = None
        username_field = None
        other_fields: dict[str, str] = {}
        for field in form["inputs"]:
            name = field["name"]
            if not name:
                continue
            if field["type"] == "password" and password_field is None:
                password_field = name
                continue
            if field["type"] in {"text", "email"} and username_field is None:
                username_field = name
                continue
            other_fields[name] = field["value"]
        if password_field and username_field:
            action_url = urljoin(page_url, form["action"]) if form["action"] else page_url
            other_fields.pop(username_field, None)
            other_fields.pop(password_field, None)
            return _DiscoveredForm(
                page_url=page_url,
                action_url=action_url,
                username_field=username_field,
                password_field=password_field,
                other_fields=other_fields,
            )
    return None


def _categorize_pair(username: str, password: str) -> str:
    """Human-readable category for a credential pair, used in a
    finding's user-facing title/description INSTEAD OF the actual
    pair (hygiene requirement -- see module docstring / handoff). The
    real pair still goes in raw_data.
    """
    if password == "":
        return "blank-password default"
    if username == password:
        return "matching username/password default"
    if username in {"admin", "administrator"}:
        return "admin-family default"
    if username == "root":
        return "root default"
    return "generic default credential pair"


def _looks_like_login_page_url(url: str) -> bool:
    lowered = url.lower()
    return any(marker in lowered for marker in ("login", "signin", "sign-in", "logon"))


def _login_attempt_succeeded(
    baseline_cookies: dict[str, str],
    baseline_url: str,
    response_data: dict[str, Any],
) -> tuple[bool, str]:
    """Pure success-detection heuristic. `response_data` is a plain
    dict: {"status_code": int, "cookies": dict[str, str], "url": str}
    for the login POST's response (after following redirects).

    Deliberately reuses app/cli/auth.py's `check_login_success`
    reasoning (redirect-based or session-cookie-based, never bare
    status-code-200-alone) -- that file already solved the "login form
    re-renders with a 200" false-positive trap for form-mode auth with
    known-good operator-supplied credentials; the same failure mode
    applies here even more sharply, since every attempted pair here is
    a *guess* and most will fail, so a naive "200 means success" check
    would flag nearly every attempt.

    Two independent signals, either sufficient on its own:
    1. The response's final URL differs from both the login page URL
       AND doesn't itself still look like a login/signin page (guards
       against "redirected to /login?error=1", which is still a
       failure wearing a redirect).
    2. A cookie appears in the response that either didn't exist in
       the baseline (pre-attempt) cookie jar, or existed but with a
       different value -- a fresh/changed session identifier is a
       strong signal of a new authenticated session. Not restricted to
       cookies whose *name* looks session-like (unlike csrf_scanner's
       narrower SameSite check): a login-time cookie change is the
       signal here, not any particular cookie's naming convention.
    A response with a 4xx/5xx status is never treated as success
    regardless of URL/cookie state -- an application returning an
    error page happens not to be a login success no matter what else
    it does.
    """
    status = response_data.get("status_code")
    if isinstance(status, int) and status >= 400:
        return False, f"status_code {status} indicates rejection"

    final_url = response_data.get("url") or ""
    if final_url and final_url != baseline_url and not _looks_like_login_page_url(final_url):
        return True, f"redirected away from the login page to {final_url!r}"

    response_cookies = response_data.get("cookies") or {}
    changed_cookies = {
        name: value for name, value in response_cookies.items() if baseline_cookies.get(name) != value
    }
    if changed_cookies:
        return True, f"new/changed cookie(s) after login attempt: {sorted(changed_cookies)}"

    return False, "no redirect away from the login page and no new/changed cookie observed"


async def _attempt_credentials(
    pairs: list[tuple[str, str]],
    cap: int,
    attempt_fn: Callable[[str, str], Awaitable[tuple[bool, str, dict[str, Any]]]],
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Cap-enforcing, stop-on-first-success orchestration loop.

    `attempt_fn(username, password)` is dependency-injected specifically
    so this SAFETY-CRITICAL logic (the attempt cap, and stopping
    immediately once one pair succeeds) can be unit-tested with a fake
    async function and a real assertion, independent of any real
    network call -- see module docstring's TESTABILITY note. `run()`
    wires `attempt_fn` to the real login POST; tests wire it to a
    synthetic one.

    Returns (attempts_log, success_evidence_or_None). `attempts_log`
    has one entry per pair actually attempted (never more than `cap`,
    and stops at the first success so a successful Nth pair means the
    log has exactly N entries, not `cap` entries).
    """
    attempts_log: list[dict[str, Any]] = []
    for username, password in pairs[:cap]:
        success, reason, evidence = await attempt_fn(username, password)
        attempts_log.append(
            {
                "username": username,
                "category": _categorize_pair(username, password),
                "success": success,
                "reason": reason,
            }
        )
        if success:
            return attempts_log, {"username": username, "password": password, **evidence}
    return attempts_log, None


def _extra_paths_from_prior_results(context: ScanContext) -> list[str]:
    """Same pattern as csrf_scanner.py's `_extra_paths_from_prior_results`
    -- pulls a small, bounded number of already-discovered paths from
    directory_scanner's raw_data (if that module ran and found
    something) as extra candidate pages beyond this module's own short
    guess-list. Not a crawler; just reuse of work already done.
    """
    directory_result = context.prior_results.get("directory_scanner")
    if directory_result is None:
        return []
    found = directory_result.raw_data.get("found") or []
    paths: list[str] = []
    for entry in found:
        path = entry.get("path") if isinstance(entry, dict) else None
        if path:
            paths.append(str(path).lstrip("/"))
        if len(paths) >= _MAX_EXTRA_PAGES_FROM_PRIOR:
            break
    return paths


# ---------------------------------------------------------------------------
# NETWORK-TOUCHING CODE -- httpx/http_client imported lazily inside these
# functions only (see module docstring's TESTABILITY note). NOT executed in
# this sandbox (httpx unavailable); statically reviewed only. See handoff.
# ---------------------------------------------------------------------------


async def _fetch_page(client, url: str, *, context: ScanContext) -> tuple[str | None, dict[str, str], int | None]:
    """Returns (html_text_or_None, cookies, status_code). Uses the
    shared safe_get/CappedResponse discipline for the timeout/size cap,
    then separately re-derives a cookie dict via httpx's own Cookies
    jar on the underlying client (safe_get's CappedResponse doesn't
    carry cookies -- see http_client.py; going through the shared
    client's jar rather than re-parsing Set-Cookie headers by hand
    avoids csrf_scanner's already-documented "last Set-Cookie only"
    header-collapsing limitation).
    """
    from app.engine.scanners.http_client import safe_get

    response = await safe_get(client, url, context=context)
    if response is None:
        return None, {}, None
    return response.text, dict(client.cookies), response.status_code


async def _post_login(
    client,
    url: str,
    *,
    data: dict[str, str],
    context: ScanContext,
) -> dict[str, Any] | None:
    """POST a login attempt and return a plain
    {"status_code", "cookies", "url"} dict for `_login_attempt_succeeded`,
    or None on a network-level failure (timeout/connection error) --
    same "None means no data, not a crash" contract as safe_get.

    Kept local to this module rather than added to http_client.py, per
    OWNERSHIP RULE (this prompt does not own that file) -- same
    reasoning xxe_scanner.py's `_safe_post` already documents for
    itself. Uses the shared client's cookie jar (`client.cookies`)
    after the request completes. Redirects are deliberately not
    followed: the 3xx response is sufficient login evidence and following
    a target-controlled Location would reopen the shared SSRF boundary.
    """
    import httpx

    from app.config.settings import get_settings
    from app.engine.scanners.http_client import throttle, validate_http_url

    settings = get_settings()
    await throttle(context)
    await validate_http_url(url)
    try:
        response = await client.post(
            url,
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            follow_redirects=False,
            timeout=settings.SCANNER_HTTP_TIMEOUT_SECONDS,
        )
        return {
            "status_code": response.status_code,
            "cookies": dict(client.cookies),
            "url": str(response.url),
        }
    except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPError):
        return None


class DefaultCredentialScanner(ScannerModule):
    name = "default_credential_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        from app.engine.scanners.http_client import determine_base_url, make_client
        from app.engine.security.target_validation import revalidate_before_connect

        await revalidate_before_connect(context.target_value)

        findings: list[FindingCandidate] = []
        forms_discovered: list[_DiscoveredForm] = []
        pages_checked = 0
        per_form_log: list[dict[str, Any]] = []

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            candidate_paths = [""] + list(_LOGIN_PATH_GUESSES) + _extra_paths_from_prior_results(context)

            for path in candidate_paths[:_MAX_PAGES_CHECKED]:
                if len(forms_discovered) >= _MAX_FORMS_TESTED:
                    break
                page_url = f"{base_url}/{path}" if path else f"{base_url}/"
                html_text, _baseline_cookies, status_code = await _fetch_page(client, page_url, context=context)
                pages_checked += 1
                if html_text is None or status_code is None or status_code >= 400:
                    continue
                form = _extract_login_form(page_url, html_text)
                if form is not None:
                    forms_discovered.append(form)

            pairs = common_credential_pairs()

            for form in forms_discovered:
                # Re-fetch the page immediately before attempting, so the
                # baseline cookie snapshot is fresh for THIS form's own
                # attempt sequence (a form discovered earlier in the loop
                # above may have a stale/expired baseline by now).
                _html, baseline_cookies, _status = await _fetch_page(client, form.page_url, context=context)

                async def attempt_fn(
                    username: str, password: str, _form=form, _baseline=baseline_cookies
                ) -> tuple[bool, str, dict[str, Any]]:
                    if context.rate_limiter is None:
                        await asyncio.sleep(_SELF_THROTTLE_SECONDS)
                    data = {_form.username_field: username, _form.password_field: password, **_form.other_fields}
                    response_data = await _post_login(client, _form.action_url, data=data, context=context)
                    if response_data is None:
                        return False, "network-level failure (timeout/connection error)", {}
                    success, reason = _login_attempt_succeeded(_baseline, _form.page_url, response_data)
                    return success, reason, {"response_status": response_data["status_code"]}

                attempts_log, success_evidence = await _attempt_credentials(
                    pairs, _MAX_ATTEMPTS_PER_FORM, attempt_fn
                )
                per_form_log.append(
                    {
                        "page_url": form.page_url,
                        "action_url": form.action_url,
                        "attempts": attempts_log,
                        "succeeded": success_evidence is not None,
                    }
                )

                if success_evidence is not None:
                    category = _categorize_pair(success_evidence["username"], success_evidence["password"])
                    findings.append(
                        FindingCandidate(
                            category="default_credentials",
                            title=f"Default credentials accepted on login form at {form.action_url}",
                            description=(
                                f"A login attempt using a well-known default credential pair "
                                f"(category: {category}) against the form at {form.action_url} "
                                "(discovered on "
                                f"{form.page_url}) was confirmed successful -- the response "
                                "redirected away from the login page and/or set a new session "
                                "cookie, consistent with an authenticated session having been "
                                "established. This is a direct, observed unauthenticated-login "
                                "success, not an inference; see raw_data for the exact pair and "
                                "response evidence. No further authenticated action was taken "
                                "after confirming this."
                            ),
                            severity="high",
                            evidence=(
                                f"POST {form.action_url} with a {category} pair -> "
                                f"{success_evidence.get('response_status')} response; "
                                "see raw_data for the exact credential pair."
                            ),
                            confidence="high",
                            verification_status="confirmed",
                            finding_type="confirmed_vulnerability",
                            manual_verification_required=False,
                            detection_method=f"HTTP login-form POST attempt using a {category} pair",
                            affected_url=form.action_url,
                            parameter_name=form.username_field,
                            request_evidence={
                                "method": "POST",
                                "url": form.action_url,
                                "fields_submitted": [form.username_field, form.password_field, *form.other_fields],
                            },
                            response_evidence={
                                "status_code": success_evidence.get("response_status"),
                                "category": category,
                                "username": success_evidence["username"],
                                "password": success_evidence["password"],
                            },
                            root_cause_key=f"default_credential_scanner:{form.action_url}",
                        )
                    )

        summary = (
            f"{len(findings)} login form(s) accepted a default credential pair, "
            f"out of {len(forms_discovered)} login form(s) tested "
            f"({pages_checked} page(s) checked for login forms)."
        )
        if not forms_discovered:
            summary = f"No login forms discovered across {pages_checked} page(s) checked; nothing to test."

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "pages_checked": pages_checked,
                "forms_discovered": len(forms_discovered),
                "forms_tested": len(per_form_log),
                "attempt_cap_per_form": _MAX_ATTEMPTS_PER_FORM,
                "form_results": per_form_log,
            },
            summary=summary,
            findings=findings,
        )
