"""Session-token quality checks: fixation susceptibility and predictability.

Complementary to security_header_scanner.py, which already covers
cookie *flag* hygiene (Secure/HttpOnly/SameSite). This module never
inspects those flags again -- it is scoped strictly to the session
*token's* own behavior:

1. SESSION FIXATION SUSCEPTIBILITY: does the session identifier issued
   before an authentication attempt survive that attempt unchanged?
   This is a heuristic precondition check, not a full fixation exploit
   (an actual exploit requires an attacker to have separately gotten a
   victim to adopt an attacker-chosen session ID first -- a real but
   non-trivial precondition this module does not attempt to stage).
2. PREDICTABLE SESSION TOKENS: do a handful of fresh, unauthenticated
   session cookie values show an obviously non-random pattern
   (sequential integers, shared prefixes/suffixes, suspiciously short
   values)? This is an observable-pattern heuristic over a small
   sample, not cryptographic randomness analysis, and is reported with
   that hedge explicit in the finding description.

No credential success is required or assumed anywhere in this module
-- the fixation check only needs a session identifier to persist (or
not) across a login *attempt*, regardless of whether that attempt
succeeds.
"""

from __future__ import annotations

import asyncio

import httpx

from app.config.settings import get_settings
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get, throttle, validate_http_url
from app.engine.security.target_validation import revalidate_before_connect

_SESSION_COOKIE_MARKERS = ("session", "sessid", "auth", "token", "jwt", "sid", "phpsessid", "connect.sid")
_LOGIN_PATHS = ("login", "signin", "sign-in", "admin", "wp-login.php")
_TOKEN_SAMPLE_COUNT = 4
_MIN_HIGH_ENTROPY_LENGTH = 16
# Between fresh-token samples, so the probes don't look like a burst.
_SAMPLE_DELAY_SECONDS = 0.5


def _content_type(response: CappedResponse) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _is_html_response(response: CappedResponse) -> bool:
    content_type = _content_type(response)
    if content_type in {"text/html", "application/xhtml+xml"}:
        return True
    return not content_type and any(
        marker in response.text[:2_048].lower() for marker in ("<!doctype html", "<html")
    )


def _extract_session_cookie(headers: dict[str, str]) -> tuple[str, str] | None:
    """Best-effort (name, value) for the apparent session cookie.

    Matches security_header_scanner.py's existing, already-accepted
    limitation: httpx collapses multiple Set-Cookie headers into one,
    so only the last cookie observed is inspected. Not a new
    regression -- the same trade-off already made elsewhere.
    """
    cookie = headers.get("set-cookie")
    if not cookie:
        return None
    parts = [part.strip() for part in cookie.split(";") if part.strip()]
    if not parts:
        return None
    name, _, value = parts[0].partition("=")
    name = name.strip()
    value = value.strip()
    if not name or not value:
        return None
    if not any(marker in name.lower() for marker in _SESSION_COOKIE_MARKERS):
        return None
    return name, value


async def _find_login_form_action(client: httpx.AsyncClient, base_url: str, context: ScanContext) -> str | None:
    """Minimal, bounded login-page discovery.

    Mirrors the discovery approach used by csrf_scanner.py /
    default_credential_scanner.py: try the homepage plus a small fixed
    list of common login paths, and return the first path that looks
    like it serves a login form (a <form> containing a password
    field). We don't need the full form structure here -- only that a
    login-shaped POST target exists, so we have somewhere to submit a
    plausible-looking auth attempt for the fixation check.
    """
    for path in ("",) + _LOGIN_PATHS:
        url = f"{base_url}/{path}" if path else f"{base_url}/"
        response = await safe_get(client, url, context=context)
        if response is None or response.truncated or not _is_html_response(response):
            continue
        body_lower = response.text.lower()
        if "<form" in body_lower and 'type="password"' in body_lower.replace("'", '"'):
            return url
    return None


async def _safe_post_form(
    client: httpx.AsyncClient, url: str, *, data: dict[str, str], cookies: dict[str, str], context: ScanContext
) -> CappedResponse | None:
    """POST variant of http_client.safe_get for form submission.

    Kept local to this module (not added to the shared http_client
    helper) for the same reason xxe_scanner.py's _safe_post is local:
    avoids touching a file other parallel sessions may also be
    editing. Capping/timeout discipline mirrors safe_get exactly.
    """
    settings = get_settings()
    await validate_http_url(url)
    await throttle(context)
    try:
        async with client.stream(
            "POST",
            url,
            data=data,
            cookies=cookies,
            follow_redirects=False,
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
                elapsed_seconds=0.0,
            )
    except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPError):
        return None


def check_fixation(pre_auth_value: str | None, post_auth_value: str | None) -> bool:
    """Pure logic, unit-testable without HTTP: True if the SAME
    non-empty session identifier was observed before and after an
    auth attempt (susceptible pattern)."""
    if not pre_auth_value or not post_auth_value:
        return False
    return pre_auth_value == post_auth_value


def check_sequential(samples: list[str]) -> bool:
    """True if numeric samples are found to be consecutive integers
    (the unambiguous, HIGH-severity predictability case)."""
    if len(samples) < 2:
        return False
    numeric: list[int] = []
    for value in samples:
        if not value.isdigit():
            return False
        numeric.append(int(value))
    diffs = {b - a for a, b in zip(numeric, numeric[1:])}
    return diffs == {1}


def check_shared_affix(samples: list[str], *, min_len: int = 6) -> str | None:
    """Returns the shared prefix or suffix if every sample shares one
    of length >= min_len; else None. A heuristic MEDIUM-severity
    signal, not proof of non-randomness."""
    if len(samples) < 2:
        return None
    shortest = min(len(s) for s in samples)
    if shortest < min_len:
        return None
    prefix_len = 0
    for i in range(shortest):
        if len({s[i] for s in samples}) == 1:
            prefix_len += 1
        else:
            break
    if prefix_len >= min_len:
        return samples[0][:prefix_len]
    suffix_len = 0
    for i in range(1, shortest + 1):
        if len({s[-i] for s in samples}) == 1:
            suffix_len += 1
        else:
            break
    if suffix_len >= min_len:
        return samples[0][-suffix_len:]
    return None


def check_short_tokens(samples: list[str], *, min_len: int = _MIN_HIGH_ENTROPY_LENGTH) -> bool:
    """True if every sample is under the length we'd expect of a
    reasonably high-entropy session token."""
    return bool(samples) and all(len(s) < min_len for s in samples)


class SessionSecurityScanner(ScannerModule):
    name = "session_security_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        findings: list[FindingCandidate] = []
        raw_data: dict = {
            "fixation_checked": False,
            "predictability_checked": False,
            "samples_collected": 0,
        }

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)

            # --- Predictability: N fresh, unauthenticated samples ---
            samples: list[str] = []
            cookie_name: str | None = None
            for i in range(_TOKEN_SAMPLE_COUNT):
                response = await safe_get(client, base_url + "/", context=context)
                if response is not None:
                    extracted = _extract_session_cookie(response.headers)
                    if extracted is not None:
                        cookie_name, value = extracted
                        samples.append(value)
                if i < _TOKEN_SAMPLE_COUNT - 1:
                    await asyncio.sleep(_SAMPLE_DELAY_SECONDS)

            raw_data["samples_collected"] = len(samples)
            raw_data["session_cookie_name"] = cookie_name

            if len(samples) >= 2:
                raw_data["predictability_checked"] = True
                raw_data["sampled_values"] = samples

                if check_sequential(samples):
                    findings.append(
                        FindingCandidate(
                            category="predictable_session_token",
                            title=f"Session token '{cookie_name}' values are sequential",
                            description=(
                                f"{len(samples)} consecutive, fresh requests to {base_url}/ each returned a "
                                f"session cookie ('{cookie_name}') whose values form a strictly incrementing "
                                "integer sequence. This is an unambiguous predictability weakness: an "
                                "attacker who observes one valid session value can trivially guess adjacent "
                                "sessions without any cryptographic effort."
                            ),
                            severity="high",
                            evidence=f"Observed values: {samples}",
                            finding_type="confirmed_weakness",
                            confidence="high",
                            verification_status="confirmed",
                            detection_method="sequential_session_token_sampling",
                            affected_url=base_url + "/",
                        )
                    )
                else:
                    affix = check_shared_affix(samples)
                    too_short = check_short_tokens(samples)
                    if affix or too_short:
                        reasons = []
                        if affix:
                            reasons.append(f"a shared prefix/suffix of length {len(affix)}")
                        if too_short:
                            reasons.append(f"values under {_MIN_HIGH_ENTROPY_LENGTH} characters")
                        findings.append(
                            FindingCandidate(
                                category="predictable_session_token",
                                title=f"Session token '{cookie_name}' shows possible low-entropy pattern",
                                description=(
                                    f"Across {len(samples)} fresh, unauthenticated requests to {base_url}/, the "
                                    f"session cookie ('{cookie_name}') showed {' and '.join(reasons)}. This is a "
                                    "heuristic observation from a small sample, not proof of non-randomness -- "
                                    "a larger sample and/or statistical analysis would be needed to confirm the "
                                    "token generator is actually weak."
                                ),
                                severity="medium",
                                evidence=f"Observed values: {samples}",
                                finding_type="potential_weakness",
                                confidence="low",
                                verification_status="unverified",
                                manual_verification_required=True,
                                detection_method="session_token_pattern_heuristic",
                                affected_url=base_url + "/",
                            )
                        )
            else:
                raw_data["predictability_checked"] = False

            # --- Fixation: same session value before/after an auth attempt ---
            pre_value: str | None = samples[-1] if samples else None
            if pre_value is None:
                response = await safe_get(client, base_url + "/", context=context)
                if response is not None:
                    extracted = _extract_session_cookie(response.headers)
                    if extracted is not None:
                        cookie_name, pre_value = extracted

            login_url = await _find_login_form_action(client, base_url, context)
            if pre_value is not None and login_url is not None and cookie_name is not None:
                raw_data["fixation_checked"] = True
                raw_data["login_url_used"] = login_url
                post_response = await _safe_post_form(
                    client,
                    login_url,
                    data={"username": "vscan-fixation-check", "password": "vscan-fixation-check"},
                    cookies={cookie_name: pre_value},
                    context=context,
                )
                post_value = pre_value
                if post_response is not None:
                    extracted = _extract_session_cookie(post_response.headers)
                    if extracted is not None:
                        post_value = extracted[1]

                raw_data["pre_auth_value_sample"] = pre_value[:8] + "..."
                raw_data["post_auth_value_sample"] = post_value[:8] + "..." if post_value else None

                if check_fixation(pre_value, post_value):
                    findings.append(
                        FindingCandidate(
                            category="session_fixation_susceptible",
                            title="Session identifier unchanged across an authentication attempt",
                            description=(
                                f"The session cookie ('{cookie_name}') issued by {base_url}/ before an "
                                f"authentication attempt at {login_url} was still the same value afterward. "
                                "This is a session-fixation-susceptible pattern: if an attacker can separately "
                                "get a victim to adopt an attacker-chosen session identifier before the victim "
                                "logs in, the attacker's session would remain valid after that login. "
                                "Exploitation requires that separate precondition (getting a victim to use a "
                                "planted session ID), which this scanner does not attempt to stage."
                            ),
                            severity="medium",
                            evidence=(
                                f"Session cookie '{cookie_name}' identical before and after POST {login_url}"
                            ),
                            finding_type="potential_weakness",
                            confidence="medium",
                            verification_status="unverified",
                            manual_verification_required=True,
                            detection_method="session_identifier_persistence_across_auth_attempt",
                            affected_url=login_url,
                        )
                    )

        summary_parts = []
        if not findings:
            summary_parts.append("No session-fixation or session-token predictability issues found.")
        else:
            summary_parts.append(f"{len(findings)} session-security finding(s).")
        if not raw_data["fixation_checked"]:
            summary_parts.append("Fixation check skipped (no session cookie and/or no login form discovered).")
        if not raw_data["predictability_checked"]:
            summary_parts.append("Predictability check skipped (fewer than 2 session cookie samples observed).")

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data=raw_data,
            summary=" ".join(summary_parts),
            findings=findings,
        )
