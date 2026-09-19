"""Evidence-based detection of Broken Object-Level Authorization (IDOR) indicators.

Scope and honesty constraints (see HANDOFF_idor.md for the full model):

This scanner has no concept of an authenticated session (`ScanContext` /
`scan_options` carry no credentials at the time this module was written), so
it cannot register two accounts and prove that account A can read account
B's object -- the textbook definition of a confirmed IDOR. What it CAN prove
safely and unauthenticated is narrower but still real: whether an endpoint
that looks like it addresses an object by a sequential/predictable numeric
identifier will hand back distinct, structurally-similar object data to an
anonymous caller purely by incrementing that identifier, with no access
control differentiating the requests. That is reported as a "confirmed"
finding about *missing authorization enforcement for anonymous requests*,
explicitly not as a confirmed cross-tenant data breach. Weaker signals
(distinct-but-unconfirmed-shape responses, asymmetric status codes) are
reported as low-confidence "potential" findings requiring manual review.

All requests are GET only, read-only, and unauthenticated (no cookies/
Authorization header are ever sent) -- this module never attempts to
modify or delete a target object.
"""

from __future__ import annotations

import asyncio
import json
import re
import secrets
from difflib import SequenceMatcher

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect

# Deliberately small and high-signal (same philosophy as wordlists.py) --
# this is a plugin scanner run on every scan, not a bruteforce tool.
_PATH_ID_TEMPLATES = [
    "api/users/{id}", "api/user/{id}", "api/v1/users/{id}", "api/v1/user/{id}",
    "api/accounts/{id}", "api/account/{id}", "api/orders/{id}", "api/order/{id}",
    "api/invoices/{id}", "api/documents/{id}", "api/profiles/{id}", "api/customers/{id}",
    "api/messages/{id}", "api/files/{id}", "users/{id}", "user/{id}", "account/{id}",
    "profile/{id}", "order/{id}", "invoice/{id}",
]
_QUERY_ID_TEMPLATES = [
    "profile?id={id}", "profile?user_id={id}", "account?id={id}", "user?id={id}",
    "order?id={id}", "invoice?id={id}", "document?id={id}", "download?id={id}",
    "download?file_id={id}", "api/user?id={id}",
]

_CONCURRENCY = 5
_REQUEST_DELAY_SECONDS = 0.05

_NUMERIC_SEGMENT_RE = re.compile(r"(^|/)(\d{1,10})(/|$)")
_QUERY_PARAM_RE = re.compile(r"[?&](\w+)=\{id\}")
_DYNAMIC_RE = re.compile(r"(?:[0-9a-f]{16,}|\b\d{6,}\b)", re.I)

_SENSITIVE_KEY_MARKERS = {
    "email", "ssn", "social_security", "password", "password_hash", "token",
    "access_token", "refresh_token", "secret", "api_key", "phone", "phone_number",
    "address", "dob", "date_of_birth", "credit_card", "card_number", "national_id",
    "passport", "salary", "bank_account", "iban",
}

# Gatekeeper Phase 3, Gap B (HANDOFF_claude3_access-control-scanners.md):
# some APIs signal "not found"/"unauthorized" via HTTP 200 with a small
# generic error envelope in the body instead of a 4xx status. Two such
# envelopes for two different (nonexistent) IDs can share >=50% of their
# keys by construction (e.g. {"success": false, "message": ..., "code":
# ...}) and would otherwise be misclassified "confirmed" object
# disclosure. If every key in both objects is drawn from this marker set
# and neither object has more than a handful of keys, that's treated as
# a likely generic envelope rather than a real disclosed object -- see
# _looks_like_generic_envelope below.
_GENERIC_ENVELOPE_KEY_MARKERS = {
    "success", "error", "errors", "message", "msg", "code", "status", "ok", "detail", "id",
}


def _content_type(response: CappedResponse) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _normalize(text: str) -> str:
    return " ".join(_DYNAMIC_RE.sub("<dynamic>", text.lower()).split())[:32_768]


def _near_duplicate(a: CappedResponse, b: CappedResponse) -> bool:
    """Same heuristic style used by directory_scanner/api_security_scanner for soft-404 detection."""
    if a.status_code != b.status_code:
        return False
    na, nb = _normalize(a.text), _normalize(b.text)
    if not na or not nb:
        return na == nb
    length_ratio = min(len(na), len(nb)) / max(len(na), len(nb), 1)
    similarity = SequenceMatcher(None, na, nb, autojunk=False).ratio()
    return length_ratio >= 0.90 and similarity >= 0.90


def _try_parse_json(response: CappedResponse):
    if response.truncated or not response.text:
        return None
    content_type = _content_type(response)
    if content_type and "json" not in content_type and not response.text.lstrip().startswith(("{", "[")):
        return None
    try:
        return json.loads(response.text)
    except (json.JSONDecodeError, TypeError):
        return None


def _key_overlap(a: dict, b: dict) -> float:
    keys_a, keys_b = set(a.keys()), set(b.keys())
    if not keys_a or not keys_b:
        return 0.0
    return len(keys_a & keys_b) / len(keys_a | keys_b)


def _has_sensitive_fields(obj: dict) -> bool:
    return any(str(key).lower() in _SENSITIVE_KEY_MARKERS for key in obj.keys())


def _looks_like_generic_envelope(obj: dict) -> bool:
    """See _GENERIC_ENVELOPE_KEY_MARKERS above. Deliberately conservative:
    only fires when EVERY key is a known envelope-ish name and the object
    is small -- a real user/order/etc. object with any substantive field
    name (name, total, created_at, whatever) is untouched by this check."""
    if not obj or len(obj) > 4:
        return False
    return all(str(key).lower() in _GENERIC_ENVELOPE_KEY_MARKERS for key in obj.keys())


def _extract_query_param(template: str) -> str | None:
    match = _QUERY_PARAM_RE.search(template)
    return match.group(1) if match else None


def _build_url(base_url: str, template: str, id_value: str) -> str:
    return f"{base_url}/{template.replace('{id}', id_value)}"


def _derive_templates_from_prior(context: ScanContext) -> list[str]:
    """Reuse endpoints other modules already discovered instead of re-crawling.

    directory_scanner's `raw_data['found']` and api_security_scanner's
    `raw_data['exposed_docs']` both carry a 'path' key for anything that
    produced a response distinct from a missing-path baseline. If any such
    path contains a bare numeric path segment, generalize it into an
    `{id}` template so this scanner probes real, previously-observed
    endpoints rather than only its own built-in guesses.
    """
    templates: set[str] = set()
    for module_name in ("directory_scanner", "api_security_scanner"):
        prior = context.prior_results.get(module_name)
        if prior is None or prior.status != ModuleStatus.SUCCESS:
            continue
        entries = prior.raw_data.get("found") or prior.raw_data.get("exposed_docs") or []
        for entry in entries:
            path = entry.get("path") if isinstance(entry, dict) else None
            if not path:
                continue
            match = _NUMERIC_SEGMENT_RE.search(path)
            if not match:
                continue
            templated = _NUMERIC_SEGMENT_RE.sub(f"{match.group(1)}{{id}}{match.group(3)}", path, count=1)
            templates.add(templated)
    return sorted(templates)


async def _probe_template(client, base_url: str, template: str, context: ScanContext | None = None) -> dict | None:
    id_a, id_b = "1", "2"
    id_control = str(secrets.randbelow(900_000_000) + 100_000_000)
    parameter_name = _extract_query_param(template)

    url_a = _build_url(base_url, template, id_a)
    url_b = _build_url(base_url, template, id_b)

    resp_a = await safe_get(client, url_a, follow_redirects=False, context=context)
    resp_b = await safe_get(client, url_b, follow_redirects=False, context=context)
    if resp_a is None or resp_b is None:
        return None

    base = {
        "template": template,
        "template_url": f"{base_url}/{template}",
        "url_a": url_a,
        "url_b": url_b,
        "status_codes": [resp_a.status_code, resp_b.status_code],
        "parameter_name": parameter_name,
    }

    if resp_a.status_code in (401, 403) and resp_b.status_code in (401, 403):
        return {**base, "classification": "protected"}

    if resp_a.status_code != resp_b.status_code:
        # Asymmetric enforcement (one ID protected, one not) is a real signal
        # worth a human look, but on its own could just mean "id=2 doesn't
        # exist" -- not treated as confirmed.
        if {resp_a.status_code, resp_b.status_code} & {401, 403} and 200 in base["status_codes"]:
            ok_response = resp_a if resp_a.status_code == 200 else resp_b
            return {
                **base,
                "classification": "potential",
                "reason": "asymmetric_authorization_status",
                "content_type": _content_type(ok_response),
            }
        return {**base, "classification": "not_evidence"}

    if resp_a.status_code != 200:
        return {**base, "classification": "not_evidence"}

    url_control = _build_url(base_url, template, id_control)
    resp_control = await safe_get(client, url_control, follow_redirects=False, context=context)
    # Gatekeeper Phase 3, Gap A (HANDOFF_claude3_access-control-scanners.md):
    # if the control request itself fails (times out, connection error --
    # `safe_get` returns None on any of those), the soft-404 suppression
    # check below has zero evidence to work with. Previously this was
    # skipped silently and classification fell straight through to the
    # near-duplicate/JSON-overlap checks as if the control had cleanly
    # confirmed "not a wildcard-200 app" -- a real path to a false
    # "confirmed" on a target that happens to have its control request
    # specifically drop. Track it explicitly instead of pretending the
    # control check ran.
    control_unreachable = resp_control is None
    if resp_control is not None and resp_control.status_code == 200:
        if _near_duplicate(resp_a, resp_control) or _near_duplicate(resp_b, resp_control):
            return {**base, "classification": "suppressed_soft_404"}

    if _near_duplicate(resp_a, resp_b):
        return {**base, "classification": "suppressed_similar"}

    content_type = _content_type(resp_a)
    outcome = {**base, "content_type": content_type}

    json_a, json_b = _try_parse_json(resp_a), _try_parse_json(resp_b)
    if isinstance(json_a, dict) and isinstance(json_b, dict):
        overlap = _key_overlap(json_a, json_b)
        # Gatekeeper Phase 3, Gap B: a small, generic-looking error
        # envelope (see _looks_like_generic_envelope) sharing >=50% of
        # its keys with another envelope is much more likely to be two
        # "not found"/"unauthorized" bodies delivered over HTTP 200 than
        # two genuinely disclosed objects -- never worth "confirmed."
        envelope_like = _looks_like_generic_envelope(json_a) and _looks_like_generic_envelope(json_b)
        if overlap >= 0.5 and not envelope_like and not control_unreachable:
            sensitive = _has_sensitive_fields(json_a) or _has_sensitive_fields(json_b)
            return {
                **outcome,
                "classification": "confirmed",
                "key_overlap": round(overlap, 2),
                "sensitive_fields_detected": sensitive,
            }
        if overlap >= 0.5:
            # Same evidence strength as "confirmed" above, minus one of
            # the two safeguards (a reachable control, or a non-generic-
            # envelope shape) -- real signal, but not strong enough on
            # its own to call confirmed. Downgraded rather than dropped:
            # still worth a human look, just not asserted as strongly.
            reason = (
                "control_unreachable_cannot_rule_out_soft_404"
                if control_unreachable
                else "generic_error_envelope_shape"
            )
            return {**outcome, "classification": "potential", "reason": reason, "key_overlap": round(overlap, 2)}
        return {**outcome, "classification": "potential", "reason": "json_shape_mismatch"}

    return {**outcome, "classification": "potential", "reason": "non_json_response_distinct_content"}


def _build_confirmed_finding(outcome: dict) -> FindingCandidate:
    template = outcome["template"]
    sensitive = outcome.get("sensitive_fields_detected", False)
    severity = "high" if sensitive else "medium"
    return FindingCandidate(
        category="idor_unauthenticated_object_enumeration",
        title=f"Sequential identifiers return distinct object data without authentication: {template}",
        description=(
            f"Requesting '{template}' with two low, sequential numeric identifiers, with no "
            "authentication credentials or session cookie sent, returned HTTP 200 both times. "
            "The two response bodies differed in content but shared the same JSON key structure "
            f"(key overlap {outcome['key_overlap'] * 100:.0f}%), and neither matched a not-found "
            "control response requested with a large, effectively random identifier. This "
            "demonstrates the endpoint serves distinct, structurally similar objects purely by "
            "incrementing an identifier, with no authorization differentiation applied to "
            "anonymous requests. Whether these specific objects belong to different accounts/"
            "owners was not verified -- this scanner does not perform authenticated multi-account "
            "testing. Manual verification with two distinct authenticated sessions (or owner "
            "metadata review) is required to confirm this as exploitable cross-tenant IDOR."
            + (" Response fields matched common sensitive-data field names." if sensitive else "")
        ),
        severity=severity,
        evidence=(
            f"GET {outcome['url_a']} -> {outcome['status_codes'][0]}; "
            f"GET {outcome['url_b']} -> {outcome['status_codes'][1]}; "
            f"JSON key overlap={outcome['key_overlap']}; content-type={outcome['content_type']}; "
            "both distinct from a random-ID not-found control"
        ),
        confidence="medium",
        verification_status="confirmed",
        finding_type="vulnerability",
        manual_verification_required=True,
        detection_method=(
            "Unauthenticated sequential/random numeric ID substitution with soft-404 control "
            "response and JSON key-set structural comparison"
        ),
        affected_url=outcome["template_url"],
        parameter_name=outcome.get("parameter_name"),
        request_evidence={"method": "GET", "template": template, "ids_tested": ["1", "2"], "authenticated": False},
        response_evidence={"status_codes": outcome["status_codes"], "key_overlap": outcome["key_overlap"]},
        root_cause_key=f"idor_scanner:{template}",
    )


def _build_potential_finding(outcome: dict) -> FindingCandidate:
    template = outcome["template"]
    reason = outcome.get("reason", "distinct_responses")
    if reason == "asymmetric_authorization_status":
        title = f"Inconsistent access-control response across identifiers: {template}"
        description = (
            f"Requesting '{template}' with two low, sequential numeric identifiers (no "
            f"authentication) produced different status codes ({outcome['status_codes'][0]} vs "
            f"{outcome['status_codes'][1]}), where one was a 2xx object response and the other an "
            "authorization-related status. This could indicate inconsistent enforcement of "
            "object-level authorization, or could simply mean one identifier does not exist. "
            "Reported as potential, not confirmed; manual verification is required."
        )
    elif reason == "control_unreachable_cannot_rule_out_soft_404":
        title = f"Distinct object data returned without authentication, control request failed: {template}"
        description = (
            f"Requesting '{template}' with two low, sequential numeric identifiers, with no "
            "authentication, returned HTTP 200 both times with distinct response bodies sharing "
            f"{outcome.get('key_overlap', 0) * 100:.0f}% JSON key overlap -- the same evidence "
            "shape that would normally be reported as confirmed. However, the control request "
            "(a large, effectively random identifier used to rule out a wildcard/soft-404 "
            "response) failed to get a response at all, so it was not possible to confirm this "
            "endpoint doesn't simply return a 200-with-content for any identifier at all. "
            "Reported as potential rather than confirmed until the control check can be repeated "
            "successfully."
        )
    elif reason == "generic_error_envelope_shape":
        title = f"Distinct object-shaped responses without authentication, generic envelope shape: {template}"
        description = (
            f"Requesting '{template}' with two low, sequential numeric identifiers, with no "
            "authentication, returned HTTP 200 both times with distinct response bodies sharing "
            f"{outcome.get('key_overlap', 0) * 100:.0f}% JSON key overlap and no match against a "
            "not-found control. However, both response bodies are small and built entirely from "
            "generic API-envelope-style keys (e.g. success/error/message/code) rather than "
            "substantive object fields, which is also the shape a 'not found'/'unauthorized' "
            "response delivered over HTTP 200 (instead of a 4xx status) would take. Reported as "
            "potential rather than confirmed since this could be either a real disclosed object "
            "or two differently-worded error responses; manual verification is required."
        )
    else:
        title = f"Possible object-reference identifier without confirmed authorization check: {template}"
        description = (
            f"Requesting '{template}' with two low, sequential numeric identifiers (no "
            "authentication) returned HTTP 200 both times with distinct, non-generic response "
            "bodies that did not match a not-found control, but the responses could not be "
            f"structurally confirmed as the same object type ({reason}). Reported as potential, "
            "not confirmed; manual verification is required."
        )
    return FindingCandidate(
        category="idor_potential_object_reference",
        title=title,
        description=description,
        severity="low",
        evidence=(
            f"GET {outcome['url_a']} -> {outcome['status_codes'][0]}; "
            f"GET {outcome['url_b']} -> {outcome['status_codes'][1]}; reason={reason}; "
            f"content-type={outcome.get('content_type', 'unknown')}"
        ),
        confidence="low",
        verification_status="potential",
        finding_type="informational",
        manual_verification_required=True,
        detection_method=(
            "Unauthenticated sequential/random numeric ID substitution with soft-404 control "
            "response; structural comparison inconclusive"
        ),
        affected_url=outcome["template_url"],
        parameter_name=outcome.get("parameter_name"),
        request_evidence={"method": "GET", "template": template, "ids_tested": ["1", "2"], "authenticated": False},
        response_evidence={"status_codes": outcome["status_codes"], "reason": reason},
        root_cause_key=f"idor_scanner:{template}",
    )


class IDORScanner(ScannerModule):
    name = "idor_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        templates = list(_PATH_ID_TEMPLATES) + list(_QUERY_ID_TEMPLATES)
        prior_templates = _derive_templates_from_prior(context)
        templates += [t for t in prior_templates if t not in templates]

        semaphore = asyncio.Semaphore(_CONCURRENCY)

        # Deliberately make_client() with NO context here -- unlike every
        # other HTTP-based scanner, this module's whole methodology depends
        # on every probe being sent anonymously (proving reachability
        # *without* authorization). Applying --auth-config would silently
        # change what this module proves without changing its
        # "unauthenticated" self-description in its own findings text. See
        # make_client()'s own docstring and HANDOFF_claude7_auth_rate_limit.md.
        # `context` IS still threaded through to _probe_template/safe_get
        # below so --rate-limit applies -- throttling doesn't touch
        # headers/cookies, so there's no methodology conflict there.
        async with make_client() as client:
            base_url = await determine_base_url(client, context.target_value, context=context)

            async def probe(template: str):
                async with semaphore:
                    await asyncio.sleep(_REQUEST_DELAY_SECONDS)
                    return await _probe_template(client, base_url, template, context=context)

            results = await asyncio.gather(*(probe(t) for t in templates))

        findings: list[FindingCandidate] = []
        confirmed: list[dict] = []
        potential: list[dict] = []
        protected: list[dict] = []
        not_reachable = 0
        not_evidence = 0
        suppressed_soft_404 = 0
        suppressed_similar = 0

        for outcome in results:
            if outcome is None:
                not_reachable += 1
                continue
            classification = outcome["classification"]
            if classification == "protected":
                protected.append(outcome)
            elif classification == "not_evidence":
                not_evidence += 1
            elif classification == "suppressed_soft_404":
                suppressed_soft_404 += 1
            elif classification == "suppressed_similar":
                suppressed_similar += 1
            elif classification == "confirmed":
                confirmed.append(outcome)
                findings.append(_build_confirmed_finding(outcome))
            elif classification == "potential":
                potential.append(outcome)
                findings.append(_build_potential_finding(outcome))

        # Gatekeeper Phase 3: surfaced explicitly so a run where the
        # control-ID request kept failing (Gap A) or several endpoints
        # returned generic-looking error envelopes (Gap B) is visibly
        # distinguishable in raw_data from a run where every "potential"
        # was a plain JSON-shape mismatch -- not folded silently into
        # the single "potential_findings" bucket.
        control_unreachable_downgrades = sum(
            1 for outcome in potential if outcome.get("reason") == "control_unreachable_cannot_rule_out_soft_404"
        )
        generic_envelope_downgrades = sum(
            1 for outcome in potential if outcome.get("reason") == "generic_error_envelope_shape"
        )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "templates_checked": len(templates),
                "templates_from_prior_results": len(prior_templates),
                "confirmed_findings": confirmed,
                "potential_findings": potential,
                "protected_endpoints": protected,
                "not_reachable_count": not_reachable,
                "not_evidence_count": not_evidence,
                "suppressed_soft_404_count": suppressed_soft_404,
                "suppressed_similar_count": suppressed_similar,
                "control_unreachable_downgrade_count": control_unreachable_downgrades,
                "generic_envelope_downgrade_count": generic_envelope_downgrades,
            },
            summary=(
                f"{len(confirmed)} confirmed unauthenticated object-enumeration indicator(s), "
                f"{len(potential)} potential/unconfirmed indicator(s), "
                f"{len(protected)} endpoint(s) observed enforcing authorization consistently."
            ),
            findings=findings,
        )
