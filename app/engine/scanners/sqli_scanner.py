"""Non-destructive, differential SQL-injection indicator scanner.

This is intentionally not an exploit verifier. It reports a possible indicator
only when a database-error signature is absent from baseline/control responses,
appears after a probe, produces a response difference, and is reproduced by a
second request. No time-based probes, data extraction, or state-changing SQL is
used.

Gatekeeper Phase 2 changes (see HANDOFF_claude1_injection_scanners.md and
HANDOFF_gatekeeper_phase2.md for the evidence behind both fixes below --
Claude #1 confirmed both bugs via direct execution against a real fixture
server, but did not implement fixes; implemented here against the source
Claude #1 actually tested against):

1. Boolean/content-based indicator (new). Claude #1's fixture reproduced a
   real, confirmed false negative: `id=1' OR '1'='1` against a genuinely
   vulnerable target returned 2 rows vs. 1 row for a normal lookup -- real
   data exposure via classic boolean-based injection, with NO error
   signature produced. The old code required BOTH an error signature AND a
   content difference (`if not probe_only_signatures or not
   _meaningfully_differs(...): continue`), so a clean boolean-based
   injection with zero error text was silently discarded even though
   `_meaningfully_differs` would independently have returned True for that
   exact response pair. Fixed by adding a distinct TRUE/FALSE boolean-pair
   check (see `_boolean_differential_indicator`) that doesn't require any
   error signature at all -- it looks for the classic boolean-SQLi
   signature instead: a `1=1`-style probe that behaves like a normal
   result and a `1=2`-style probe that behaves distinctly differently,
   both reproduced. Reported at lower confidence than an error-based hit
   (content-only inference is inherently weaker evidence than an explicit
   database error string), per the shared preamble's "no fabricated
   confidence" rule.

   Gatekeeper Tier-1 correction (see HANDOFF_gatekeeper_tier1_verification.md,
   Finding #1): as originally implemented, _BOOLEAN_TRUE reused the same
   OR-based payload from the false-negative example above
   (1' OR '1'='1), which returns MORE rows than baseline by design --
   the opposite of what _boolean_differential_indicator checks for on
   the TRUE probe (that it *resembles* a control). This meant the fix
   could never fire against the exact scenario it was built for. Real
   execution (this project's first Tier-1 pytest run) caught it
   immediately via the fix's own regression test. Corrected to an
   AND-based payload pair, consistent with the classifier's actual logic
   -- see _BOOLEAN_TRUE's own comment below for the corrected reasoning.

2. Silent-failure / probes_attempted vs probes_answered (fix). Claude #1's
   `selective_timeout_server.py` fixture (answers control values instantly,
   stalls past the client timeout on every real probe value) reproduced a
   real bug: `"probes_tested": 4` was a hardcoded `len(_PROBES)`, not a
   count of probes that actually got a response -- a target that silently
   drops/stalls every injection-shaped request (a realistic WAF/rate-limiter
   behavior, and exactly the scenario most likely to hide a real
   vulnerability) reported `"verification_status": "not_detected"`,
   indistinguishable from a genuinely clean target that was fully tested.
   Fixed by tracking `probes_answered` separately from probes attempted,
   and downgrading `verification_status` to
   `"inconclusive_target_unresponsive"` (distinct from `"not_detected"`)
   when fewer than half of the attempted probes got any response at all.
"""

from __future__ import annotations

import hashlib
from app.engine.endpoint_inventory import preferred_query_endpoint, query_probe_url
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect


_PARAMETER = "id"
_CONTROL_VALUES = ("vscan-control-18473", "42")
_PROBES = ("'", '"', "1' OR '1'='1", "1;--")

# Boolean-pair probe, checked separately from the error-signature probes
# above (see module docstring, fix 1). Both probes use AND, not OR,
# deliberately: the classifier below (_boolean_differential_indicator)
# requires the TRUE probe to *resemble a control* (i.e. look like an
# ordinary, unmodified lookup) and the FALSE probe to *differ from every
# control* (i.e. look like a lookup for a row that doesn't exist).
# "... WHERE id='1' AND '1'='1'" is always true and doesn't change the
# query's result set, so it resembles a normal lookup, exactly as the
# classifier assumes. "... WHERE id='1' AND '1'='2'" is always false, so
# it returns nothing, exactly as the classifier assumes.
#
# Gatekeeper Tier-1-verified fix (see HANDOFF_gatekeeper_tier1_verification.md,
# Finding #1): this was previously an OR-based payload
# ("1' OR '1'='1"), which is the *other* classic boolean-injection
# technique -- it deliberately returns MORE rows than baseline, not the
# same rows. That's semantically the opposite of what the classifier
# below checks for (_resembles_at_least_one_control on the TRUE probe),
# so the OR-based payload could never satisfy this classifier's TRUE
# condition against a real vulnerable target -- confirmed by real
# execution: the regression test built for the exact false positive
# this fix targets (2 rows vs. 1 row, no error string) failed with
# 0 findings before this change. Fixed by switching to the AND-based
# payload pair the classifier's logic actually assumes.
_BOOLEAN_TRUE = "1' AND '1'='1"
_BOOLEAN_FALSE = "1' AND '1'='2"

# Labels are persisted as evidence; raw response excerpts are deliberately not.
_ERROR_SIGNATURES = {
    "mysql_syntax": ("you have an error in your sql syntax", "mysql_fetch", "sqlstate[42000]"),
    "postgres_syntax": ("pg::syntaxerror", "unterminated quoted string", "postgresql query failed"),
    "oracle_syntax": ("ora-01756", "ora-00933", "quoted string not properly terminated"),
    "sqlite_error": ("sqlite3.operationalerror", "sqlite error", "unrecognized token:"),
    "sql_server_syntax": ("unclosed quotation mark", "microsoft ole db provider for sql server"),
    "generic_sql_syntax": ("sql syntax error", "syntax error in sql statement"),
}

# If fewer than this fraction of attempted probes ever got a real response,
# the scan is inconclusive, not clean -- see module docstring, fix 2.
_MIN_ANSWERED_FRACTION_FOR_CONFIDENT_NEGATIVE = 0.5


def _matched_signatures(response: CappedResponse | None) -> set[str]:
    if response is None:
        return set()
    lowered = response.text.lower()
    return {
        label
        for label, signatures in _ERROR_SIGNATURES.items()
        if any(signature in lowered for signature in signatures)
    }


def _fingerprint(response: CappedResponse) -> str:
    return hashlib.sha256(response.text.encode("utf-8", errors="replace")).hexdigest()


def _meaningfully_differs(response: CappedResponse, controls: list[CappedResponse]) -> bool:
    """Require a transport/body difference beyond merely sending a probe."""
    for control in controls:
        if response.status_code != control.status_code:
            return True
        if _fingerprint(response) != _fingerprint(control):
            larger = max(len(response.text), len(control.text), 1)
            if abs(len(response.text) - len(control.text)) / larger >= 0.05:
                return True
    return False


def _resembles_at_least_one_control(response: CappedResponse, controls: list[CappedResponse]) -> bool:
    return any(not _meaningfully_differs(response, [control]) for control in controls)


def _differs_from_all_controls(response: CappedResponse, controls: list[CappedResponse]) -> bool:
    return all(_meaningfully_differs(response, [control]) for control in controls)


def _boolean_differential_indicator(
    true1: CappedResponse | None,
    true2: CappedResponse | None,
    false1: CappedResponse | None,
    false2: CappedResponse | None,
    controls: list[CappedResponse],
) -> dict | None:
    """Classic boolean-based SQLi signature, evaluated purely on response
    content/shape -- no error string required. See module docstring, fix 1.

    Requires, all independently reproduced (not single-sample):
    - the TRUE probe (`1=1`-style) gives the identical response on both
      attempts, AND that response resembles at least one control (behaves
      like a normal, valid lookup);
    - the FALSE probe (`1=2`-style) gives the identical response on both
      attempts, AND that response differs meaningfully from every control
      (behaves like a lookup for a row that doesn't exist);
    - the TRUE and FALSE responses differ from each other.

    This intentionally does NOT fire on a single content difference between
    one probe and one control -- ordinary application behavior (caching,
    per-request nonces, timestamps) can cause that on its own. Requiring
    the TRUE probe to resemble a control, the FALSE probe to differ from
    every control, reproduction of both, AND a TRUE-vs-FALSE difference
    together is a materially stronger bar, though still not proof of
    exploitability -- reported at lower confidence than an error-based hit.
    """
    if true1 is None or true2 is None or false1 is None or false2 is None:
        return None
    if not controls:
        return None

    true_reproducible = _fingerprint(true1) == _fingerprint(true2)
    false_reproducible = _fingerprint(false1) == _fingerprint(false2)
    if not (true_reproducible and false_reproducible):
        return None

    if _fingerprint(true1) == _fingerprint(false1):
        return None  # no boolean effect observed at all

    true_looks_normal = _resembles_at_least_one_control(true1, controls)
    false_looks_absent = _differs_from_all_controls(false1, controls)
    if not (true_looks_normal and false_looks_absent):
        return None

    return {
        "parameter": _PARAMETER,
        "true_probe": _BOOLEAN_TRUE,
        "false_probe": _BOOLEAN_FALSE,
        "true_status": true1.status_code,
        "false_status": false1.status_code,
        "true_body_sha256": _fingerprint(true1),
        "false_body_sha256": _fingerprint(false1),
        "verification_status": "reproduced_boolean_differential",
    }


def _probe_url(base_url: str, value: str) -> str:
    return query_probe_url(base_url, _PARAMETER, value)


class SQLiScanner(ScannerModule):
    name = "sqli_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        verified_indicators: list[dict] = []
        boolean_indicator: dict | None = None
        probes_attempted = 0
        probes_answered = 0

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            base_url = preferred_query_endpoint(context, _PARAMETER, base_url)

            controls: list[CappedResponse] = []
            control_signatures: set[str] = set()
            for value in _CONTROL_VALUES:
                response = await safe_get(client, _probe_url(base_url, value), follow_redirects=False, context=context)
                if response is not None:
                    controls.append(response)
                    control_signatures.update(_matched_signatures(response))

            # Without a baseline, differential attribution is impossible. Do
            # not turn target instability into a vulnerability finding.
            if not controls:
                return ModuleResult(
                    module_name=self.name,
                    status=ModuleStatus.SUCCESS,
                    raw_data={
                        "parameter": _PARAMETER,
                        "controls_collected": 0,
                        "probes_attempted": 0,
                        "probes_answered": 0,
                        "probes_tested": 0,
                        "verified_indicators": [],
                        "boolean_differential_indicator": None,
                        "verification_status": "not_tested_no_baseline",
                    },
                    summary="SQL injection indicator checks skipped because no control response was available.",
                )

            for probe in _PROBES:
                probes_attempted += 1
                first = await safe_get(client, _probe_url(base_url, probe), follow_redirects=False, context=context)
                if first is None:
                    continue
                probes_answered += 1
                probe_only_signatures = _matched_signatures(first) - control_signatures
                if not probe_only_signatures or not _meaningfully_differs(first, controls):
                    continue

                probes_attempted += 1
                repeated = await safe_get(client, _probe_url(base_url, probe), follow_redirects=False, context=context)
                if repeated is None:
                    continue
                probes_answered += 1
                repeated_signatures = _matched_signatures(repeated) - control_signatures
                reproduced = probe_only_signatures & repeated_signatures
                if not reproduced:
                    continue

                verified_indicators.append(
                    {
                        "parameter": _PARAMETER,
                        "probe": probe,
                        "matched_signatures": sorted(reproduced),
                        "first_status": first.status_code,
                        "repeat_status": repeated.status_code,
                        "first_body_sha256": _fingerprint(first),
                        "repeat_body_sha256": _fingerprint(repeated),
                        "verification_status": "reproduced_indicator",
                    }
                )
                if context.report_detail:
                    await context.report_detail(
                        f"Reproducible SQLi indicator on parameter '{_PARAMETER}': "
                        f"{', '.join(sorted(reproduced))}"
                    )

            # Boolean-pair (content-only, no-error-required) check -- fix 1.
            # Run regardless of whether an error-based indicator already
            # fired: they're different evidence for potentially different
            # injectable parameters/paths, and this module only has one
            # parameter/path today, but keeping them independent avoids an
            # early-exit assumption that would break if that changes later.
            probes_attempted += 4
            true1 = await safe_get(client, _probe_url(base_url, _BOOLEAN_TRUE), follow_redirects=False, context=context)
            false1 = await safe_get(client, _probe_url(base_url, _BOOLEAN_FALSE), follow_redirects=False, context=context)
            true2 = await safe_get(client, _probe_url(base_url, _BOOLEAN_TRUE), follow_redirects=False, context=context)
            false2 = await safe_get(client, _probe_url(base_url, _BOOLEAN_FALSE), follow_redirects=False, context=context)
            probes_answered += sum(1 for r in (true1, false1, true2, false2) if r is not None)
            boolean_indicator = _boolean_differential_indicator(true1, true2, false1, false2, controls)
            if boolean_indicator and context.report_detail:
                await context.report_detail(
                    f"Reproducible boolean-based SQLi indicator on parameter '{_PARAMETER}' "
                    f"(content-only differential, no error signature)"
                )

        findings: list[FindingCandidate] = []
        if verified_indicators:
            signatures = sorted(
                {signature for indicator in verified_indicators for signature in indicator["matched_signatures"]}
            )
            probes = [indicator["probe"] for indicator in verified_indicators]
            findings.append(
                FindingCandidate(
                    category="sqli_indicator",
                    title="Possible SQL injection indicator (differential, unconfirmed)",
                    description=(
                        f"Probe-specific database error signatures appeared for parameter '{_PARAMETER}', "
                        "were absent from two control responses, and were reproduced. This establishes "
                        "a credible indicator but does not prove exploitability or data access; manual "
                        "verification is still required."
                    ),
                    severity="medium",
                    confidence="medium",
                    verification_status="unconfirmed",
                    evidence=(
                        f"Parameter: {_PARAMETER}; reproduced probes: {probes}; "
                        f"matched signature classes: {signatures}; controls: {len(controls)}"
                    ),
                )
            )

        if boolean_indicator:
            findings.append(
                FindingCandidate(
                    category="sqli_indicator_boolean_based",
                    title="Possible boolean-based SQL injection indicator (content-only, unconfirmed)",
                    description=(
                        f"An always-true condition (`{_BOOLEAN_TRUE}`) injected into parameter "
                        f"'{_PARAMETER}' produced a response resembling a normal, valid lookup, while an "
                        f"always-false condition (`{_BOOLEAN_FALSE}`) produced a distinctly different "
                        "response resembling a lookup for a nonexistent record -- both reproduced on a "
                        "second request. No database error signature was involved; this is a purely "
                        "content-based differential and is inherently weaker evidence than an explicit "
                        "database error, so it is reported at lower confidence. This does not prove data "
                        "was actually extracted or that the difference is caused by SQL evaluation rather "
                        "than some other request-dependent behavior; manual verification is required."
                    ),
                    severity="medium",
                    confidence="low",
                    verification_status="unconfirmed",
                    evidence=(
                        f"Parameter: {_PARAMETER}; true probe: {_BOOLEAN_TRUE!r} (status "
                        f"{boolean_indicator['true_status']}); false probe: {_BOOLEAN_FALSE!r} (status "
                        f"{boolean_indicator['false_status']}); both reproduced on a second request; "
                        f"controls: {len(controls)}"
                    ),
                )
            )

        answered_fraction = (probes_answered / probes_attempted) if probes_attempted else 1.0
        target_unresponsive = answered_fraction < _MIN_ANSWERED_FRACTION_FOR_CONFIDENT_NEGATIVE

        if verified_indicators or boolean_indicator:
            verification_status = "possible_reproduced"
        elif target_unresponsive:
            # Fix 2: a target that silently drops/stalls most injection-shaped
            # requests (WAF, rate-limiter, or genuine network trouble) must
            # not be reported with the same confidence as a target that was
            # actually, fully tested and found clean.
            verification_status = "inconclusive_target_unresponsive"
        else:
            verification_status = "not_detected"

        summary_parts = []
        if verified_indicators:
            summary_parts.append(
                f"{len(verified_indicators)} reproducible differential SQL error indicator(s)"
            )
        if boolean_indicator:
            summary_parts.append("1 reproducible boolean-based content-only indicator")
        if summary_parts:
            summary = "; ".join(summary_parts) + "; manual verification required."
        elif target_unresponsive:
            summary = (
                f"Only {probes_answered}/{probes_attempted} probe request(s) received any response -- "
                "target may be dropping, rate-limiting, or timing out on injection-shaped requests. "
                "Result is inconclusive, not a confirmed clean scan."
            )
        else:
            summary = "No reproducible probe-specific SQL injection indicators observed."

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "parameter": _PARAMETER,
                "controls_collected": len(controls),
                "control_signature_classes": sorted(control_signatures),
                "probes_attempted": probes_attempted,
                "probes_answered": probes_answered,
                # Kept for backward compatibility with anything reading the
                # old field name; now reflects probes actually attempted,
                # not a hardcoded len(_PROBES).
                "probes_tested": probes_attempted,
                "verified_indicators": verified_indicators,
                "boolean_differential_indicator": boolean_indicator,
                "verification_status": verification_status,
            },
            summary=summary,
            findings=findings,
        )
