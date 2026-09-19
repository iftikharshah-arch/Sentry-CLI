"""
Non-destructive OS command-injection scanner (Claude 4 assignment).

Detection strategy (evidence-first, two independent techniques, in order
of preference):

1. Marker-based (high confidence). Injects a unique random token via an
   `echo <token>` command behind common shell metacharacters (;, |, &&,
   &, backtick, $(), newline). If the token appears in the response AND
   the raw payload string (including the metacharacters) does NOT appear
   verbatim, that rules out simple input reflection: the metacharacters
   must have been interpreted by a shell for the token to appear on its
   own. Reproduced with a second, independently-tokened request before
   being reported as confirmed.

2. Time-based blind (medium confidence, fallback only). Injects a
   `sleep <n>` command behind the same separators. If the response is
   reproducibly and substantially slower than an established baseline,
   this is reported as a likely-but-unconfirmed indicator -- pure timing
   signals are noisier than the marker technique (network/target jitter,
   throttling, naturally slow endpoints), so this path never claims
   "confirmed" and always sets manual_verification_required=True. Timing
   is only attempted for a path/parameter where the marker technique
   found nothing, since a confirmed marker hit already answers the
   question.

Only `echo` and `sleep` are ever executed. No destructive, state-changing,
credential-dumping, or persistence-oriented commands are used, and no
command is chained in a way that could plausibly alter target state.

Gatekeeper Phase 2 change (see HANDOFF_claude1_injection_scanners.md and
HANDOFF_gatekeeper_phase2.md): Claude #1 confirmed marker_probes_sent /
time_probes_sent counted probe *attempts*, not probe *responses* --
`marker_probes += 1` happened unconditionally before the safe_get call,
same as the confirmed sqli_scanner.py bug. Fixed by tracking
`*_probes_answered` separately and reporting `verification_status =
"inconclusive_target_unresponsive"` (distinct from a genuine
"not_detected") when fewer than half of attempted probes got any response
at all and nothing was confirmed/likely -- see sqli_scanner.py's docstring
for the identical reasoning and fixture evidence that motivated this.
"""

from __future__ import annotations

import secrets
import time
from urllib.parse import urlencode

from app.engine.endpoint_inventory import crawler_paths
from app.engine.scanners.base import (
    FindingCandidate,
    ModuleResult,
    ModuleStatus,
    ScanContext,
    ScannerModule,
)
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect

# Candidate parameter names. Deliberately scoped to functionality that
# realistically shells out on the backend (diagnostics/lookup/exec-style
# params) rather than reusing a generic CRUD 'id' parameter, which is a
# poor command-injection candidate and would mostly waste probes.
_PARAMETERS = ("cmd", "command", "exec", "ping", "host", "ip", "domain", "target")

# (label, template). {cmd} is substituted with the shell command to run.
# 'vscan' is a harmless leading token so the parameter still carries some
# plausible-looking value ahead of the injected separator.
_SEPARATORS = (
    ("semicolon", "vscan; {cmd}"),
    ("pipe", "vscan| {cmd}"),
    ("and_and", "vscan&& {cmd}"),
    ("background", "vscan& {cmd}"),
    ("backtick", "vscan`{cmd}`"),
    ("subshell", "vscan$({cmd})"),
    ("newline", "vscan\n{cmd}"),
)

_DELAY_SECONDS = 5  # comfortably inside SCANNER_HTTP_TIMEOUT_SECONDS (10s default)
_TIME_SEPARATOR_LIMIT = 4  # bound request volume spent on the noisier timing technique
_SOFT_DEADLINE_SECONDS = 45  # leave headroom under SCAN_MODULE_TIMEOUT_SECONDS (60s default)
_MAX_PRIOR_PATHS = 3


def _normalize_path(path: str) -> str:
    return path if path.startswith("/") else f"/{path}"


def _probe_url(base_url: str, path: str, parameter: str, value: str) -> str:
    return f"{base_url}{_normalize_path(path)}?{urlencode({parameter: value})}"


def _is_reflection(text: str, *fragments: str) -> bool:
    """
    True if any fragment appears in `text` -- as-sent, or with its spaces
    swapped for the '+' / '%20' forms a page could plausibly show if it
    echoes back the raw (still-encoded) query string rather than the
    decoded parameter value. A page that merely reflects our input back
    (in any of these encodings) is not evidence of command execution, and
    a marker match must be rejected as inconclusive when this is true --
    regardless of encoding, this must never be reported as confirmed.
    """
    for fragment in fragments:
        plus_form = fragment.replace(" ", "+")
        percent_form = fragment.replace(" ", "%20")
        if fragment in text or plus_form in text or percent_form in text:
            return True
    return False


def _discovered_paths(context: ScanContext) -> list[str]:
    """
    Reuse endpoints already found by directory_scanner / sensitive_file_scanner
    (per SHARED_CONTEXT "existing results should be reused") instead of
    re-discovering paths. Bounded so this stays a light supplement, not a
    second directory scan.
    """
    paths: list[str] = []
    for module_name in ("directory_scanner", "sensitive_file_scanner"):
        result = context.prior_results.get(module_name)
        if result is None:
            continue
        for entry in result.raw_data.get("found", []):
            path = entry.get("path")
            if path and path not in paths:
                paths.append(path)
    for path in crawler_paths(context, _MAX_PRIOR_PATHS):
        if path not in paths:
            paths.append(path)
    return paths[:_MAX_PRIOR_PATHS]


class CommandInjectionScanner(ScannerModule):
    name = "command_injection_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        start = time.monotonic()

        confirmed: list[dict] = []
        likely: list[dict] = []
        marker_probes = 0
        marker_probes_answered = 0
        time_probes = 0
        time_probes_answered = 0
        deadline_hit = False

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)

            # Shared timing baseline (two harmless requests against the
            # root path), reused for every timing check below rather than
            # re-measured per parameter/path -- one target, one baseline
            # latency profile, per the token/context-efficiency rule.
            baseline_responses: list[CappedResponse] = []
            for control_value in ("vscan-control-1", "vscan-control-2"):
                response = await safe_get(
                    client,
                    _probe_url(base_url, "", "vscan_probe", control_value),
                    follow_redirects=False,
                    context=context,
                )
                if response is not None:
                    baseline_responses.append(response)
            baseline_max = max((r.elapsed_seconds for r in baseline_responses), default=0.0)
            time_threshold = max(baseline_max + 3.0, 4.0)

            targets: list[tuple[str, str]] = [("", parameter) for parameter in _PARAMETERS]
            for path in _discovered_paths(context):
                targets.append((path, "id"))

            for path, parameter in targets:
                if time.monotonic() - start > _SOFT_DEADLINE_SECONDS:
                    deadline_hit = True
                    break

                marker_hit = False
                for label, template in _SEPARATORS:
                    if time.monotonic() - start > _SOFT_DEADLINE_SECONDS:
                        deadline_hit = True
                        break

                    token = secrets.token_hex(8)
                    cmd = f"echo {token}"
                    payload = template.format(cmd=cmd)
                    marker_probes += 1
                    first = await safe_get(
                        client,
                        _probe_url(base_url, path, parameter, payload),
                        follow_redirects=False,
                        context=context,
                    )
                    if first is not None:
                        marker_probes_answered += 1
                    if first is None or token not in first.text:
                        continue
                    if _is_reflection(first.text, payload, cmd):
                        continue

                    token2 = secrets.token_hex(8)
                    cmd2 = f"echo {token2}"
                    payload2 = template.format(cmd=cmd2)
                    marker_probes += 1
                    repeated = await safe_get(
                        client,
                        _probe_url(base_url, path, parameter, payload2),
                        follow_redirects=False,
                        context=context,
                    )
                    if repeated is not None:
                        marker_probes_answered += 1
                    if repeated is None or token2 not in repeated.text:
                        continue
                    if _is_reflection(repeated.text, payload2, cmd2):
                        continue

                    confirmed.append(
                        {
                            "path": path,
                            "parameter": parameter,
                            "separator": label,
                            "payload_template": template,
                            "verification_status": "confirmed",
                        }
                    )
                    marker_hit = True
                    break  # one confirmed separator per path/parameter is sufficient evidence

                if marker_hit or deadline_hit:
                    continue

                # Timing fallback only when the marker technique found
                # nothing for this path/parameter -- a confirmed marker
                # hit already answers the question, and timing is strictly
                # noisier evidence.
                for label, template in _SEPARATORS[:_TIME_SEPARATOR_LIMIT]:
                    if time.monotonic() - start > _SOFT_DEADLINE_SECONDS:
                        deadline_hit = True
                        break

                    payload = template.format(cmd=f"sleep {_DELAY_SECONDS}")
                    time_probes += 1
                    first = await safe_get(
                        client,
                        _probe_url(base_url, path, parameter, payload),
                        follow_redirects=False,
                        context=context,
                    )
                    if first is not None:
                        time_probes_answered += 1
                    if first is None or first.elapsed_seconds < time_threshold:
                        continue

                    time_probes += 1
                    repeated = await safe_get(
                        client,
                        _probe_url(base_url, path, parameter, payload),
                        follow_redirects=False,
                        context=context,
                    )
                    if repeated is not None:
                        time_probes_answered += 1
                    if repeated is None or repeated.elapsed_seconds < time_threshold:
                        continue

                    likely.append(
                        {
                            "path": path,
                            "parameter": parameter,
                            "separator": label,
                            "payload_template": template,
                            "delay_seconds_requested": _DELAY_SECONDS,
                            "observed_seconds": [
                                round(first.elapsed_seconds, 2),
                                round(repeated.elapsed_seconds, 2),
                            ],
                            "baseline_max_seconds": round(baseline_max, 2),
                            "verification_status": "likely_reproduced",
                        }
                    )
                    break

        findings: list[FindingCandidate] = []
        for item in confirmed:
            affected_url = base_url + _normalize_path(item["path"])
            findings.append(
                FindingCandidate(
                    category="command_injection",
                    title=f"OS command injection confirmed via '{item['parameter']}' parameter",
                    description=(
                        f"Injecting an `echo <token>` command behind a '{item['separator']}' shell "
                        f"metacharacter into parameter '{item['parameter']}' at {affected_url} "
                        "caused a unique token to appear in the response, while the raw payload "
                        "string (including the shell metacharacters) did not appear verbatim -- "
                        "indicating the metacharacters were interpreted by a shell rather than "
                        "reflected as literal input. Reproduced with a second, independent token "
                        "on a follow-up request."
                    ),
                    severity="critical",
                    evidence=(
                        f"Parameter: {item['parameter']}; separator: {item['separator']} "
                        f"('{item['payload_template']}'); token echoed back on two independent "
                        "requests, raw payload not present verbatim in either response."
                    ),
                    confidence="high",
                    verification_status="confirmed",
                    finding_type="vulnerability",
                    manual_verification_required=False,
                    detection_method=(
                        "Non-destructive marker injection (echo) with non-verbatim-reflection "
                        "check and independent-token reproduction"
                    ),
                    affected_url=affected_url,
                    parameter_name=item["parameter"],
                    request_evidence={
                        "method": "GET",
                        "parameter": item["parameter"],
                        "separator": item["separator"],
                    },
                    response_evidence={"marker_reproduced": True},
                    root_cause_key=f"command_injection_scanner:{item['parameter']}:{item['separator']}",
                )
            )
        for item in likely:
            affected_url = base_url + _normalize_path(item["path"])
            findings.append(
                FindingCandidate(
                    category="command_injection_indicator",
                    title=(
                        f"Possible blind OS command injection via '{item['parameter']}' "
                        "parameter (timing, unconfirmed)"
                    ),
                    description=(
                        f"Injecting a `sleep {item['delay_seconds_requested']}` command behind a "
                        f"'{item['separator']}' shell metacharacter into parameter "
                        f"'{item['parameter']}' at {affected_url} reproducibly delayed the "
                        f"response to {item['observed_seconds']} seconds, versus a baseline of "
                        f"up to {item['baseline_max_seconds']} seconds. This is a credible timing "
                        "indicator but, unlike the marker-based check, cannot rule out a "
                        "coincidentally slow endpoint or unrelated backend latency; manual "
                        "verification is required before treating this as confirmed."
                    ),
                    severity="high",
                    evidence=(
                        f"Parameter: {item['parameter']}; separator: {item['separator']}; "
                        f"observed delays: {item['observed_seconds']}s "
                        f"(baseline max {item['baseline_max_seconds']}s)"
                    ),
                    confidence="medium",
                    verification_status="likely_reproduced",
                    finding_type="vulnerability",
                    manual_verification_required=True,
                    detection_method=(
                        "Differential time-based blind injection (sleep) with reproduction against "
                        "baseline latency"
                    ),
                    affected_url=affected_url,
                    parameter_name=item["parameter"],
                    request_evidence={
                        "method": "GET",
                        "parameter": item["parameter"],
                        "separator": item["separator"],
                    },
                    response_evidence={
                        "observed_seconds": item["observed_seconds"],
                        "baseline_max_seconds": item["baseline_max_seconds"],
                    },
                    root_cause_key=f"command_injection_scanner:{item['parameter']}:{item['separator']}:timing",
                )
            )

        total_probes_attempted = marker_probes + time_probes
        total_probes_answered = marker_probes_answered + time_probes_answered
        answered_fraction = (
            (total_probes_answered / total_probes_attempted) if total_probes_attempted else 1.0
        )
        # Fix (see module docstring / HANDOFF_claude1_injection_scanners.md,
        # "command_injection_scanner has the analogous defect by
        # construction"): a target that silently drops/stalls most
        # injection-shaped requests must not be reported identically to a
        # target that was actually, fully tested and found clean.
        target_unresponsive = answered_fraction < 0.5 and not (confirmed or likely)
        if confirmed:
            overall_verification_status = "confirmed"
        elif likely:
            overall_verification_status = "likely_reproduced"
        elif target_unresponsive:
            overall_verification_status = "inconclusive_target_unresponsive"
        else:
            overall_verification_status = "not_detected"

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "parameters_checked": list(_PARAMETERS),
                "prior_paths_checked": _discovered_paths(context),
                "marker_probes_sent": marker_probes,
                "marker_probes_attempted": marker_probes,
                "marker_probes_answered": marker_probes_answered,
                "time_probes_sent": time_probes,
                "time_probes_attempted": time_probes,
                "time_probes_answered": time_probes_answered,
                "confirmed_indicators": confirmed,
                "likely_indicators": likely,
                "baseline_max_seconds": round(baseline_max, 2),
                "time_delay_threshold_seconds": round(time_threshold, 2),
                "soft_deadline_hit": deadline_hit,
                "verification_status": overall_verification_status,
            },
            summary=(
                f"{len(confirmed)} confirmed command-injection finding(s), {len(likely)} "
                "timing-based indicator(s) requiring manual verification."
                if confirmed or likely
                else (
                    f"Only {total_probes_answered}/{total_probes_attempted} probe request(s) received "
                    "any response -- target may be dropping, rate-limiting, or timing out on "
                    "injection-shaped requests. Result is inconclusive, not a confirmed clean scan."
                    if target_unresponsive
                    else "No command-injection indicators observed across tested parameters."
                )
            ),
            findings=findings,
        )
