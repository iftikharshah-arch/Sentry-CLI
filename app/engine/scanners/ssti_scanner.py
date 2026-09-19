"""Non-executing, differential Server-Side Template Injection indicator scanner.

Strategy: submit harmless arithmetic expressions in each of several template
engines' native syntax (Jinja2/Twig/Nunjucks, ERB, FreeMarker, Smarty, Razor,
Velocity). If the target evaluates a payload server-side, the numeric product
appears in the response in place of the payload; if the target merely reflects
input (the common case, and NOT evidence of SSTI), the literal payload text
appears verbatim instead. A finding requires: the literal payload absent from
the response, the computed product present, the product absent from two
control responses, and reproduction on a second request. No code execution,
OS command, or file-read payloads are ever sent -- this module never attempts
RCE, it only distinguishes "evaluated" from "reflected".
"""

from __future__ import annotations

import hashlib
import secrets
from app.engine.endpoint_inventory import preferred_query_endpoint, query_probe_url

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect


_PARAMETER = "q"
_CONTROL_VALUES = ("vscan-control-7f3d", "ordinary-search-term")


def _rand_operand() -> int:
    # Two-digit range: large enough that the product is not a "famous"
    # SSTI test value (e.g. 49 from 7*7) a WAF/cache might special-case,
    # small enough to stay a short, unambiguous substring to search for.
    return 23 + secrets.randbelow(66)  # 23..88


def _dialects() -> dict[str, tuple[str, int]]:
    """Returns {engine_label: (payload, expected_product)}, freshly randomized
    per call so each scan run uses unique, non-guessable operands."""
    dialects: dict[str, tuple[str, int]] = {}
    specs = {
        # Shares syntax across several engines; a hit only identifies the
        # family, not which specific engine, and that's reflected in the
        # finding wording rather than over-claimed.
        "jinja2_twig_nunjucks_django": "{{{{{expr}}}}}",
        "erb_ruby_slim": "<%= {expr} %>",
        "freemarker": "${{{expr}}}",
        "smarty": "{{{expr}}}",
        "razor_dotnet": "@({expr})",
        "velocity": "#set($vscanx={expr})$vscanx",
    }
    for label, template in specs.items():
        a, b = _rand_operand(), _rand_operand()
        expr = f"{a}*{b}"
        payload = template.format(expr=expr)
        dialects[label] = (payload, a * b)
    return dialects


def _fingerprint(response: CappedResponse) -> str:
    return hashlib.sha256(response.text.encode("utf-8", errors="replace")).hexdigest()


def _url(base_url: str, value: str) -> str:
    return query_probe_url(base_url, _PARAMETER, value)


def _evaluated_not_reflected(response: CappedResponse | None, payload: str, product: int) -> bool:
    """True only when the response shows the *computed result* and does NOT
    contain the raw payload text -- i.e. server-side evaluation, not an echo."""
    if response is None or response.truncated:
        return False
    text = response.text
    return payload not in text and str(product) in text


class SSTIScanner(ScannerModule):
    name = "ssti_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        dialects = _dialects()
        confirmed: list[dict] = []
        # Dialects where safe_get() itself returned None (network-level
        # timeout/transport error), as distinct from a request that
        # succeeded but showed no evaluation. Without this, a probe that
        # never reached the target was indistinguishable from a probe
        # that reached it and found nothing -- a silent false negative
        # (shared preamble rule 5).
        probe_failed_dialects: list[str] = []

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            base_url = preferred_query_endpoint(context, _PARAMETER, base_url)

            controls: list[CappedResponse] = []
            for value in _CONTROL_VALUES:
                response = await safe_get(client, _url(base_url, value), follow_redirects=False, context=context)
                if response is not None:
                    controls.append(response)

            if not controls:
                return ModuleResult(
                    module_name=self.name,
                    status=ModuleStatus.SUCCESS,
                    raw_data={
                        "parameter": _PARAMETER,
                        "controls_collected": 0,
                        "dialects_tested": 0,
                        "verification_status": "not_tested_no_baseline",
                    },
                    summary="SSTI indicator check skipped because no control response was available.",
                )
            control_text_blob = "\n".join(c.text for c in controls)

            for label, (payload, product) in dialects.items():
                # A product that already appears in the unmodified baseline
                # can't be attributed to this probe -- skip attribution for
                # this dialect rather than risk a false positive (astronomically
                # unlikely given random 2-digit*2-digit products, but cheap to guard).
                if str(product) in control_text_blob:
                    continue

                first = await safe_get(client, _url(base_url, payload), follow_redirects=False, context=context)
                if first is None:
                    probe_failed_dialects.append(label)
                    continue
                if not _evaluated_not_reflected(first, payload, product):
                    continue

                repeated = await safe_get(client, _url(base_url, payload), follow_redirects=False, context=context)
                if repeated is None:
                    probe_failed_dialects.append(label)
                    continue
                if not _evaluated_not_reflected(repeated, payload, product):
                    continue

                confirmed.append(
                    {
                        "engine_family": label,
                        "payload": payload,
                        "expected_product": product,
                        "first_body_sha256": _fingerprint(first),
                        "repeat_body_sha256": _fingerprint(repeated),
                        "verification_status": "reproduced_indicator",
                    }
                )

        findings: list[FindingCandidate] = []
        if confirmed:
            families = [c["engine_family"] for c in confirmed]
            findings.append(
                FindingCandidate(
                    category="ssti_indicator",
                    title="Possible Server-Side Template Injection (arithmetic evaluation, unconfirmed RCE)",
                    description=(
                        f"Parameter '{_PARAMETER}' was submitted with harmless multiplication expressions "
                        f"written in the syntax of the following template-engine famil{'y' if len(families) == 1 else 'ies'}: "
                        f"{', '.join(families)}. In each case the server returned the computed numeric result "
                        "rather than the literal expression text, the result was absent from two control "
                        "responses, and it was reproduced on a second request -- indicating server-side "
                        "expression evaluation rather than simple input reflection. No code execution, file "
                        "access, or OS command payload was sent, so remote code execution is NOT confirmed; "
                        "this is an evaluation indicator that requires manual verification before treating "
                        "it as an exploitable vulnerability."
                    ),
                    severity="high",
                    confidence="medium",
                    verification_status="possible_reproduced",
                    finding_type="ssti_indicator",
                    manual_verification_required=True,
                    detection_method="differential_arithmetic_evaluation",
                    affected_url=base_url,
                    parameter_name=_PARAMETER,
                    evidence=(
                        f"Parameter: {_PARAMETER}; engine famil{'y' if len(families) == 1 else 'ies'} indicated: {families}; "
                        f"per-dialect payload/expected-product pairs and reproduction hashes: {confirmed}; "
                        f"controls: {len(controls)}"
                    ),
                )
            )

        if confirmed:
            verification_status = "possible_reproduced"
        elif probe_failed_dialects:
            verification_status = "not_tested_probe_errors"
        else:
            verification_status = "not_detected"

        if confirmed:
            summary = (
                f"{len(confirmed)} reproducible template-evaluation indicator(s) across "
                f"{', '.join(c['engine_family'] for c in confirmed)}; manual verification required."
            )
        elif probe_failed_dialects:
            summary = (
                "No reproducible server-side template evaluation observed for any tested engine "
                f"syntax, but {len(probe_failed_dialects)}/{len(dialects)} dialect probe(s) "
                f"failed at the network level ({', '.join(probe_failed_dialects)}) and were never "
                "evaluated -- this is NOT a confirmed-clean result for those dialects."
            )
        else:
            summary = "No reproducible server-side template evaluation observed for any tested engine syntax."

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "parameter": _PARAMETER,
                "controls_collected": len(controls),
                "dialects_tested": len(dialects),
                "confirmed_indicators": confirmed,
                "probe_failed_dialects": probe_failed_dialects,
                "verification_status": verification_status,
            },
            summary=summary,
            findings=findings,
        )
