"""JUnit XML formatter -- the format most CI systems (GitHub Actions,
GitLab CI, Jenkins) already know how to parse and render as a test
report, without needing a dedicated SARIF/security-scanning integration.

Uses stdlib xml.etree.ElementTree only -- no new dependency.

## Structure

One <testsuite> per module (name = module_name, attributes: tests,
failures, errors, time="0" -- this scanner doesn't track per-module
wall time separately from the overall scan window, so time is left at
"0" rather than fabricated). One <testcase> per finding within that
module's <testsuite>, plus special-cased testcases described below.

## Failure-threshold mapping (there's no single right answer -- see
## sarif_formatter.py's severity->level docstring for the same kind of
## judgment call made there)

A finding becomes a <failure> only if its severity is "high" or
"critical"; "medium"/"low"/"info" findings become *passing* testcases
whose full detail (severity, category, description, affected_url,
parameter_name) is preserved in <system-out> rather than silently
dropped.

Rationale: this mirrors the same high/critical-is-the-blocking-tier
convention already established twice elsewhere in this codebase --
app/cli/formatters/sarif_formatter.py collapses high/critical to
SARIF's "error" level, and app/cli/exit_codes.py's own docstring
frames high/critical as the tier a CI gate cares about failing on.
A JUnit viewer's headline signal (red X vs green check) should agree
with what --fail-on high would already treat as build-breaking, or a
team gets two disagreeing CI integrations (a red JUnit tab next to a
green exit code, or vice versa) which is worse than either alone.
Lower severities are real information a reviewer may still want, so
they're not discarded -- they're just not the thing that turns the
suite red.

## Zero-finding modules

A module with zero findings still produces a <testsuite> containing
exactly one passing <testcase name="no_findings">. An empty
<testsuite tests="0"> renders in most CI JUnit viewers as "no tests
ran" (a gap/error signal) rather than "this module ran and found
nothing" (a real, positive result) -- those are different facts and
collapsing them would misrepresent a clean module as an untested one.

## Module status (failure/error at the ScannerModule level, distinct
## from a finding-level <failure>)

A module whose own ModuleStatus is FAILURE (the module itself errored
out -- see app/cli/exit_codes.py's "every module failed" handling for
the parallel concern at the whole-scan level) is rendered as a JUnit
<error> testcase (not <failure> -- JUnit's own convention reserves
<error> for "the test itself couldn't run/completed abnormally" vs.
<failure> for "the test ran and found something wrong", which maps
cleanly onto "the module crashed" vs. "the module found a real
high/critical finding").

## Fingerprint

GATEKEEPER NOTE (added during round-2 integration, not part of the
original Session B submission): the round-2 prompt for this formatter
said fingerprinting was mandatory ("use it directly... this is no
longer optional/stubbed"), but the submitted file didn't wire it in.
Added here rather than sent back, since the real fingerprint.py file
was already available -- each finding testcase's <system-out> now
includes a `fingerprint: ...` line (alongside severity/category/etc.),
via `app.cli.fingerprint.fingerprint_for`. Not used as the `name` or
`classname` attribute (those stay human-readable per
`_finding_testcase_name` above) -- the fingerprint is supplementary
identity information for tooling that wants to correlate across runs,
not the primary display label a person reads in a CI UI.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET

from app.cli.fingerprint import fingerprint_for
from app.cli.formatters.base import OutputFormatter
from app.cli.models import CLIScanResult
from app.engine.scanners.base import ModuleStatus

# Matches sarif_formatter.py's/exit_codes.py's shared convention: high
# and critical are the "blocking" tier.
_FAILURE_SEVERITIES = {"high", "critical"}

# raw_data (round 3, Prompt 1) is per-module, not per-finding, so it
# doesn't belong on any individual <testcase>. JUnit's <properties>
# element -- a documented, standard child of <testsuite>, meant for
# exactly this kind of "metadata about the suite as a whole" -- is the
# extension point used here, as one <property name="raw_data"
# value="..."/> per suite, rather than <system-out> (already used
# per-testcase above for finding detail, and less clearly "structured
# metadata" than "captured text output"). Per the JUnit XML convention
# most parsers expect, <properties> is placed as the FIRST child of
# <testsuite>, before any <testcase> elements.
#
# Truncated, same as sarif/html/markdown formatters and for the same
# reason: a deep port_scanner run's raw_data can be very large, and
# unlike those three human-facing formats, a CI JUnit viewer rendering
# a multi-megabyte <properties> value per suite is a real practical
# problem, not just an aesthetic one. json_formatter.py remains the
# one untruncated exposure.
_MAX_LIST_ITEMS = 15


def _truncate_raw_data(value, max_list_items: int = _MAX_LIST_ITEMS):
    if isinstance(value, list):
        truncated = [_truncate_raw_data(item, max_list_items) for item in value[:max_list_items]]
        omitted = len(value) - max_list_items
        if omitted > 0:
            truncated.append(f"... {omitted} more item(s) omitted (truncated for output size) ...")
        return truncated
    if isinstance(value, dict):
        return {k: _truncate_raw_data(v, max_list_items) for k, v in value.items()}
    return value


def _finding_testcase_name(finding) -> str:
    # category + title is usually descriptive enough to be readable in
    # a CI UI's test list without needing to open the finding; falls
    # back to just category if title is somehow empty.
    if finding.title:
        return f"{finding.category}: {finding.title}"
    return finding.category


def _finding_system_out(module_name: str, finding) -> str:
    lines = [
        f"severity: {finding.severity}",
        f"category: {finding.category}",
        f"description: {finding.description}",
    ]
    if finding.affected_url:
        lines.append(f"affected_url: {finding.affected_url}")
    if finding.parameter_name:
        lines.append(f"parameter_name: {finding.parameter_name}")
    if finding.confidence:
        lines.append(f"confidence: {finding.confidence}")
    if finding.rule_id:
        lines.append(f"rule_id: {finding.rule_id}")
    if finding.lifecycle:
        lines.append(f"lifecycle: {finding.lifecycle}")
    lines.append(f"fingerprint: {fingerprint_for(module_name, finding)}")
    return "\n".join(lines)


class JUnitFormatter(OutputFormatter):
    name = "junit"

    def render(self, result: CLIScanResult) -> str:
        testsuites = ET.Element("testsuites")
        testsuites.set("name", "vulnscan")
        testsuites.set("completion_status", result.completion_status)

        total_testcases = 0
        total_failures = 0
        total_errors = 0

        for module_result in result.module_results:
            suite = ET.SubElement(testsuites, "testsuite")
            suite.set("name", module_result.module_name)
            suite.set("time", "0")

            if module_result.raw_data:
                properties = ET.SubElement(suite, "properties")
                prop = ET.SubElement(properties, "property")
                prop.set("name", "raw_data")
                prop.set(
                    "value",
                    json.dumps(_truncate_raw_data(module_result.raw_data), default=str),
                )

            suite_failures = 0
            suite_errors = 0

            if module_result.status == ModuleStatus.FAILURE:
                # The module itself errored out -- represent that as a
                # single <error> testcase rather than pretending the
                # module produced zero findings cleanly.
                error_case = ET.SubElement(suite, "testcase")
                error_case.set("name", "module_execution")
                error_case.set("classname", module_result.module_name)
                error_el = ET.SubElement(error_case, "error")
                error_el.set(
                    "message", module_result.error_message or "Module failed to run"
                )
                error_el.text = module_result.error_message or ""
                suite_errors += 1

            if not module_result.findings:
                if module_result.status != ModuleStatus.FAILURE:
                    # Zero findings, module ran fine -- one explicit
                    # passing testcase so this doesn't render as "no
                    # tests" (see module docstring).
                    ok_case = ET.SubElement(suite, "testcase")
                    ok_case.set("name", "no_findings")
                    ok_case.set("classname", module_result.module_name)
            else:
                for finding in module_result.findings:
                    testcase = ET.SubElement(suite, "testcase")
                    testcase.set("name", _finding_testcase_name(finding))
                    testcase.set("classname", module_result.module_name)

                    system_out = ET.SubElement(testcase, "system-out")
                    system_out.text = _finding_system_out(module_result.module_name, finding)

                    if finding.severity in _FAILURE_SEVERITIES:
                        failure_el = ET.SubElement(testcase, "failure")
                        failure_el.set("message", finding.title or finding.category)
                        failure_el.set("type", finding.severity)
                        failure_el.text = finding.description or ""
                        suite_failures += 1

            suite_testcase_count = len(suite.findall("testcase"))
            suite.set("tests", str(suite_testcase_count))
            suite.set("failures", str(suite_failures))
            suite.set("errors", str(suite_errors))

            total_testcases += suite_testcase_count
            total_failures += suite_failures
            total_errors += suite_errors

        # Root-level "tests" is the sum of every child <testsuite>'s
        # "tests" (i.e. actual <testcase> count, including the
        # synthetic no_findings/module_execution cases) -- NOT
        # len(result.all_findings). Those two numbers legitimately
        # differ (a clean or a failed module contributes a testcase
        # with no underlying finding), and standard JUnit consumers
        # expect a <testsuites> root's aggregate attributes to equal
        # the sum of its children's, not an unrelated domain count --
        # a mismatch there reads as a malformed/inconsistent report to
        # some stricter JUnit parsers.
        testsuites.set("tests", str(total_testcases))
        testsuites.set("failures", str(total_failures))
        testsuites.set("errors", str(total_errors))

        # xml.etree doesn't pretty-print by default (Python < 3.9's
        # ET.indent doesn't exist, but this project targets >=3.11 so
        # it's available) -- indent for human-readability, matching
        # every other formatter's use of json.dumps(..., indent=2).
        ET.indent(testsuites, space="  ")

        xml_bytes = ET.tostring(testsuites, encoding="unicode", xml_declaration=False)
        return '<?xml version="1.0" encoding="UTF-8"?>\n' + xml_bytes + "\n"
