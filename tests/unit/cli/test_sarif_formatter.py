"""
Pytest conversion of the round-1 test_sarif_manual.py script. Same
synthetic data, same assertions -- just as real `assert`-based pytest
test functions instead of a printed-PASS/FAIL main(). See
HANDOFF_cliB_tests.md for what could/couldn't be executed in this
sandbox (pytest itself was not installable here -- see that handoff).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from app.cli.formatters.sarif_formatter import SARIFFormatter
from app.cli.models import CLIScanResult
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus


def _build_result() -> CLIScanResult:
    findings_by_module = {
        "xss_scanner": [
            FindingCandidate(
                category="reflected-xss",
                title="Reflected XSS in search parameter",
                description="The 'q' parameter is reflected unescaped into the response HTML.",
                severity="high",
                evidence="<script>alert(1)</script> reflected verbatim",
                confidence="high",
                affected_url="https://example.com/search?q=%3Cscript%3E",
                parameter_name="q",
            ),
            FindingCandidate(
                category="reflected-xss",
                title="Reflected XSS in comment field",
                description="The 'comment' parameter is reflected unescaped into the response HTML.",
                severity="medium",
                confidence="medium",
                affected_url="https://example.com/comments?comment=test",
                parameter_name="comment",
            ),
        ],
        "security_header_scanner": [
            FindingCandidate(
                category="missing-security-headers",
                title="Missing Content-Security-Policy header",
                description="No CSP header was present on the response.",
                severity="low",
                affected_url="https://example.com/",
            ),
        ],
        "sqli_scanner": [
            FindingCandidate(
                category="sql-injection",
                title="Boolean-based blind SQL injection",
                description="The 'id' parameter is vulnerable to boolean-based blind SQLi.",
                severity="critical",
                confidence="high",
                affected_url="https://example.com/product?id=1",
                parameter_name="id",
            ),
        ],
    }

    module_results = [
        ModuleResult(
            module_name=name,
            status=ModuleStatus.SUCCESS,
            summary=f"{len(findings)} finding(s)",
            findings=findings,
        )
        for name, findings in findings_by_module.items()
    ]

    return CLIScanResult(
        target_value="example.com",
        target_type="domain",
        resolved_ip="93.184.216.34",
        started_at=datetime(2026, 8, 17, 12, 0, 0, tzinfo=timezone.utc),
        finished_at=datetime(2026, 8, 17, 12, 2, 30, tzinfo=timezone.utc),
        module_results=module_results,
    )


@pytest.fixture
def sarif_result() -> CLIScanResult:
    return _build_result()


@pytest.fixture
def sarif_doc(sarif_result: CLIScanResult) -> dict:
    rendered = SARIFFormatter().render(sarif_result)
    return json.loads(rendered)


def test_render_produces_valid_json(sarif_result: CLIScanResult) -> None:
    rendered = SARIFFormatter().render(sarif_result)
    json.loads(rendered)  # raises if invalid; no exception == pass


def test_top_level_sarif_structure(sarif_doc: dict) -> None:
    assert sarif_doc["$schema"].endswith("sarif-schema-2.1.0.json")
    assert sarif_doc["version"] == "2.1.0"
    assert isinstance(sarif_doc["runs"], list)
    assert len(sarif_doc["runs"]) == 1


def test_tool_driver_present(sarif_doc: dict) -> None:
    run = sarif_doc["runs"][0]
    assert "driver" in run["tool"]
    assert run["tool"]["driver"]["name"] == "vulnscan"
    assert isinstance(run["tool"]["driver"]["rules"], list)


def test_result_count_matches_finding_count(sarif_doc: dict, sarif_result: CLIScanResult) -> None:
    run = sarif_doc["runs"][0]
    total_findings = sum(len(mr.findings) for mr in sarif_result.module_results)
    assert isinstance(run["results"], list)
    assert len(run["results"]) == total_findings


def test_every_result_rule_id_is_declared(sarif_doc: dict) -> None:
    run = sarif_doc["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    for res in run["results"]:
        assert res["ruleId"] in rule_ids


@pytest.mark.parametrize(
    "title,severity,expected_level",
    [
        ("Boolean-based blind SQL injection", "critical", "error"),
        ("Reflected XSS in search parameter", "high", "error"),
        ("Reflected XSS in comment field", "medium", "warning"),
        ("Missing Content-Security-Policy header", "low", "note"),
    ],
)
def test_severity_to_level_mapping(sarif_doc: dict, title: str, severity: str, expected_level: str) -> None:
    run = sarif_doc["runs"][0]
    level_by_title = {res["properties"]["title"]: res["level"] for res in run["results"]}
    assert level_by_title[title] == expected_level, (
        f"{title}: severity={severity} expected level={expected_level}, "
        f"got {level_by_title[title]}"
    )


def test_locations_populated_from_affected_url(sarif_doc: dict) -> None:
    run = sarif_doc["runs"][0]
    for res in run["results"]:
        if res["properties"]["affected_url"]:
            assert "locations" in res
            uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            assert uri == res["properties"]["affected_url"]


def test_module_attribution_preserved(sarif_doc: dict) -> None:
    run = sarif_doc["runs"][0]
    modules_seen = {res["properties"]["module"] for res in run["results"]}
    assert modules_seen == {"xss_scanner", "security_header_scanner", "sqli_scanner"}
