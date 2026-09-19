"""
Pytest conversion of the round-1 test_csv_formatter.py manual script.
Same synthetic data, same assertions -- as real pytest test functions.
See HANDOFF_cliB_tests.md for what could/couldn't be executed here.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone

import pytest

from app.cli.formatters.csv_formatter import CSVFormatter, FIELDNAMES
from app.cli.models import CLIScanResult
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus


def _build_result() -> CLIScanResult:
    dns_result = ModuleResult(
        module_name="dns_scanner",
        status=ModuleStatus.SUCCESS,
        summary="2 findings",
        findings=[
            FindingCandidate(
                category="dns_config",
                title="Missing DMARC record",
                description="No DMARC TXT record found.",
                severity="medium",
                confidence="high",
                affected_url=None,
                parameter_name=None,
            ),
            FindingCandidate(
                category="dns_config",
                title="Open zone transfer",
                description="AXFR succeeded from an unauthenticated client.",
                severity="critical",
                confidence="high",
                affected_url=None,
                parameter_name=None,
            ),
        ],
    )
    header_result = ModuleResult(
        module_name="header_scanner",
        status=ModuleStatus.SUCCESS,
        summary="1 finding",
        findings=[
            FindingCandidate(
                category="security_headers",
                title="Missing Content-Security-Policy",
                description="Response has no CSP header.",
                severity="low",
                confidence="medium",
                affected_url="https://example.com/",
                parameter_name=None,
            ),
        ],
    )
    empty_result = ModuleResult(
        module_name="port_scanner",
        status=ModuleStatus.FAILURE,
        summary="",
        findings=[],
        error_message="timed out",
    )

    return CLIScanResult(
        target_value="example.com",
        target_type="domain",
        resolved_ip="93.184.216.34",
        started_at=datetime(2026, 8, 17, 12, 0, 0, tzinfo=timezone.utc),
        finished_at=datetime(2026, 8, 17, 12, 1, 0, tzinfo=timezone.utc),
        module_results=[dns_result, header_result, empty_result],
    )


@pytest.fixture
def csv_result() -> CLIScanResult:
    return _build_result()


@pytest.fixture
def rendered_csv(csv_result: CLIScanResult) -> str:
    return CSVFormatter().render(csv_result)


def test_formatter_name() -> None:
    assert CSVFormatter().name == "csv"


def test_round_trips_through_csv_reader(rendered_csv: str) -> None:
    reader = csv.reader(io.StringIO(rendered_csv))
    rows = list(reader)
    header, *data_rows = rows
    assert header == FIELDNAMES
    assert len(data_rows) == 3


def test_module_column_correctness(rendered_csv: str) -> None:
    reader = csv.reader(io.StringIO(rendered_csv))
    header, *data_rows = list(reader)
    modules_in_order = [row[0] for row in data_rows]
    assert modules_in_order == ["dns_scanner", "dns_scanner", "header_scanner"]


def test_failed_module_with_zero_findings_contributes_no_rows(rendered_csv: str) -> None:
    reader = csv.reader(io.StringIO(rendered_csv))
    header, *data_rows = list(reader)
    modules_in_order = [row[0] for row in data_rows]
    assert "port_scanner" not in modules_in_order


def test_field_values_by_name(rendered_csv: str) -> None:
    dict_rows = list(csv.DictReader(io.StringIO(rendered_csv)))
    assert dict_rows[1]["title"] == "Open zone transfer"
    assert dict_rows[1]["severity"] == "critical"
    assert dict_rows[2]["module"] == "header_scanner"
    assert dict_rows[2]["affected_url"] == "https://example.com/"
    assert dict_rows[0]["parameter_name"] == ""  # None -> empty CSV field


def test_empty_scan_result_produces_header_only(empty_scan_result: CLIScanResult) -> None:
    rendered = CSVFormatter().render(empty_scan_result)
    reader = csv.reader(io.StringIO(rendered))
    rows = list(reader)
    assert rows[0] == FIELDNAMES
    assert len(rows) == 1
