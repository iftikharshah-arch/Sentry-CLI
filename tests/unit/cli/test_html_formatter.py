"""
Pytest conversion of the round-1 test_html_formatter_manual.py script.
Same synthetic data, same assertions -- as real pytest test functions.
See HANDOFF_cliB_tests.md for what could/couldn't be executed here.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser

import pytest

from app.cli.formatters.html_formatter import HTMLFormatter
from app.cli.models import CLIScanResult
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus


class _NoOpValidatingParser(HTMLParser):
    """Just needs to run through the whole doc without raising."""


def _build_result() -> CLIScanResult:
    findings_dns = [
        FindingCandidate(
            category="dns",
            title="Zone transfer allowed",
            description="AXFR succeeded against ns1.example.com, leaking 42 records.",
            severity="critical",
            evidence="ns1.example.com AXFR response: 42 records dumped",
            confidence="confirmed",
            affected_url="dns://ns1.example.com",
        ),
        FindingCandidate(
            category="dns",
            title="SPF record missing",
            description="No SPF TXT record found for the domain.",
            severity="low",
            confidence="confirmed",
        ),
    ]
    findings_http = [
        FindingCandidate(
            category="http_headers",
            title="Missing Content-Security-Policy header",
            description="Response did not include a CSP header, allowing broader XSS blast radius.",
            severity="medium",
            confidence="confirmed",
            affected_url="https://example.com/",
        ),
        FindingCandidate(
            category="injection",
            title="Reflected input in error page",
            description="A crafted <script>alert(1)</script> payload was reflected unescaped.",
            severity="high",
            evidence="Request: GET /?q=<script>alert(1)</script>\nResponse contained payload verbatim",
            confidence="tentative",
            affected_url="https://example.com/search",
            parameter_name="q",
        ),
    ]
    findings_info = [
        FindingCandidate(
            category="fingerprint",
            title="Server banner disclosed",
            description="Server header revealed nginx/1.24.0.",
            severity="info",
        )
    ]

    module_results = [
        ModuleResult(
            module_name="dns_scanner",
            status=ModuleStatus.SUCCESS,
            summary="Completed DNS enumeration",
            findings=findings_dns,
        ),
        ModuleResult(
            module_name="http_headers_scanner",
            status=ModuleStatus.SUCCESS,
            summary="Completed header analysis",
            findings=findings_http,
        ),
        ModuleResult(
            module_name="fingerprint_scanner",
            status=ModuleStatus.SUCCESS,
            summary="Fingerprinted server",
            findings=findings_info,
        ),
        ModuleResult(
            module_name="port_scanner",
            status=ModuleStatus.FAILURE,
            summary="",
            findings=[],
            error_message="Timed out after 60s",
        ),
    ]

    started = datetime(2026, 8, 17, 10, 0, 0, tzinfo=timezone.utc)
    finished = started + timedelta(seconds=87)

    return CLIScanResult(
        target_value="example.com",
        target_type="domain",
        resolved_ip="93.184.216.34",
        started_at=started,
        finished_at=finished,
        module_results=module_results,
    )


@pytest.fixture
def html_result() -> CLIScanResult:
    return _build_result()


@pytest.fixture
def rendered_html(html_result: CLIScanResult) -> str:
    return HTMLFormatter().render(html_result)


def test_html_parses_without_raising(rendered_html: str) -> None:
    parser = _NoOpValidatingParser()
    parser.feed(rendered_html)
    parser.close()


def test_structural_expectations(rendered_html: str) -> None:
    assert rendered_html.strip().startswith("<!DOCTYPE html>")
    assert "<html" in rendered_html and "</html>" in rendered_html
    assert "<style>" in rendered_html  # inline CSS present
    assert "<script" not in rendered_html.lower()  # no JS, per spec
    assert "cdn." not in rendered_html.lower()
    assert "http://cdn" not in rendered_html.lower()


def test_severity_ordering(rendered_html: str) -> None:
    idx_critical = rendered_html.index("Zone transfer allowed")
    idx_low = rendered_html.index("SPF record missing")
    idx_high = rendered_html.index("Reflected input in error page")
    idx_info = rendered_html.index("Server banner disclosed")
    assert idx_critical < idx_high < idx_low
    assert idx_critical < idx_info


def test_html_escaping_of_finding_content(rendered_html: str) -> None:
    assert "<script>alert(1)</script>" not in rendered_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered_html


def test_module_table_shows_failed_module(rendered_html: str) -> None:
    assert "port_scanner" in rendered_html
    assert "Timed out after 60s" in rendered_html
    assert "status-failure" in rendered_html


def test_empty_result_renders_cleanly(empty_scan_result: CLIScanResult) -> None:
    rendered = HTMLFormatter().render(empty_scan_result)
    parser = _NoOpValidatingParser()
    parser.feed(rendered)
    parser.close()
    assert "No findings were reported" in rendered
    assert "No modules were run" in rendered
