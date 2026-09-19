from types import SimpleNamespace

from app.services.report_generation.pdf_renderer import _render_reportlab_pdf


def test_reportlab_fallback_produces_a_real_pdf():
    data = SimpleNamespace(
        scan=SimpleNamespace(
            id="scan-123",
            status="COMPLETED",
            completed_at=None,
        ),
        target_value="example.com",
        target_type="domain",
        resolved_ip="203.0.113.10",
        initiating_username="analyst",
        duration_seconds=42,
        risk_overall_score=8.2,
        risk_band="High",
        all_findings_flat=[
            {
                "severity": "high",
                "title": "Example finding",
                "description": "A sufficiently long description that must wrap inside the PDF page.",
                "evidence": "Observed response header",
            }
        ],
        ports=[{"port": 443, "protocol": "tcp", "service": "https"}],
        services=[{"port": 443, "service": "https", "version": "1.2"}],
        technologies=[{"name": "nginx", "version": "1.2.3", "category": "server"}],
        cves=[{"cve_id": "CVE-2025-12345", "cvss_score": 8.2, "confidence": "HIGH", "description": "Example CVE"}],
        recommendations=[{"text": "Apply the supported update and verify with a new scan."}],
    )

    payload = _render_reportlab_pdf(data)

    assert payload.startswith(b"%PDF-")
    assert len(payload) > 1_000
