"""
PDF renderer -- REPORT_SPECIFICATION.md section 3.

UNVERIFIED end-to-end in this sandbox: WeasyPrint is not installable
here (no network access to fetch it, and it has system-level
dependencies -- Cairo, Pango, GDK-Pixbuf -- that this sandbox almost
certainly doesn't have even if the Python package were present). The
Jinja2 TEMPLATE ITSELF (report.html) genuinely was rendered and
verified against realistic mock data, including the empty-state and
confidence-badge-conditional paths -- see the development transcript.
Only the final HTML-to-PDF conversion step (WeasyPrint's own job) is
unverified. This needs a real run in an environment with WeasyPrint's
system dependencies installed before anyone trusts the PDF output.
"""

from io import BytesIO
from pathlib import Path

import jinja2

from app.core.logging import get_logger
from app.services.report_generation.data_assembler import AssembledReportData

logger = get_logger("app.report_generation.pdf")

_TEMPLATES_DIR = Path(__file__).parent / "templates"

_DISCLOSURE_TEXT = (
    "Findings in this report represent what the scanner observed at the time of the scan, "
    "not an absolute guarantee -- network conditions, DNS behavior, and target-side changes "
    "can affect what a scan detects. SQL injection and XSS findings are heuristic indicators, "
    "not exhaustive vulnerability confirmations; each should be manually verified before acting "
    "on it. This tool is for authorized defensive security assessment only."
)


def render_html(data: AssembledReportData) -> str:
    """
    The genuinely-tested half of this module -- separated from PDF
    conversion specifically so the template-rendering logic can be
    exercised and verified independently of WeasyPrint's availability.
    """
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=True,  # user/target-controlled strings (finding titles, evidence, banners) render into
                           # this HTML -- autoescape is a binding requirement here, not a default left as-is.
    )
    template = env.get_template("report.html")
    return template.render(data=data, disclosure_text=_DISCLOSURE_TEXT)


def render_pdf_bytes(data: AssembledReportData) -> bytes:
    """
    Render with ReportLab, which is portable across the supported local
    and container environments and does not depend on GTK/Pango/Cairo.
    `render_html` remains available for HTML export/template validation,
    but PDF download no longer has a native-library failure point.
    """
    return _render_reportlab_pdf(data)


def _render_reportlab_pdf(data: AssembledReportData) -> bytes:
    """Portable PDF renderer requiring no OS-level graphics libraries."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape

    output = BytesIO()
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], alignment=TA_CENTER, spaceAfter=12))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], textColor=colors.HexColor("#164E63"), spaceBefore=12, spaceAfter=6))
    styles.add(ParagraphStyle(name="Small", parent=styles["BodyText"], fontSize=8, leading=10))

    def paragraph(value, style="BodyText"):
        return Paragraph(escape(str(value if value is not None else "N/A")), styles[style])

    def table(rows, widths=None):
        rendered = [[paragraph(cell, "Small") for cell in row] for row in rows]
        result = Table(rendered, colWidths=widths, repeatRows=1, hAlign="LEFT")
        result.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        return result

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawCentredString(A4[0] / 2, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    story = [paragraph("Vulnerability Scan Report", "ReportTitle")]
    story += [paragraph("1. Executive Summary", "Section")]
    total = len(data.all_findings_flat)
    completed = data.scan.completed_at.strftime("%Y-%m-%d %H:%M UTC") if data.scan.completed_at else "unspecified"
    risk = f"{data.risk_overall_score}/10 ({data.risk_band})" if data.risk_overall_score is not None else "not available"
    story += [paragraph(f"A security scan of {data.target_value} was completed on {completed}. It identified {total} finding(s). Overall risk: {risk}.")]

    story += [paragraph("2. Target Information", "Section"), table([
        ["Field", "Value"], ["Target", data.target_value], ["Type", data.target_type],
        ["Resolved IP", data.resolved_ip], ["Initiated by", data.initiating_username],
    ], [45 * mm, 115 * mm])]
    story += [paragraph("3. Scan Metadata", "Section"), table([
        ["Scan ID", "Name", "Status", "Duration"],
        [data.scan.id, getattr(data.scan, "name", None) or "Unnamed scan", data.scan.status,
         f"{data.duration_seconds} seconds" if data.duration_seconds is not None else "N/A"],
    ], [55 * mm, 45 * mm, 30 * mm, 30 * mm])]
    coverage = getattr(data, "scan_coverage", {})
    story += [paragraph("Scan Coverage", "Heading3"), table([
        ["Modules completed", "Modules failed", "Port mode", "TCP ports", "UDP ports", "Authentication"],
        [coverage.get("modules_completed", 0), coverage.get("modules_failed", 0), coverage.get("port_scan_mode", "standard"),
         coverage.get("ports_scanned_tcp", 0), coverage.get("ports_scanned_udp", 0), coverage.get("authentication_scope")],
    ], [28 * mm, 25 * mm, 25 * mm, 22 * mm, 22 * mm, 38 * mm])]
    for limitation in coverage.get("limitations", []):
        story += [paragraph(f"• {limitation}", "Small")]

    story += [paragraph("4. Port Verification and Services", "Section")]
    story += [paragraph("TCP states are based on two independent full-connect attempts. A timeout is reported as filtered/no response, never as confirmed closed.", "Small")]
    state_counts = getattr(data, "raw_module_data", {}).get("port_scanner", {}).get("state_counts", {})
    if state_counts:
        story += [paragraph(
            "Verification totals: " + ", ".join(
                f"{name.replace('_', ' ')}: {count}" for name, count in state_counts.items()
            ),
            "Small",
        )]
    port_rows = [["Port", "Protocol", "Transport", "Application", "Service"]]
    services = {item.get("port"): item for item in data.services}
    for item in data.ports:
        service = services.get(item.get("port"), {})
        port_rows.append([
            item.get("port"), item.get("protocol"), item.get("state"),
            "protocol confirmed" if item.get("application_protocol_confirmed") else "not identified",
            service.get("service") or item.get("service") or "not identified",
        ])
    story += [table(port_rows, [20 * mm, 22 * mm, 52 * mm, 28 * mm, 38 * mm]) if len(port_rows) > 1 else paragraph("No open or uncertain port observations detected.")]

    story += [paragraph("5. Technologies", "Section")]
    tech_rows = [["Technology", "Version", "Category"]] + [[t.get("name"), t.get("version") or "unknown", t.get("category")] for t in data.technologies]
    story += [table(tech_rows, [60 * mm, 45 * mm, 55 * mm]) if len(tech_rows) > 1 else paragraph("No technologies detected.")]

    story += [PageBreak(), paragraph("6. Vulnerability Findings", "Section")]
    if not data.all_findings_flat:
        story += [paragraph("No vulnerabilities found.")]
    for finding in data.all_findings_flat:
        story += [paragraph(f"{str(finding.get('severity', 'unknown')).upper()}: {finding.get('title')}", "Heading3")]
        story += [paragraph(finding.get("description") or "No description captured.")]
        if finding.get("evidence"):
            story += [paragraph(f"Evidence: {finding.get('evidence')}", "Small")]
        story += [Spacer(1, 3 * mm)]

    story += [paragraph("7. CVEs", "Section")]
    cve_rows = [["CVE", "CVSS", "Confidence", "Description"]] + [[c.get("cve_id"), c.get("cvss_score") or "N/A", c.get("confidence") or "N/A", c.get("description") or ""] for c in data.cves]
    story += [table(cve_rows, [32 * mm, 20 * mm, 28 * mm, 80 * mm]) if len(cve_rows) > 1 else paragraph("No CVEs matched.")]

    story += [paragraph("8. Recommendations", "Section")]
    for index, recommendation in enumerate(data.recommendations, start=1):
        story += [paragraph(f"{index}. {recommendation.get('text', '')}")]
    story += [Spacer(1, 6 * mm), paragraph(_DISCLOSURE_TEXT, "Small")]

    doc = SimpleDocTemplate(output, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm, title="Vulnerability Scan Report")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()
