"""JSON CVE export renderer -- field-for-field from CVEExportData, no reformatting."""

from dataclasses import asdict

from app.services.cve_export.data_assembler import CVEExportData


def render_json(data: CVEExportData) -> dict:
    return {
        "export_version": "1.0",
        "generated_at": data.generated_at,
        "truncated": data.truncated,
        "disclosure": data.disclosure_text,
        "cves": [asdict(c) for c in data.cves],
    }
