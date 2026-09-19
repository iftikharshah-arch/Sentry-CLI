"""
CVE export service (Claude D, CVE Export).

Deliberately synchronous, unlike report_generation's async
generate-then-poll-then-download flow (app/api/v1/reports.py) --
that pattern exists because scan report generation can be genuinely
slow (WeasyPrint over a large findings table) and depends on a scan
having already finished. A CVE export operates on data that's either
already cached locally or a single fast NVD lookup per CVE (same cost
as opening a CVE's detail page) -- capped at _MAX_EXPORT_CVES, so
worst case is a bounded number of quick lookups, not remotely
comparable to scan generation. Returning the file directly from one
request is simpler and correct for this shape of work; copying the
async pattern here would be process-imitation, not actual need.
"""

from app.repositories.cve_repository import CVERepository
from app.services.cve_export.csv_renderer import render_csv
from app.services.cve_export.data_assembler import assemble
from app.services.cve_export.json_renderer import render_json
from app.services.cve_export.pdf_renderer import render_html, render_pdf_bytes
from app.services.cve_knowledge.service import CVEKnowledgeService

# Comparison (brief item 8) is capped at 5 in the API layer already;
# export (brief item 9) explicitly covers a broader case ("Search
# Results", "Bookmarks" -- both potentially many CVEs), so this is a
# separate, larger cap -- generous enough for a real bookmarks list or
# a page of search results, small enough that a single request can't
# be used to walk NVD's entire dataset one ID at a time.
MAX_EXPORT_CVES = 100


class CVEExportService:
    def __init__(self, session) -> None:
        self.session = session
        self.cve_repo = CVERepository(session)
        self.knowledge_service = CVEKnowledgeService(session)

    async def export(self, cve_ids: list[str], fmt: str) -> tuple[bytes | str, str]:
        """Returns (content, media_type). Raises ImportError (propagated
        from pdf_renderer) if fmt == "pdf" and WeasyPrint isn't available
        -- the API layer turns that into a clean error response."""
        truncated = len(cve_ids) > MAX_EXPORT_CVES
        ids_to_export = cve_ids[:MAX_EXPORT_CVES]

        rows = []
        for cve_id in ids_to_export:
            row = await self.knowledge_service.get_or_fetch_cve_row(cve_id)
            if row is not None:
                rows.append(row)
        # CVE IDs that resolve to nothing (typo'd, or genuinely don't
        # exist) are silently skipped rather than failing the whole
        # export -- consistent with compare()'s not_found handling in
        # cve_knowledge/service.py, which reports partial results
        # rather than erroring an entire batch over one bad ID. Export
        # has no equivalent "not_found" field to report through (a
        # file has no structured error channel for CSV/PDF), so this
        # is disclosed in the docstring here rather than silently
        # different behavior with no explanation anywhere.

        data = assemble(rows, truncated=truncated)

        if fmt == "json":
            import json as json_module

            return json_module.dumps(render_json(data), indent=2), "application/json"
        if fmt == "csv":
            return render_csv(data), "text/csv"
        if fmt == "html":
            return render_html(data), "text/html"
        if fmt == "pdf":
            return render_pdf_bytes(data), "application/pdf"

        raise ValueError(f"Unsupported export format: {fmt}")  # unreachable if the route's Query pattern is respected
