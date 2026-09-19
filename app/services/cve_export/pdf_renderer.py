"""
HTML/PDF CVE export renderer.

UNVERIFIED end-to-end in this sandbox, same as report_generation/
pdf_renderer.py: WeasyPrint is not installable here (no network
access, plus system-level dependencies -- Cairo, Pango, GDK-Pixbuf --
this sandbox almost certainly lacks even if the Python package were
present). render_pdf_bytes() below is unverified.

render_html()'s underlying template (cve_export.html) WAS genuinely
executed and verified in this pass -- jinja2 itself installs and
imports fine here (no DB/ORM dependency, unlike this module or
data_assembler.py, both of which transitively import app.models.cve
via app/models/__init__.py's "import every model" convention). The
verification loaded the template file directly with mirrored
dataclasses standing in for CVEExportData/ExportedCVE (same shape,
not imported from data_assembler.py) and asserted: autoescaping
correctly neutralizes a raw `<script>` payload in a description field
(the actual injection-relevant risk here, since descriptions are
NVD-sourced external text), every None-handling branch (empty CWE
list, null EPSS, all three exploit_available states, the truncation
notice) renders its intended fallback text rather than crashing or
rendering blank. This is real execution evidence for the template's
logic, not just a read-through -- but it did not go through this
module's own render_html() function or the real CVEExportData
dataclass, so a silent field-name drift between data_assembler.py's
ExportedCVE and what this template references (`cve.cve_id`,
`cve.epss_score`, etc.) would not be caught by this verification.
Re-run the same check against the real dataclasses if either file
changes.
"""

from pathlib import Path

import jinja2

from app.core.logging import get_logger
from app.services.cve_export.data_assembler import CVEExportData

logger = get_logger("app.cve_export.pdf")

_TEMPLATES_DIR = Path(__file__).parent / "templates"


def render_html(data: CVEExportData) -> str:
    """
    The genuinely-tested half of this module -- separated from PDF
    conversion specifically so template rendering can be exercised and
    verified independently of WeasyPrint's availability, same
    separation report_generation/pdf_renderer.py already established.
    Also used directly as this feature's "HTML" export format (brief
    item 9) -- not a separate template, the same print-ready HTML
    WeasyPrint would otherwise convert, saved as .html instead.
    """
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=True,  # CVE descriptions/references are external (NVD-sourced) strings -- autoescape
                           # is a binding requirement here, not a default left as-is, same reasoning as
                           # report_generation/pdf_renderer.py.
    )
    template = env.get_template("cve_export.html")
    return template.render(data=data)


def render_pdf_bytes(data: CVEExportData) -> bytes:
    """
    Raises ImportError with a clear message if WeasyPrint (or its
    system dependencies) aren't available -- imported lazily, inside
    the function, specifically so the rest of this package (and its
    tests) can be imported/exercised even without WeasyPrint
    installed. Same convention, same function name, as
    report_generation/pdf_renderer.py::render_pdf_bytes -- caller
    (service.py) is responsible for turning this into a clean 5xx, not
    this function.
    """
    html = render_html(data)
    try:
        import weasyprint
    except ImportError as exc:
        logger.error("weasyprint_not_available", extra={"detail": str(exc)})
        raise ImportError(
            "WeasyPrint is not installed or its system dependencies "
            "(Cairo, Pango, GDK-Pixbuf) are missing. PDF generation "
            "requires these -- see requirements.txt and WeasyPrint's "
            "own installation docs for the OS-level packages needed."
        ) from exc
    return weasyprint.HTML(string=html, base_url=str(_TEMPLATES_DIR)).write_pdf()
