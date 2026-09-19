"""
Formatter registry -- deliberately flat, same pattern as
app/engine/scanners/registry.py. Adding a formatter means one import +
one dict entry here. No branching logic anywhere else depends on which
formatters exist. Only the Phase-0/gatekeeper owner edits this file --
individual formatter authors add their own formatter file and hand the
one-line registration to the gatekeeper, exactly like scanner authors
did for MODULE_EXECUTION_ORDER/REGISTRY.
"""

from app.cli.formatters.base import OutputFormatter
from app.cli.formatters.csv_formatter import CSVFormatter
from app.cli.formatters.html_formatter import HTMLFormatter
from app.cli.formatters.json_formatter import JSONFormatter
from app.cli.formatters.junit_formatter import JUnitFormatter
from app.cli.formatters.markdown_formatter import MarkdownFormatter
from app.cli.formatters.sarif_formatter import SARIFFormatter

FORMATTER_REGISTRY: dict[str, OutputFormatter] = {
    "json": JSONFormatter(),
    "sarif": SARIFFormatter(),
    "html": HTMLFormatter(),
    "csv": CSVFormatter(),
    "markdown": MarkdownFormatter(),
    "junit": JUnitFormatter(),
}
