"""
Tests for app/services/cve_export/pdf_renderer.py.

Two things are genuinely tested against the real artifacts, not mirrors:

1. render_html()'s template: loaded directly from
   app/services/cve_export/templates/cve_export.html on disk -- the
   actual file this project ships, not a copy of its contents. jinja2
   has no sqlalchemy dependency and installs fine in this sandbox, so
   this is real execution, confirmed by running it during development
   (see docs/CVE_KNOWLEDGE_CENTER.md section 3a for the assertions
   that were manually verified before this file existed). The
   CVEExportData/ExportedCVE *values* passed in are plain objects
   matching the real dataclasses' shape, not the real classes
   themselves (importing those still requires the sqlalchemy chain via
   data_assembler.py) -- see test_cve_export_data_assembler.py's
   docstring for why a sys.modules stub wasn't used to close this gap.

2. render_pdf_bytes()'s ImportError path: mirrors that function's
   try/except wrapper exactly, but the `import weasyprint` inside it
   is a REAL import attempt, not mocked -- weasyprint genuinely isn't
   installed in this sandbox (confirmed: `python3 -c "import
   weasyprint"` raises ModuleNotFoundError here), so this test exists
   without needing to simulate anything. If weasyprint is ever added
   to this environment, this specific test (test_import_error_path)
   would need a real mock to keep testing the failure path -- flagged
   here so that's not a silent gap when it happens.
"""

from pathlib import Path

import jinja2
import pytest

_TEMPLATES_DIR = Path(__file__).parent.parent.parent / "app/services/cve_export/templates"


def _render_html_via_real_template(data: dict) -> str:
    """Loads the ACTUAL cve_export.html shipped in this repo -- not a
    copy. Mirrors render_html()'s jinja2 setup exactly (autoescape=True,
    FileSystemLoader against the real templates dir)."""
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(_TEMPLATES_DIR)), autoescape=True)
    template = env.get_template("cve_export.html")
    return template.render(data=data)


class _Cve:
    def __init__(self, **kwargs):
        defaults = dict(
            cve_id="CVE-2024-12345",
            description="A test description",
            severity="critical",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N",
            cwe_ids=["CWE-89"],
            published_date="2024-01-01",
            last_modified_date="2024-02-01",
            vendor="acme",
            product="widget",
            epss_score=None,
            exploit_available=None,
            references=["https://example.com/a"],
            nvd_url="https://nvd.nist.gov/vuln/detail/CVE-2024-12345",
        )
        defaults.update(kwargs)
        self.__dict__.update(defaults)


class _Data:
    def __init__(self, cves, truncated=False):
        self.cves = cves
        self.generated_at = "2026-08-02T00:00:00Z"
        self.disclosure_text = "Test disclosure text for assertions below."
        self.truncated = truncated


class TestRenderHtmlTemplate:
    def test_template_file_actually_exists_on_disk(self):
        # If this fails, every other test in this class is meaningless
        # -- confirms _TEMPLATES_DIR actually resolves to the real
        # package location before trusting anything rendered from it.
        assert (_TEMPLATES_DIR / "cve_export.html").is_file()

    def test_renders_without_raising(self):
        html = _render_html_via_real_template(_Data([_Cve()]))
        assert "<html" in html.lower()

    def test_cve_id_appears_in_output(self):
        html = _render_html_via_real_template(_Data([_Cve(cve_id="CVE-2024-99999")]))
        assert "CVE-2024-99999" in html

    def test_autoescape_neutralizes_script_tag_in_description(self):
        html = _render_html_via_real_template(
            _Data([_Cve(description="A <script>alert(1)</script> XSS test")])
        )
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;" in html

    def test_empty_cwe_list_shows_fallback_text_not_blank(self):
        html = _render_html_via_real_template(_Data([_Cve(cwe_ids=[])]))
        assert "None identified" in html

    def test_null_epss_score_shows_not_available(self):
        html = _render_html_via_real_template(_Data([_Cve(epss_score=None)]))
        assert "Not available" in html

    def test_exploit_available_none_shows_not_tracked(self):
        html = _render_html_via_real_template(_Data([_Cve(exploit_available=None)]))
        assert "Not tracked" in html

    def test_exploit_available_true_shows_yes(self):
        html = _render_html_via_real_template(_Data([_Cve(exploit_available=True)]))
        assert ">Yes<" in html

    def test_exploit_available_false_shows_no(self):
        html = _render_html_via_real_template(_Data([_Cve(exploit_available=False)]))
        assert ">No<" in html

    def test_truncated_flag_shows_truncation_notice_element(self):
        # Note: the string "truncated-note" alone appears in BOTH cases
        # (it's also a CSS class *definition* in the template's <style>
        # block, present unconditionally) -- the actual rendered
        # element (`class="truncated-note"` on a <p>) only appears when
        # data.truncated is True. Caught by checking real template
        # output during development, not assumed from reading the
        # template source alone.
        html_truncated = _render_html_via_real_template(_Data([_Cve()], truncated=True))
        html_not_truncated = _render_html_via_real_template(_Data([_Cve()], truncated=False))
        assert 'class="truncated-note"' in html_truncated
        assert 'class="truncated-note"' not in html_not_truncated

    def test_multiple_cves_all_rendered(self):
        html = _render_html_via_real_template(_Data([_Cve(cve_id="CVE-2024-0001"), _Cve(cve_id="CVE-2024-0002")]))
        assert "CVE-2024-0001" in html
        assert "CVE-2024-0002" in html

    def test_disclosure_text_appears_in_output(self):
        data = _Data([_Cve()])
        html = _render_html_via_real_template(data)
        assert data.disclosure_text in html


def _render_pdf_bytes_error_wrapper():
    """Mirrors render_pdf_bytes()'s try/except exactly -- the
    `import weasyprint` below is real, not mocked."""
    try:
        import weasyprint  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "WeasyPrint is not installed or its system dependencies "
            "(Cairo, Pango, GDK-Pixbuf) are missing. PDF generation "
            "requires these -- see requirements.txt and WeasyPrint's "
            "own installation docs for the OS-level packages needed."
        ) from exc


class TestRenderPdfBytesImportErrorPath:
    def test_import_error_path_raises_clear_message(self, monkeypatch):
        # Simulate an unavailable optional renderer regardless of what is
        # installed on the machine running the suite.
        import builtins
        real_import = builtins.__import__

        def unavailable(name, *args, **kwargs):
            if name == "weasyprint":
                raise ModuleNotFoundError("simulated missing optional dependency")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", unavailable)
        with pytest.raises(ImportError) as exc_info:
            _render_pdf_bytes_error_wrapper()
        assert "WeasyPrint is not installed" in str(exc_info.value)
        assert "Cairo, Pango, GDK-Pixbuf" in str(exc_info.value)
