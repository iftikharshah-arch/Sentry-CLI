"""Self-contained HTML report formatter -- no external assets/CDN, no JS.

Renders CLIScanResult as a single .html file suitable for opening
directly from disk (file://) with no network access. All CSS is
inlined in a <style> block. Every piece of target- or finding-derived
text is HTML-escaped (a malicious target's DNS/HTTP responses can end
up inside FindingCandidate.title/description/evidence -- see
ThreatModel.md's "malicious target response" guidance referenced in
app/engine/scanners/base.py -- so this formatter must not trust any of
it to already be safe HTML).
"""

from __future__ import annotations

import json
from html import escape

from app.cli.fingerprint import annotate_result
from app.cli.formatters.base import OutputFormatter
from app.cli.models import CLIScanResult

# Critical/high first, per the CLI task brief for this formatter.
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

_SEVERITY_COLORS = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#b45309",
    "low": "#a16207",
    "info": "#1d4ed8",
}

_STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 2rem;
  background: #f8fafc;
  color: #0f172a;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  line-height: 1.5;
}
.container { max-width: 960px; margin: 0 auto; }
h1 { font-size: 1.5rem; margin: 0 0 0.25rem 0; }
h2 { font-size: 1.1rem; margin: 2rem 0 0.75rem 0; border-bottom: 1px solid #e2e8f0; padding-bottom: 0.4rem; }
.subtitle { color: #475569; font-size: 0.9rem; margin-bottom: 1.5rem; }
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 0.75rem;
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 1rem 1.25rem;
}
.meta-item .label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.03em; color: #64748b; }
.meta-item .value { font-size: 0.95rem; font-weight: 600; word-break: break-word; }
.badge {
  display: inline-block;
  padding: 0.15rem 0.6rem;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 700;
  color: #ffffff;
  text-transform: uppercase;
  letter-spacing: 0.03em;
}
.severity-group-heading { display: flex; align-items: center; gap: 0.6rem; }
.count-pill {
  background: #e2e8f0;
  color: #334155;
  border-radius: 999px;
  padding: 0.05rem 0.55rem;
  font-size: 0.8rem;
  font-weight: 600;
}
.finding {
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-left: 4px solid #cbd5e1;
  border-radius: 8px;
  padding: 1rem 1.25rem;
  margin-bottom: 0.9rem;
}
.finding-title { font-size: 1rem; font-weight: 700; margin: 0 0 0.35rem 0; }
.finding-meta { font-size: 0.8rem; color: #64748b; margin-bottom: 0.6rem; }
.finding-meta span:not(:last-child)::after { content: " \\2022 "; }
.finding-desc { margin: 0.5rem 0; }
.finding pre {
  background: #0f172a;
  color: #e2e8f0;
  padding: 0.75rem;
  border-radius: 6px;
  overflow-x: auto;
  font-size: 0.8rem;
  white-space: pre-wrap;
  word-break: break-word;
}
.finding-field { font-size: 0.85rem; margin-top: 0.4rem; }
.finding-field .k { color: #64748b; }
.no-findings { color: #475569; font-style: italic; }
table.modules { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; }
table.modules th, table.modules td { text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid #e2e8f0; font-size: 0.85rem; }
table.modules th { background: #f1f5f9; color: #334155; }
table.modules tr:last-child td { border-bottom: none; }
.status-success { color: #15803d; font-weight: 600; }
.status-failure { color: #b91c1c; font-weight: 600; }
details.module-raw { margin-top: 0.6rem; }
details.module-raw summary {
  cursor: pointer;
  font-size: 0.85rem;
  font-weight: 600;
  color: #334155;
  padding: 0.4rem 0;
}
details.module-raw pre {
  background: #0f172a;
  color: #e2e8f0;
  padding: 0.75rem;
  border-radius: 6px;
  overflow-x: auto;
  font-size: 0.75rem;
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 400px;
  overflow-y: auto;
}
footer { margin-top: 2.5rem; font-size: 0.75rem; color: #94a3b8; }
"""

# raw_data can be large (e.g. a deep port_scanner run's tcp_results
# spans thousands of per-port verification entries) -- capped for
# readability the same way sarif_formatter.py caps it, for the same
# reason (an unbounded pretty-printed JSON blob defeats the point of
# a human-readable report). json_formatter.py remains the one place
# raw_data is exposed untruncated, since it's this CLI's
# machine-consumption format.
_MAX_LIST_ITEMS = 15


def _truncate_raw_data(value, max_list_items: int = _MAX_LIST_ITEMS):
    if isinstance(value, list):
        truncated = [_truncate_raw_data(item, max_list_items) for item in value[:max_list_items]]
        omitted = len(value) - max_list_items
        if omitted > 0:
            truncated.append(f"... {omitted} more item(s) omitted (truncated for readability) ...")
        return truncated
    if isinstance(value, dict):
        return {k: _truncate_raw_data(v, max_list_items) for k, v in value.items()}
    return value


def _severity_badge(severity: str | None) -> str:
    color = _SEVERITY_COLORS.get(severity or "", "#64748b")
    label = escape((severity or "unknown").upper())
    return f'<span class="badge" style="background:{color}">{label}</span>'


def _fmt_dt(dt) -> str:
    try:
        return escape(dt.isoformat())
    except AttributeError:
        return escape(str(dt))


def _duration_str(result: CLIScanResult) -> str:
    try:
        delta = result.finished_at - result.started_at
        return f"{delta.total_seconds():.1f}s"
    except Exception:
        return "n/a"


def _render_finding(finding, fingerprint: str | None = None) -> str:
    parts: list[str] = []
    parts.append('<div class="finding" style="border-left-color:{}">'.format(
        escape(_SEVERITY_COLORS.get(finding.severity, "#cbd5e1"))
    ))
    parts.append(f'<div class="finding-title">{escape(finding.title)}</div>')

    meta_bits = [_severity_badge(finding.severity), f"<span>{escape(finding.category)}</span>"]
    if finding.confidence:
        meta_bits.append(f"<span>Confidence: {escape(finding.confidence)}</span>")
    if finding.lifecycle:
        meta_bits.append(f"<span>Lifecycle: {escape(str(finding.lifecycle))}</span>")
    if finding.rule_id:
        meta_bits.append(f"<span>Rule: {escape(finding.rule_id)} v{escape(str(finding.rule_version or '1'))}</span>")
    parts.append(f'<div class="finding-meta">{" ".join(meta_bits)}</div>')

    if finding.description:
        parts.append(f'<p class="finding-desc">{escape(finding.description)}</p>')

    if finding.affected_url:
        parts.append(
            f'<div class="finding-field"><span class="k">Affected URL:</span> '
            f'{escape(finding.affected_url)}</div>'
        )
    if finding.location:
        parts.append(f'<div class="finding-field"><span class="k">Location:</span> {escape(finding.location.kind)}: {escape(finding.location.value)}</div>')
    if finding.parameter_name:
        parts.append(
            f'<div class="finding-field"><span class="k">Parameter:</span> '
            f'{escape(finding.parameter_name)}</div>'
        )
    if finding.evidence:
        parts.append(f'<div class="finding-field"><span class="k">Evidence</span></div>')
        parts.append(f'<pre>{escape(finding.evidence)}</pre>')
    if fingerprint:
        parts.append(
            f'<div class="finding-field"><span class="k">Fingerprint:</span> '
            f'<code>{escape(fingerprint)}</code></div>'
        )

    parts.append("</div>")
    return "\n".join(parts)


def _render_modules_table(result: CLIScanResult) -> str:
    if not result.module_results:
        return '<p class="no-findings">No modules were run.</p>'

    rows = []
    for m in result.module_results:
        status_str = str(m.status)
        status_class = "status-success" if status_str == "success" else "status-failure"
        rows.append(
            "<tr>"
            f"<td>{escape(m.module_name)}</td>"
            f'<td class="{status_class}">{escape(status_str)}</td>'
            f"<td>{escape(m.summary or '')}</td>"
            f"<td>{escape(m.error_message or '')}</td>"
            f"<td>{len(m.findings)}</td>"
            "</tr>"
        )

    return (
        '<table class="modules">'
        "<thead><tr><th>Module</th><th>Status</th><th>Summary</th>"
        "<th>Error</th><th>Findings</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_module_raw_data(result: CLIScanResult) -> str:
    """One collapsible <details> block per module with real
    raw_data, so a module reporting "0 findings" doesn't read as "no
    evidence was ever gathered" -- e.g. port_scanner's open-port list
    and per-port verification attempts, or header_scanner's actual
    captured response headers, are real evidence even when no
    FindingCandidate was constructed from them.

    Escaped like every other target-derived string in this file:
    raw_data can contain target-controlled content verbatim (e.g.
    header_scanner.py's raw_data includes the target's own actual
    response headers), so it gets the same html.escape() treatment as
    finding titles/descriptions -- never trusted as safe HTML.
    """
    modules_with_data = [m for m in result.module_results if m.raw_data]
    if not modules_with_data:
        return ""

    blocks = []
    for m in modules_with_data:
        truncated = _truncate_raw_data(m.raw_data)
        pretty = json.dumps(truncated, indent=2, default=str)
        blocks.append(
            f'<details class="module-raw"><summary>Module details: {escape(m.module_name)}</summary>'
            f"<pre>{escape(pretty)}</pre></details>"
        )
    return f'<h2>Module Details</h2>\n{"".join(blocks)}'


class HTMLFormatter(OutputFormatter):
    name = "html"

    def render(self, result: CLIScanResult) -> str:
        fingerprints = annotate_result(result)
        findings_by_severity: dict[str, list] = {sev: [] for sev in _SEVERITY_ORDER}
        for finding in result.all_findings:
            findings_by_severity.setdefault(finding.severity, []).append(finding)

        # Any severity value outside the known order (shouldn't happen,
        # but findings' severity is only loosely typed as `str`) still
        # gets rendered -- appended after the known groups rather than
        # silently dropped.
        known = set(_SEVERITY_ORDER)
        extra_severities = [s for s in findings_by_severity if s not in known]

        sections: list[str] = []
        for severity in _SEVERITY_ORDER + extra_severities:
            group = findings_by_severity.get(severity) or []
            if not group:
                continue
            heading = (
                f'<div class="severity-group-heading"><h2 style="border:none;margin:0">'
                f"{escape(severity.title())}</h2>"
                f'<span class="count-pill">{len(group)}</span></div>'
            )
            body = "\n".join(
                _render_finding(f, fingerprints.get(str(id(f)))) for f in group
            )
            sections.append(heading + body)

        findings_html = (
            "\n".join(sections)
            if sections
            else '<p class="no-findings">No findings were reported for this scan.</p>'
        )

        target_display = escape(result.target_value)
        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vulnerability Scan Report - {target_display}</title>
<style>{_STYLE}</style>
</head>
<body>
<div class="container">
  <h1>Vulnerability Scan Report</h1>
  <div class="subtitle">{target_display}</div>

  <div class="meta-grid">
    <div class="meta-item"><div class="label">Target</div><div class="value">{escape(result.target_value)}</div></div>
    <div class="meta-item"><div class="label">Target Type</div><div class="value">{escape(result.target_type)}</div></div>
    <div class="meta-item"><div class="label">Resolved IP</div><div class="value">{escape(result.resolved_ip)}</div></div>
    <div class="meta-item"><div class="label">Started</div><div class="value">{_fmt_dt(result.started_at)}</div></div>
    <div class="meta-item"><div class="label">Finished</div><div class="value">{_fmt_dt(result.finished_at)}</div></div>
    <div class="meta-item"><div class="label">Duration</div><div class="value">{escape(_duration_str(result))}</div></div>
    <div class="meta-item"><div class="label">Highest Severity</div><div class="value">{_severity_badge(result.highest_severity) if result.highest_severity else "None"}</div></div>
    <div class="meta-item"><div class="label">Scan Completion</div><div class="value">{escape(result.completion_status)}</div></div>
    <div class="meta-item"><div class="label">Failed Modules</div><div class="value">{len(result.failed_modules)}</div></div>
    <div class="meta-item"><div class="label">Risk Score</div><div class="value">{escape(str(result.overall_risk_score)) if result.overall_risk_score is not None else "n/a"}</div></div>
    <div class="meta-item"><div class="label">Total Findings</div><div class="value">{len(result.all_findings)}</div></div>
  </div>

  <h2>Findings</h2>
  {findings_html}

  <h2>Modules</h2>
  {_render_modules_table(result)}

  {_render_module_raw_data(result)}

  <footer>Generated by vulnscan CLI &middot; report is self-contained, no external network requests required to view it.</footer>
</div>
</body>
</html>
"""
        return html_doc
