"""
Offline provider -- PROJECT_SPECIFICATION.md's "offline mode" requirement.

No network call, no API key, no local server dependency: deterministic,
template-based text built directly from the same `context` dict that
would otherwise be handed to an LLM. This is also `service.py`'s
automatic fallback whenever OpenAI/local is configured but fails
(timeout, bad key, model down) -- so an AI panel degrades to "useful
but plainly templated" instead of a hard error.

Every `CompletionResult` from this provider has `degraded=True` so the
API layer/frontend can show a "generated offline / basic mode" badge
rather than presenting templated text as if a model wrote it.
"""

from __future__ import annotations

from app.services.ai_intelligence.prompts import AITask
from app.services.ai_intelligence.provider import CompletionResult, LLMProvider


class OfflineProvider(LLMProvider):
    name = "offline"

    async def complete(
        self,
        *,
        task: str,
        context: dict,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 700,
    ) -> CompletionResult:
        text = _TASK_BUILDERS[AITask(task)](context)
        return CompletionResult(text=text, provider_name=self.name, model=None, degraded=True)

    async def health_check(self) -> bool:
        return True  # nothing to reach; always available


def _build_finding_explanation(ctx: dict) -> str:
    title = ctx.get("title", "This finding")
    severity = (ctx.get("severity") or "unknown").upper()
    category = ctx.get("category", "uncategorized")
    cvss = ctx.get("cvss_score")
    cves = ctx.get("cves") or []

    what_it_is = f"{title} is a {severity}-severity finding in the '{category}' category."
    if cves:
        cve_ids = ", ".join(c["cve_id"] for c in cves if c.get("cve_id"))
        if cve_ids:
            what_it_is += f" It is linked to the following known vulnerabilities: {cve_ids}."

    business_impact = (
        "The scan evidence does not establish a specific business impact. Review the captured "
        "evidence, asset purpose, exposure, and verification status before accepting this risk."
    )

    technical_impact = ctx.get("description") or "No further technical detail was captured for this finding."
    if cvss:
        technical_impact += f" CVSS base score: {cvss}."

    confidence = ctx.get("confidence") or "not recorded"
    verification = ctx.get("verification_status") or "not recorded"
    exploitation = (
        "The scan did not execute an exploit. Exploitability must not be inferred from the title "
        f"or severity alone. Recorded confidence: {confidence}; verification: {verification}."
    )

    mitigation = "Review this finding manually and apply the vendor- or configuration-specific fix for its category."
    evidence = ctx.get("evidence")
    if evidence:
        mitigation += f" Evidence captured during the scan: {evidence}"

    return (
        f"What it is: {what_it_is}\n\n"
        f"Business impact: {business_impact}\n\n"
        f"Technical impact: {technical_impact}\n\n"
        f"How attackers exploit it: {exploitation}\n\n"
        f"Mitigation: {mitigation}"
    )


def _severity_counts_sentence(counts: dict) -> str:
    parts = [f"{count} {sev}" for sev, count in counts.items() if count]
    return ", ".join(parts) if parts else "no findings"


def _build_executive_summary(ctx: dict) -> str:
    target = ctx.get("target", "the scanned target")
    total = ctx.get("total_findings", 0)
    counts = ctx.get("counts_by_severity", {})
    band = ctx.get("risk_band")
    score = ctx.get("risk_overall_score")

    opening = (
        f"A vulnerability scan of {target} identified {total} finding(s) "
        f"({_severity_counts_sentence(counts)})."
    )
    score_text = "An overall risk score was not available when this summary was generated."
    if score is not None and band:
        score_text = f"The overall risk score is {score} ({band} band), indicating that remediation should be treated as a priority rather than routine maintenance."
    driver = ctx.get("risk_primary_driver")
    driver_text = "No single primary risk driver was recorded, so owners should use the severity-ranked findings in the full report to begin triage."
    if driver:
        driver_text = (
            f"The largest recorded contributor to the score is '{driver.get('title')}'. "
            "This item should be validated first because addressing a primary driver generally produces the clearest immediate reduction in measured exposure."
        )
    if counts.get("critical") or counts.get("high"):
        decision = (
            "Leadership should assign accountable owners and near-term remediation capacity to the critical and high-severity findings. "
            "Teams should confirm affected systems, apply the appropriate vendor or configuration fixes, and schedule a verification scan after changes are deployed. "
            "Any item that cannot be corrected promptly should receive a documented risk decision and temporary compensating controls."
        )
    else:
        decision = (
            "No critical or high-severity findings were identified. Owners should still review the medium and low items, assign remediation dates based on asset importance, "
            "and verify closure in a follow-up scan rather than treating the result as risk-free."
        )
    return f"{opening} {score_text}\n\n{driver_text}\n\n{decision}"


def _build_technical_summary(ctx: dict) -> str:
    total = ctx.get("total_findings", 0)
    counts = ctx.get("counts_by_severity", {})
    technologies = ctx.get("technologies") or []
    ports = ctx.get("ports") or []
    top_findings = ctx.get("top_findings") or []

    lines = [f"This scan produced {total} finding(s) across severities: {_severity_counts_sentence(counts)}."]
    if technologies:
        tech_names = ", ".join(sorted({t.get("name") for t in technologies if t.get("name")}))
        if tech_names:
            lines.append(f"Detected technologies: {tech_names}.")
    if ports:
        port_list = ", ".join(str(p.get("port")) for p in ports if p.get("port") is not None)
        if port_list:
            lines.append(f"Open ports observed: {port_list}.")
    if top_findings:
        titles = "; ".join(f"{f.get('title')} (score {f.get('effective_score')})" for f in top_findings[:5])
        lines.append(f"Highest-risk findings driving the overall score: {titles}.")
    lines.append(
        "Engineering should work through findings in severity order, verifying each before remediation, "
        "as some categories (e.g. SQLi/XSS indicators) are heuristic and require manual confirmation."
    )
    return "\n\n".join(lines)


def _build_risk_summary(ctx: dict) -> str:
    score = ctx.get("risk_overall_score")
    band = ctx.get("risk_band")
    driver = ctx.get("risk_primary_driver")
    top_findings = ctx.get("top_findings") or []

    if score is None:
        return "No overall risk score has been computed for this scan yet."

    lines = [
        f"This scan's overall risk score is {score}, placing it in the '{band}' band. "
        "The score summarizes the recorded findings and their effective severity; it does not by itself prove that every issue is exploitable."
    ]
    if driver:
        lines.append(
            f"The primary driver of this score is '{driver.get('title')}' "
            f"(effective score {driver.get('effective_score')}). Because it contributes more than any other recorded item, it should lead validation and remediation planning."
        )
    if len(top_findings) > 1:
        others = ", ".join(f.get("title", "") for f in top_findings[1:4] if f.get("title"))
        if others:
            lines.append(f"Other significant contributors include: {others}. These should be reviewed alongside the primary driver so that related weaknesses are not left behind after the first fix.")
    lines.append(
        "Resolving the top-listed finding(s) first is expected to have the largest effect on lowering this score. "
        "After remediation, run a targeted verification scan, confirm that the findings no longer reproduce, and then reassess the remaining medium and lower-severity exposure."
    )
    return "\n\n".join(lines)


def _build_remediation_plan(ctx: dict) -> str:
    findings = ctx.get("findings") or []
    omitted = ctx.get("omitted_count", 0)

    if not findings:
        return "No findings require remediation."

    lines = []
    for i, f in enumerate(findings, start=1):
        title = f.get("title", "Untitled finding")
        severity = (f.get("severity") or "unknown").upper()
        category = f.get("category", "uncategorized")
        lines.append(
            f"{i}. {title} ({severity}) -- category: {category}. "
            f"Why it matters: this is a {severity.lower()}-severity issue that should be addressed "
            f"in proportion to its severity. Next action: review the finding's evidence and apply "
            f"the standard remediation for its category, then re-scan to confirm resolution."
        )
    if omitted:
        lines.append(f"({omitted} additional lower-priority finding(s) are omitted from this plan; see the full report.)")
    return "\n".join(lines)


def _build_general_question(ctx: dict) -> str:
    """
    Unlike the five templated tasks above, an arbitrary free-form
    question has no fixed shape to template against -- there's no
    deterministic "fill in the blanks" answer to "what's the
    difference between XSS and CSRF" the way there is for "summarize
    this scan's findings". Rather than pretend to answer and risk
    inventing something wrong (this file's whole reason for existing
    is to be a *safe*, honest fallback), this mode says plainly that
    it can't, same "say so plainly rather than inventing detail"
    principle the shared system prompt already states for every task.
    """
    return (
        "The AI Security Assistant needs a configured OpenAI or local model provider "
        "to answer open-ended questions -- offline mode can only produce the structured, "
        "template-based report sections (finding explanations, summaries, remediation "
        "plans) above, since those have a fixed shape to fill in from scan data. Ask an "
        "administrator to set AI_PROVIDER to 'openai' or 'local' to enable this."
    )


_TASK_BUILDERS = {
    AITask.FINDING_EXPLANATION: _build_finding_explanation,
    AITask.EXECUTIVE_SUMMARY: _build_executive_summary,
    AITask.TECHNICAL_SUMMARY: _build_technical_summary,
    AITask.RISK_SUMMARY: _build_risk_summary,
    AITask.REMEDIATION_PLAN: _build_remediation_plan,
    AITask.GENERAL_QUESTION: _build_general_question,
}
