"""
CVSS v3 qualitative severity bands -- CVE Knowledge Center.

Deliberately NOT the same table as
app/services/risk_scoring/calculator.py's `_SEVERITY_PROXY`. That
table maps a Finding's severity label (a project-internal category
assigned by scanner modules) to a proxy CVSS-equivalent score for risk
*weighting* -- a different purpose from this one, which maps a CVE's
own CVSS base score to NVD's own published qualitative rating for
*display* (so a user searching "critical CVEs" here sees NVD's
definition of critical, matching what they'd see on nvd.nist.gov,
not this project's internal scoring-engine convention). The two
tables' boundaries are close but not identical (this module's is
NVD's official 9.0/7.0/4.0/0.1 breakpoints; the risk engine's is a
0.5-shifted proxy for a different calculation) -- do not consolidate
them, they answer different questions.
"""


def cvss_to_severity(cvss_score: float | None) -> str:
    """Official NVD CVSS v3.x qualitative severity rating."""
    if cvss_score is None:
        return "unknown"
    if cvss_score == 0:
        return "none"
    if cvss_score < 4.0:
        return "low"
    if cvss_score < 7.0:
        return "medium"
    if cvss_score < 9.0:
        return "high"
    return "critical"
