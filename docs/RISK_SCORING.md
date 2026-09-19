# RISK_SCORING.md — Risk Engine Specification

> **This file did not exist in the repository before this pass** —
> same situation as `SCAN_MANAGER.md`: cited by section number
> throughout `app/services/risk_scoring/calculator.py`,
> `app/services/report_generation/risk_display.py`, and
> `app/services/scan_manager/orchestrator.py` as an already-agreed
> spec that was never actually committed. Reconstructed here — not a
> fresh design — from `calculator.py`'s own docstring, which is
> unusually detailed and already reads like a transcription of the
> real spec (down to citing "ADR-0017's summary of that section"
> verbatim for §5). Written by Claude 1 per Claude 4's ongoing
> "document every gap you find cited but missing" instruction.
> `calculator.py` is the authoritative implementation; this document
> exists so its section numbers resolve to something real, and so a
> future change to the formula has a spec to update alongside the code.

**Home:** `app/services/risk_scoring/calculator.py`, class
`RiskEngineService` (plus the module-level functions it wraps —
`effective_score`, `confidence_discount`, `score_findings`,
`compute_top_findings`, `compute_overall_risk_score`, `band_for_score`).

**Ownership:** permanently backend-owned. (Historical note, preserved
from the code's own comment: an earlier ticket, "B-026," reassigned
this away from the backend mid-project and it was never delivered
back; ownership returned to the backend permanently before this
document was written. `scans.overall_risk_score` was `NULL` for every
scan ever run until §5 below was implemented.)

---

## §1. Scope

Two outputs, both derived from the same per-finding scoring pass
(§2–§4): the report's ranked "top contributing findings" list (§8), and
the single `scans.overall_risk_score` value (§5). Both live in
`calculator.py`; nothing report-specific reimplements the formula —
`app/services/report_generation/risk_display.py` re-exports these same
functions rather than maintaining a parallel copy (see that module's
own docstring for the history of that consolidation).

## §2. Effective score (per finding)

The highest of three candidate values:
1. The severity-tier proxy score (table below).
2. The finding's own CVSS score, if present.
3. The CVSS score of any CVE linked to the finding.

| Severity | Proxy score |
|---|---|
| `critical` | 9.0 |
| `high` | 7.0 |
| `medium` | 4.5 |
| `low` | 2.0 |
| `info` | 0.5 |

## §3. Module weighting

`effective_score` (§2) is multiplied by a per-scanner-module weight:

| Module | Weight |
|---|---|
| `sqli_scanner` | 1.2 |
| `xss_scanner` | 1.2 |
| `sensitive_file_scanner` | 1.15 |
| `tls_scanner` | 1.0 |
| `technology_scanner` | 1.0 |
| `dns_scanner` | 1.0 |
| `port_scanner` | 1.0 |
| `service_scanner` | 1.0 |
| `security_header_scanner` | 0.85 |
| `http_method_scanner` | 0.9 |
| `directory_scanner` | 0.8 |
| `robots_scanner` | 0.6 |
| any other module | 1.0 (neutral default) |

`header_scanner` never emits findings itself (ADR-0017 — its former
weight was reallocated to `security_header_scanner`, the module that
actually produces header-related findings), so it has no entry.

## §4. Confidence discount

If **every** CVE linked to a finding is `LOW` confidence
(CVE_CORRELATION.md §5's confidence table), the weighted score for
that finding is discounted **0.5×**. A finding with no CVE links at
all, or with at least one `MEDIUM`/`HIGH` confidence link, is not
discounted (discount = 1.0×).

`weighted_score = effective_score × confidence_discount × module_weight`

## §5. Overall Risk Score (`scans.overall_risk_score`)

1. **Base** = the single highest `weighted_score` across every finding
   in the scan. (This is the same finding §8 below calls the "primary
   driver.")
2. **Volume Adjustment** = `+0.5` for every *other* finding (besides
   the one used as Base) whose `effective_score` is `>= 7.0` (i.e.
   high/critical severity tier or CVSS-equivalent), **capped at
   `+2.0` total** (so at most 4 such additional findings count toward
   the bump).
3. **Overall Risk Score** = `clamp(Base + Volume Adjustment, 0.0, 10.0)`,
   rounded to 1 decimal place — matching the `scans.overall_risk_score`
   column's `NUMERIC(4,1)` precision.
4. A scan with **zero findings** has no Base and yields **`NULL`**, not
   `0.0` — `NULL` is a meaningful, distinct value here (no findings
   were assessed, as opposed to they were assessed as zero risk).
   Dashboard aggregates already correctly exclude `NULL` rather than
   treating it as `0` (`DashboardRepository.average_risk_score`).

Computed and persisted by the orchestrator after CVE correlation, once
per scan, at scan completion (`ScanManager._compute_and_persist_risk_score`,
`app/services/scan_manager/orchestrator.py`). A failure in this step is
isolated (SCAN_MANAGER.md §8) — it flips the scan to
`COMPLETED_WITH_ERRORS` rather than discarding the scan's real
findings, and leaves `overall_risk_score` at its default `NULL`.

## §6. Risk bands (display only)

| Score range | Band | Color |
|---|---|---|
| 0.0 – 3.9 | Low | green |
| 4.0 – 6.9 | Medium | yellow |
| 7.0 – 8.9 | High | orange |
| 9.0 – 10.0 | Critical | red |

Purely presentational (`band_for_score`) — never used in the §5
calculation itself, only for rendering the score.

## §7. (Reserved)

No citation of "RISK_SCORING.md section 7" exists anywhere in the
codebase — sections jump from 6 to 8 in every citation found. Left
unnumbered here rather than inventing content for a section nothing
actually references.

## §8. Top contributing findings (report display)

`compute_top_findings(findings, max_results=5)` returns
`(primary_driver, top_findings)`:
- `primary_driver` — the single highest-`weighted_score` finding
  (same finding as §5's "Base").
- `top_findings` — up to `max_results` findings sorted by
  `weighted_score` descending, **including** the primary driver (this
  reads REPORT_SPECIFICATION.md's "Top 5 Contributing Findings list"
  as a standalone ranked list, not "the other findings besides the
  driver" — flagged here as an interpretation choice already made in
  the code, not re-litigated).

Used by the report generator (`app/services/report_generation/
data_assembler.py`) to populate the report's findings summary — not
used for anything on the `scans` row itself (that's §5).
