# Task 07 Risk Score Provenance

## Goal

Make the CLI risk score explainable without changing the scoring formula unless a test demonstrates a formula defect.

## You own

- `app/services/risk_scoring/calculator.py`
- `app/cli/result_processing.py`
- `app/cli/formatters/json_formatter.py`
- Direct risk/result/JSON tests.

## Required behavior

1. Serialize a versioned risk-score breakdown containing contributors, effective score, weighted score, evidence factor, corroboration factor, root-cause grouping, and final calculation inputs.
2. Preserve the existing scalar `overall_risk_score` for compatibility.
3. Do not score observations or candidate-only items as confirmed vulnerabilities.
4. Make output deterministic for a fixed ordered finding set.

## Verification

Run risk-engine and JSON formatter tests, adding a deterministic contribution fixture.

## Handoff

Create `HANDOFF_public_readiness_07.md` with the exact serialized shape and formula version.
