# Task 04 Finding Metadata Contract

## Goal

Add an additive, typed contract for confidence/lifecycle, verification state, stable rule identity, and finding location.

## You own

- `app/engine/scanners/base.py`
- A new direct model-contract unit test file.

## Required behavior

1. Define compact validated values for finding lifecycle: `observation`, `candidate`, `likely`, `confirmed`.
2. Define verification state that can express `unverified` and `manual_review`.
3. Add optional additive `rule_id` and `rule_version` fields.
4. Add a typed location representation that can describe URL, DNS name, or host/port.
5. Existing `FindingCandidate` construction must continue to work unchanged.

## Do not

- Modify serializers, CLI formatters, database/API models, or individual scanners.
- Make existing optional finding values invalid.
- Add dependencies.

## Verification

Add focused construction/validation/backward-compatibility tests and run only them.

## Handoff

Create `HANDOFF_public_readiness_04.md` describing the exact fields and allowed values for integrator use.
