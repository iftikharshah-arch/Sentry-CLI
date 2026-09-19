# Round 7 Release Validation

## Implemented

- A local-only benchmark manifest and validator at `scripts/run_public_readiness_benchmark.py`.
- Output propagation for completion status, failures, rule IDs, lifecycle, locations, and risk-score provenance in JSON, HTML, Markdown, CSV, SARIF, and JUnit.
- Regression tests that render a partial scan through every formatter and verify report redaction.
- CI execution of the local benchmark validator and formatter regression test.
- Offline registrable-domain handling through the bundled Public Suffix List snapshot in `tldextract==5.3.2`; runtime suffix-list downloads are disabled.

## Address scanning decision

The scanner records all validated DNS answers at submission. `--all-resolved-addresses` now opts into a bounded TCP port scan of every validated answer, capped at eight addresses, and emits `per_address_tcp` results without merging them into the selected-address compatibility fields. Default behavior remains one validated address.

UDP and service fingerprinting deliberately remain selected-address only until their result contracts become address-scoped. The report states that limitation explicitly.

## Required release evidence still outside this round

- Fresh Linux/Kali installation in a clean virtual environment.
- Five repeated executions of each local benchmark fixture with measured accuracy and stability.
- Schema-consumer validation for external JSON/SARIF integrations.
- Authorized manual scans only after those checks pass.
