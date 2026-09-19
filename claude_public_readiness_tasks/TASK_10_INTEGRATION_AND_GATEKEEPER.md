# Task 10 Integration and Gatekeeper

## Role

You are the integrator. Do not begin code integration until all nine implementation archives and `HANDOFF_public_readiness_01.md` through `09.md` are supplied.

## Boundary

Integrate only the submitted work plus necessary conflict reconciliation. Preserve the canonical project; do not replace it wholesale with an archive.

## Required integration work

1. Read all handoffs first; treat them as evidence, not authority outside their stated boundary.
2. Reconcile shared contracts in this order: Task 04 metadata model, Task 05 scanner fields, Task 02 output completion, Task 07 report serialization, Task 08 coverage metadata.
3. Preserve secret redaction while proving cookie detectors receive only the nonsecret information they require.
4. Keep incomplete scans visibly partial/failed, preserve old fields where practical, and avoid unsupported claims.
5. Do not add dependencies, alter scope to public targets, or claim benchmark metrics without executing Task 09's benchmark.

## Gatekeeper checks

Run once after integration:

```text
python -m compileall app
```

Then run each submitted task's focused test command once and one minimal combined check covering: skipped-module selection; secure-cookie detection with redacted output; partial completion; SPF suppression for `www`; medium CVE candidate not confirmed; score provenance; address coverage; and TLS evidence limitation.

## Handoff

Create `HANDOFF_public_readiness_integration.md` with files changed, exact commands/results, unresolved conflicts, output-schema changes, and the final go/no-go recommendation. Do not perform public scanning.
