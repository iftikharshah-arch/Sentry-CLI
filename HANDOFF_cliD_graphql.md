# HANDOFF — Round 4, Prompt 9: GraphQL-specific testing

## FILES CREATED
- `app/engine/scanners/graphql_scanner.py` (new module, `name = "graphql_scanner"`)
- `test_graphql_scanner_manual.py` (compact synthetic test script, repo root of `backend/` — not wired into `tests/`, per EFFICIENCY RULES)

## REGISTRY.PY DIFF (proposed, not applied — Codex applies this)
Add to the imports block:
```python
from app.engine.scanners.graphql_scanner import GraphQLScanner
```
Add to `MODULE_EXECUTION_ORDER`, appended at the end (after `api_security_scanner`, consistent with the existing note in registry.py that new modules append there):
```python
"graphql_scanner": GraphQLScanner(),
```

## api_security_scanner.py GraphQL discovery — reused, not duplicated
`api_security_scanner.py` already does GraphQL discovery as part of its
broader API-doc sweep: it walks `wordlists.API_DOC_PATHS`, and for the
two entries ending in `graphql` (`"graphql"`, `"api/graphql"`) sends a
`{__typename}` probe and validates the JSON shape before flagging an
"exposed API documentation" info finding.

This module reuses that same path list rather than reinventing it —
concretely, it imports `API_DOC_PATHS` from `wordlists.py` (a shared,
read-only file every scanner already imports from) and filters it to
the GraphQL-suffixed entries at import time:
```python
_GRAPHQL_DISCOVERY_PATHS = [p for p in API_DOC_PATHS if p.rstrip("/").endswith("graphql")]
```
This resolves to `["graphql", "api/graphql"]` today and stays in sync
automatically if that list ever changes — no separate list to drift.

It does **not** import anything from `api_security_scanner.py` itself
(no shared private helpers, no edits to that file). Its own request
handling is POST-with-JSON-body (the standard GraphQL transport),
which is a different shape than api_security_scanner.py's GET-with-
`?query=` probe, because this module's checks (introspection, depth-
limit absence) need to send a much larger query string than fits
comfortably in a query param and standard GraphQL clients POST. No
duplication of API_DOC_PATHS entries or discovery *results* occurs —
only the path *list* is shared, each module still makes its own
requests independently, consistent with SCAN_MANAGER.md §9 module
isolation (no module imports or calls another module).

**No conflict with api_security_scanner.py's own findings**: that
module's GraphQL finding is `exposed_api_documentation` (info,
"a GraphQL endpoint exists"); this module's findings are
`graphql_introspection_enabled` (medium) and `graphql_depth_limit_absent`
(low) — different categories, no overlapping claims.

## Checks implemented
1. **Introspection left enabled**: POSTs `{ __schema { types { name } } }`
   to the discovered endpoint. A response with real `data.__schema.types`
   data → MEDIUM finding, hedged as a hardening-convenience gap, not a
   direct exploit. `raw_data` carries a bounded sample (cap 30, with an
   `additional_types_omitted` count).
2. **Depth-limiting absence** (single bounded probe, not a real DoS
   attempt): one deeply-nested (6-level) query — built against the
   first type introspection revealed if available, otherwise a fixed
   generic nested shape — checked for the *absence* of a depth/
   complexity-limiter rejection message. If absent → LOW finding,
   explicitly hedged as "possible absence... not confirmed exploitable
   without further testing."
3. **No endpoint discovered** → clean no-op `ModuleResult`
   (`endpoint_discovered: False` in `raw_data`), not an error.

## Metadata standard compliance
Both findings populate `finding_type`, `confidence`, `verification_status`,
`detection_method`, and `affected_url` — non-None, distinct per check,
matching the confidence-in-observation vs. confidence-in-risk distinction
from `csrf_scanner.py`/the Round-3-fixed modules:
- Introspection: `confidence="high"` (the schema data itself is a hard
  observed fact), `verification_status="confirmed"`.
- Depth-limit absence: `confidence="low"` (heuristic, single-probe),
  `verification_status="suspected"` — deliberately not overclaimed.

## Safety
Read-only throughout: two POSTed GraphQL queries per discovered
endpoint (one `{__typename}` discovery probe per candidate path, one
introspection query, one single bounded nested-field query). No
mutation, no batching, no repeated/looping requests, no actual load
test. Uses the shared `http_client.py` timeout/size-cap discipline via
a locally-defined `_safe_post_json` (same pattern as `xxe_scanner.py`'s
`_safe_post`, kept local rather than added to the shared file per
OWNERSHIP RULE). Calls `revalidate_before_connect` immediately before
opening any connection, per `base.py`'s binding requirement.

## IMPLEMENTED / STATICALLY REVIEWED / EXECUTED / NOT VERIFIED
- IMPLEMENTED: full module logic (discovery, introspection parsing,
  depth-probe construction, depth-limit-absence heuristic, finding
  construction, `ModuleResult`/`raw_data` shape).
- STATICALLY REVIEWED: `api_security_scanner.py`, `wordlists.py`,
  `xxe_scanner.py` (POST-helper pattern), `csrf_scanner.py`
  (metadata-field precedent), `http_client.py`, `base.py`.
- EXECUTED: `python3 -m py_compile` on the new module (passes). The
  two pure functions (`parse_introspection_response`,
  `depth_limit_appears_absent`) were executed directly against 10
  synthetic `CappedResponse` inputs — see test output below. All pass.
- NOT VERIFIED: `httpx` and `pydantic` are not installable in this
  sandbox (no network egress) — one install attempt was made for each
  and failed. The full `GraphQLScanner.run()` orchestration path
  (client creation, `determine_base_url`, the discovery loop across
  candidate paths, `report_detail` calls) was therefore NOT executed
  end-to-end; only its two pure sub-functions were. To exercise those
  two dependencies, the test script stubs a minimal fake `httpx`
  module (just `AsyncClient`, `Limits`, and the three exception
  classes referenced at import time) and a minimal fake
  `app.config.settings` module (just the two constants read) directly
  into `sys.modules` before import — no real network I/O occurs
  anywhere in the test script. This mirrors the same
  Tier-1/Tier-2-verification gap `http_client.py`'s own docstring
  already documents for this sandbox.

## Test output
```
PASS: introspection-enabled: parsed, non-None
PASS: introspection-enabled: type names captured
PASS: introspection-disabled: yields None (no finding)
PASS: introspection-enabled: sample capped at 30, 10 omitted
PASS: depth-limit-present: rejection detected -> absent==False (no finding)
PASS: depth-limit-present (complexity phrasing): rejection detected -> absent==False
PASS: depth-limit-absent: normal response -> absent==True (finding fires)
PASS: depth-limit-absent: unrelated schema error still counts as absent==True
PASS: no response at all -> absent==False (no finding, not enough evidence)
PASS: truncated response -> absent==False (can't trust a truncated body)

10 passed, 0 failed
```

## GATEKEEPER NEEDS
- None from Prompt 5's `credentials.py` contract — this module doesn't
  use credentials at all.
- Codex: please confirm the `httpx`/`pydantic` install gap above is
  the same sandbox limitation seen in other Round 3/4 handoffs, not
  something specific to this module.

## KNOWN LIMITATIONS / OBSERVATIONS
- This module's own prompt named `/graphql/console` and `/v1/graphql`
  as candidate discovery paths in addition to `/graphql` and
  `/api/graphql`. Per the explicit "reuse its exact discovery
  approach/paths list rather than reinventing it" instruction, only
  the two paths already in `api_security_scanner.py`'s shared list
  (`graphql`, `api/graphql`) are probed. Flagging for the gatekeeper:
  if broader path coverage is wanted, the right fix is adding
  `graphql/console` and `v1/graphql` to `wordlists.API_DOC_PATHS`
  itself (a one-line change to a shared file I don't own), which
  would then automatically flow into both this module and
  `api_security_scanner.py` — not a local-only addition here, which
  would just recreate the divergent-list problem this module was
  explicitly told to avoid.
- The depth-limit-rejection marker list (`_DEPTH_LIMIT_REJECTION_MARKERS`)
  is a small, conservative set of substrings from popular real-world
  GraphQL server error messages. A server using different wording for
  its depth/complexity rejection would not be recognized as
  "limiter present," which biases this check toward false LOW findings
  rather than false silence — consistent with the hedged tone required,
  but worth the gatekeeper knowing this isn't an exhaustive list.
- End-to-end orchestration (the `run()` method's control flow through
  a real `httpx.AsyncClient`) is untested in this sandbox for the
  reason stated in NOT VERIFIED above; only the two pure decision
  functions were executed. A Tier-1 pass with real `httpx` installed
  is recommended before this is trusted in production, same as
  `http_client.py`'s own documented gap.
