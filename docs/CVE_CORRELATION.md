# CVE_CORRELATION.md — CVE Intelligence & Correlation Specification

> **This file did not exist in the repository before this pass** — same
> situation as `SCAN_MANAGER.md` and `RISK_SCORING.md`: cited by
> section number throughout `app/services/cve_intelligence/*.py` and
> `app/services/scan_manager/orchestrator.py` as an already-agreed spec
> that was never actually committed. Reconstructed from those
> citations and the implementations they annotate — not a fresh
> design. Written by Claude 1 per Claude 4's ongoing "document every
> gap you find cited but missing" instruction; CVE matching itself is
> not code I wrote, so where the implementer flagged their own
> uncertainty in-code (§5's CIRCL confidence reasoning below), that
> uncertainty is preserved here rather than silently resolved.

**Home:** `app/services/cve_intelligence/`:
- `correlator.py` — `CVECorrelator`, the main orchestration entry point.
- `nvd_client.py`, `circl_client.py` — the two external API clients.
- `version_matching.py` — version-range comparison logic.
- `throttle.py` — shared outbound rate-limiting/backoff.
- `cpe_mappings.json` — the technology-name → CPE vendor/product table
  driving Path A below.

Invoked once per scan, after all 13 scanner modules have run, from
`ScanManager`'s orchestration loop (SCAN_MANAGER.md §3 step 5, §7).

---

## §1. Persistence contract

Each `CVEMatch` the correlator returns becomes its own `Finding` row
(category `outdated_technology`), linked via a `finding_cves` row
carrying that match's confidence level (ADR-0013) — **one Finding per
matched CVE**, not one Finding per technology bundling multiple CVEs
together. Attributed to the `technology_scanner` scan_module row,
since that's the module whose output made the match possible
(`ScanManager._persist_cve_findings`).

A technology with **no** result from any path (§3) is still recorded
as detected (it already was, by `technology_scanner` itself) — no
finding or CVE link is created for it. Never a fabricated/placeholder
entry.

## §2. (Reserved)

No citation of "CVE_CORRELATION.md section 2" exists anywhere in the
codebase. Left unnumbered rather than inventing content nothing
actually references.

## §3. Matching workflow — Path A → B → C

For each `{name, version}` detected by `technology_scanner`
(duplicates by exact `(name, version)` pair are deduped before
correlation — a technology can legitimately be reported twice under
different detection categories, e.g. both a `Server` header and a
misconfigured `X-Powered-By` header naming the same software; CVE
correlation only reads name/version and would otherwise create
duplicate Finding rows for the same CVE):

- **Path A — CPE lookup.** If `cpe_mappings.json` has a
  vendor/product mapping for this technology name, query NVD by CPE
  (`vendor`, `product`, `version`). A non-empty result returns
  immediately.
- **Path B — NVD keyword fallback.** If Path A found nothing (no
  mapping, or a mapping but zero NVD results), fall back to an NVD
  keyword search on `name`/`version`. A non-empty result returns
  immediately.
- **Path C — CIRCL fallback.** Used when NVD gave nothing usable
  (interpreted in the implementation as covering both "NVD
  unreachable" and "NVD reachable but zero results" — a deliberate
  reading, not explicitly disallowed by this section, meaning a
  technology genuinely absent from NVD still gets a CIRCL attempt
  rather than silently giving up). Only attempted if a CPE mapping
  exists (CIRCL's search is also vendor/product-scoped).
- **No result from any path:** see §1 — recorded as detected, no
  finding created. Not a failure.

A technology missing either `name` or `version` is skipped entirely —
correlation needs both.

## §4. Version matching (`version_matching.py`)

Compares a detected version string against an NVD CPE match's version
range, producing one of:

| `MatchQuality` | Meaning |
|---|---|
| `EXACT` | Detected version exactly matches. |
| `IN_RANGE` | Falls within the vulnerable range. |
| `OUT_OF_RANGE` | Outside the vulnerable range (would be unusual for an NVD CPE result — NVD already filtered to vulnerable configurations — but handled explicitly, not assumed impossible). |
| `UNPARSEABLE` | Version comparison was inconclusive (e.g. non-standard version string format) — matched via CPE/name, but the version itself "if the version [string] can't be parsed into a comparable format" (this section's own wording, per the code's citation) doesn't confirm or deny vulnerability. |

Feeds directly into §5's confidence table for Path A.

## §5. Confidence levels

| Path | Condition | Confidence |
|---|---|---|
| A | Version range confirms `EXACT`/`IN_RANGE` | `HIGH` |
| A | No version-range data on the NVD result to confirm against | `MEDIUM` |
| A | Version comparison `UNPARSEABLE` | `MEDIUM` (matched via CPE, version just inconclusive) |
| A | Version comparison `OUT_OF_RANGE` | `LOW` |
| B | Keyword fallback (name/version string proximity only, no structured CPE match) | `LOW` |
| C | CIRCL, "a clear product+version match" | `MEDIUM` |

**Implementer's own flagged uncertainty on the Path C row, preserved
rather than resolved:** CIRCL's search endpoint is scoped by
vendor/product only — it has no version parameter, and per this
section CIRCL "doesn't provide the same structured CPE version-range
data NVD does." So every CIRCL match gets a blanket `MEDIUM`
regardless of whether the detected `version` genuinely lines up with
that specific CVE record — there is no per-CVE version confirmation
happening for CIRCL results, only a product-level match. The
implementation reads this section's "clear product+version match" as
satisfied by CIRCL's product-scoped search itself, reasoning that
CIRCL's own version imprecision is presumably *why* this section caps
Path C at `MEDIUM` rather than `HIGH` (one tier below Path A's
range-confirmed ceiling) in the first place. **If that reading is
wrong**, Path C needs a real per-CVE version check against CIRCL's own
`vulnerable_configuration` data — not built, flagged instead of
guessed further. Whoever owns this spec should confirm or correct this
reading.

Confidence is stored per `finding_cves` link (a finding could
theoretically have multiple CVE links at different confidence levels),
and feeds RISK_SCORING.md §4's confidence discount.

## §6. Degraded / offline behavior

If a technology has a CPE mapping but NVD is unreachable for it, Path
B (keyword) is still attempted (NVD keyword search is independent of
CPE mapping status). If **both** NVD and CIRCL end up unreachable for
every technology in the entire scan, this is logged as a warning
(`cve_correlation_unavailable`) but does **not** fail the scan or the
correlation step — an empty match list is indistinguishable from (and
treated the same as) "checked, no CVEs found," consistent with §1's
"no fabricated entry" rule. Previously-cached rows in the local `cves`
table (§8) remain usable/served regardless of live-API reachability;
this section does not require re-verifying a cached row's freshness
against a live call before serving it (see §8's separate 7-day
freshness policy for that).

## §7. Outbound rate limiting

Distinct from `app/core/rate_limit.py` (which rejects *inbound*
requests to this application's own API) — this paces *outbound* calls
this application makes to NVD/CIRCL, so as not to exceed their limits.

| Client | Limit | Backoff |
|---|---|---|
| NVD | ~5 req/30s without an API key, ~50 req/30s with one | Exponential, capped, up to 4 retries on HTTP 429. No jitter added to the backoff — this section doesn't call for it (an explicit choice, not an oversight). |
| CIRCL | No published rate limit to calibrate against | A conservative 1 req/2s, chosen (per the implementer's own flag) because this path is a low-volume fallback and there's nothing in this section to anchor a more precise number to — **implementer's own assumption, not a value taken from this spec**, since CIRCL publishes none. |

Both go through the shared throttle (`throttle.py`), which conservatively assumes a limit exists rather than assuming none does, when a real one isn't known.

## §8. Local CVE cache (`cves` table)

Write-through: every CVE actually returned from a **live** NVD/CIRCL
call is upserted into the local `cves` table (`CVERepository.upsert`),
so future report/dashboard reads and §6's "previously cached rows
remain usable" guarantee have something real to serve. Cached
indefinitely by `cve_id`; considered stale and eligible for a fresh
lookup if `fetched_at` is older than **7 days**
(`CVERepository.is_fresh`, `CACHE_FRESHNESS_DAYS`).

**Explicitly out of Phase-1 scope, not a silent gap:** using the cache
to *skip* the search step itself (i.e. a technology+version →
`cve_id` mapping checked *before* ever calling NVD/CIRCL) is not
implemented. Every correlation run re-queries the live APIs (subject
to §7's throttling); the cache only serves already-known CVE
*metadata* for display, and provides continuity when a live API is
unreachable (§6).

**Commit-ordering note** (SCAN_MANAGER.md §8): `correlate()`'s upsert
into `cves` happens via `flush`, not its own `commit` — durability is
the caller's (`ScanManager`'s) responsibility, and as of the
commit-ordering fix documented there, the orchestrator now commits
unconditionally at the end of its CVE-correlation step so this upsert
can't be silently lost to an unrelated later failure.
