# CVE Knowledge Center — Design & Scope

Owner: Claude D — CVE Intelligence & Knowledge Center Lead. Companion to
`CVE_CORRELATION.md` (scan-time correlation, unchanged by this work) and
`DATABASE_SCHEMA.md` (extended by migration `0007_cve_knowledge_center`).

## 1. Why this exists

The brief asks for an NVD-like, standalone CVE research experience, usable
independently of running a scan. Nothing like that existed before this pass —
`app/services/cve_intelligence/` only supported scan-time correlation (Path A/B/C,
`CVE_CORRELATION.md` §3), a narrow CPE/keyword lookup keyed to a specific detected
`{technology, version}` pair. There was no general search, no CVE detail page, no
bookmarks, no history.

## 2. The core architectural decision: no bulk ingestion pipeline

A genuine NVD mirror (millions of CVE records, kept in sync with NVD's daily
updates) is a real, standalone piece of infrastructure — a scheduled bulk-download
job, a much larger database footprint, and an ongoing sync process this project has
no home for yet (no job scheduler beyond `ScanManager`'s scan-specific orchestration,
no existing "sync job" concept anywhere in this codebase). Building one wasn't
undertaken this pass, both because it's genuinely out of scope for one pass and
because doing it silently, without the rest of the team agreeing to the operational
cost (storage, a recurring job, NVD API quota budgeting), is exactly the kind of
"redesign" the coordination rules warn against.

Instead, this pass takes the existing opportunistic-cache pattern the codebase
already established (`CVERepository`'s 7-day freshness policy, `CVE_CORRELATION.md`
§8) and extends it rather than replacing it:

- **Search** (`GET /cve-knowledge/search`) queries NVD live, using NVD's own API 2.0
  filter/pagination parameters (`keywordSearch`, `cveId`, `cweId`, `cvssV3Severity`,
  `pubStartDate`/`pubEndDate`) — added to `NVDClient` this pass (`get_by_id`,
  `search`), additive only, the original `search_by_cpe`/`search_by_keyword` methods
  and their call site in `CVECorrelator` are unchanged. Every search result is
  opportunistically upserted into the local `cves` cache (write-through), so a CVE
  a user has searched or viewed once doesn't need another live call for bookmarks,
  comparison, or affected-assets lookups.
- **Detail** (`GET /cve-knowledge/{cve_id}`) is cache-first: if the local row is
  missing or older than 7 days (the existing freshness policy, unchanged), fetch
  live from NVD and upsert. EPSS is *not* fetched here — see §2a.
- **Analytics** (`GET /cve-knowledge/analytics/dashboard`) is local-cache-only —
  there is no cheap live equivalent for "how many critical CVEs exist," and the
  response schema says so explicitly (`total_cached` is the honest denominator,
  surfaced to the caller rather than hidden behind a number that looks like an NVD
  global total but isn't).

**What this means in practice:** the Knowledge Center's dashboard/analytics grow
more complete over time, as more CVEs get searched/viewed/found-by-scans and enter
the local cache. On a freshly deployed instance, `total_cached` starts at whatever
scans have found so far (possibly zero) and grows from there — this is disclosed,
not hidden, in the API response itself.

## 2a. Interface-only capabilities: EPSS, exploit intelligence, AI, "advanced" correlation

Per explicit team direction: where a required capability doesn't yet exist as an
approved backend integration, this pass builds its **contract** (schema fields, API
response shape, a correctly-shaped adapter class where an external provider is
involved) without actively wiring it into the default request path as if it were
already a decided, working feature. Concretely:

- **EPSS.** `CVEDetailResponse.epss_score`/`epss_percentile` are real, nullable
  fields in the API contract. `app/services/cve_intelligence/epss_client.py` defines
  a correctly-shaped `EPSSClient` (FIRST.org's public API, matching its documented
  request/response shape) — but `CVEKnowledgeService.get_detail` does **not** call
  it. The one-line hook point is commented directly in that method. Until EPSS
  integration is deliberately approved and wired in, every CVE's `epss_score` stays
  `NULL`, which the frontend should treat as "not available," not "zero risk."
- **Exploit intelligence.** `CVE.exploit_available` (migration 0007) exists as a
  schema column and `CVEDetailResponse.exploit_available` as an API field — both
  nullable, both never populated by any code in this pass. No exploit-intelligence
  source (existence of a public PoC, inclusion in an exploit database, etc.) was
  invented to fill it.
- **AI Integration (brief §11).** Not attempted at all this pass — see §4's table.
  No AI service call, no invented summary text.
- **Advanced CVE correlation.** `NVDClient.search`/`get_by_id` (this pass's
  additions) are thin wrappers around NVD's own basic search/lookup parameters —
  not a new correlation algorithm. The actual CPE-version-matching intelligence
  (`CVECorrelator`, `version_matching.py`) is unmodified and untouched by this work.

## 3. Affected Assets (brief addendum)

Built on the *existing* `Target` → `Scan` → `Finding` → `FindingCVE` chain, not a
future Asset Management model. `Target` (a scanned domain/IP) already is, for every
CVE this scanner has ever found, exactly "a saved asset this CVE was previously
identified on." When Claude B's Asset model lands, `CVEAffectedAssetsRepository`'s
shape (target id/value/type, first/last detected, latest scan, finding count) is the
contract this feature needs preserved — but Target is real, existing data being
reused, not a placeholder invented to avoid asking for something.

**Remediation status is honestly limited:** `Finding` has only a `confirmed: bool`
column (`DATABASE_SCHEMA.md` §3) — no remediation workflow (open/in-progress/fixed/
accepted-risk) exists anywhere in this codebase yet. The affected-assets response
reports `"confirmed_open"` / `"unconfirmed"` based on that one field, not a richer
status this project doesn't actually track. If a real remediation-status field is
ever added to `Finding` (a bigger, cross-cutting change well outside this role's
ownership), this endpoint should read it instead — flagged here rather than
guessed at.

**Ownership scoping:** matches `GET /scans` and the dashboard exactly — a caller
without `VIEW_ALL_SCANS` sees affected assets only from scans they created.

**Update (Asset landed, reconciliation done):** `Asset` shipped as predicted —
a new, separate inventory-management layer **wrapping `Target` 1:1 via a
`target_id` FK** (`app/models/asset.py`, Claude B), not a replacement for
`Target`. `CVEAffectedAssetsRepository.list_for_cve` now does the `LEFT JOIN
Asset ON Asset.target_id = Target.id` this section originally planned —
left, not inner, so a `Target` that's never been formalized into an `Asset`
still shows up with `asset_*` fields simply `null`, not silently dropped.
`AffectedAssetEntry` carries the resulting `asset_id`/`asset_name`/
`environment`/`is_favorite` (all nullable, all `None` for a bare `Target`).

**Ownership-scoping decision, made (not deferred any further):** stays on
`Scan.created_by`, deliberately **not** `Asset.owner_id`. Read directly from
`app/api/v1/assets.py`: `Asset.owner_id` is set to whoever *created the asset
inventory entry*, entirely independent of who ran a scan against it — the two
can genuinely differ (an admin catalogs an asset; an analyst scans it).
Gating this endpoint on `Asset.owner_id` would incorrectly hide a CVE from
the analyst who legitimately found it, just because someone else owns the
Asset record. "Did my scan find this" and "do I own this inventory entry"
are different questions; this endpoint still answers the first one, exactly
as it did before Asset existed — this was a deliberate design decision this
pass, not an oversight or a default left unexamined.

## 3a. Export (PDF/HTML/JSON/CSV)

`POST /cve-knowledge/export` — one endpoint covers single-CVE, multi-CVE,
search-result, and bookmark exports uniformly; the caller just supplies
whatever list of CVE IDs is relevant to their context (`cve_ids` in the
request body), and `format` picks the output. No separate endpoint per
"kind" of export, since the export itself doesn't actually differ once
there's a list of IDs.

**Deliberately synchronous, unlike `reports.py`'s async generate-then-poll
pattern.** Scan report generation is genuinely slow (WeasyPrint over a full
findings table) and depends on a scan having already finished — CVE export
resolves each ID via the same cache-or-fetch policy the detail page already
uses (`CVEKnowledgeService.get_or_fetch_cve_row`, extracted from `get_detail`
in this pass so both share it rather than duplicating the cache logic), capped
at `MAX_EXPORT_CVES = 100`. Worst case is a bounded number of fast lookups,
not remotely comparable to scan generation — copying the async pattern here
would be imitating a shape rather than meeting an actual need.

**Own template, not `report_generation`'s.** Considered reusing
`report_generation/pdf_renderer.py` directly; didn't, because a scan report
and a CVE export describe different entities end to end (a scan's findings
vs. an arbitrary CVE list unconnected to any scan) — forcing a shared data
shape between them would couple two things that only coincidentally both
happen to render as PDF. Instead, `app/services/cve_export/` matches that
module's *pattern* closely (one `data_assembler.py` feeding every renderer
so formats can't diverge; same WeasyPrint lazy-import-with-clear-ImportError
convention; same `render_html`-is-also-the-HTML-export-format trick) without
importing from it.

**WeasyPrint verification, precisely scoped.** Same standing sandbox
limitation as `report_generation/pdf_renderer.py` — WeasyPrint itself is
unverified end-to-end here. Unlike prior passes in this project, this one
went further where it actually could: `csv_renderer.py`'s logic was
genuinely executed (`tests/unit/test_cve_export_csv.py`, 7 passing
assertions including a comma/quote round-trip), and `cve_export.html`'s
Jinja2 template was genuinely rendered against realistic mock data —
confirmed autoescape neutralizes a raw `<script>` payload in a description
field, confirmed every None-handling branch (empty CWE list, null EPSS, all
three `exploit_available` states, the truncation notice) renders its
intended fallback rather than crashing. That verification used mirrored
dataclasses (jinja2 installs fine in this sandbox; `data_assembler.py`
doesn't, since it transitively imports the full SQLAlchemy model chain via
`app/models/__init__.py`), so a field-name drift between the real
`ExportedCVE` and the template wouldn't be caught by it — see
`pdf_renderer.py`'s own docstring for the exact same caveat, kept in one
place rather than two.

**Format-specific format=pdf failure is a 501, not a 500.** Distinguishes
"this environment can't do PDFs" (known, documented, matches
`report_generation`'s own limitation) from "the application broke."



| Item | Why deferred |
|---|---|
| Frontend (all pages, §15 of the brief) | No frontend design-system reference was available in the baseline reviewed this pass; needs its own pass once that's confirmed, to avoid inventing inconsistent UI |
| AI Integration (§11) | Never in scope for this role -- see the ownership-decision log (TEAM_STATUS.md), which confirmed Claude A as the original author of the real AI Intelligence implementation |
| "Open in Knowledge Center" scanner button (§10) | Done in a later pass, not deferred anymore -- `ScanDetailPage.tsx` and `ReportDetailPage.tsx` both link detected CVE IDs into the Knowledge Center. Left in this table by mistake in an earlier revision; row kept only so the history is visible, see §5. |
| Trending CVEs, Most Exploited CVEs, full 6-chart visualization set (§1, §12) | Both need either a real exploitation-intelligence feed (not wired up — `exploit_available` exists as a schema column but is never populated this pass, deliberately left `NULL` rather than guessed) or enough bulk data to compute a meaningful trend, which the local-cache-only design (§2) doesn't yet have at a useful scale |
| Documentation updates to User/Developer/API guides (§17) | Still deferred — export and the core pages exist now, but external-facing user/dev docs haven't been revisited since |

## 5. What was built this pass

- `app/services/cve_export/` — `data_assembler.py`, `json_renderer.py`,
  `csv_renderer.py`, `pdf_renderer.py` (+ `templates/cve_export.html`),
  `service.py`; `POST /cve-knowledge/export` route; see §3a
- Migration `0007_cve_knowledge_center` (extends `cves`, adds `cve_bookmarks`,
  `cve_view_history`, `cve_search_queries`)
- `CVE` model extended; `CVEBookmark`, `CVEViewHistory`, `CVESearchQuery` added
- `NVDClient` extended additively (`get_by_id`, `search`, CWE/sub-metric/reference
  parsing); new `EPSSClient` (interface/adapter only -- not called from the active
  request path, see §2a)
- `CVERepository` extended (upsert now carries KC fields, local search, analytics
  aggregation); new `CVEBookmarkRepository`, `CVEViewHistoryRepository`/
  `CVESearchHistoryRepository`, `CVEAffectedAssetsRepository`
- `app/services/cve_knowledge/` — `severity.py` (NVD-standard bands, deliberately
  separate from `risk_scoring`'s internal proxy table — see that module's own
  docstring for why), `service.py` (search/detail/compare/affected-assets
  orchestration)
- `app/api/v1/cve_knowledge.py` — search, detail, compare, bookmarks CRUD, history
  (recent/most-viewed/searches), analytics. Registered in `main.py`.

## 6. Known limitations (honest, not hidden)

- **Not execution-verified.** No Python environment was available in this sandbox
  (no `fastapi`/`pytest` installed, no network egress) — every file here is
  syntax-checked (`py_compile`) and cross-referenced against the real signatures of
  everything it imports, not run. The same disclosed limitation as this role's
  earlier security-audit work.
- **NVD API assumptions unverified live.** Parameter names (`cweId`,
  `cvssV3Severity`, `pubStartDate`/`pubEndDate`) match NVD API 2.0's published
  documentation as of this pass but were not confirmed against a real response —
  same honesty convention `nvd_client.py`'s original author already established in
  that file's own header comment.
- **EPSS client entirely unverified** — new provider, new file, no prior code in
  this codebase to cross-check parsing against.
- **Vendor/product extraction is best-effort** (`CVEKnowledgeService._guess_vendor_product`)
  — a CVE can affect many vendors/products; the first CPE match is taken as
  representative, not exhaustive. Documented in that method's own docstring.
- **No rate-limit/throttle sharing between scan-time correlation and Knowledge
  Center searches.** Both ultimately go through `NVDClient`, which shares one
  process-wide throttle (`_shared_throttle`, unchanged) — so a burst of Knowledge
  Center searches will slow down concurrent scan CVE correlation, and vice versa.
  This is the existing, already-documented single-throttle design working as
  intended, not a new bug, but worth surfacing here since Knowledge Center adds a
  second, potentially higher-volume caller of the same shared budget.
