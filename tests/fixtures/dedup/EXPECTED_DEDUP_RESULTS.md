# Expected dedup results — `dedup_fixture.json`

This is a spec/golden-file, not an implementation. It defines what a
correct dedup engine must produce from the 13 input findings in
`dedup_fixture.json`. Test your engine's output against this — every
"MERGE" case must collapse to one canonical finding with the stated
properties; every "SEPARATE" case must NOT be touched.

Note on scope: `fingerprint_for(module_name, finding)` (existing,
already implemented) already handles the simple case — two literally
identical `(module_name, category, title, affected_url,
parameter_name)` tuples collide to the same hash and are trivially the
same finding. Every scenario below is deliberately a case fingerprint
matching does NOT catch on its own, because at least one of those 5
fields differs across modules/probes even though the underlying
real-world issue is the same (or, in scenario 6, superficially looks
the same but genuinely isn't). This is the actual job of the new
correlation layer.

---

## Scenario 1 — Redis detected by two modules → **MERGE** (F1 + F2)

**Why these are the same finding:** same host, same port, same
service identity (Redis) — `exposed_service_scanner` confirms *no
auth required* (a vulnerability), `service_scanner` merely *identifies
the service* (informational). These are two observations of the same
underlying fact from different angles, not two different issues.

**Discriminator to key on:** `(host, port, service_identity)` —
extracted from `affected_url`'s `tcp://host:port` form here, not from
`category`/`title` (which differ) or `module_name` (which differs).

**Expected canonical finding:**
- Take **F1** as the base (it's the more specific, actionable
  vulnerability — a finding that says "no auth required" strictly
  subsumes one that just says "Redis is here").
- `severity`/`finding_type`/`verification_status`: F1's values
  (`high`/`misconfiguration`/`confirmed`) — do not average or
  downgrade toward F2's `info`/`informational`.
- Corroboration: F2 becomes supporting evidence, not a separate
  finding. Suggested shape (not mandatory, illustrate the idea):
  ```
  corroborated_by: [
    {"module_name": "service_scanner", "detection_method": "banner_grab_service_signature",
     "evidence": "Sent generic protocol probe; response matched Redis RESP protocol framing."}
  ]
  ```
- `raw_data` (if your engine's canonical finding carries it): should
  note both detection paths were involved.

**What must NOT happen:** producing two findings in the final report,
or silently dropping F1's higher-severity vulnerability finding in
favor of F2's informational one.

---

## Scenario 2 — Anonymous FTP detected by two modules → **MERGE** (F3 + F4)

**Why these are the same finding:** identical real-world fact
(anonymous auth accepted on the FTP service), same host/port, same
severity, from a dedicated module (`ftp_scanner`) and a generic
cross-protocol module (`weak_auth_scanner`).

**Discriminator to key on:** `(host, port, "anonymous_or_blank_auth_accepted")`
— a normalized *outcome* key, not `category` (which differs:
`anonymous_ftp_login` vs `anonymous_service_login`) and not
`detection_method` (which differs).

**Expected canonical finding:**
- Take **F3** as the base — prefer the dedicated, protocol-specific
  module's finding over the generic cross-protocol one when both
  confirm the same outcome at equal severity/confidence (more specific
  evidence/wording is more useful to the reader).
- `corroborated_by`: F4, same pattern as scenario 1.
- Severity/confidence unchanged from F3 (`high`/`high`) — both sources
  already agree, so there's no ambiguity to resolve by averaging.

**What must NOT happen:** treating `weak_auth_scanner`'s
`anonymous_service_login` as a different category of issue just
because the string differs from `ftp_scanner`'s
`anonymous_ftp_login` — this is exactly the kind of surface-string
mismatch fingerprint-only matching misses and this engine exists to
catch.

---

## Scenario 3 — Same CVE from two detection paths → **MERGE** (F5 + F6)

**Why these are the same finding:** identical CVE ID
(`CVE-2021-41773`), same host, same affected component. Two modules
independently arrived at the same disclosed vulnerability via
different fingerprinting techniques.

**Discriminator to key on:** `cve_id` + `affected_url` (host-level) —
**this is the strongest, least ambiguous discriminator in this whole
fixture.** When a `cve_id` is present on both sides and matches
exactly, that alone is sufficient grounds to merge regardless of any
other field differing (title, module_name, evidence wording,
confidence).

**Expected canonical finding:**
- Take **F5** as the base — higher `confidence` (`high` vs F6's
  `medium`) should win when merging two findings that agree on
  substance but differ in how certain each detection path was.
- `corroborated_by`: F6.
- The merged finding's `confidence` should reflect that TWO
  independent methods agree — arguably this should be at least as
  high as the higher of the two inputs (never lower than either
  individual confidence, since independent corroboration is evidence
  *for* the finding, not against it).

**What must NOT happen:** merging on `category` +`affected_url` alone
without checking `cve_id` — see Scenario 6 (F11) for why that would be
actively wrong.

---

## Scenario 4 — Same URL, different parameter → **SEPARATE** (F7 vs F8)

**Why these must stay separate:** different parameters are different
injection points. Each requires its own independent fix (sanitizing
`q` does nothing for `sort`). This is exactly why `parameter_name` is
already one of `fingerprint_for`'s 5 hashed fields — this scenario
exists to confirm the new correlation layer doesn't accidentally
undo that correct existing design by merging on URL alone.

**Discriminator that must NOT trigger a merge here:** `affected_url`
matching is necessary but nowhere near sufficient — `parameter_name`
differing (`q` vs `sort`) must block the merge even though
`module_name`, `category`, `severity`, `confidence`, and
`detection_method` are all otherwise identical between F7 and F8.

**Expected output:** both F7 and F8 appear in the final report,
unmodified, as two distinct findings.

---

## Scenario 5 — Same root cause, different evidence → **MERGE** (F9 + F10)

**Why these are the same finding:** the actual defect is server-wide
(the site never sends `Strict-Transport-Security`, on any page) — F9
and F10 are two observations of the identical misconfiguration on two
different pages, not two different problems. Reporting one finding
per page scanned would make the report noisier without adding real
information (fixing the header once, at the server/framework level,
resolves every instance at once).

**Discriminator to key on:** `root_cause_key` — this fixture uses the
same field name and convention as the project's existing, real
`Finding.root_cause_key` column (see `app/models/finding.py`) for
DB-persisted findings, extended here to the CLI's in-memory
`FindingCandidate` layer. Both F9 and F10 carry the identical
`root_cause_key` value (`"missing_header:strict-transport-security:
192.168.10.1"`) despite different `affected_url` values — this is the
field specifically designed to say "these are instances of the same
underlying defect" when URL-level identity legitimately differs.

**Expected canonical finding:**
- One finding representing the site-wide defect, not tied to a single
  page's `affected_url`. Suggested shape: `affected_url` becomes
  either the bare host (`https://192.168.10.1`) or an explicit list,
  e.g.:
  ```
  affected_url: "https://192.168.10.1/ (and 1 other page)"
  ```
  or a structured `affected_urls: ["https://192.168.10.1/", "https://192.168.10.1/login"]`
  if your canonical shape supports a list — either is reasonable, pick
  one and be consistent.
- `evidence`/description should mention how many distinct pages were
  found lacking the header (here: 2), not just report one page's
  evidence and silently discard the other's.
- Severity/confidence: unchanged (`low`/`high`) — merging doesn't
  change how bad the underlying issue is, just how many times it's
  reported.

**What must NOT happen:** producing 2 separate low-severity findings
that clutter the report when they're really one server-wide
configuration gap — and, just as importantly, do NOT merge this with
F12 just because F12 is *also* a missing-header finding on the same
URL (see Scenario 6).

---

## Scenario 6 — Similar findings that must remain separate

Three pairs/singletons here, each testing a different way a naive
"looks similar" heuristic could wrongly merge things that
`root_cause_key`/`cve_id`/`parameter_name` correctly keep apart:

### F11 vs. F5/F6 → **SEPARATE**
Same host, same component (Apache), same `category`
(`known_vulnerable_component`), similar severity — but a **different
CVE ID** (`CVE-2021-42013` vs `CVE-2021-41773`). These are related
(the second is a fix-bypass variant of the first) but are genuinely
distinct, independently-patchable vulnerabilities. This is the direct
contrast to Scenario 3: matching `cve_id` merges; a *different*
`cve_id` on the same host/component must NOT merge just because
`category`+`affected_url` match.

### F12 vs. F9/F10 → **SEPARATE**
Same URL (`https://192.168.10.1/`), same module
(`security_header_scanner`), same `category`
(`security_header_best_practice`) as F9 — but a **different
`root_cause_key`** (`x-frame-options` vs `strict-transport-security`).
Two different missing headers are two different findings, even though
every other field lines up. This is the direct contrast to Scenario
5: matching `root_cause_key` merges across different URLs; a
*different* `root_cause_key` on the identical URL must NOT merge.

### F13 vs. F7 → **SEPARATE**
Same `affected_url` (`https://192.168.10.1/search`) AND same
`parameter_name` (`q`) as F7 — but reflected XSS is a completely
different vulnerability class than SQL injection. This is the
sharpest possible test case: even when `affected_url` AND
`parameter_name` both match (the two fields that usually DO indicate
"same finding"), a difference in vulnerability class/`category` must
still block the merge. `category` is not optional to check just
because URL+parameter matched.

---

## Summary table

| Scenario | Input IDs | Result | Merge key (when merging) |
|---|---|---|---|
| 1 | F1, F2 | MERGE → F1 canonical, F2 corroborates | `(host, port, service_identity)` |
| 2 | F3, F4 | MERGE → F3 canonical, F4 corroborates | `(host, port, normalized_outcome)` |
| 3 | F5, F6 | MERGE → F5 canonical, F6 corroborates | `cve_id` + host |
| 4 | F7, F8 | SEPARATE | — (`parameter_name` differs) |
| 5 | F9, F10 | MERGE → one site-wide finding | `root_cause_key` |
| 6 | F11 | SEPARATE from F5/F6 | — (`cve_id` differs) |
| 6 | F12 | SEPARATE from F9/F10 | — (`root_cause_key` differs) |
| 6 | F13 | SEPARATE from F7 | — (`category` differs) |

**Final expected finding count after dedup: 13 inputs → 9 canonical outputs.**

Precise count, spelled out to avoid ambiguity:
- Scenario 1: F1+F2 → 1 output
- Scenario 2: F3+F4 → 1 output
- Scenario 3: F5+F6 → 1 output
- Scenario 4: F7, F8 → 2 outputs (unchanged)
- Scenario 5: F9+F10 → 1 output
- Scenario 6: F11, F12, F13 → 3 outputs (unchanged)

**Total: 13 inputs → 9 canonical outputs.**

## Suggested (illustrative, not mandatory) canonical-finding shape

If it's useful as a starting point — not a requirement — a merged
finding could extend `FindingCandidate` with two optional fields:

```
duplicate_of: str | None          # fingerprint of the finding this was merged into, if this record itself gets kept as a secondary/audit trail rather than discarded
corroborated_by: list[dict]       # [{module_name, detection_method, evidence}, ...] for every merged-away source
```

Whether merged-away sources are discarded entirely (only the
canonical finding survives in `findings`) or retained with
`duplicate_of` pointing at the canonical one (everything survives,
formatters filter) is a real design decision with tradeoffs either
way — deliberately left to you as the implementer, since the fixture
only needs to pin down *which findings are equivalent*, not *how the
engine represents that equivalence internally*.
