# HANDOFF — Prompt 1: dns_zone_transfer_scanner

## FILES CREATED
- `app/engine/scanners/dns_zone_transfer_scanner.py` (new module, name: `"dns_zone_transfer_scanner"`)
- `test_dns_zone_transfer_scanner_manual.py` (compact synthetic-data test script, repo root of `backend/`, NOT wired into `tests/` per the round's efficiency rules)

## REGISTRY.PY DIFF (proposed, not applied — Codex applies at integration)
Import, alongside the existing scanner imports:
```python
from app.engine.scanners.dns_zone_transfer_scanner import DnsZoneTransferScanner
```
`MODULE_EXECUTION_ORDER` (appended at the end, per this round's stated convention — this module has no `prior_results` dependency on any other module, so ordering relative to the other 22 doesn't matter beyond that convention):
```python
    "dns_zone_transfer_scanner",
```
`REGISTRY`:
```python
    "dns_zone_transfer_scanner": DnsZoneTransferScanner(),
```

## IMPLEMENTED
- Resolves the target domain's own NS records (matches `dns_scanner.py`'s `dns.asyncresolver` pattern and its NXDOMAIN/NoAnswer/resolver-error status vocabulary exactly, so "domain has no NS records" and "resolver never answered" stay distinguishable the same way `dns_scanner.py` already established).
- Runs independently of `dns_scanner.py` — doesn't read its `prior_results`. `target_type == "ip"` produces a clean "not applicable" `ModuleResult`, not an error.
- For each resolved nameserver hostname: re-validates it individually via `revalidate_before_connect` (SSRF/rebinding protection extended to the nameserver hosts themselves, not just the original target — see module docstring's SSRF note), then attempts a real `dns.zone.from_xfr(dns.query.xfr(...))` AXFR request against its resolved IP, run inside `asyncio.to_thread` since this dnspython version's AXFR primitives are fully synchronous (same blocking-call pattern `target_validation.py`'s own docstring documents and justifies).
- Any nameserver that allows the transfer → **HIGH** severity finding (`finding_type="confirmed_misconfiguration"`, `confidence="high"`, `verification_status="confirmed"`), one per allowing nameserver, with `raw_data`/`response_evidence` listing which nameserver(s) allowed it and a sample of the returned records capped at 50 (`"N more omitted"` note when the real count exceeds that).
- All nameservers refusing → zero findings, summary reads `"N/N nameservers correctly refused zone transfer."` exactly as specified.
- One unreachable/timing-out nameserver doesn't fail the whole module — its outcome (exception class name) is recorded in `raw_data["per_nameserver_results"]` and it's simply excluded from the allowed-transfer set, mirroring `dns_scanner.py`'s own per-record-type isolation.
- A nameserver whose own hostname fails `revalidate_before_connect` (e.g. resolves into a blocked IP range) is skipped and recorded rather than connected to — this exceeds the prompt's literal ask but directly extends the exact rebinding-protection requirement `base.py`'s docstring and `target_validation.py` already establish codebase-wide; flagged here in case the gatekeeper wants it simplified back to target-only revalidation.

## NOT VERIFIED
- No live network access used or required, per the round's rules. All scenarios (all-refuse, one-allows, timeout, blocked-nameserver, large-zone sample capping) were exercised with `_resolve_nameservers` and `_attempt_axfr_sync` monkeypatched to synthetic values — never a real `dns.zone.from_xfr`/`dns.query.xfr` call against a real nameserver.
- `_attempt_axfr_sync`'s actual `dns.zone.from_xfr`/`dns.query.xfr` call path itself (the real dnspython AXFR machinery, as opposed to the logic around it) was only statically reviewed against dnspython 2.6.1's installed signatures, not executed against a real AXFR-permissive test server — I have no such server available in this sandbox. This is exactly the "one live-target validation pass" the human is doing separately per the round's rules.

## GATEKEEPER NEEDS
- Registry diff above needs applying.
- No shared-dependency needs (`credentials.py` is unrelated to this module — DNS zone transfers have nothing to do with the default-credentials list Prompts 5/8 use).
- No overlap with any other module's file — `dns_scanner.py` is read-only referenced for pattern-matching, never imported from or edited.

## KNOWN LIMITATIONS / OBSERVATIONS
- `_attempt_axfr_sync` builds the full `record_lines` list in memory before the raw_data sampling step caps it at 50 for output — an extremely large real zone (tens of thousands of records) would still be held in memory transiently inside the worker thread before capping, even though only 50 are ever written to `raw_data`. Not addressed here since it's a real-target-scale edge case out of proportion to this round's synthetic-input testing scope; worth a streaming/early-cutoff optimization in a later round if AXFR against very large zones becomes a realistic scenario.
- `dns.zone.from_xfr`'s exception surface for "transfer refused/failed" isn't narrowly enumerated (dnspython raises several different exception types depending on the specific refusal mode — explicit REFUSED, malformed reply, connection-level failure, timeout) — this module catches broad `Exception` around that one call and normalizes all of them to `transfer_allowed=False` with the exception class name retained as evidence, deliberately not trying to special-case each one, since for this check's purposes "did the transfer definitively not happen" is the only distinction that matters.
- Didn't independently verify whether IPv6-only nameservers (AAAA-only, no A record) are handled correctly by `revalidate_before_connect` → `dns.query.xfr` — `revalidate_before_connect` resolves via `socket.gethostbyname` internally (A records only, per its own docstring), so an IPv6-only nameserver would currently fail resolution there and be recorded as skipped rather than tested. This mirrors an existing limitation in `target_validation.py` itself (not something this module introduces), noted here for visibility rather than fixed (out of scope — I don't own that file).

## TEST OUTPUT
```
$ python3 test_dns_zone_transfer_scanner_manual.py
  OK   IP target -> clean not-applicable result, no findings
  OK   no NS records -> clean no-op, no findings, no crash
  OK   all nameservers refuse -> zero findings, correct 'N/N refused' summary
  OK   one nameserver allows transfer -> exactly one HIGH finding, correct metadata
  OK   mixed refusal/allowed -> summary reflects 1/2 allowed
  OK   timed-out nameserver -> no crash, zero findings, error recorded in raw_data
  OK   large zone (120 records) -> raw_data sample capped at 50 with omitted note
  OK   nameserver blocked by revalidate_before_connect -> skipped, recorded, no crash

8 passed, 0 failed
```
