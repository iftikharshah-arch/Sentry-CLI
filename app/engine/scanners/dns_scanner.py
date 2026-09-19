"""
DNS Scanner -- SCAN_MANAGER.md section 6, module 1.

Resolves A/AAAA/MX/NS/TXT records. Purely informational/passive --
lowest risk module, runs first per the ordering rationale in
SCAN_MANAGER.md section 6.

Gatekeeper Phase 2 changes (see HANDOFF_claude4_network_scanners.md and
HANDOFF_gatekeeper_phase2.md for the evidence behind both fixes below --
Claude #4 confirmed both via real execution: normal resolution against
anthropic.com, then the identical code path re-run with the resolver's
nameserver swapped to an unreachable RFC 5737 TEST-NET-1 address to
simulate a real DNS-outage / firewalled-resolver condition):

1. Silent-failure fix. The old code was `except Exception:
   records[record_type] = []` -- this caught dns.resolver.NXDOMAIN,
   dns.resolver.NoAnswer, dns.exception.Timeout, and any unrelated bug
   identically, so "confirmed: no MX record configured" and "the DNS
   resolver never answered" produced the exact same `records` shape and
   an identical-looking summary sentence. Claude #4's blackholed-resolver
   repro showed this concretely: 0/5 record types resolved in both the
   genuine no-records case and the resolver-unreachable case, with no way
   for a reader of the report to tell them apart. Fixed by catching
   dns.resolver.NoAnswer / dns.resolver.NXDOMAIN separately from
   dns.exception.Timeout / dns.resolver.NoNameservers / any other
   exception, and recording a per-record-type `resolution_status` so the
   two cases are distinguishable in raw_data and in the summary.

2. Serial-lookup fix. The 5 record-type lookups ran one at a time in a
   plain `for` loop, each with its own 5s timeout -- Claude #4 measured
   25.5s wall-clock for a single DNS module against a blackholed
   resolver, before the rest of the scan could even start on the next
   module. This compounds directly with fix 1's failure mode: a
   slow/unreachable resolver both under-reported *and* stalled the whole
   scan doing it. Fixed by resolving all 5 record types concurrently via
   asyncio.gather, so a fully-unresponsive resolver now costs ~5s total
   (one lifetime timeout, in parallel) instead of ~25s (five, serial).
"""

import asyncio

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.security.target_validation import revalidate_before_connect

_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]

# Distinct outcomes for a single record-type lookup -- see module
# docstring, fix 1. "no_answer"/"nxdomain" are genuine, confirmed absence
# of that record; "resolver_error" means the lookup never got a real
# answer either way and the result should not be trusted as "no records".
_STATUS_RESOLVED = "resolved"
_STATUS_NO_ANSWER = "no_answer"
_STATUS_NXDOMAIN = "nxdomain"
_STATUS_RESOLVER_ERROR = "resolver_error"


async def _resolve_one(resolver: "dns.asyncresolver.Resolver", target: str, record_type: str) -> tuple[list[str], str]:
    try:
        answer = await resolver.resolve(target, record_type)
        return [str(r) for r in answer], _STATUS_RESOLVED
    except dns.resolver.NXDOMAIN:
        # The domain itself doesn't exist. This is a confirmed, genuine
        # result (not a resolver failure) -- distinct status so it reads
        # clearly in the report rather than blending into "no_answer".
        return [], _STATUS_NXDOMAIN
    except dns.resolver.NoAnswer:
        # Domain exists; this specific record type genuinely isn't
        # configured. A confirmed negative, not a failure.
        return [], _STATUS_NO_ANSWER
    except (dns.exception.Timeout, dns.resolver.NoNameservers, Exception):
        # Anything else -- resolver timeout, unreachable/refused
        # nameserver, or any other unexpected error. This is NOT evidence
        # the record doesn't exist; the lookup simply never got a real
        # answer. Must not be reported the same way as a confirmed
        # negative (see module docstring, fix 1).
        return [], _STATUS_RESOLVER_ERROR


class DNSScanner(ScannerModule):
    name = "dns_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        # Rebinding protection: even a DNS lookup module should not
        # trust a previously-validated result blindly (ThreatModel.md).
        await revalidate_before_connect(context.target_value)

        if context.target_type == "ip":
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"note": "Target is an IP literal; no DNS resolution performed."},
                summary="Target is an IP address; DNS resolution skipped.",
            )

        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5

        # Fix 2: resolve all record types concurrently rather than one at
        # a time -- see module docstring.
        results = await asyncio.gather(
            *(_resolve_one(resolver, context.target_value, record_type) for record_type in _RECORD_TYPES)
        )

        records: dict[str, list[str]] = {}
        resolution_status: dict[str, str] = {}
        for record_type, (values, status) in zip(_RECORD_TYPES, results):
            records[record_type] = values
            resolution_status[record_type] = status
            if values and context.report_detail:
                await context.report_detail(f"{record_type} record: {', '.join(values)}")

        found_count = sum(1 for v in records.values() if v)
        resolver_error_count = sum(1 for s in resolution_status.values() if s == _STATUS_RESOLVER_ERROR)

        if resolver_error_count:
            summary = (
                f"Resolved {found_count}/{len(_RECORD_TYPES)} record types; "
                f"{resolver_error_count}/{len(_RECORD_TYPES)} lookup(s) did not receive a real answer "
                "from the resolver (timeout/unreachable) and should not be treated as confirmed-absent."
            )
        else:
            summary = f"Resolved {found_count}/{len(_RECORD_TYPES)} record types."

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "records": records,
                "resolution_status": resolution_status,
                "resolver_error_count": resolver_error_count,
            },
            summary=summary,
        )
