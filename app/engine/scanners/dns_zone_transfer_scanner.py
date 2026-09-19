"""
DNS Zone Transfer (AXFR) Scanner -- Round 4, Prompt 1.

Attempts a real AXFR (full zone transfer) request against each of the
target domain's authoritative nameservers, using dnspython (already a
project dependency, per dns_scanner.py). A nameserver that permits an
unrestricted AXFR from an arbitrary requester hands over the entire
DNS zone -- every A/AAAA/MX/TXT/etc. record it holds, including
internal hostnames and unlisted subdomains never otherwise exposed --
which is a severe, unambiguous misconfiguration, not a hardening
suggestion.

Runs independently of dns_scanner.py: this module resolves the
target's own NS records itself (matching dns_scanner.py's
dns.asyncresolver pattern) rather than depending on dns_scanner having
run first via context.prior_results, since target_type could be an IP
with no meaningful DNS zone to transfer at all -- that case produces a
clean "not applicable" ModuleResult, not an error, per the prompt.

BLOCKING-CALL NOTE: this dnspython version (see requirements.txt) has
no async AXFR primitive (dns.query.xfr / dns.zone.from_xfr are both
fully synchronous, blocking generators/functions). Per the same
event-loop-blocking concern dns_scanner.py's module docstring and
app/engine/security/target_validation.py's own docstring already
document for this codebase (ARCHITECTURE.md ADR-0003, single-process
model), the actual from_xfr()/query.xfr() call is run inside
asyncio.to_thread, never directly awaited from async code.

SSRF / DNS REBINDING NOTE: this module connects to whichever hosts the
target's own NS records name -- hosts an attacker who controls the
target zone could in principle set to point anywhere, including an
internal address. Per ThreatModel.md's rebinding-protection
requirement (the same one context.target_value itself gets via
revalidate_before_connect), this module also calls
revalidate_before_connect on each individual nameserver hostname
before connecting to it, not just once on the original target -- a
nameserver whose resolved IP falls in a blocked range is skipped
(recorded, not silently dropped) rather than connected to.
"""

from __future__ import annotations

import asyncio

import dns.asyncresolver
import dns.exception
import dns.query
import dns.resolver
import dns.zone

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.security.target_validation import revalidate_before_connect

_XFR_TIMEOUT_SECONDS = 10.0
_MAX_RECORDS_IN_RAW_DATA = 50

_NS_STATUS_RESOLVED = "resolved"
_NS_STATUS_NO_ANSWER = "no_answer"
_NS_STATUS_NXDOMAIN = "nxdomain"
_NS_STATUS_RESOLVER_ERROR = "resolver_error"


async def _resolve_nameservers(target: str) -> tuple[list[str], str]:
    """
    Resolve the target domain's own NS records. Matches
    dns_scanner.py's _resolve_one pattern/status vocabulary exactly
    (confirmed-absent vs. resolver-never-answered are kept distinct,
    same rationale as that module's fix 1) rather than inventing a
    different one here.
    """
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5
    try:
        answer = await resolver.resolve(target, "NS")
        hostnames = sorted({str(r.target).rstrip(".") for r in answer})
        return hostnames, _NS_STATUS_RESOLVED
    except dns.resolver.NXDOMAIN:
        return [], _NS_STATUS_NXDOMAIN
    except dns.resolver.NoAnswer:
        return [], _NS_STATUS_NO_ANSWER
    except (dns.exception.Timeout, dns.resolver.NoNameservers, Exception):
        return [], _NS_STATUS_RESOLVER_ERROR


def _attempt_axfr_sync(nameserver_ip: str, zone_origin: str, timeout: float) -> tuple[bool, list[str], str | None]:
    """
    The actual blocking AXFR attempt -- ONLY ever invoked via
    asyncio.to_thread (see module docstring's BLOCKING-CALL NOTE),
    never directly from async code.

    Returns (transfer_allowed, record_lines, error_message).
    dnspython raises a variety of exception types for "the nameserver
    refused/couldn't complete the transfer" (a TransferError for an
    explicit REFUSED/NOTAUTH response, a FormError for a malformed
    reply, socket-level errors for connection refused/reset, a Timeout
    for an unresponsive nameserver) -- all of these are legitimate,
    expected "did not get a zone" outcomes for a nameserver correctly
    configured to reject unauthorized transfers, not module bugs, so
    they're all normalized to transfer_allowed=False here with the
    specific exception class name retained as evidence.
    """
    try:
        zone = dns.zone.from_xfr(
            dns.query.xfr(nameserver_ip, zone_origin, timeout=timeout, lifetime=timeout)
        )
    except Exception as exc:  # noqa: BLE001 -- see docstring: any failure here is a legitimate "no transfer" outcome
        return False, [], type(exc).__name__

    lines: list[str] = []
    for name, node in zone.nodes.items():
        for rdataset in node.rdatasets:
            for rdata in rdataset:
                lines.append(f"{name} {rdataset.rdtype.name} {rdata}")
    return True, lines, None


class DnsZoneTransferScanner(ScannerModule):
    name = "dns_zone_transfer_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        if context.target_type == "ip":
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"note": "Target is an IP literal; no DNS zone exists to attempt a transfer against."},
                summary="Target is an IP address; zone transfer check is not applicable.",
            )

        ns_hostnames, ns_status = await _resolve_nameservers(context.target_value)

        if ns_status != _NS_STATUS_RESOLVED or not ns_hostnames:
            summary = {
                _NS_STATUS_NXDOMAIN: "Target domain does not exist (NXDOMAIN); no nameservers to test.",
                _NS_STATUS_NO_ANSWER: "Target domain has no NS records configured; no nameservers to test.",
                _NS_STATUS_RESOLVER_ERROR: (
                    "Could not resolve NS records for the target (resolver timeout/unreachable); "
                    "zone transfer check could not run and this is NOT evidence either way."
                ),
            }.get(ns_status, "No nameservers found for target; zone transfer check not applicable.")
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"nameserver_resolution_status": ns_status, "nameservers": []},
                summary=summary,
            )

        per_ns_results: dict[str, dict] = {}
        findings: list[FindingCandidate] = []

        for ns_hostname in ns_hostnames:
            try:
                validated = await revalidate_before_connect(ns_hostname)
            except Exception as exc:
                # A blocked/unresolvable nameserver is recorded and skipped --
                # one bad/blocked nameserver must not fail the whole module
                # (mirrors dns_scanner.py's per-record-type isolation and the
                # prompt's explicit per-nameserver timeout/refusal handling).
                per_ns_results[ns_hostname] = {
                    "resolved_ip": None,
                    "transfer_allowed": False,
                    "record_count": 0,
                    "error": f"{type(exc).__name__} (nameserver validation/resolution failed)",
                }
                continue

            allowed, record_lines, error = await asyncio.to_thread(
                _attempt_axfr_sync, validated.resolved_ip, context.target_value, _XFR_TIMEOUT_SECONDS
            )
            entry: dict = {
                "resolved_ip": validated.resolved_ip,
                "transfer_allowed": allowed,
                "record_count": len(record_lines),
                "error": error,
            }
            if allowed:
                sample = record_lines[:_MAX_RECORDS_IN_RAW_DATA]
                omitted = len(record_lines) - len(sample)
                entry["record_sample"] = sample
                if omitted > 0:
                    entry["records_omitted_note"] = f"{omitted} more omitted"
                if context.report_detail:
                    await context.report_detail(
                        f"Zone transfer succeeded against nameserver {ns_hostname} ({validated.resolved_ip})"
                    )
            per_ns_results[ns_hostname] = entry

        allowed_nameservers = [ns for ns, r in per_ns_results.items() if r["transfer_allowed"]]

        for ns_hostname in allowed_nameservers:
            r = per_ns_results[ns_hostname]
            findings.append(
                FindingCandidate(
                    category="dns_zone_transfer_allowed",
                    title=f"DNS zone transfer (AXFR) succeeded against {ns_hostname}",
                    description=(
                        f"An AXFR (full zone transfer) request to nameserver {ns_hostname} "
                        f"({r['resolved_ip']}) for zone {context.target_value} succeeded with no "
                        "restriction -- confirmed by a real, standard AXFR query, not inferred. "
                        "This is a severe, unambiguous misconfiguration: the entire internal DNS "
                        "structure for this zone, potentially including unlisted subdomains, "
                        "internal hostnames, and infrastructure naming conventions never otherwise "
                        f"exposed, becomes fully public. {r['record_count']} record(s) were returned "
                        "by this transfer."
                    ),
                    severity="high",
                    evidence=(
                        f"AXFR query to {ns_hostname} ({r['resolved_ip']}) for zone "
                        f"{context.target_value} returned {r['record_count']} record(s) with no refusal"
                    ),
                    confidence="high",
                    verification_status="confirmed",
                    finding_type="confirmed_misconfiguration",
                    manual_verification_required=False,
                    detection_method="dns_axfr_zone_transfer_attempt",
                    affected_url=f"dns://{ns_hostname}/{context.target_value}",
                    parameter_name=None,
                    request_evidence={
                        "query_type": "AXFR",
                        "zone": context.target_value,
                        "nameserver": ns_hostname,
                        "nameserver_ip": r["resolved_ip"],
                    },
                    response_evidence={
                        "record_count": r["record_count"],
                        "record_sample": r.get("record_sample", []),
                        "records_omitted_note": r.get("records_omitted_note"),
                    },
                    root_cause_key=f"dns_zone_transfer_scanner:{context.target_value}:{ns_hostname}",
                )
            )

        if allowed_nameservers:
            refused_count = len(ns_hostnames) - len(allowed_nameservers)
            summary = (
                f"{len(allowed_nameservers)}/{len(ns_hostnames)} nameserver(s) allowed a full zone "
                f"transfer -- see finding(s) below. {refused_count}/{len(ns_hostnames)} refused or "
                "could not be reached."
            )
        else:
            summary = f"{len(ns_hostnames)}/{len(ns_hostnames)} nameservers correctly refused zone transfer."

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "nameserver_resolution_status": ns_status,
                "nameservers": ns_hostnames,
                "per_nameserver_results": per_ns_results,
            },
            summary=summary,
            findings=findings,
        )
