"""
Compact synthetic-data test script for dns_zone_transfer_scanner.py --
per EFFICIENCY RULES, 5-10 sharp assertions against synthetic/mocked
inputs, not a full pytest suite, not wired into tests/. Run directly:

    python3 test_dns_zone_transfer_scanner_manual.py

No real network/nameserver access is used: _resolve_nameservers,
revalidate_before_connect, and _attempt_axfr_sync are all monkeypatched
per-test so every scenario is fully synthetic.
"""

import asyncio
from unittest.mock import AsyncMock, patch

from app.engine.scanners import dns_zone_transfer_scanner as mod
from app.engine.scanners.base import ModuleStatus, ScanContext
from app.engine.security.target_validation import ValidatedTarget, TargetType

PASS = 0
FAIL = 0


def check(label: str, condition: bool) -> None:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  OK   {label}")
    else:
        FAIL += 1
        print(f"  FAIL {label}")


def fake_validated(host: str, ip: str) -> ValidatedTarget:
    return ValidatedTarget(value=host, target_type=TargetType.DOMAIN, resolved_ip=ip)


async def main() -> None:
    scanner = mod.DnsZoneTransferScanner()
    domain_context = ScanContext(
        target_value="example.invalid",
        target_type="domain",
        resolved_ip="203.0.113.10",
    )

    # --- 1. IP target -> clean "not applicable", not an error ---
    ip_context = ScanContext(target_value="203.0.113.10", target_type="ip", resolved_ip="203.0.113.10")
    with patch.object(mod, "revalidate_before_connect", AsyncMock(return_value=None)):
        result = await scanner.run(ip_context)
    check(
        "IP target -> clean not-applicable result, no findings",
        result.status == ModuleStatus.SUCCESS and result.findings == [] and "not applicable" in result.summary.lower(),
    )

    # --- 2. No NS records found (domain has none) -> clean no-op, not an error ---
    with patch.object(mod, "revalidate_before_connect", AsyncMock(return_value=None)), \
         patch.object(mod, "_resolve_nameservers", AsyncMock(return_value=([], mod._NS_STATUS_NO_ANSWER))):
        result = await scanner.run(domain_context)
    check(
        "no NS records -> clean no-op, no findings, no crash",
        result.status == ModuleStatus.SUCCESS and result.findings == [] and result.raw_data["nameservers"] == [],
    )

    # --- 3. All nameservers correctly refuse ---
    ns_list = ["ns1.example.invalid", "ns2.example.invalid"]

    async def fake_revalidate_refuse(host):
        if host == domain_context.target_value:
            return None
        return fake_validated(host, "198.51.100.1" if "ns1" in host else "198.51.100.2")

    def fake_axfr_refused(ip, zone, timeout):
        return False, [], "TransferError"

    with patch.object(mod, "revalidate_before_connect", fake_revalidate_refuse), \
         patch.object(mod, "_resolve_nameservers", AsyncMock(return_value=(ns_list, mod._NS_STATUS_RESOLVED))), \
         patch.object(mod, "_attempt_axfr_sync", fake_axfr_refused):
        result = await scanner.run(domain_context)
    check(
        "all nameservers refuse -> zero findings, correct 'N/N refused' summary",
        result.findings == [] and result.summary == "2/2 nameservers correctly refused zone transfer.",
    )

    # --- 4. One nameserver allows the transfer (mixed with one refusal) ---
    def fake_axfr_mixed(ip, zone, timeout):
        if ip == "198.51.100.1":  # ns1 -- allows transfer
            records = [f"host{i}.example.invalid A 10.0.0.{i}" for i in range(3)]
            return True, records, None
        return False, [], "TransferError"  # ns2 -- refuses

    with patch.object(mod, "revalidate_before_connect", fake_revalidate_refuse), \
         patch.object(mod, "_resolve_nameservers", AsyncMock(return_value=(ns_list, mod._NS_STATUS_RESOLVED))), \
         patch.object(mod, "_attempt_axfr_sync", fake_axfr_mixed):
        result = await scanner.run(domain_context)
    check(
        "one nameserver allows transfer -> exactly one HIGH finding, correct metadata",
        len(result.findings) == 1
        and result.findings[0].severity == "high"
        and result.findings[0].category == "dns_zone_transfer_allowed"
        and result.findings[0].verification_status == "confirmed"
        and result.findings[0].confidence == "high"
        and "ns1.example.invalid" in result.findings[0].title
        and result.findings[0].response_evidence["record_count"] == 3,
    )
    check(
        "mixed refusal/allowed -> summary reflects 1/2 allowed",
        result.summary.startswith("1/2 nameserver(s) allowed"),
    )

    # --- 5. A nameserver that times out is handled gracefully (not a crash, not a false "allowed") ---
    def fake_axfr_timeout(ip, zone, timeout):
        return False, [], "Timeout"

    with patch.object(mod, "revalidate_before_connect", fake_revalidate_refuse), \
         patch.object(mod, "_resolve_nameservers", AsyncMock(return_value=(["ns-slow.example.invalid"], mod._NS_STATUS_RESOLVED))), \
         patch.object(mod, "_attempt_axfr_sync", fake_axfr_timeout):
        result = await scanner.run(domain_context)
    check(
        "timed-out nameserver -> no crash, zero findings, error recorded in raw_data",
        result.status == ModuleStatus.SUCCESS
        and result.findings == []
        and result.raw_data["per_nameserver_results"]["ns-slow.example.invalid"]["error"] == "Timeout",
    )

    # --- 6. Record sample capping at 50 with an omitted-count note ---
    def fake_axfr_large(ip, zone, timeout):
        records = [f"host{i}.example.invalid A 10.0.0.{i % 255}" for i in range(120)]
        return True, records, None

    with patch.object(mod, "revalidate_before_connect", fake_revalidate_refuse), \
         patch.object(mod, "_resolve_nameservers", AsyncMock(return_value=(["ns1.example.invalid"], mod._NS_STATUS_RESOLVED))), \
         patch.object(mod, "_attempt_axfr_sync", fake_axfr_large):
        result = await scanner.run(domain_context)
    finding = result.findings[0]
    check(
        "large zone (120 records) -> raw_data sample capped at 50 with omitted note",
        finding.response_evidence["record_count"] == 120
        and len(finding.response_evidence["record_sample"]) == 50
        and finding.response_evidence["records_omitted_note"] == "70 more omitted",
    )

    # --- 7. A nameserver that fails revalidate_before_connect (e.g. resolves to a
    # blocked IP range) is skipped, not connected to, and doesn't crash the module ---
    async def fake_revalidate_one_blocked(host):
        if host == domain_context.target_value:
            return None
        if host == "ns-blocked.example.invalid":
            raise Exception("AuthorizationError")
        return fake_validated(host, "198.51.100.9")

    def fake_axfr_refuses_again(ip, zone, timeout):
        return False, [], "TransferError"

    with patch.object(mod, "revalidate_before_connect", fake_revalidate_one_blocked), \
         patch.object(mod, "_resolve_nameservers", AsyncMock(return_value=(["ns-blocked.example.invalid", "ns-ok.example.invalid"], mod._NS_STATUS_RESOLVED))), \
         patch.object(mod, "_attempt_axfr_sync", fake_axfr_refuses_again):
        result = await scanner.run(domain_context)
    blocked_entry = result.raw_data["per_nameserver_results"]["ns-blocked.example.invalid"]
    check(
        "nameserver blocked by revalidate_before_connect -> skipped, recorded, no crash",
        blocked_entry["transfer_allowed"] is False
        and blocked_entry["resolved_ip"] is None
        and "ns-ok.example.invalid" in result.raw_data["per_nameserver_results"],
    )

    print(f"\n{PASS} passed, {FAIL} failed")
    if FAIL:
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
