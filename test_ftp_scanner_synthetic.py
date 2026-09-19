"""
Compact synthetic test script for ftp_scanner.py (Round 4, Prompt 8).
Per EFFICIENCY RULES: 5-10 sharp assertions against synthetic data, not
an exhaustive suite, not wired into tests/. Run directly:
    python3 test_ftp_scanner_synthetic.py

Mocks asyncio.open_connection so no real network/socket is touched --
each simulated FTP session is driven by a small queue of scripted
byte-string server responses.
"""

import asyncio
import sys
from unittest.mock import AsyncMock, MagicMock

sys.path.insert(0, "project/backend")

from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext  # noqa: E402
from app.engine.scanners import ftp_scanner  # noqa: E402


class FakeReader:
    def __init__(self, responses: list[bytes]):
        self._responses = list(responses)

    async def read(self, _n):
        if self._responses:
            return self._responses.pop(0)
        return b""


def fake_writer():
    writer = MagicMock()
    writer.write = MagicMock()
    writer.drain = AsyncMock()
    writer.close = MagicMock()
    writer.wait_closed = AsyncMock()
    return writer


def make_open_connection(session_queue: list[list[bytes]]):
    """Each call to open_connection pops the next session's response list."""
    async def _open_connection(host, port):
        responses = session_queue.pop(0)
        return FakeReader(responses), fake_writer()
    return _open_connection


def context_with_port_open(port_open: bool = True, port_scanner_present: bool = True) -> ScanContext:
    prior = {}
    if port_scanner_present:
        prior["port_scanner"] = ModuleResult(
            module_name="port_scanner",
            status=ModuleStatus.SUCCESS,
            raw_data={"open_ports": [21] if port_open else [22, 80]},
        )
    # Use an IP-typed target (TEST-NET-3, RFC 5737) so
    # revalidate_before_connect's real code path runs unmocked without
    # attempting any actual DNS resolution -- avoids needing to mock
    # target_validation just to exercise ftp_scanner's own logic.
    return ScanContext(
        target_value="203.0.113.10",
        target_type="ip",
        resolved_ip="203.0.113.10",
        prior_results=prior,
    )


async def run_scanner_with_sessions(sessions: list[list[bytes]]):
    context = context_with_port_open(True)
    orig_open = asyncio.open_connection
    orig_revalidate = ftp_scanner.revalidate_before_connect
    asyncio.open_connection = make_open_connection(sessions)
    # Not this module's job to test target_validation's own IP-range
    # logic (203.0.113.10/TEST-NET-3 happens to be flagged reserved by
    # Python's ipaddress module) -- stub it out so ftp_scanner's own
    # logic is what's actually under test here.
    ftp_scanner.revalidate_before_connect = AsyncMock(return_value=None)
    try:
        return await ftp_scanner.FTPScanner().run(context)
    finally:
        asyncio.open_connection = orig_open
        ftp_scanner.revalidate_before_connect = orig_revalidate


async def main():
    passed = 0
    total = 0

    def check(label, cond):
        nonlocal passed, total
        total += 1
        status = "PASS" if cond else "FAIL"
        if cond:
            passed += 1
        print(f"[{status}] {label}")

    # --- Test 1: port 21 not open -> clean skip, no crash, no findings ---
    ctx = context_with_port_open(port_open=False)
    result = await ftp_scanner.FTPScanner().run(ctx)
    check("skips cleanly when port 21 not open", result.raw_data.get("skipped") is True and result.findings == [])

    # --- Test 2: port_scanner missing entirely -> graceful skip ---
    ctx2 = context_with_port_open(port_scanner_present=False)
    result2 = await ftp_scanner.FTPScanner().run(ctx2)
    check("skips gracefully when port_scanner didn't run", "not available" in result2.raw_data["reason"])

    # --- Test 3: anonymous login succeeds -> HIGH finding ---
    # Session order: anon-login attempt, banner-grab reuse (none needed,
    # greeting reused), then N credential attempts (all refused, using
    # generic 530 responses since we don't care about them here).
    anon_success_sessions = [
        [b"220 (vsFTPd 3.0.3)\r\n", b"331 Please specify the password.\r\n", b"230 Login successful.\r\n"],
    ] + [[b"220 (vsFTPd 3.0.3)\r\n", b"530 Login incorrect.\r\n"] for _ in range(5)]
    result3 = await run_scanner_with_sessions(anon_success_sessions)
    anon_findings = [f for f in result3.findings if f.category == "anonymous_ftp_login"]
    check(
        "anonymous login success produces a HIGH finding with full metadata",
        len(anon_findings) == 1
        and anon_findings[0].severity == "high"
        and anon_findings[0].confidence == "high"
        and anon_findings[0].verification_status is not None
        and anon_findings[0].finding_type is not None
        and anon_findings[0].detection_method is not None
        and anon_findings[0].affected_url == "ftp://203.0.113.10:21/",
    )

    # --- Test 4: anonymous login refused -> no anonymous finding ---
    anon_refused_sessions = [
        [b"220 ProFTPD 1.3.8 Server\r\n", b"530 Anonymous login not permitted.\r\n"],
    ] + [[b"220 ProFTPD 1.3.8 Server\r\n", b"530 Login incorrect.\r\n"] for _ in range(5)]
    result4 = await run_scanner_with_sessions(anon_refused_sessions)
    check(
        "anonymous login refusal produces no anonymous_ftp_login finding",
        not [f for f in result4.findings if f.category == "anonymous_ftp_login"],
    )

    # --- Test 5: banner matches known-vulnerable list (vsftpd 2.3.4) ---
    vuln_banner_sessions = [
        [b"220 (vsFTPd 2.3.4)\r\n", b"530 Login incorrect.\r\n"],
    ] + [[b"220 (vsFTPd 2.3.4)\r\n", b"530 Login incorrect.\r\n"] for _ in range(5)]
    result5 = await run_scanner_with_sessions(vuln_banner_sessions)
    vuln_findings = [f for f in result5.findings if f.category == "known_vulnerable_ftp_banner"]
    check(
        "vsftpd 2.3.4 banner match produces HIGH, hedged finding",
        len(vuln_findings) == 1
        and vuln_findings[0].severity == "high"
        and vuln_findings[0].manual_verification_required is True
        and "banner-string match" in vuln_findings[0].description,
    )

    # --- Test 6: clean/unremarkable banner -> no banner finding ---
    clean_banner_sessions = [
        [b"220 Microsoft FTP Service\r\n", b"530 Login incorrect.\r\n"],
    ] + [[b"220 Microsoft FTP Service\r\n", b"530 Login incorrect.\r\n"] for _ in range(5)]
    result6 = await run_scanner_with_sessions(clean_banner_sessions)
    check(
        "unremarkable banner produces no known_vulnerable_ftp_banner finding",
        not [f for f in result6.findings if f.category == "known_vulnerable_ftp_banner"],
    )

    # --- Test 7: credential pair cap is actually enforced (not just documented) ---
    # 20 pairs available in the stub list far exceed the cap; confirm only
    # _MAX_CREDENTIAL_ATTEMPTS connections are attempted for that check.
    all_refused_sessions = [
        [b"220 Test FTP\r\n", b"530 Login incorrect.\r\n"],
    ] + [[b"220 Test FTP\r\n", b"530 Login incorrect.\r\n"] for _ in range(10)]
    result7 = await run_scanner_with_sessions(all_refused_sessions)
    cred_check = result7.raw_data["credential_pair_check"]
    check(
        "credential attempt cap is enforced",
        len(cred_check["attempted"]) <= ftp_scanner._MAX_CREDENTIAL_ATTEMPTS
        and cred_check["cap"] == ftp_scanner._MAX_CREDENTIAL_ATTEMPTS,
    )

    # --- Test 8: credential pair success stops immediately (no further attempts) ---
    # First non-anonymous pair in the stub's ftp-prioritized list after
    # anonymous/ftp-ftp is "admin"/"admin" -- succeed on attempt 2 and
    # confirm the loop didn't continue to admin/password etc.
    success_on_second_sessions = [
        [b"220 Test FTP\r\n", b"331 Please specify the password.\r\n", b"230 Login successful.\r\n"],
    ] + [
        [b"220 Test FTP\r\n", b"530 Login incorrect.\r\n"],  # ftp/ftp refused
        [b"220 Test FTP\r\n", b"331 Please specify the password.\r\n", b"230 Login successful.\r\n"],  # admin/admin succeeds
    ]
    result8 = await run_scanner_with_sessions(success_on_second_sessions)
    cred_check8 = result8.raw_data["credential_pair_check"]
    default_cred_findings = [f for f in result8.findings if f.category == "default_ftp_credentials"]
    check(
        "credential loop stops immediately after first success",
        cred_check8["stopped_early"] is True
        and len(cred_check8["attempted"]) == 2
        and len(default_cred_findings) == 1
        and default_cred_findings[0].severity == "high",
    )

    print(f"\n{passed}/{total} assertions passed")
    return passed == total


if __name__ == "__main__":
    ok = asyncio.run(main())
    sys.exit(0 if ok else 1)
