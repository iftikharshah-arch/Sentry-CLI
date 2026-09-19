"""
Compact synthetic-data test script for exposed_service_scanner.py --
per EFFICIENCY RULES, 5-10 sharp assertions against synthetic/mocked
inputs, not a full pytest suite, not wired into tests/. Run directly:

    python3 test_exposed_service_scanner_manual.py

Mocks asyncio.open_connection at the module level (so no real sockets
are opened) and monkeypatches revalidate_before_connect to a no-op
(target validation/DNS resolution is out of scope for this module's
own logic and is exercised elsewhere in the codebase already).
"""

import asyncio
import struct
from unittest.mock import AsyncMock, patch

from app.engine.scanners import exposed_service_scanner as mod
from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext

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


def fake_stream_pair(read_payload: bytes):
    """A minimal (reader, writer) pair whose read() returns read_payload once."""
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=read_payload)
    writer = AsyncMock()
    writer.write = lambda *_a, **_kw: None
    writer.drain = AsyncMock(return_value=None)
    writer.wait_closed = AsyncMock(return_value=None)
    writer.close = lambda: None
    return reader, writer


async def run_probe_with_mocked_stream(probe_coro_fn, read_payload: bytes):
    reader, writer = fake_stream_pair(read_payload)
    with patch.object(asyncio, "open_connection", AsyncMock(return_value=(reader, writer))):
        return await probe_coro_fn("203.0.113.10", 0, 1.0)


async def main() -> None:
    # --- 1/2. Redis: unauthenticated PING vs NOAUTH-protected ---
    result = await run_probe_with_mocked_stream(mod._probe_redis, b"+PONG\r\n")
    check("redis: +PONG with no NOAUTH -> unauthenticated=True", result["unauthenticated"] is True)

    result = await run_probe_with_mocked_stream(
        mod._probe_redis, b"-NOAUTH Authentication required.\r\n"
    )
    check("redis: NOAUTH error -> unauthenticated=False", result["unauthenticated"] is False)

    # --- 3/4. MongoDB: listDatabases succeeds vs Unauthorized ---
    ok_reply = b'\x00' * 16 + b'{"databases":[{"name":"admin"}],"ok":1}'
    result = await run_probe_with_mocked_stream(mod._probe_mongo, ok_reply)
    check("mongo: databases present, no Unauthorized -> unauthenticated=True", result["unauthenticated"] is True)

    denied_reply = b'\x00' * 16 + b'{"ok":0,"errmsg":"command listDatabases requires authentication","code":13,"codeName":"Unauthorized"}'
    result = await run_probe_with_mocked_stream(mod._probe_mongo, denied_reply)
    check("mongo: Unauthorized present -> unauthenticated=False", result["unauthenticated"] is False)

    # --- 5. Elasticsearch: 200 + cluster JSON, no auth challenge ---
    es_body = (
        b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n'
        b'{"cluster_name":"docker-cluster","tagline":"You Know, for Search"}'
    )
    result = await run_probe_with_mocked_stream(mod._probe_elasticsearch, es_body)
    check("elasticsearch: 200 + cluster_name, no auth header -> unauthenticated=True", result["unauthenticated"] is True)

    es_denied = b'HTTP/1.0 401 Unauthorized\r\nWWW-Authenticate: Basic realm="security"\r\n\r\n'
    result = await run_probe_with_mocked_stream(mod._probe_elasticsearch, es_denied)
    check("elasticsearch: 401 + WWW-Authenticate -> unauthenticated=False", result["unauthenticated"] is False)

    # --- 6. Memcached: VERSION reply is itself the finding ---
    result = await run_probe_with_mocked_stream(mod._probe_memcached, b"VERSION 1.6.21\r\n")
    check("memcached: VERSION reply -> unauthenticated=True", result["unauthenticated"] is True)

    # --- 7. PostgreSQL: SSLRequest presence probe ---
    result = await run_probe_with_mocked_stream(mod._probe_postgres, b"S")
    check("postgres: 'S' reply to SSLRequest -> reachable=True", result["reachable"] is True)

    # --- 8. MySQL: protocol-v10 handshake presence ---
    mysql_greeting = b"\x00\x00\x00\x00" + bytes([10]) + b"5.7.34-log\x00" + b"\x00" * 20
    result = await run_probe_with_mocked_stream(mod._probe_mysql, mysql_greeting)
    check("mysql: protocol-v10 byte at offset 4 -> reachable=True", result["reachable"] is True)

    non_mysql_junk = b"\x00\x00\x00\x00\x07not-mysql-junk"
    result = await run_probe_with_mocked_stream(mod._probe_mysql, non_mysql_junk)
    check("mysql: non-v10 byte at offset 4 -> reachable=False", result["reachable"] is False)

    # --- 9. Finding construction: HIGH for the 4 no-auth-by-default services ---
    finding = mod._make_finding(
        "203.0.113.10", 6379, "redis", {"unauthenticated": True, "sent": "PING\\r\\n", "received": "+PONG"}
    )
    check(
        "finding: redis unauthenticated -> severity high, confirmed, affected_url set",
        finding.severity == "high"
        and finding.verification_status == "confirmed"
        and finding.confidence == "high"
        and finding.affected_url == "redis://203.0.113.10:6379"
        and finding.finding_type == "confirmed_misconfiguration",
    )

    # --- 10. Finding construction: INFO for Postgres/MySQL reachability-only ---
    finding = mod._make_finding(
        "203.0.113.10", 5432, "postgresql", {"reachable": True, "sent": "SSLRequest", "received_hex": "53"}
    )
    check(
        "finding: postgres reachable-only -> severity info, not high",
        finding.severity == "info" and finding.finding_type == "informational_observation",
    )

    # --- 11. run(): port_scanner dependency missing -> clean no-op, no crash ---
    with patch.object(mod, "revalidate_before_connect", AsyncMock(return_value=None)):
        context = ScanContext(
            target_value="example.invalid",
            target_type="domain",
            resolved_ip="203.0.113.10",
            prior_results={},
        )
        result = await mod.ExposedServiceScanner().run(context)
    check(
        "run(): no port_scanner in prior_results -> success, no-op, no findings",
        result.status == ModuleStatus.SUCCESS
        and result.raw_data["dependency_available"] is False
        and result.findings == [],
    )

    # --- 12. run(): port_scanner present but none of our 6 ports open -> no-op ---
    with patch.object(mod, "revalidate_before_connect", AsyncMock(return_value=None)):
        port_result = ModuleResult(
            module_name="port_scanner",
            status=ModuleStatus.SUCCESS,
            raw_data={"open_ports": [22, 80, 443]},
        )
        context = ScanContext(
            target_value="example.invalid",
            target_type="domain",
            resolved_ip="203.0.113.10",
            prior_results={"port_scanner": port_result},
        )
        result = await mod.ExposedServiceScanner().run(context)
    check(
        "run(): port_scanner present, none of the 6 relevant ports open -> no-op",
        result.status == ModuleStatus.SUCCESS and result.findings == [] and result.raw_data["relevant_ports_checked"] == [],
    )

    # --- 13. run(): end-to-end with redis (unauth) + postgres (reachable-only) open ---
    port_result = ModuleResult(
        module_name="port_scanner",
        status=ModuleStatus.SUCCESS,
        raw_data={"open_ports": [6379, 5432]},
    )
    context = ScanContext(
        target_value="example.invalid",
        target_type="domain",
        resolved_ip="203.0.113.10",
        prior_results={"port_scanner": port_result},
    )

    async def fake_open_connection(host, port, *a, **kw):
        if port == 6379:
            return fake_stream_pair(b"+PONG\r\n")
        if port == 5432:
            return fake_stream_pair(b"S")
        raise AssertionError(f"unexpected port probed: {port}")

    with patch.object(mod, "revalidate_before_connect", AsyncMock(return_value=None)), \
         patch.object(asyncio, "open_connection", fake_open_connection):
        result = await mod.ExposedServiceScanner().run(context)
    severities = sorted(f.severity for f in result.findings)
    check(
        "run(): end-to-end redis+postgres open -> 1 high + 1 info finding",
        result.raw_data["dependency_available"] is True
        and result.raw_data["relevant_ports_checked"] == [5432, 6379]
        and severities == ["high", "info"],
    )

    print(f"\n{PASS} passed, {FAIL} failed")
    if FAIL:
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
