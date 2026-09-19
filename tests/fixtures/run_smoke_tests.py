"""
Real, executable verification that every fixture in this directory
behaves exactly as its own docstring claims -- run this file directly
(`python3 tests/fixtures/run_smoke_tests.py`) to get `[VERIFIED BY
EXECUTION]`-grade evidence, not `[REASONED, NOT EXECUTED]` evidence,
for the fixtures themselves.

Stdlib only: `urllib.request` for the client side, each fixture's own
`ManagedServer` context manager for the server side. No `httpx`, no
`pytest` needed to run this specific file (though a `pytest`-native
version would be easy to derive from it later once Tier 1 is
available -- see the bottom of this file).

## What this proves, and what it doesn't

This proves the 8 fixture servers themselves send/receive exactly the
bytes their own docstrings claim, via real HTTP requests over real
loopback sockets in this process. It does NOT prove anything about the
actual vulnscan scanner modules (`app/engine/scanners/sqli_scanner.py`
etc.) -- those still can't be imported in this sandbox (missing
`httpx`/`pydantic`; see the Tier 2 note in this project's shared task
preamble). Once a Tier 1 environment is available, point the real
scanner modules at these same servers (`python3 tests/fixtures/sqli/
vulnerable_server.py`, running standalone) and confirm the scanner's
own findings match the ground truth this file already confirmed the
fixtures produce.
"""

from __future__ import annotations

import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.fixtures.command_injection.hardened_server import HardenedCommandInjectionHandler
from tests.fixtures.command_injection.vulnerable_server import VulnerableCommandInjectionHandler
from tests.fixtures.common import ManagedServer
from tests.fixtures.sqli.hardened_server import HardenedSQLiHandler
from tests.fixtures.sqli.vulnerable_server import VulnerableSQLiHandler
from tests.fixtures.xss.hardened_server import HardenedXSSHandler
from tests.fixtures.xss.vulnerable_server import VulnerableXSSHandler
from tests.fixtures.xxe.hardened_server import HardenedXXEHandler
from tests.fixtures.xxe.vulnerable_server import VulnerableXXEHandler


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str = ""


RESULTS: list[CheckResult] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    RESULTS.append(CheckResult(name=name, passed=condition, detail=detail))
    status = "PASS" if condition else "FAIL"
    print(f"  [{status}] {name}" + (f" -- {detail}" if detail and not condition else ""))


def http_get(base_url: str, path: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(f"{base_url}{path}", timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def http_post(base_url: str, path: str, body: str, content_type: str = "application/xml") -> tuple[int, str]:
    data = body.encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}{path}", data=data, headers={"Content-Type": content_type}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def test_sqli() -> None:
    print("\n=== SQLi fixture ===")
    with ManagedServer(VulnerableSQLiHandler, port=18901) as vuln:
        status, body = http_get(vuln.base_url, "/users?id=1")
        check("vulnerable: /users?id=1 returns exactly 1 row", status == 200 and body.count("\n") == 1, body)

        status, body = http_get(vuln.base_url, f"/users?id={urllib.parse.quote('1 OR 1=1')}")
        check(
            "vulnerable: boolean-based SQLi returns all 3 rows",
            status == 200 and body.count("\n") == 3,
            body,
        )

        status, body = http_get(
            vuln.base_url,
            f"/users?id={urllib.parse.quote('1 UNION SELECT 99, secret FROM users--')}",
        )
        check(
            "vulnerable: UNION-based SQLi exfiltrates a real secret value",
            status == 200 and "-secret-do-not-leak" in body,
            body,
        )

        status, body = http_get(vuln.base_url, f"/users?id={urllib.parse.quote('nonsense\'')}")
        check(
            "vulnerable: malformed input causes error-based SQLi signal (500 + raw DB error)",
            status == 500 and "database error" in body.lower(),
            body,
        )

    with ManagedServer(HardenedSQLiHandler, port=18902) as hard:
        status, body = http_get(hard.base_url, "/users?id=1")
        check("hardened: /users?id=1 returns exactly 1 row", status == 200 and body.count("\n") == 1, body)

        status, body = http_get(hard.base_url, f"/users?id={urllib.parse.quote('1 OR 1=1')}")
        check("hardened: same boolean-SQLi payload rejected as invalid input (400)", status == 400, body)

        status, body = http_get(
            hard.base_url,
            f"/users?id={urllib.parse.quote('1 UNION SELECT 99, secret FROM users--')}",
        )
        check("hardened: same UNION-SQLi payload rejected as invalid input (400)", status == 400, body)


def test_xss() -> None:
    print("\n=== XSS fixture ===")
    payload = "<script>alert(1)</script>"
    with ManagedServer(VulnerableXSSHandler, port=18903) as vuln:
        status, body = http_get(vuln.base_url, f"/search?q={urllib.parse.quote(payload)}")
        check("vulnerable: payload reflected byte-for-byte unescaped", status == 200 and payload in body, body)

    with ManagedServer(HardenedXSSHandler, port=18904) as hard:
        status, body = http_get(hard.base_url, f"/search?q={urllib.parse.quote(payload)}")
        check(
            "hardened: same payload reflected HTML-escaped, raw tag absent",
            status == 200 and payload not in body and "&lt;script&gt;" in body,
            body,
        )


def test_xxe() -> None:
    print("\n=== XXE fixture ===")
    payload = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///tmp/xxe_fixture_secret.txt">]>'
        "<root><data>&xxe;</data></root>"
    )
    with ManagedServer(VulnerableXXEHandler, port=18905) as vuln:
        status, body = http_post(vuln.base_url, "/parse", payload)
        check(
            "vulnerable: external entity resolved, secret file content disclosed",
            status == 200 and "XXE_FIXTURE_SECRET_MARKER" in body,
            body,
        )

        status, body = http_post(vuln.base_url, "/parse", "<root><data>hello</data></root>")
        check("vulnerable: known-safe request with no DOCTYPE behaves normally", status == 200 and "hello" in body, body)

    with ManagedServer(HardenedXXEHandler, port=18906) as hard:
        status, body = http_post(hard.base_url, "/parse", payload)
        check(
            "hardened: same payload rejected outright (DOCTYPE present), no disclosure",
            status == 400 and "XXE_FIXTURE_SECRET_MARKER" not in body,
            body,
        )

        status, body = http_post(hard.base_url, "/parse", "<root><data>hello</data></root>")
        check("hardened: known-safe request behaves normally", status == 200 and "hello" in body, body)


def test_command_injection() -> None:
    print("\n=== Command injection fixture ===")
    marker = "INJECTED_MARKER_xyz789"
    payload = f"localhost; echo {marker}"
    with ManagedServer(VulnerableCommandInjectionHandler, port=18907) as vuln:
        status, body = http_get(vuln.base_url, f"/ping?host={urllib.parse.quote(payload)}")
        # The injected `echo` runs as a SEPARATE command, so its
        # output appears on its own line, not embedded in the
        # `pinging ...` line.
        lines = body.splitlines()
        marker_on_own_line = marker in lines
        check(
            "vulnerable: injected second command actually executed (marker on its own output line)",
            status == 200 and marker_on_own_line,
            body,
        )

    with ManagedServer(HardenedCommandInjectionHandler, port=18908) as hard:
        status, body = http_get(hard.base_url, f"/ping?host={urllib.parse.quote(payload)}")
        # No shell involved -- the whole payload, semicolon and all,
        # is printed back literally by `echo` as ONE argument, all on
        # the single `pinging ...` line.
        lines = body.splitlines()
        marker_embedded_in_single_line = (
            len(lines) == 1 and marker in lines[0] and payload in lines[0]
        )
        check(
            "hardened: no second command executed (payload echoed literally, one output line)",
            status == 200 and marker_embedded_in_single_line,
            body,
        )


def main() -> int:
    test_sqli()
    test_xss()
    test_xxe()
    test_command_injection()

    print("\n=== Summary ===")
    passed = sum(1 for r in RESULTS if r.passed)
    total = len(RESULTS)
    print(f"{passed}/{total} checks passed")
    if passed != total:
        print("\nFAILED checks:")
        for r in RESULTS:
            if not r.passed:
                print(f"  - {r.name}\n    detail: {r.detail!r}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
