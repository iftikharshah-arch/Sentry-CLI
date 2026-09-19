"""
Standalone, compact test script for file_upload_scanner.py.

Deliberately NOT placed under tests/ per ROUND4_PROMPTS_new_modules.md
EFFICIENCY RULES #2/#3 ("do not wire your test into tests/ unless
explicitly told to"). Run directly:

    python3 standalone_test_file_upload_scanner.py

Exercises:
  1. The pure `_classify_upload_response` classifier directly (no I/O)
     for the three required scenarios: accepted+URL-disclosed,
     accepted+no-URL, rejected -- plus a sanitized/renamed case.
  2. The full `FileUploadScanner().run()` against a synthetic HTML
     page + synthetic upload-endpoint response via httpx.MockTransport,
     confirming severity assignment end-to-end.
"""

import asyncio
import sys

sys.path.insert(0, "/home/claude/work/project/backend")

import httpx

from app.engine.scanners.base import ScanContext
from app.engine.scanners.file_upload_scanner import FileUploadScanner, _classify_upload_response

PASS = 0
FAIL = 0


def check(label: str, condition: bool) -> None:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  ok   {label}")
    else:
        FAIL += 1
        print(f"  FAIL {label}")


# ---------------------------------------------------------------------
# 1. Pure classifier tests
# ---------------------------------------------------------------------
print("== _classify_upload_response ==")

accepted_disclosed = _classify_upload_response(
    status_code=201,
    response_text='{"status":"ok","url":"/uploads/test.php"}',
    response_headers={},
    sent_filename="test.php",
)
check("accepted + URL disclosed -> outcome", accepted_disclosed.outcome == "accepted_url_disclosed")
check("accepted + URL disclosed -> url captured", accepted_disclosed.disclosed_url is not None and "test.php" in accepted_disclosed.disclosed_url)

accepted_no_url = _classify_upload_response(
    status_code=200,
    response_text="<html><body>Upload successful!</body></html>",
    response_headers={},
    sent_filename="test.php",
)
check("accepted, no URL -> outcome", accepted_no_url.outcome == "accepted_no_url")
check("accepted, no URL -> no url captured", accepted_no_url.disclosed_url is None)

rejected = _classify_upload_response(
    status_code=415,
    response_text="Error: invalid file type, .php extension is not permitted",
    response_headers={},
    sent_filename="test.php",
)
check("rejected -> outcome", rejected.outcome == "rejected")

sanitized = _classify_upload_response(
    status_code=200,
    response_text='{"status":"ok","url":"/uploads/test_a1b2c3.txt"}',
    response_headers={},
    sent_filename="test.php",
)
check("sanitized/renamed -> outcome", sanitized.outcome == "sanitized")

connection_failure = _classify_upload_response(
    status_code=None,
    response_text="",
    response_headers={},
    sent_filename="test.php",
)
check("no response -> treated as rejected", connection_failure.outcome == "rejected")


# ---------------------------------------------------------------------
# 2. Full module run() tests via httpx.MockTransport
# ---------------------------------------------------------------------
print("== FileUploadScanner().run() ==")


async def async_noop_revalidate(target_value: str) -> None:
    return None


def _context():
    return ScanContext(
        target_value="example.com",
        target_type="domain",
        resolved_ip="93.184.216.34",
        prior_results={},
    )


_UPLOAD_PAGE = (
    "<html><body><form method=\"POST\" action=\"/upload\" enctype=\"multipart/form-data\">"
    "<input type=\"file\" name=\"avatar\">"
    "<input type=\"submit\" value=\"Upload\">"
    "</form></body></html>"
)


async def run_case(handler, expect_severity, expect_finding_count, label):
    import app.engine.scanners.file_upload_scanner as mod

    orig_make_client = mod.make_client
    orig_revalidate = mod.revalidate_before_connect
    mod.make_client = lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler))
    mod.revalidate_before_connect = async_noop_revalidate
    try:
        result = await FileUploadScanner().run(_context())
    finally:
        mod.make_client = orig_make_client
        mod.revalidate_before_connect = orig_revalidate

    check(f"{label}: finding count", len(result.findings) == expect_finding_count)
    if expect_finding_count:
        check(f"{label}: severity", result.findings[0].severity == expect_severity)
    return result


def handler_accepted_url_disclosed(request: httpx.Request) -> httpx.Response:
    if request.method == "GET":
        return httpx.Response(200, headers={"content-type": "text/html"}, text=_UPLOAD_PAGE)
    # POST to /upload
    return httpx.Response(201, json={"status": "ok", "url": "/uploads/test.php"})


def handler_accepted_no_url(request: httpx.Request) -> httpx.Response:
    if request.method == "GET":
        return httpx.Response(200, headers={"content-type": "text/html"}, text=_UPLOAD_PAGE)
    return httpx.Response(200, text="Upload successful!")


def handler_rejected(request: httpx.Request) -> httpx.Response:
    if request.method == "GET":
        return httpx.Response(200, headers={"content-type": "text/html"}, text=_UPLOAD_PAGE)
    return httpx.Response(415, text="invalid file type, not permitted")


async def main():
    await run_case(handler_accepted_url_disclosed, "high", 1, "accepted+URL")
    await run_case(handler_accepted_no_url, "medium", 1, "accepted, no URL")
    await run_case(handler_rejected, None, 0, "rejected")

    print()
    print(f"TOTAL: {PASS} passed, {FAIL} failed")
    if FAIL:
        sys.exit(1)


asyncio.run(main())
