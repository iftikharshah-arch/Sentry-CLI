"""
Dependency-free regression guard.

This specific test exists because the orchestrator shipped with
`_broadcast(..., progress=X, ...)` when API_CONTRACTS.md and
INTEGRATION_CHECKLIST.md both specify `progress_percentage` -- a bug
that would have silently broken every WS progress payload, caught only
by manually cross-checking the checklist against the source rather
than by any test that existed at the time.

Deliberately written as a plain source-text check with ZERO imports
from app.* (which pull in pydantic/sqlalchemy and can't run in this
sandbox) -- this is the one test in the whole scanner-module test
suite that genuinely runs anywhere, including here. It's a narrow
tool (would not catch a typo'd value, only a wrong key name), not a
replacement for the real integration test in
tests/integration/test_ws_single_use.py, which asserts the actual
received WS message shape but cannot be executed in this sandbox.
"""

import re
from pathlib import Path

_ORCHESTRATOR_PATH = Path(__file__).parent.parent.parent / "app" / "services" / "scan_manager" / "orchestrator.py"


class TestWSBroadcastFieldNames:
    def test_broadcast_calls_use_progress_percentage_not_progress(self):
        source = _ORCHESTRATOR_PATH.read_text()

        broadcast_calls = re.findall(r"self\._broadcast\([^)]*(?:\([^)]*\)[^)]*)*\)", source, re.DOTALL)
        assert broadcast_calls, "Expected to find _broadcast(...) calls in orchestrator.py -- test setup may be stale."

        for call in broadcast_calls:
            # Every call must pass progress_percentage=...
            assert "progress_percentage=" in call, (
                f"_broadcast call is missing progress_percentage=:\n{call}\n"
                "API_CONTRACTS.md / INTEGRATION_CHECKLIST.md require this exact key name."
            )
            # And must NOT pass a bare progress= (the old, wrong key).
            # Match 'progress=' not preceded by '_percentage' and not
            # part of 'progress_percentage='.
            bare_progress = re.search(r"(?<!_percentage)(?<!\w)progress=", call)
            assert bare_progress is None, (
                f"_broadcast call still uses the wrong 'progress=' key:\n{call}"
            )
