"""
Shared helper for tests/fixtures/*/{vulnerable,hardened}_server.py.

Deliberately stdlib-only (`http.server`, `socketserver`) -- no `httpx`,
no `flask`, no `fastapi`. That's the entire point of this directory:
every fixture here must be importable and runnable with nothing beyond
a bare `python3`, so a Tier 2 sandbox (no network, no `pip install`)
can still stand up a real, real-request-answering server and get real
evidence, not just read source and reason about it. See
`tests/fixtures/README.md` for the full tier rationale.

Every fixture server module in this directory follows the same shape:
a `make_app() -> http.server.BaseHTTPRequestHandler subclass` (or
directly a handler class) plus a `if __name__ == "__main__":` block
that serves it on a fixed local port. `run_smoke_tests.py` in this
directory imports and drives each one in-process (via a background
thread), the same pattern used here.
"""

from __future__ import annotations

import threading
import time
from http.server import HTTPServer, ThreadingHTTPServer
from typing import Type


class ManagedServer:
    """
    Context manager that starts a given handler class on
    `127.0.0.1:port` in a background thread and guarantees shutdown,
    for use both by each fixture's own `__main__` block (long-running,
    manual use) and by `run_smoke_tests.py` (short-lived, automated
    use within a single process).
    """

    def __init__(self, handler_cls: Type, port: int, host: str = "127.0.0.1") -> None:
        self.host = host
        self.port = port
        self._server = ThreadingHTTPServer((host, port), handler_cls)
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def __enter__(self) -> "ManagedServer":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        # Give the OS a moment to actually bind/accept before the first
        # request -- flaky without this on a loaded machine.
        time.sleep(0.1)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def serve_forever_blocking(self) -> None:
        """Used by each fixture's own `__main__` block for interactive,
        long-running use (Ctrl+C to stop) -- not used by
        run_smoke_tests.py, which uses the context-manager form above
        so it can run all 8 servers in one process, one after another,
        without port conflicts."""
        print(f"Serving on {self.base_url} -- Ctrl+C to stop")
        try:
            self._server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self._server.server_close()
