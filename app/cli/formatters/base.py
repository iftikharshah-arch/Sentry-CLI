"""
Output-formatter plugin contract -- mirrors app/engine/scanners/base.py's
ScannerModule pattern deliberately, so anyone who's read that file
already knows this one. A new formatter (SARIF, HTML, CSV, ...) is one
new file implementing `OutputFormatter` + one registration line in
registry.py -- nothing else needs to change, exactly like adding a
scanner module.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from app.cli.models import CLIScanResult


class OutputFormatter(ABC):
    """Base class every output formatter implements.

    - `name` is the stable string used with `--format <name>` on the
      command line and as this formatter's key in FORMATTER_REGISTRY.
    - `render` is sync and pure: CLIScanResult in, a string out. No I/O
      here -- `main.py` owns writing that string to stdout or a file.
      Keeping formatters I/O-free makes them trivially unit-testable
      (assert on the returned string) without touching the filesystem.
    """

    name: str

    @abstractmethod
    def render(self, result: CLIScanResult) -> str: ...
