"""Validate the local benchmark manifest; this script never scans a target."""

from __future__ import annotations

import json
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    manifest = root / "tests" / "fixtures" / "public_readiness" / "benchmark_manifest.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    required = {"schema_version", "measurement_repetitions", "safety", "cases", "metrics"}
    missing = required - data.keys()
    if missing or data["measurement_repetitions"] != 5 or not data["cases"]:
        raise SystemExit(f"Invalid benchmark manifest; missing/invalid: {sorted(missing)}")
    print(f"Validated {len(data['cases'])} local-only benchmark cases; no scan was run.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
