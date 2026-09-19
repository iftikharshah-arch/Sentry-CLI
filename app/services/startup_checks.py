"""Fail-fast validation for dependencies required by advertised features."""
import importlib.util
import tempfile
from pathlib import Path

from app.config.settings import get_settings
from app.engine.scanners.registry import MODULE_EXECUTION_ORDER, REGISTRY


def validate_critical_runtime() -> None:
    failures: list[str] = []
    if importlib.util.find_spec("reportlab") is None:
        failures.append("ReportLab is missing; PDF export is unavailable")

    missing = [name for name in MODULE_EXECUTION_ORDER if name not in REGISTRY]
    if missing:
        failures.append(f"scanner registry is missing: {', '.join(missing)}")

    report_dir = Path(get_settings().REPORTS_STORAGE_DIR)
    try:
        report_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=report_dir, prefix="startup-", delete=True):
            pass
    except OSError:
        failures.append("report storage is not writable")

    if failures:
        raise RuntimeError("Critical runtime readiness failed: " + "; ".join(failures))
