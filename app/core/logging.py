"""
Structured logging configuration.

Pure infrastructure — no business logic, no scanner references, no
knowledge of specific API routes. Configures Python's stdlib `logging`
to emit structured (optionally JSON) records, with level driven by
environment configuration.
"""

import json
import logging
import logging.config
import sys
from datetime import datetime, timezone
from typing import Any

from app.config.settings import get_settings

# Context key used by request-logging middleware to attach a request ID
# to log records. See app/middleware/request_logging.py.
_REQUEST_ID_ATTR = "request_id"


class JSONFormatter(logging.Formatter):
    """Renders log records as single-line JSON for machine ingestion."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        request_id = getattr(record, _REQUEST_ID_ATTR, None)
        if request_id:
            payload["request_id"] = request_id

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        # Allow arbitrary structured extras passed via `extra={...}`
        reserved = set(logging.LogRecord(
            "", 0, "", 0, "", (), None
        ).__dict__.keys()) | {_REQUEST_ID_ATTR}
        for key, value in record.__dict__.items():
            if key not in reserved and key not in payload:
                try:
                    json.dumps(value)
                    payload[key] = value
                except (TypeError, ValueError):
                    payload[key] = str(value)

        return json.dumps(payload, default=str)


class HumanFormatter(logging.Formatter):
    """Readable console formatter for local development."""

    def __init__(self) -> None:
        super().__init__(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )


def configure_logging() -> None:
    """
    Configure root logging for the application process.

    Call this once, at application startup (see app/main.py). Level and
    format are driven entirely by Settings — nothing hardcoded.
    """
    settings = get_settings()

    formatter_class = JSONFormatter if settings.LOG_JSON else HumanFormatter

    config = {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "default": {
                "()": formatter_class,
            },
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "formatter": "default",
                "stream": sys.stdout,
            },
        },
        "root": {
            "level": settings.LOG_LEVEL,
            "handlers": ["console"],
        },
        "loggers": {
            # Quiet down noisy third-party loggers by default; still
            # controllable via LOG_LEVEL for debugging.
            "uvicorn.access": {
                "level": settings.LOG_LEVEL,
                "handlers": ["console"],
                "propagate": False,
            },
            "sqlalchemy.engine": {
                "level": "WARNING" if not settings.DATABASE_ECHO else "INFO",
                "handlers": ["console"],
                "propagate": False,
            },
        },
    }

    logging.config.dictConfig(config)


def get_logger(name: str) -> logging.Logger:
    """Standard accessor so call sites don't touch `logging` directly."""
    return logging.getLogger(name)
