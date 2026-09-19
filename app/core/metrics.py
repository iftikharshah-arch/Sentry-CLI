"""
Prometheus metrics.

Claude B / perf pass ("Metrics", "Monitoring"). Pure infrastructure --
no business logic, no knowledge of scans/targets/auth semantics, same
scope discipline as app/core/logging.py. Wired into the existing
RequestLoggingMiddleware (which already computes method/path/status/
duration for every request) rather than adding a second middleware
layer, so this doesn't add another pass over every request.

Exposed at GET /metrics (see app/main.py) in standard Prometheus text
exposition format -- scrape it with any Prometheus-compatible collector.
Not authenticated: same posture as GET /health, both are infrastructure
probes rather than business API routes. If that's not acceptable for a
given deployment (e.g. metrics considered sensitive), put it behind the
reverse proxy / network policy rather than the app itself, consistent
with how this project treats infra endpoints generally.
"""

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

REQUEST_COUNT = Counter(
    "http_requests_total",
    "Total HTTP requests handled.",
    ["method", "path", "status_code"],
)

REQUEST_DURATION_SECONDS = Histogram(
    "http_request_duration_seconds",
    "HTTP request duration in seconds.",
    ["method", "path"],
    # Tuned for a typical API's fast paths (auth, dashboard reads) up
    # through a slow one (report generation); not a claim that every
    # bucket boundary is empirically validated against production
    # traffic -- reasonable defaults for a project this size.
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30),
)

WEBSOCKET_CONNECTIONS = Counter(
    "websocket_connections_total",
    "Total WebSocket connections accepted, by scan id count.",
)
WEBSOCKET_REPLAYED_EVENTS = Counter("websocket_replayed_events_total", "Events replayed after reconnect.")
SCAN_MODULE_OUTCOMES = Counter("scan_module_outcomes_total", "Scanner module outcomes.", ["module", "status"])
REPORT_JOB_OUTCOMES = Counter("report_job_outcomes_total", "Durable report job transitions.", ["format", "status"])
FINDING_VERIFICATION_OUTCOMES = Counter(
    "finding_verification_outcomes_total", "Persisted finding evidence classifications.", ["verification_status", "finding_type"]
)


def record_request(*, method: str, path: str, status_code: int, duration_seconds: float) -> None:
    """
    Called once per completed HTTP request from RequestLoggingMiddleware.

    `path` should be the route template (e.g. "/api/v1/scans/{scan_id}"),
    not the raw URL, to avoid unbounded cardinality from path parameters
    (UUIDs, etc.) blowing up the metrics label set. Falls back to the
    raw path if no route match is available at the point this is called
    (see middleware for how that's resolved).
    """
    REQUEST_COUNT.labels(method=method, path=path, status_code=str(status_code)).inc()
    REQUEST_DURATION_SECONDS.labels(method=method, path=path).observe(duration_seconds)


def render_latest() -> tuple[bytes, str]:
    """Returns (body, content_type) ready to hand straight to a Response."""
    return generate_latest(), CONTENT_TYPE_LATEST
