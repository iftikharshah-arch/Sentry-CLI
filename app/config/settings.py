"""
Application configuration.

Loads all runtime configuration from environment variables via Pydantic
Settings. No value in this file is hardcoded — every setting has an
environment-variable source and, where reasonable, a safe non-secret
default for local development only.

NOTE (Claude B / Sprint 1.5):
This module intentionally does NOT define database table names, API
route prefixes tied to a specific contract, or anything that assumes
architecture not yet documented in ARCHITECTURE.md / API_CONTRACTS.md /
DATABASE_SCHEMA.md (all empty as of this sprint). Only generic,
architecture-agnostic infrastructure settings are defined here.
Extend this class once Claude A publishes those specs — do not
back-fill assumptions in the meantime.
"""

import os
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Central application settings, sourced from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Application ---
    APP_NAME: str = Field(default="Vulnerability Scanner API")
    APP_VERSION: str = Field(default="0.1.0")
    ENVIRONMENT: Literal["development", "testing", "staging", "production"] = Field(
        default="development"
    )
    DEBUG: bool = Field(default=False)

    # --- API ---
    API_V1_PREFIX: str = Field(default="/api/v1")

    # --- CORS ---
    CORS_ALLOWED_ORIGINS: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])

    # --- Database (connection plumbing only — schema owned by Claude A) ---
    # SecretStr: DATABASE_URL embeds the DB password. Without this, any
    # accidental repr()/str()/log of the Settings object exposes it in
    # full plaintext (confirmed directly during the hardening review).
    DATABASE_URL: SecretStr = Field(
        default=SecretStr("postgresql+asyncpg://postgres:postgres@localhost:5432/vulnscanner"),
        description="SQLAlchemy async connection string. No table/schema assumptions here.",
    )
    DATABASE_ECHO: bool = Field(default=False)
    # Perf pass (Claude B): pool_size 5/overflow 10 -> 10/20. Rationale:
    # GET /dashboard/summary alone now opens up to 8 short-lived
    # concurrent sessions per request (see app/api/v1/dashboard.py) to
    # parallelize its independent aggregate queries instead of running
    # them as 8 sequential round trips. Old pool_size=5 would have let a
    # single dashboard load starve every other concurrent request for a
    # connection. Still fully overridable via env for real deployments.
    DATABASE_POOL_SIZE: int = Field(default=10)
    DATABASE_MAX_OVERFLOW: int = Field(default=20)
    # Recycle connections before Postgres/any intermediary (e.g. a cloud
    # LB) can silently drop them from underneath us, and validate with a
    # cheap SELECT 1 before handing a pooled connection back out. Both
    # are standard SQLAlchemy pool-health settings; neither changes
    # query behavior or schema.
    DATABASE_POOL_RECYCLE_SECONDS: int = Field(default=1800)
    DATABASE_POOL_PRE_PING: bool = Field(default=True)

    # --- Security / JWT (mechanics only — auth routes/flows owned by API contract) ---
    # SecretStr for the same reason as DATABASE_URL above.
    JWT_SECRET_KEY: SecretStr = Field(
        default=SecretStr("CHANGE_ME_IN_ENV"),
        description="Must be overridden via environment variable in every real deployment.",
    )
    JWT_ALGORITHM: str = Field(default="HS256")
    # API_CONTRACTS.md section 1: access token lifetime is 15 minutes.
    # This IS the single source of truth for that value -- auth_service.py
    # used to hardcode a separate 900-second constant that never got wired
    # to this setting, so the real JWT exp claim (this setting, previously
    # defaulted to 30) and the expires_in told to the client (900s/15min)
    # silently drifted apart. Fixed by removing the duplicate constant.
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=15)
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=7)
    # WS ticket TTL per ADR-0016 / API_CONTRACTS.md v1.0.3: 30s, single-use,
    # opaque, in-memory-stored -- NOT a JWT (see app/websocket/ticket_store.py).
    WS_TICKET_TTL_SECONDS: int = Field(default=30)

    # --- Scan orchestration (SCAN_MANAGER.md section 8) ---
    SCAN_MODULE_TIMEOUT_SECONDS: int = Field(default=60)

    # Referenced by app/services/scan_manager/queue.py and orchestrator.py
    # (Claude 1 / Scan Engine & Orchestration, predates Phase 2) -- found
    # missing entirely during Phase 2 RBAC review (Claude E), not part of
    # any Phase 2 Claude's own scope. Caps how many scans may be RUNNING
    # at once (in-process FIFO admission gate, ADR-0003 -- see queue.py's
    # own module docstring); default chosen to keep a handful of
    # concurrent scans from saturating a single backend process.
    SCAN_MAX_CONCURRENT_SCANS: int = Field(default=5)
    # How often _wait_while_paused polls for resume/cancel while a scan
    # is PAUSED. Short, since a human is actively watching this state in
    # the UI (unlike SCHEDULER_POLL_INTERVAL_SECONDS's 30s, where nobody
    # is watching in real time).
    SCAN_PAUSE_POLL_INTERVAL_SECONDS: int = Field(default=2)

    # --- Report Generation (REPORT_SPECIFICATION.md; ThreatModel.md path-traversal
    # control: file paths generated server-side only as {scan_id}/{format}.{ext},
    # never from client input) ---
    # Persistent local default. Container deployments mount this path as a
    # named volume; production may point it at any durable filesystem mount.
    REPORTS_STORAGE_DIR: str = Field(default="./data/reports")
    # 0 retains reports indefinitely. Positive values enable startup cleanup.
    REPORT_RETENTION_DAYS: int = Field(default=0, ge=0)

    # --- Scanner settings (ThreatModel.md section 3: size caps, timeouts,
    # and directory-scanner concurrency are binding non-functional
    # requirements, not just performance tuning) ---
    SCANNER_HTTP_TIMEOUT_SECONDS: float = Field(default=10.0)
    SCANNER_HTTP_MAX_RESPONSE_BYTES: int = Field(default=2 * 1024 * 1024)  # 2 MB
    # Shared by service_scanner's banner grab (and any other module doing a
    # plain TCP connect outside the port sweep itself) -- deliberately NOT
    # reused by the port sweep below, which needs its own, much tighter,
    # timeout to stay inside SCAN_MODULE_TIMEOUT_SECONDS at 1000 ports.
    SCANNER_TCP_CONNECT_TIMEOUT_SECONDS: float = Field(default=3.0)
    SCANNER_PORT_SCAN_PORTS: list[int] = Field(default_factory=lambda: list(range(1, 1001)))
    # Worst case for the sweep is ceil(len(SCANNER_PORT_SCAN_PORTS) /
    # SCANNER_PORT_SCAN_CONCURRENCY) * SCANNER_PORT_SCAN_TIMEOUT_SECONDS --
    # every port filtered/firewalled, so every check eats the full timeout.
    # At 200/1.5s with 1000 ports that's ceil(1000/200)*1.5 = 7.5s, well
    # inside SCAN_MODULE_TIMEOUT_SECONDS's 60s default. This is a binding
    # constraint, not just perf tuning: with the OLD 20/3.0s pairing, 1000
    # ports would be ceil(1000/20)*3 = 150s worst case -- the module would
    # time out and FAIL (not just run slowly) against any target with
    # filtered ports, which is most real targets. If either value here is
    # changed, re-check that math against SCAN_MODULE_TIMEOUT_SECONDS.
    SCANNER_PORT_SCAN_CONCURRENCY: int = Field(default=200)
    SCANNER_PORT_SCAN_TIMEOUT_SECONDS: float = Field(default=1.5)
    # MongoDB's conventional default port (27017) falls outside the
    # 1-1000 sweep above -- added here as a small, explicit supplement
    # rather than widening the whole sweep, specifically so
    # service_scanner's unauthenticated-MongoDB-access check (see its
    # module docstring) has something to find. Not folded into
    # SCANNER_PORT_SCAN_PORTS itself so its "1-1000" framing/worst-case
    # math above stays exact and easy to re-verify.
    SCANNER_PORT_SCAN_EXTRA_PORTS: list[int] = Field(default_factory=lambda: [27017])

    # --- UDP port scan (opt-in; ThreatModel.md DoS-mitigation posture --
    # default OFF since it's a second, separate probe pass on top of the
    # TCP sweep above) ---
    # Detection method: a connected UDP socket that sends a probe and
    # waits for either a reply (open), an OS-delivered ECONNREFUSED from
    # an ICMP Port Unreachable (closed), or nothing (the standard
    # ambiguous UDP "open|filtered" result) -- no raw sockets or elevated
    # container capabilities required, unlike a SYN scan.
    SCANNER_UDP_SCAN_ENABLED: bool = Field(default=False)
    # Deliberately a small, curated list of commonly-probed UDP services
    # rather than the full 1-1000 range: doubling the sweep to 1000 UDP
    # ports would double worst-case module runtime for a protocol whose
    # "no reply" result is inherently ambiguous, for little added value.
    SCANNER_UDP_SCAN_PORTS: list[int] = Field(
        default_factory=lambda: [53, 69, 123, 161, 500, 1900, 5353]
    )
    SCANNER_UDP_SCAN_CONCURRENCY: int = Field(default=50)
    SCANNER_UDP_SCAN_TIMEOUT_SECONDS: float = Field(default=2.0)
    DIRECTORY_SCANNER_CONCURRENCY: int = Field(default=3)
    DIRECTORY_SCANNER_DELAY_SECONDS: float = Field(default=0.25)

    # --- Background Scheduler (Claude B) -- app/services/scheduler/loop.py.
    # Poll-based rather than a precise per-schedule timer: simpler, and
    # "up to ~30s late" is an acceptable trade-off for scan scheduling
    # (unlike e.g. a payment due date), matching the granularity most
    # cron-based schedulers offer anyway. ---
    SCHEDULER_POLL_INTERVAL_SECONDS: int = Field(default=30)
    # Trigger-start failures only (DB error creating the Scan row,
    # archived asset by trigger time, etc.) -- NOT scan-itself-failed,
    # which is a normal terminal Scan status, not a retry condition.
    # See Schedule.retry_count's own docstring.
    SCHEDULER_MAX_RETRY_COUNT: int = Field(default=5)
    SCHEDULER_RETRY_BACKOFF_BASE_SECONDS: int = Field(default=60)

    # --- AI Intelligence (Claude A ownership) ---
    # "offline" is the safe, zero-config default: it never makes a network
    # call and never requires a secret, so a fresh checkout works out of the
    # box. Set to "openai" or "local" to enable real model-backed output.
    AI_PROVIDER: Literal["openai", "local", "offline"] = Field(default="offline")
    OPENAI_API_KEY: SecretStr | None = Field(default=None)
    OPENAI_MODEL: str = Field(default="gpt-4o-mini")
    # Any OpenAI-compatible /chat/completions server (Ollama, LM Studio, vLLM, etc).
    LOCAL_LLM_BASE_URL: str = Field(default="http://localhost:11434/v1")
    LOCAL_LLM_MODEL: str = Field(default="llama3")
    LOCAL_LLM_API_KEY: SecretStr | None = Field(default=None)
    AI_REQUEST_TIMEOUT_SECONDS: float = Field(default=20.0)
    AI_MAX_TOKENS: int = Field(default=700)
    # In-process response cache (service.py) -- not persisted to the DB;
    # see app/services/ai_intelligence/__init__.py's non-goals note.
    AI_CACHE_TTL_SECONDS: int = Field(default=900)
    # AI Security Assistant (POST /ai/ask) -- separate, tighter limit
    # from SCAN_CREATION_RATE_LIMIT_* below: unlike the five fixed
    # report-generation tasks (bounded by how many scans/findings exist
    # and cached per-object, AI_CACHE_TTL_SECONDS), free-form questions
    # are unbounded and uncached by design (see service.py's
    # `ask_question` docstring) -- each one is a real, uncached
    # provider call, so this route needs its own guard against a user
    # (or script) hammering it.
    AI_QUESTION_RATE_LIMIT_ATTEMPTS: int = Field(default=20)
    AI_QUESTION_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300)

    # --- Rate limiting (ThreatModel.md section 3, DoS) ---
    LOGIN_RATE_LIMIT_ATTEMPTS: int = Field(default=5)
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300)
    SCAN_CREATION_RATE_LIMIT_ATTEMPTS: int = Field(default=10)
    SCAN_CREATION_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300)

    # SECURITY-AUDIT (Claude D): app/api/v1/auth.py imports and calls
    # rate_limit_change_password, but no such setting or function
    # existed anywhere in the codebase -- an ImportError at module load
    # time (app.main imports auth_router from app.api.v1.auth), meaning
    # the application could not start at all. See docs/security/
    # FINAL_SECURITY_REPORT.md finding SEC-001. Values match the
    # LOGIN_RATE_LIMIT_* pattern above (per-account, not per-IP, since
    # change-password is authenticated and the risk is a compromised
    # session brute-forcing current_password, not an anonymous client).
    CHANGE_PASSWORD_RATE_LIMIT_ATTEMPTS: int = Field(default=5)
    CHANGE_PASSWORD_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300)

    # --- Identity & Authentication (Claude A ownership, Phase 2 expansion) ---

    # Password policy (enforced server-side in app/security/password_policy.py
    # for every path that sets a user-chosen password: register, change-password,
    # reset-password. NOT applied to admin-generated temporary passwords, which
    # are random tokens, not user input). Floor is intentionally higher than the
    # feature spec's stated 8-character minimum -- kept in sync with the
    # pre-existing UserCreateRequest.password field (min_length=12) so this
    # doesn't loosen anything already in place.
    PASSWORD_MIN_LENGTH: int = Field(default=12)
    PASSWORD_MAX_LENGTH: int = Field(default=128)

    # Public self-registration (POST /auth/register) always creates
    # Role.STANDARD_USER; this flag is a kill switch to disable public
    # signup entirely (e.g. an internal-only deployment where every
    # account must be admin-provisioned via POST /users instead).
    REGISTRATION_ENABLED: bool = Field(default=True)

    # Account lockout / progressive backoff (ThreatModel.md brute-force
    # mitigation, complementary to the IP-based LOGIN_RATE_LIMIT_* above --
    # that one is per-IP, this one is per-account, so a distributed attempt
    # against one specific account across many IPs is still caught).
    ACCOUNT_LOCKOUT_THRESHOLD: int = Field(default=5, description="Consecutive failed logins before an account is locked.")
    ACCOUNT_LOCKOUT_BASE_SECONDS: int = Field(
        default=60, description="Lockout duration after the threshold is first hit; doubles each additional failure past it (capped)."
    )
    ACCOUNT_LOCKOUT_MAX_SECONDS: int = Field(default=3600, description="Ceiling on the doubling backoff -- 1 hour.")

    # Password reset / email-change verification tokens (app/models/account_token.py).
    PASSWORD_RESET_TOKEN_TTL_MINUTES: int = Field(default=30)
    EMAIL_VERIFICATION_TOKEN_TTL_MINUTES: int = Field(default=60 * 24)  # 24h, less time-sensitive than a password reset

    # Password history (app/models/password_history.py) -- how many of a
    # user's previous password hashes are checked to block reuse on
    # change-password/reset-password.
    PASSWORD_HISTORY_SIZE: int = Field(default=5)

    # "Remember me" (POST /auth/login body.remember_me, default True to
    # preserve the pre-existing 7-day-cookie behavior for any caller that
    # doesn't send the field at all). False issues a session-lifetime
    # cookie (no Max-Age -- cleared when the browser closes) and a
    # shorter-lived server-side refresh token.
    REMEMBER_ME_FALSE_REFRESH_TOKEN_HOURS: int = Field(default=12)

    # Email provider abstraction (app/services/notifications/email_provider.py).
    # "console" (default) logs the message instead of sending it -- zero
    # config needed for local dev/demo, matching this project's other
    # zero-config-by-default settings (e.g. AI_PROVIDER=offline above).
    # Set to "smtp" + the SMTP_* fields below to actually send mail.
    EMAIL_PROVIDER: Literal["console", "smtp"] = Field(default="console")
    EMAIL_FROM_ADDRESS: str = Field(default="no-reply@vulnscanner.local")
    SMTP_HOST: str | None = Field(default=None)
    SMTP_PORT: int = Field(default=587)
    SMTP_USERNAME: str | None = Field(default=None)
    SMTP_PASSWORD: SecretStr | None = Field(default=None)
    SMTP_USE_TLS: bool = Field(default=True)

    # Public base URL the frontend is served from -- used only to build
    # links embedded in emails (password reset / email verification).
    # Not used for CORS or any security decision.
    FRONTEND_BASE_URL: str = Field(default="http://localhost:5173")
    # SECURITY-AUDIT (Claude D): SEC-002 -- POST /auth/refresh had no
    # rate limit at all (login and change-password did). Refresh
    # tokens are unguessable in practice, so this is IP-keyed like
    # login rather than a brute-force-critical control, but every
    # other auth-adjacent route should be throttled for consistency
    # with ThreatModel.md section 3's DoS posture. More lenient than
    # login since a legitimate SPA calls this routinely (401-retry
    # interceptor pattern, per the frontend's own hooks/useAuth.ts).
    REFRESH_RATE_LIMIT_ATTEMPTS: int = Field(default=20)
    REFRESH_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300)
    # SECURITY-AUDIT (Claude D): SEC-004, in-process half only. The
    # existing LOGIN_RATE_LIMIT_* above is IP-keyed and does not slow
    # a distributed attacker (many source IPs) targeting one known
    # username. This second, independent tier is keyed by username
    # instead, with a longer window -- either limiter alone can 429 a
    # request. Explicitly NOT multi-worker-safe (same in-process
    # limitation as every other limiter in this module) -- see
    # docs/security/REMEDIATION_PLAN.md's "Required From Other
    # Claudes" section for the Redis-backed follow-up this needs
    # before a multi-worker/multi-replica deployment.
    LOGIN_USERNAME_RATE_LIMIT_ATTEMPTS: int = Field(default=10)
    LOGIN_USERNAME_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=3600)

    # --- Logging ---
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(default="INFO")
    LOG_JSON: bool = Field(default=True)
    METRICS_ENABLED: bool = Field(default=False)

    # --- External CVE data sources (endpoints only; integration logic is a later task) ---
    NVD_API_BASE_URL: str = Field(default="https://services.nvd.nist.gov/rest/json/cves/2.0")
    NVD_API_KEY: str | None = Field(default=None)
    CIRCL_API_BASE_URL: str = Field(default="https://cve.circl.lu/api")

    @field_validator("JWT_SECRET_KEY")
    @classmethod
    def secret_key_must_be_overridden_in_production(cls, v: SecretStr, info) -> SecretStr:
        # Cross-field validation of ENVIRONMENT isn't available in a plain
        # field_validator without model context in all pydantic versions;
        # the authoritative production guard also lives in get_settings().
        return v

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"


@lru_cache
def get_settings() -> Settings:
    """
    Cached settings accessor.

    Use as a FastAPI dependency: `settings: Settings = Depends(get_settings)`.
    lru_cache ensures the .env file is parsed once per process.
    """
    settings = Settings()

    if settings.is_production:
        try:
            worker_count = int(os.environ.get("UVICORN_WORKERS", "1"))
        except ValueError as exc:
            raise RuntimeError("UVICORN_WORKERS must be an integer.") from exc
        if worker_count != 1:
            raise RuntimeError(
                "This release requires UVICORN_WORKERS=1 because rate limits, WebSocket "
                "tickets, and scan coordination are process-local. Use one worker until "
                "a shared Redis backend is configured."
            )
        secret = settings.JWT_SECRET_KEY.get_secret_value()
        if secret == "CHANGE_ME_IN_ENV":
            raise RuntimeError(
                "JWT_SECRET_KEY must be set via environment variable in production. "
                "Refusing to start with the default placeholder secret."
            )
        if len(secret) < 32:
            raise RuntimeError(
                "JWT_SECRET_KEY is too short for production use. HS256 needs a key of "
                "at least 32 bytes (256 bits) per RFC 7518 -- refusing to start with a "
                "weak secret that would make tokens forgeable."
            )
        if settings.DEBUG:
            raise RuntimeError(
                "DEBUG=true in production. Starlette's debug mode renders full HTML "
                "stack traces to clients for exceptions that escape route-level "
                "handling -- refusing to start with debug mode enabled in production "
                "(this app's own .env.example defaults DEBUG=true for local dev, "
                "which must be explicitly overridden, not silently carried forward)."
            )
        if "*" in settings.CORS_ALLOWED_ORIGINS:
            raise RuntimeError(
                "CORS_ALLOWED_ORIGINS includes '*' in production. Combined with "
                "allow_credentials=True (always on, for the refresh-token cookie), "
                "a wildcard origin would let any website make authenticated requests "
                "on a logged-in admin's behalf -- refusing to start with this "
                "combination in production."
            )
        if settings.EMAIL_PROVIDER == "console":
            raise RuntimeError(
                "EMAIL_PROVIDER=console is not permitted in production because account-action "
                "messages require a real delivery channel. Configure EMAIL_PROVIDER=smtp."
            )

    return settings
