"""
Scanner plugin interface -- SCAN_MANAGER.md §9.

This is the contract every scanner module (dns_scanner, port_scanner,
etc.) must implement. All 12 concrete scanners are now implemented
against this interface, each with its own target-interaction logic
that follows ThreatModel.md's "malicious target response" guidance.
This file remains the single source of truth for the Scan Manager
orchestrator to call against, and for any future scanner module to
build to rather than inventing its own interface.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Awaitable, Callable

if TYPE_CHECKING:
    # CLI-only type, used here only as a string-quoted forward
    # reference (see ScanContext.rate_limiter below) -- this file is
    # an engine-purity boundary and must not take a runtime dependency
    # on app/cli/. The TYPE_CHECKING guard means this import never
    # actually executes outside of static type checking, and the
    # quoted annotation on the field itself means no `from __future__
    # import annotations` is needed here either (kept out deliberately
    # -- this is a widely-depended-on file, and postponing evaluation
    # of every annotation in it is a broader behavior change than this
    # one additive field needs).
    from app.cli.throttle import RateLimiter


class ModuleStatus(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"


class FindingLifecycle(StrEnum):
    OBSERVATION = "observation"
    CANDIDATE = "candidate"
    LIKELY = "likely"
    CONFIRMED = "confirmed"


class VerificationState(StrEnum):
    UNVERIFIED = "unverified"
    MANUAL_REVIEW = "manual_review"
    CONFIRMED = "confirmed"
    INFORMATIONAL = "informational"


@dataclass(frozen=True)
class FindingLocation:
    """A rule-specific affected location, kept separate from legacy URL fields."""

    kind: str  # url | dns | host_port
    value: str
    port: int | None = None


@dataclass
class FindingCandidate:
    """
    A normalized, vulnerability-relevant finding a module wants
    persisted. Field names mirror DATABASE_SCHEMA.md §3 `findings`
    (minus scan_id/scan_module_id/module_name, which the orchestrator
    fills in -- a module doesn't know its own scan_id).
    """

    category: str
    title: str
    description: str
    severity: str  # 'info' | 'low' | 'medium' | 'high' | 'critical'
    evidence: str | None = None
    cvss_score: float | None = None
    confidence: str | None = None
    verification_status: str | None = None
    finding_type: str | None = None
    manual_verification_required: bool | None = None
    detection_method: str | None = None
    affected_url: str | None = None
    parameter_name: str | None = None
    request_evidence: dict[str, Any] | None = None
    response_evidence: dict[str, Any] | None = None
    root_cause_key: str | None = None
    corroborated_by: list[dict[str, Any]] = field(default_factory=list)
    affected_urls: list[str] = field(default_factory=list)
    # Additive public-readiness metadata. Legacy scanner constructors remain valid.
    lifecycle: FindingLifecycle | str | None = None
    rule_id: str | None = None
    rule_version: str | None = None
    location: FindingLocation | None = None


@dataclass
class ModuleResult:
    """Per SCAN_MANAGER.md §9 "Output"."""

    module_name: str
    status: ModuleStatus
    raw_data: dict[str, Any] = field(default_factory=dict)
    summary: str = ""
    findings: list[FindingCandidate] = field(default_factory=list)
    error_message: str | None = None
    error_kind: str | None = None
    retryable: bool | None = None


@dataclass
class ScanContext:
    """
    Per SCAN_MANAGER.md §9 "Input". Carries the validated target and
    accumulated prior-module outputs. Modules read what they need from
    `prior_results` (keyed by module_name) rather than importing each
    other directly, per §9 "Isolation".
    """

    target_value: str
    target_type: str  # 'domain' | 'ip'
    resolved_ip: str
    # Full validated DNS answer set when the caller has it. Existing callers
    # that only know the selected address remain compatible.
    resolved_ips: tuple[str, ...] = ()
    prior_results: dict[str, ModuleResult] = field(default_factory=dict)
    # Optional, set by the orchestrator per-module immediately before
    # calling run() -- lets a module that does meaningful internal work
    # (e.g. port_scanner's 1000-port sweep) report sub-progress without
    # changing the ABC's run(context) signature or requiring every
    # other module to know about it. A module that ignores this behaves
    # exactly as before (module-granularity progress only). Signature
    # is (completed, total) -> None; the orchestrator translates that
    # into a WS broadcast (see SCAN_MANAGER.md §5/§9).
    report_progress: Callable[[int, int], Awaitable[None]] | None = None
    # Optional, same lifecycle as report_progress above -- lets a module
    # stream a real, already-confirmed observation (e.g. "Port 22/tcp
    # open (ssh)", "Missing header: Content-Security-Policy") to the
    # live scan terminal the moment it's confirmed, distinct from the
    # bare N/total counter report_progress carries. A module that
    # ignores this behaves exactly as before it existed (module- and
    # sub-progress-granularity reporting only, no per-observation
    # detail). Never call this with a guess, a template, or anything
    # not already verified -- the terminal presents this as a real,
    # live fact about the target, not a simulated command.
    report_detail: Callable[[str], Awaitable[None]] | None = None
    scan_options: dict[str, Any] = field(default_factory=dict)
    # Optional, set by the CLI's `scan` command when --auth-config is
    # given (app.cli.auth.resolve_auth()). Default-empty dicts so
    # every existing ScanContext(...) call site is unaffected. NOT
    # applied centrally by app.engine.scanners.http_client.make_client.
    auth_headers: dict[str, str] = field(default_factory=dict)
    auth_cookies: dict[str, str] = field(default_factory=dict)
    # Optional. When set, a scanner module that sends many of its own
    # outbound requests (e.g. directory_scanner, port_scanner) SHOULD
    # `await context.rate_limiter.acquire()` before each individual
    # request. None (the default) means "no throttling".
    # See app/cli/throttle.py for the implementation and its explicit
    # scoping note: this is intra-module request pacing only, not
    # inter-module concurrency -- it does not change runner.py's
    # one-module-at-a-time execution order.
    rate_limiter: "RateLimiter | None" = None


class ScannerModule(ABC):
    """
    Base class every scanner module implements.

    Per SCAN_MANAGER.md §9:
    - `name` is stable and matches the module_name used in
      DATABASE_SCHEMA.md `scan_modules.module_name` and the fixed
      execution order in SCAN_MANAGER.md §6.
    - `run` is async, must respect the per-module timeout (the
      orchestrator wraps the call -- a module should NOT implement its
      own top-level timeout that could conflict/double up).
    - A module must call
      `app.engine.security.target_validation.revalidate_before_connect`
      immediately before opening any connection to the target
      (DNS rebinding protection, ThreatModel.md §3) -- this is a
      binding requirement for every concrete implementation, not
      optional per-module discretion.
    """

    name: str

    @abstractmethod
    async def run(self, context: ScanContext) -> ModuleResult:
        ...
