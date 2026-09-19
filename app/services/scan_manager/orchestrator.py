"""
Scan Manager orchestrator -- SCAN_MANAGER.md §2-§8.

Sole orchestrator of the scan lifecycle (§1). Scanners are invoked
ONLY from here. All 13 scanner modules are now implemented and
registered in app/scanners/registry.py. A module not found in the
registry (shouldn't happen now, but kept as a safety net for future
partial registrations) is recorded as SKIPPED with an explanatory
error, never silently treated as "ran successfully with no findings."

CVE correlation (§3 step 5) is implemented via
app.services.cve_intelligence.correlator.CVECorrelator -- see that
module for the NVD/CIRCL Path A/B/C workflow. UNVERIFIED against live
NVD/CIRCL APIs (no network access in the sandbox this was built in);
needs a real integration test before full trust.

Report generation (§3 step 10) is implemented -- see
_trigger_eager_report_generation and app.services.report_generation.
Triggered automatically for the normal COMPLETED/COMPLETED_WITH_ERRORS
path; also available on demand via POST /reports/{id}/generate for
any terminal-state scan.

NOT implemented HERE (in this orchestrator), and why:
- Risk scoring (`overall_risk_score` on the `scans` row): ownership of
  the Risk Engine has returned to the backend permanently (see
  app/services/risk_scoring/calculator.py's module docstring) -- this
  IS computed and persisted here now (_compute_and_persist_risk_score),
  no longer a placeholder waiting on another owner.

Claude 1 / Scan Engine & Orchestration workstream (this pass) adds, on
top of the above:
- Live Scan Progress: `current_module` is now persisted to the DB each
  time a module starts (previously only broadcast over WS, so GET
  /scans/{id} always read back NULL while a scan was running --
  ARCHITECTURE.md section 5 says WS is a notification layer, not the
  source of truth, and a stale/never-updated DB column broke that
  fallback guarantee). Every broadcast now also carries
  `elapsed_seconds` and `eta_seconds` (app/services/scan_manager/
  progress.py) and `target_value`.
- Pause / Resume: `pause_requested` is checked at the same
  between-modules checkpoint as `cancellation_requested` (§3a/§4).
  Once paused, the orchestrator blocks in `_wait_while_paused` --
  resuming is applied directly by the API route (see
  app/api/v1/scans.py's resume_scan), not by this loop; the loop is
  just waiting for that to happen.
- Stop (hard) vs Cancel (graceful): both set `cancellation_requested`,
  but Stop additionally cancels the in-flight module's asyncio task via
  app.services.scan_manager.control.scan_control_registry, raising
  ScanForceStopped instead of waiting for the module to finish.
- Scan Queue Improvements: orchestration now acquires
  app.services.scan_manager.queue.scan_concurrency_gate before
  transitioning PENDING -> RUNNING, capping how many scans run at once
  in this single process (ARCHITECTURE.md section 6 -- still no
  separate worker/queue service) and reporting `queue_position` while
  waiting.
- One-time Scheduled Scan: this file's own loop is unchanged by
  scheduling -- see app/api/v1/scans.py's _run_scheduled_scan, which
  simply delays calling `run_orchestration` until `scheduled_at`.
"""

import asyncio
from datetime import datetime, timezone
from typing import Awaitable, Callable
from uuid import UUID

from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.settings import get_settings
from app.core.logging import get_logger
from app.models.cve import FindingCVE
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.scan_module import ScanModule
from app.repositories.cve_repository import CVERepository
from app.repositories.finding_repository import FindingRepository
from app.repositories.scan_module_repository import ScanModuleRepository
from app.repositories.scan_repository import ScanRepository
from app.engine.runner import run_scan
from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext
from app.engine.scanners.registry import MODULE_EXECUTION_ORDER, REGISTRY
from app.services.cve_intelligence.correlator import CVECorrelator
from app.services.notifications.event_types import NotificationEventType
from app.services.notifications.notification_service import NotificationService
from app.services.scan_manager.control import ScanForceStopped, scan_control_registry
from app.services.scan_manager.progress import compute_elapsed_seconds, eta_seconds_from_durations
from app.services.scan_manager.queue import scan_concurrency_gate
from app.websocket.manager import scan_ws_manager

logger = get_logger("app.scan_manager")

_TOTAL_MODULES = len(MODULE_EXECUTION_ORDER)


class ScanManager:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.scan_repo = ScanRepository(session)
        self.scan_module_repo = ScanModuleRepository(session)
        self.finding_repo = FindingRepository(session)
        self.cve_repo = CVERepository(session)
        self.cve_correlator = CVECorrelator(session)

    # -- §3 step 1: scan creation (called synchronously from the API route) --
    async def create_scan(
        self, *, target_id: UUID, created_by: UUID, scheduled_at: datetime | None = None,
        name: str | None = None,
        port_scan_mode: str = "standard", custom_ports: list[int] | None = None,
    ) -> Scan:
        """
        `scheduled_at=None` (the default) preserves the pre-existing
        behavior exactly: status PENDING, ready for immediate
        orchestration. When set, status is SCHEDULED instead --
        app/api/v1/scans.py is responsible for not starting
        orchestration until that time (see its _run_scheduled_scan).
        """
        scan = await self.scan_repo.add(
            Scan(
                target_id=target_id,
                created_by=created_by,
                name=name,
                port_scan_mode=port_scan_mode,
                custom_ports=custom_ports,
                status="SCHEDULED" if scheduled_at is not None else "PENDING",
                progress_percentage=0,
                scheduled_at=scheduled_at,
            )
        )
        await self.session.commit()
        return scan

    # -- §3 steps 2-9: orchestration loop. Run as a background asyncio task. --
    async def run_orchestration(self, scan_id: UUID, target_value: str, target_type: str, resolved_ip: str) -> None:
        try:
            await self._run_orchestration_inner(scan_id, target_value, target_type, resolved_ip)
        except Exception:
            # §8: "Orchestration-level errors ... are the only case
            # that produces scan status FAILED."
            logger.exception("scan_orchestration_failed", extra={"scan_id": str(scan_id)})
            await self._safe_set_status(scan_id, "FAILED", completed=True)
        finally:
            await scan_concurrency_gate.release(str(scan_id))

    async def _run_orchestration_inner(
        self, scan_id: UUID, target_value: str, target_type: str, resolved_ip: str
    ) -> None:
        settings = get_settings()
        scan_id_str = str(scan_id)

        scan = await self.scan_repo.get_by_id(scan_id)
        if scan is None:
            logger.error("scan_not_found_at_orchestration_start", extra={"scan_id": scan_id_str})
            return

        # Scan Queue Improvements: block here (still status PENDING)
        # until a concurrency slot is free, reporting queue_position in
        # the meantime. A scan queued behind others gets one broadcast
        # now with its position; GET /scans/{id} can also report it
        # (see app/api/v1/scans.py) while this is pending.
        queue_position = scan_concurrency_gate.queue_position(scan_id_str)
        if queue_position is not None:
            await self._broadcast(
                scan_id, status="PENDING", progress_percentage=0, current_module=None,
                modules_completed=0, modules_total=_TOTAL_MODULES, target_value=target_value,
                elapsed_seconds=None, eta_seconds=eta_seconds_from_durations([], _TOTAL_MODULES),
                queue_position=queue_position,
            )
        await scan_concurrency_gate.acquire(scan_id_str)

        scan.status = "RUNNING"
        scan.started_at = datetime.now(timezone.utc)
        scan.progress_percentage = 0
        await self.session.commit()
        await self._broadcast(
            scan_id, status="RUNNING", progress_percentage=0, current_module=None,
            modules_completed=0, modules_total=_TOTAL_MODULES, target_value=target_value,
            elapsed_seconds=0, eta_seconds=eta_seconds_from_durations([], _TOTAL_MODULES), queue_position=None,
        )

        context = ScanContext(
            target_value=target_value,
            target_type=target_type,
            resolved_ip=resolved_ip,
            scan_options={"port_scan_mode": scan.port_scan_mode, "custom_ports": scan.custom_ports},
        )
        had_error = False
        completed_count = 0
        # Live Scan Progress ETA: tracked locally rather than read back
        # from scan.modules (which would require an unsafe lazy-load
        # here -- see progress.py's compute_progress_metrics docstring)
        # since this loop already knows each module's actual start/end
        # time the moment it finishes running it.
        completed_module_durations: list[float] = []

        # Engine boundary (Phase 3): the module-execution loop itself
        # (resolve module -> run it bounded by a timeout -> record into
        # context.prior_results -> yield) now lives in
        # app.engine.runner.run_scan(), which knows nothing about
        # scan_id, persistence, WS, pause/cancel, or metrics -- see that
        # module's docstring. This async generator drives it one module
        # at a time; `on_progress` is intentionally left unset because
        # this loop already iterates the SAME `MODULE_EXECUTION_ORDER`
        # in lockstep (both this loop and run_scan() walk that exact
        # list), so `module_name` is always known here without it.
        # run_scan() also now owns writing into context.prior_results,
        # so this loop no longer sets that itself.
        runner_gen = run_scan(context, timeout=settings.SCAN_MODULE_TIMEOUT_SECONDS)

        for order_index, module_name in enumerate(MODULE_EXECUTION_ORDER):
            await self.session.refresh(scan)

            # Pause is checked at the same between-modules checkpoint as
            # cancellation (§3a/§4's rule extended consistently to
            # pause): a module already running is always allowed to
            # finish before a pause takes effect, same as cancellation.
            if scan.pause_requested:
                await self._enter_pause_and_wait(scan_id, scan, target_value, completed_count)
                await self.session.refresh(scan)

            if scan.cancellation_requested:
                await self._finalize_cancelled(scan_id, scan, completed_count, target_value)
                return

            scan.current_module = module_name
            scan.progress_percentage = self._pct(completed_count, _TOTAL_MODULES)
            await self.session.commit()
            await self._broadcast(
                scan_id, status="RUNNING", progress_percentage=self._pct(completed_count, _TOTAL_MODULES),
                current_module=module_name, modules_completed=completed_count,
                modules_total=_TOTAL_MODULES, target_value=target_value,
                elapsed_seconds=self._elapsed_seconds(scan),
                eta_seconds=eta_seconds_from_durations(completed_module_durations, _TOTAL_MODULES - completed_count),
                queue_position=None, activity_event="module_started",
                activity_message=f"Starting in-process scanner module: {module_name}",
            )

            # Still resolved here (not just inside the engine) purely to
            # decide DB-status labeling below: run_scan()/run_one_module()
            # has no "SKIPPED" concept at the engine layer (it returns a
            # FAILURE ModuleResult with an explanatory message for an
            # unregistered module name instead -- see runner.py's
            # docstring) and this orchestrator still needs to record
            # SKIPPED, exactly as before, for that safety-net case.
            scanner = REGISTRY.get(module_name)
            scan_module_row = ScanModule(
                scan_id=scan_id, module_name=module_name, order_index=order_index,
                status="RUNNING", started_at=datetime.now(timezone.utc),
            )
            await self.scan_module_repo.add(scan_module_row)
            await self.session.commit()
            # NOTE: the "module_completed"/"module_failed" broadcast used
            # to live HERE, immediately after creating the row above with
            # status="RUNNING" -- before the module had actually run. Its
            # ternary (`"module_completed" if scan_module_row.status ==
            # "COMPLETED" else "module_failed"`) therefore always took the
            # else branch, since the row's status was always "RUNNING" at
            # that point, and the live terminal showed every module as
            # failed regardless of its real outcome. That broadcast has
            # been moved below, after the module actually finishes and
            # scan_module_row.status holds its true final value.

            # Sub-progress plumbing (SCAN_MANAGER.md §5/§9): rebound
            # every iteration since `context` itself is reused across
            # the whole module list (it accumulates prior_results) --
            # each module gets a callback closed over its OWN name and
            # the completed_count/duration snapshot at the moment it
            # started, so a stale callback from module N-1 can't fire
            # under module N's identity if module N never sets its own.
            context.report_progress = self._make_module_progress_reporter(
                scan_id, module_name, completed_count, target_value,
                scan, completed_module_durations,
            )
            # Real-time per-observation detail (e.g. "Port 22/tcp open
            # (ssh)", "Missing header: Content-Security-Policy") -- a
            # module calls this with a concrete, already-confirmed fact
            # about the target the moment it observes it, never a
            # fabricated or precomputed message. Distinct from
            # report_progress (a bare N/total counter): this carries
            # the actual finding text straight to the live terminal.
            context.report_detail = self._make_module_detail_reporter(
                scan_id, module_name, completed_count, target_value,
                scan, completed_module_durations,
            )

            try:
                result = await self._run_module_as_cancellable_task(scan_id_str, runner_gen)
            except ScanForceStopped:
                # Hard Stop (POST /scans/{id}/stop) cancelled this
                # module mid-flight. Record it honestly as an
                # interrupted module, then finalize as CANCELLED
                # immediately -- do NOT let this propagate up to
                # run_orchestration's generic `except Exception`,
                # which would (correctly, for a real crash) mark the
                # scan FAILED; a requested stop is not a failure.
                scan_module_row.status = "FAILED"
                scan_module_row.error_message = "Stopped by user request (hard stop)."
                scan_module_row.completed_at = datetime.now(timezone.utc)
                await self.session.commit()
                await self._finalize_cancelled(scan_id, scan, completed_count, target_value)
                return

            if scanner is None:
                scan_module_row.status = "SKIPPED"
                scan_module_row.error_message = result.error_message
                scan_module_row.completed_at = datetime.now(timezone.utc)
                had_error = True
            else:
                from app.core.redaction import redact

                scan_module_row.raw_data = redact(result.raw_data)
                scan_module_row.summary = redact(result.summary)
                scan_module_row.completed_at = datetime.now(timezone.utc)

                if result.status == ModuleStatus.SUCCESS:
                    scan_module_row.status = "COMPLETED"
                    from app.services.finding_classification import classify_candidate
                    for candidate in result.findings:
                        classification = classify_candidate(candidate, module_name)
                        from app.core.metrics import FINDING_VERIFICATION_OUTCOMES
                        FINDING_VERIFICATION_OUTCOMES.labels(
                            verification_status=classification.verification_status,
                            finding_type=classification.finding_type,
                        ).inc()
                        await self.finding_repo.add(
                            Finding(
                                scan_id=scan_id,
                                scan_module_id=scan_module_row.id,
                                module_name=module_name,
                                category=candidate.category,
                                title=candidate.title,
                                description=redact(candidate.description),
                                severity=candidate.severity,
                                evidence=redact(candidate.evidence),
                                cvss_score=candidate.cvss_score,
                                confidence=classification.confidence,
                                verification_status=classification.verification_status,
                                finding_type=classification.finding_type,
                                manual_verification_required=classification.manual_verification_required,
                                detection_method=candidate.detection_method,
                                affected_url=redact(candidate.affected_url),
                                parameter_name=candidate.parameter_name,
                                request_evidence=redact(candidate.request_evidence),
                                response_evidence=redact(candidate.response_evidence),
                                root_cause_key=classification.root_cause_key,
                            )
                        )
                else:
                    scan_module_row.status = "FAILED"
                    scan_module_row.error_message = result.error_message
                    had_error = True

            await self.session.commit()

            # The real "did this module succeed or fail" broadcast --
            # sent only now, after scan_module_row.status holds its true
            # final value (COMPLETED / FAILED / SKIPPED), never before.
            final_completed_count = completed_count + 1
            await self._broadcast(
                scan_id, status="RUNNING", progress_percentage=self._pct(final_completed_count, _TOTAL_MODULES),
                current_module=module_name, modules_completed=final_completed_count,
                modules_total=_TOTAL_MODULES, target_value=target_value,
                elapsed_seconds=self._elapsed_seconds(scan),
                eta_seconds=eta_seconds_from_durations(completed_module_durations, _TOTAL_MODULES - final_completed_count),
                queue_position=None,
                activity_event="module_completed" if scan_module_row.status == "COMPLETED" else "module_failed",
                activity_message=scan_module_row.summary or scan_module_row.error_message or scan_module_row.status,
            )

            from app.core.metrics import SCAN_MODULE_OUTCOMES
            SCAN_MODULE_OUTCOMES.labels(module=module_name, status=scan_module_row.status.lower()).inc()
            if scan_module_row.status in ("COMPLETED", "FAILED") and scan_module_row.completed_at is not None:
                # Same filter as progress.py's _compute_eta_seconds:
                # SKIPPED modules (no real work done) are excluded so
                # they don't drag the average down with a near-zero
                # duration.
                completed_module_durations.append(
                    (scan_module_row.completed_at - scan_module_row.started_at).total_seconds()
                )
            completed_count += 1

        # §3 step 5: CVE correlation.
        #
        # Better Scan Error Handling (Claude 1 / Scan Engine &
        # Orchestration): this and risk scoring below used to run with
        # no local error handling at all -- an exception here (e.g. the
        # CVE correlator hitting a network error against NVD/CIRCL)
        # would propagate to run_orchestration's outer `except
        # Exception`, which marks the ENTIRE scan FAILED. That's wrong:
        # all 13 scanner modules can have completed successfully, with
        # real findings already committed to the DB, and this one
        # downstream enrichment step failing would still report the
        # scan as a total failure -- hiding genuine results from the
        # user over something that isn't the core scan's fault. Each
        # step is now isolated: a failure here is logged and flips
        # `had_error` (so the scan honestly reports
        # COMPLETED_WITH_ERRORS rather than a silent, unflagged
        # COMPLETED), but does NOT prevent the scan from reaching a
        # normal terminal state with its real findings intact.
        try:
            tech_result = context.prior_results.get("technology_scanner")
            technologies = tech_result.raw_data.get("technologies", []) if tech_result else []
            cve_matches = await self.cve_correlator.correlate(technologies, source_module="technology_scanner")

            # service_scanner's real-enumeration output (real service
            # names/versions from active protocol probes, e.g. detected
            # via a banner or handshake -- OpenSSH_9.2, Redis 7.0.5, an
            # nmap-service-probes-style signature match) is a second,
            # independent source of {name, version} pairs in the same
            # shape technology_scanner produces. Previously this never
            # reached CVE correlation at all -- a version detected purely
            # from a banner was CVE-blind. Correlated as a SEPARATE call
            # (not merged into `technologies` above) so each match keeps
            # an honest source_module for Finding attribution below.
            service_result = context.prior_results.get("service_scanner")
            service_technologies = service_result.raw_data.get("detected_technologies", []) if service_result else []
            service_cve_matches = await self.cve_correlator.correlate(service_technologies, source_module="service_scanner")
            cve_matches = cve_matches + service_cve_matches

            await self._persist_cve_findings(scan_id, cve_matches)
            # Explicit commit here, even though _persist_cve_findings
            # already commits internally in the common case (non-empty
            # cve_matches) -- Claude 4 caught a real edge case this
            # closes: CVECorrelator.correlate() itself writes to the
            # `cves` table (an upsert, via CVERepository) but never
            # commits, and _persist_cve_findings takes an early return
            # WITHOUT committing when cve_matches is empty. In that
            # specific case, correlate()'s upsert was flushed but never
            # made durable -- and risk scoring's except block below
            # calls session.rollback() on ITS OWN failure, which would
            # silently wipe out that still-pending upsert too, even
            # though CVE correlation itself raised nothing and logged
            # no error. This commit makes the boundary of this try
            # block unconditional: if it didn't raise, everything it
            # touched is durable, full stop, regardless of which
            # internal function happened to already commit or not.
            await self.session.commit()
        except Exception:
            logger.exception("cve_correlation_failed_scan_findings_preserved", extra={"scan_id": str(scan_id)})
            # Discard any partial writes from this step (e.g. some but
            # not all CVE findings flushed before the failure) so they
            # can't get committed alongside the status update below --
            # better an honest "this step produced nothing" than a
            # half-written, inconsistent subset.
            await self.session.rollback()
            had_error = True

        # §3 step 6: risk scoring. Isolated the same way and for the
        # same reason -- a scoring bug shouldn't be able to mark an
        # otherwise-successful scan as FAILED and hide its findings.
        try:
            await self._compute_and_persist_risk_score(scan_id, scan)
        except Exception:
            logger.exception("risk_scoring_failed_scan_findings_preserved", extra={"scan_id": str(scan_id)})
            await self.session.rollback()
            had_error = True

        scan.status = "COMPLETED_WITH_ERRORS" if had_error else "COMPLETED"
        scan.completed_at = datetime.now(timezone.utc)
        scan.current_module = None
        scan.progress_percentage = 100

        # Notifications (in-app inbox, NOT this scan's own status commit
        # below -- notify() only flushes, per NotificationService's own
        # docstring, so it rides on the commit immediately after this).
        await self._notify_scan_completed(scan_id, scan, target_value)

        await self.session.commit()

        await self._broadcast(
            scan_id, status=scan.status, progress_percentage=100, current_module=None,
            modules_completed=completed_count, modules_total=_TOTAL_MODULES, target_value=target_value,
            elapsed_seconds=self._elapsed_seconds(scan), eta_seconds=0, queue_position=None,
        )

        # §3 step 10: report generation trigger. Eager for the normal
        # completion path (COMPLETED/COMPLETED_WITH_ERRORS) only --
        # CANCELLED returns early above and FAILED is handled by the
        # outer exception handler in run_orchestration(), neither of
        # which reaches this point, so step 10 as written in the spec
        # ("generated eagerly so it's ready for immediate download")
        # only naturally applies to a scan that actually finished its
        # module pipeline. CANCELLED/FAILED scans can still get a
        # report on demand via POST /reports/{id}/generate -- that API
        # already accepts any terminal status per REPORT_SPECIFICATION.md.
        #
        # Both formats generated eagerly (spec doesn't restrict to
        # one), independently, so a PDF failure (e.g. WeasyPrint
        # unavailable in this deployment) doesn't block JSON from
        # being ready.
        await self._trigger_eager_report_generation(scan_id, scan.created_by)

    async def _enter_pause_and_wait(self, scan_id: UUID, scan: Scan, target_value: str, completed_count: int) -> None:
        """
        Consumes `pause_requested`, transitions to PAUSED, and blocks
        until POST /scans/{id}/resume flips status back to RUNNING (or
        until a cancellation arrives while paused -- either way, this
        method returns and the caller re-checks `scan` for what
        actually happened).
        """
        scan.pause_requested = False
        scan.status = "PAUSED"
        scan.paused_at = datetime.now(timezone.utc)
        scan.progress_percentage = self._pct(completed_count, _TOTAL_MODULES)
        await self.session.commit()
        await self._broadcast(
            scan_id, status="PAUSED", progress_percentage=self._pct(completed_count, _TOTAL_MODULES),
            current_module=scan.current_module, modules_completed=completed_count,
            modules_total=_TOTAL_MODULES, target_value=target_value,
            elapsed_seconds=self._elapsed_seconds(scan), eta_seconds=None, queue_position=None,
        )
        await self._wait_while_paused(scan_id)

    async def _wait_while_paused(self, scan_id: UUID) -> None:
        """
        Polls (SCAN_PAUSE_POLL_INTERVAL_SECONDS) rather than waiting on
        an in-process event/condition -- consistent with how
        `cancellation_requested` is already "checked between modules
        only" via polling, not pushed. Returns as soon as the scan is
        no longer PAUSED (resumed) or cancellation is requested while
        paused; the caller is responsible for figuring out which of
        those happened.
        """
        settings = get_settings()
        while True:
            await asyncio.sleep(settings.SCAN_PAUSE_POLL_INTERVAL_SECONDS)
            scan = await self.scan_repo.get_by_id(scan_id)
            if scan is None or scan.status != "PAUSED" or scan.cancellation_requested:
                return

    async def _finalize_cancelled(self, scan_id: UUID, scan: Scan, completed_count: int, target_value: str) -> None:
        scan.status = "CANCELLED"
        scan.completed_at = datetime.now(timezone.utc)
        scan.current_module = None
        scan.progress_percentage = self._pct(completed_count, _TOTAL_MODULES)
        await self.session.commit()
        await self._broadcast(
            scan_id, status="CANCELLED", progress_percentage=self._pct(completed_count, _TOTAL_MODULES),
            current_module=None, modules_completed=completed_count, modules_total=_TOTAL_MODULES,
            target_value=target_value, elapsed_seconds=self._elapsed_seconds(scan), eta_seconds=0,
            queue_position=None,
        )

    async def _compute_and_persist_risk_score(self, scan_id: UUID, scan: Scan) -> None:
        """
        RISK_SCORING.md section 5, via app.services.risk_scoring's
        RiskEngineService.
        """
        from app.services.risk_scoring.calculator import RiskEngineService, findings_to_risk_engine_input

        findings = await FindingRepository(self.session).list_all_for_scan(scan_id)
        engine_input = findings_to_risk_engine_input(findings)

        scan.overall_risk_score = RiskEngineService.compute_overall_risk_score(engine_input)
        await self.session.commit()

    async def _notify_scan_completed(self, scan_id: UUID, scan: Scan, target_value: str) -> None:
        """
        Two possible notifications per completed scan, both to the
        scan's owner (`scan.created_by`) -- a scheduler-triggered scan's
        owner is the schedule's owner (see scheduler/loop.py's
        create_scan(created_by=schedule.owner_id) call), so this covers
        both manually-created and scheduled scans without the
        orchestrator needing to know which one it was:

        1. SCAN_COMPLETED, always, on any terminal-with-results status
           this method is called for (COMPLETED / COMPLETED_WITH_ERRORS
           -- CANCELLED and FAILED are handled by their own separate
           code paths and deliberately don't fire this).
        2. CRITICAL_FINDING_DETECTED, additionally, only if at least one
           Finding this scan produced is severity=critical. Re-queries
           findings rather than threading them through from
           _compute_and_persist_risk_score's own list_all_for_scan
           call -- kept as two simple, independently-readable queries
           rather than plumbing a findings list through an extra
           parameter for what is, relative to a scan's own runtime, a
           cheap lookup.
        """
        notification_service = NotificationService(self.session)

        await notification_service.notify(
            user_id=scan.created_by,
            event_type=NotificationEventType.SCAN_COMPLETED,
            title=f"Scan completed: {target_value}",
            body=f"Status: {scan.status}.",
            link=f"/scans/{scan_id}",
            metadata={"scan_id": str(scan_id), "status": scan.status, "target_value": target_value},
        )

        findings = await self.finding_repo.list_all_for_scan(scan_id)
        critical_count = sum(1 for f in findings if f.severity == "critical")
        if critical_count:
            await notification_service.notify(
                user_id=scan.created_by,
                event_type=NotificationEventType.CRITICAL_FINDING_DETECTED,
                title=f"Critical finding{'s' if critical_count != 1 else ''} in scan: {target_value}",
                body=f"{critical_count} critical-severity finding{'s' if critical_count != 1 else ''} detected.",
                link=f"/scans/{scan_id}",
                metadata={"scan_id": str(scan_id), "target_value": target_value, "critical_count": critical_count},
            )

    async def _trigger_eager_report_generation(self, scan_id: UUID, generated_by: UUID) -> None:
        from app.repositories.report_job_repository import ReportJobRepository
        from app.services.report_generation.jobs import run_job_in_session

        for report_format in ("json", "pdf"):
            try:
                job = await ReportJobRepository(self.session).queue(
                    scan_id=scan_id, format=report_format, generated_by=generated_by
                )
                await run_job_in_session(self.session, job)
            except Exception:
                # Never let report generation failure affect the scan's
                # own COMPLETED status -- the scan already succeeded by
                # the time this runs; a report-rendering problem
                # (e.g. WeasyPrint missing) is a separate concern, and
                # POST /reports/{id}/generate remains available to
                # retry once whatever's wrong is fixed.
                logger.exception(
                    "eager_report_generation_failed",
                    extra={"scan_id": str(scan_id), "format": report_format},
                )

    async def _persist_cve_findings(self, scan_id: UUID, cve_matches: list) -> None:
        """
        CVE_CORRELATION.md section 1: matches become Finding rows
        (category outdated_technology) linked via finding_cves, each
        link carrying the confidence level from the correlator. One
        Finding per matched CVE (not one Finding per technology with
        multiple CVEs bundled in) -- keeps each finding singularly
        actionable and matches how the rest of this codebase already
        treats findings (DATABASE_SCHEMA.md findings table has no
        multi-CVE-bundling precedent elsewhere).

        These findings are not tied to a specific scan_module_id the
        way scanner-produced findings are (Finding.scan_module_id is
        NOT NULL per DATABASE_SCHEMA.md, so a real scan_module_id is
        required) -- attributed to whichever module's row produced the
        {name, version} pair that made the match possible
        (match.source_module), consistent with SCAN_MANAGER.md section
        7 treating correlation as downstream of the detecting module,
        not exclusively technology_scanner (as of the service_scanner
        real-enumeration work: a version detected via an active
        protocol probe/banner is now correlated too, attributed to
        service_scanner's own row instead of technology_scanner's).
        """
        if not cve_matches:
            return

        # Cache scan_module rows per module_name -- multiple matches
        # from the same source_module (the common case) shouldn't each
        # trigger their own repository lookup.
        module_rows: dict[str, object] = {}

        for match in cve_matches:
            # Keyword, product-only, missing-range, unparseable, and
            # out-of-range correlations are candidate intelligence—not
            # evidence that the detected version is vulnerable. They may be
            # cached by the correlator but must not become Finding rows or
            # influence risk.
            if not getattr(match, "reportable", False):
                logger.info(
                    "cve_candidate_not_persisted_as_finding",
                    extra={"cve_id": match.cve_id, "match_basis": getattr(match, "match_basis", "unknown")},
                )
                continue
            module_name = match.source_module
            if module_name not in module_rows:
                module_rows[module_name] = await self.scan_module_repo.get_by_scan_and_name(scan_id, module_name)
                if module_rows[module_name] is None:
                    logger.error(
                        "cve_findings_missing_source_module",
                        extra={"scan_id": str(scan_id), "module_name": module_name,
                               "detail": f"Cannot attribute CVE findings without a {module_name} scan_module row."},
                    )
            scan_module = module_rows[module_name]
            if scan_module is None:
                continue  # already logged above; skip this match rather than crash the whole step

            severity = self._severity_from_cvss(match.cvss_score)
            match_confidence = str(match.confidence or "LOW").lower()
            is_confirmed = match_confidence == "high"
            finding = await self.finding_repo.add(
                Finding(
                    scan_id=scan_id,
                    scan_module_id=scan_module.id,
                    module_name=module_name,
                    category="outdated_technology",
                    title=f"{match.technology_name} {match.technology_version or ''} -- {match.cve_id}".strip(),
                    description=match.description or f"{match.cve_id} affects detected technology {match.technology_name}.",
                    severity=severity,
                    evidence=(
                        f"Version-confirmed via {match.source}; confidence={match.confidence}; "
                        f"match_basis={match.match_basis}"
                    ),
                    cvss_score=match.cvss_score,
                    # Preserve the correlator's evidence grade. A lower-grade
                    # version association must never be promoted to a fully
                    # confirmed vulnerability merely because a CVE row exists.
                    confidence=match_confidence,
                    verification_status="confirmed" if is_confirmed else "version_match_requires_verification",
                    finding_type="vulnerability" if is_confirmed else "potential_vulnerability",
                    manual_verification_required=not is_confirmed,
                    detection_method=f"CVE correlation: {match.match_basis}",
                    response_evidence={"cve_id": match.cve_id, "source": match.source},
                    root_cause_key=f"outdated_technology:{match.technology_name}:{match.technology_version}",
                )
            )
            await self.session.flush()

            cve_row = await self.cve_repo.get_by_cve_id(match.cve_id)
            if cve_row is None:
                # Should not happen -- correlator.correlate() upserts
                # every match into cves before returning. Defensive
                # skip with a loud log rather than crashing the scan
                # over a CVE link that can't be created.
                logger.error("cve_row_missing_after_upsert", extra={"cve_id": match.cve_id})
                continue

            await self.session.execute(
                insert(FindingCVE).values(finding_id=finding.id, cve_id=cve_row.id, confidence=match.confidence)
            )

        await self.session.commit()

    @staticmethod
    def _severity_from_cvss(cvss_score: float | None) -> str:
        """
        CVSS-to-severity bucketing. Uses the standard published CVSS v3
        severity ranges (0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9 high,
        9.0-10.0 critical) -- this is a documented, standard mapping
        (first.org's CVSS v3.1 specification section 5), not an
        invented formula, so it does not fall under the "no risk
        scoring formula exists" restriction that blocks
        overall_risk_score. A CVSS-less match (score is None) is
        scored "info" -- the lowest severity, on the honest
        reasoning that an un-scored match is the least confident kind
        of finding this system can produce, not a guess at where it
        would land if scored.
        """
        if cvss_score is None:
            return "info"
        if cvss_score >= 9.0:
            return "critical"
        if cvss_score >= 7.0:
            return "high"
        if cvss_score >= 4.0:
            return "medium"
        return "low"

    async def request_cancellation(self, scan_id: UUID) -> Scan | None:
        """Graceful Cancel -- see request_stop for the hard-stop variant."""
        scan = await self.scan_repo.get_by_id(scan_id)
        if scan is None:
            return None
        scan.cancellation_requested = True
        await self.session.commit()
        return scan

    async def request_stop(self, scan_id: UUID) -> tuple[Scan, bool] | None:
        """
        Hard Stop: sets the same `cancellation_requested` flag Cancel
        does (so a scan with nothing currently in-flight -- PENDING,
        between modules, or PAUSED -- still stops at its next
        checkpoint), PLUS immediately cancels the in-flight module's
        asyncio task if one is registered right now.

        Returns (scan, force_cancelled_a_task) or None if the scan
        doesn't exist. `force_cancelled_a_task` is purely informational
        (whether something was actually interrupted mid-flight vs. the
        scan simply had nothing running to interrupt) -- callers should
        NOT treat False as failure; the flag is set either way.
        """
        scan = await self.scan_repo.get_by_id(scan_id)
        if scan is None:
            return None
        scan.cancellation_requested = True
        await self.session.commit()
        force_cancelled = scan_control_registry.force_stop(str(scan_id))
        return scan, force_cancelled

    async def request_pause(self, scan_id: UUID) -> Scan | None:
        scan = await self.scan_repo.get_by_id(scan_id)
        if scan is None:
            return None
        scan.pause_requested = True
        await self.session.commit()
        return scan

    async def resume(self, scan_id: UUID) -> Scan | None:
        """
        Applied directly here (not requested-and-later-consumed like
        pause) -- once a scan is genuinely PAUSED, the orchestrator is
        just polling in `_wait_while_paused` with nothing further to
        coordinate, so there's no "in-flight work" resume needs to wait
        for. Folds the just-finished pause interval into
        `total_paused_seconds` before clearing `paused_at`, so
        elapsed-time reporting stays accurate across multiple
        pause/resume cycles.
        """
        scan = await self.scan_repo.get_by_id(scan_id)
        if scan is None:
            return None

        if scan.paused_at is not None:
            paused_duration = (datetime.now(timezone.utc) - scan.paused_at).total_seconds()
            scan.total_paused_seconds = (scan.total_paused_seconds or 0) + round(paused_duration)
            scan.paused_at = None
        scan.pause_requested = False
        scan.status = "RUNNING"
        await self.session.commit()

        # scan.target isn't eager-loaded off get_by_id (unlike
        # get_with_detail) -- fetched separately here rather than
        # touching the lazy relationship directly, which would risk
        # MissingGreenlet under async SQLAlchemy. Kept as a targeted
        # lookup rather than switching to get_with_detail, since this
        # is the only field resume() actually needs and get_with_detail
        # eager-loads modules/findings too, which would be wasted work
        # on every resume call.
        from app.repositories.target_repository import TargetRepository

        target = await TargetRepository(self.session).get_by_id(scan.target_id)
        modules_completed = await self.scan_module_repo.count_finished(scan_id)

        # eta_seconds is None here (not recomputed) rather than an
        # honest estimate -- resume() has no access to the running
        # loop's locally-tracked module durations (see
        # _run_orchestration_inner's completed_module_durations), and
        # deriving it from scan.modules here would risk the same
        # MissingGreenlet hazard target_value's lookup above avoids.
        # The very next per-module broadcast from the orchestrator's
        # own loop (moments later, using its real tracked durations)
        # will carry the actual number -- this is a brief, honest gap,
        # not a wrong value.
        await self._broadcast(
            scan_id, status="RUNNING", progress_percentage=scan.progress_percentage,
            current_module=scan.current_module, modules_completed=modules_completed, modules_total=_TOTAL_MODULES,
            target_value=target.value if target is not None else None,
            elapsed_seconds=self._elapsed_seconds(scan), eta_seconds=None, queue_position=None,
        )
        return scan

    async def _run_module_as_cancellable_task(
        self, scan_id_str: str, runner_gen,
    ) -> ModuleResult:
        """
        Wraps one step of `app.engine.runner.run_scan()` -- i.e. one
        `await runner_gen.__anext__()`, which runs exactly one module
        bounded by its own timeout (see runner.py's `run_one_module`)
        and then yields -- in its own asyncio.Task, and registers that
        task with scan_control_registry for the duration of the call,
        so a hard Stop (app.services.scan_manager.control) can cancel
        this specific in-flight module immediately instead of waiting
        for the engine's own timeout to elapse. Raises ScanForceStopped
        (not asyncio.CancelledError) if that happens, so callers can't
        accidentally treat it like an ordinary cancellation of the
        orchestration task itself.

        Previously this wrapped an internal `_run_module_with_timeout`
        static helper that took an already-resolved `scanner` instance
        directly; that per-module run/timeout/exception-handling logic
        has moved into `app.engine.runner.run_one_module` (Phase 2/3 of
        the engine extraction) and is no longer duplicated here -- this
        method's only remaining job is the cancellable-task/hard-stop
        wiring around whichever engine call is in flight.

        Integration review caught a real ambiguity here: `await task`
        below can raise asyncio.CancelledError for two genuinely
        different reasons that are otherwise indistinguishable --
        (a) `scan_control_registry.force_stop` cancelled `task` (the
        inner module task) directly, or (b) the OUTER task running
        this coroutine (the whole orchestration run, tracked in
        `_background_scan_tasks`) was itself cancelled -- e.g.
        `shutdown_scan_orchestration` during Graceful Scan Shutdown.
        Both used to be treated identically as "hard stop," which
        mislabeled shutdown as a user action and left the scan in
        `CANCELLED` rather than `FAILED` (so `mark_active_as_
        interrupted`'s later sweep, which only targets
        PENDING/RUNNING/PAUSED, would never correct it).

        `asyncio.current_task().cancelling()` (3.11+; this project's
        documented minimum is 3.11 -- docs/INSTALLATION_GUIDE.md) is
        the outer task's OWN pending-cancellation count, incremented
        only when something calls `.cancel()` on that outer task
        specifically. `force_stop` never touches the outer task -- it
        only cancels `task` (the inner one) -- so a nonzero count here
        can only mean the outer task itself was cancelled. In that
        case: cancel the inner task too (best-effort cleanup, not
        awaited -- it's already bounded by its own timeout regardless)
        and re-raise the real CancelledError so it propagates normally
        and `mark_active_as_interrupted` is left to correct the DB
        afterward, instead of this method reaching for its own
        (wrong) finalization.
        """
        task = asyncio.ensure_future(runner_gen.__anext__())
        scan_control_registry.register(scan_id_str, task)
        try:
            return await task
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if current is not None and current.cancelling() > 0:
                task.cancel()
                raise
            raise ScanForceStopped() from None
        finally:
            scan_control_registry.unregister(scan_id_str)

    @staticmethod
    def _pct(completed: int, total: int) -> int:
        return round((completed / total) * 100) if total else 0

    @staticmethod
    def _elapsed_seconds(scan: Scan) -> int | None:
        """Thin wrapper so broadcast call sites stay one-liners; see
        app/services/scan_manager/progress.py for the real logic
        (shared with GET /scans/{id})."""
        return compute_elapsed_seconds(scan)

    def _make_module_progress_reporter(
        self, scan_id: UUID, module_name: str, completed_count: int, target_value: str,
        scan: Scan, completed_module_durations: list[float],
    ) -> Callable[[int, int], Awaitable[None]]:
        """
        Returns the callback wired into ScanContext.report_progress for
        one module's run(). Broadcasts a supplementary
        `module_progress_percentage`/`module_progress_completed`/
        `module_progress_total` on top of the SAME module-granularity
        fields (`progress_percentage`, `modules_completed`,
        `current_module`) every other broadcast already sends -- a
        client that doesn't know about the new fields sees identical
        semantics to before this existed; `progress_percentage` itself
        is NOT recomputed here (it stays at "N of 13 modules done"),
        this is purely an additional signal for the module currently
        running. Not persisted to `scan.progress_percentage` in the DB
        either, for the same reason GET /scans/{id} (progress.py's
        module docstring) only needs to reconstruct module-granularity
        progress on reconnect -- sub-progress is WS-only, best-effort,
        lost on a dropped connection, same as the rest of the "WS is a
        notification layer, not the source of truth" contract (§5).
        """
        async def _report(completed: int, total: int) -> None:
            if total <= 0:
                return
            await self._broadcast(
                scan_id, status="RUNNING",
                progress_percentage=self._pct(completed_count, _TOTAL_MODULES),
                current_module=module_name, modules_completed=completed_count,
                modules_total=_TOTAL_MODULES, target_value=target_value,
                elapsed_seconds=self._elapsed_seconds(scan),
                eta_seconds=eta_seconds_from_durations(completed_module_durations, _TOTAL_MODULES - completed_count),
                queue_position=None,
                module_progress_percentage=round(100 * completed / total),
                module_progress_completed=completed,
                module_progress_total=total,
                activity_event="module_progress",
                activity_message=f"{module_name}: {completed}/{total} operations complete",
            )

        return _report

    def _make_module_detail_reporter(
        self, scan_id: UUID, module_name: str, completed_count: int, target_value: str,
        scan: Scan, completed_module_durations: list[float],
    ) -> Callable[[str], Awaitable[None]]:
        """
        Returns the callback wired into ScanContext.report_detail for one
        module's run(). A module calls this with a plain-text description
        of something it just actually confirmed (an open port, a
        discovered path, a missing header, etc.) -- never a template
        filled in ahead of time, never something the module hasn't
        verified yet. Module-granularity progress fields are carried
        along unchanged (same values this module's other broadcasts use)
        so a client only reading `progress_percentage`/`modules_completed`
        sees no different behavior than before this existed.
        """
        async def _detail(message: str) -> None:
            await self._broadcast(
                scan_id, status="RUNNING",
                progress_percentage=self._pct(completed_count, _TOTAL_MODULES),
                current_module=module_name, modules_completed=completed_count,
                modules_total=_TOTAL_MODULES, target_value=target_value,
                elapsed_seconds=self._elapsed_seconds(scan),
                eta_seconds=eta_seconds_from_durations(completed_module_durations, _TOTAL_MODULES - completed_count),
                queue_position=None,
                activity_event="module_detail",
                activity_message=f"{module_name}: {message}",
            )

        return _detail

    async def _broadcast(self, scan_id: UUID, **payload) -> None:
        await scan_ws_manager.broadcast(str(scan_id), {"scan_id": str(scan_id), **payload})

    async def _safe_set_status(self, scan_id: UUID, status: str, *, completed: bool) -> None:
        try:
            scan = await self.scan_repo.get_by_id(scan_id)
            if scan is not None:
                scan.status = status
                if completed:
                    scan.completed_at = datetime.now(timezone.utc)
                await self.session.commit()
        except Exception:
            logger.exception("failed_to_persist_failure_status", extra={"scan_id": str(scan_id)})
