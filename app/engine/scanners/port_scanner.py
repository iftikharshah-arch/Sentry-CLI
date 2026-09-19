"""TCP/UDP port scanner with reproducible TCP state classification.

The first TCP sweep records transport outcomes. Every initially successful
TCP connection is then verified with a fresh connection. Only ports that
complete both handshakes are exposed through the backward-compatible
``open_ports`` list. One-off successes are retained as ``inconsistent``
evidence instead of being presented as open services.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import asdict, dataclass
from enum import StrEnum

from app.config.settings import get_settings
from app.engine.port_catalog import FAST, STANDARD_EXTRA
from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.udp_probes import payload_for_udp_port
from app.engine.scanners.udp_transport import send_udp_probe
from app.engine.security.target_validation import revalidate_before_connect


# IANA well-known service names for common ports, used only as a
# display label alongside a port this scanner has itself confirmed
# open (e.g. "Port 22/tcp open (ssh)") -- never used to claim a
# service is running without a real, independently-confirmed open
# port backing it.
_COMMON_PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
    445: "microsoft-ds", 587: "smtp-submission", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch",
    27017: "mongodb",
}
_MAX_ALL_RESOLVED_ADDRESSES = 8


class TCPState(StrEnum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    INCONSISTENT = "inconsistent"
    ERROR = "error"


@dataclass(frozen=True)
class TCPAttempt:
    outcome: str  # connected | refused | timeout | error
    latency_ms: float
    error: str | None = None


@dataclass(frozen=True)
class TCPPortResult:
    port: int
    state: TCPState
    attempts: tuple[TCPAttempt, ...]
    transport_confidence: str
    verification_status: str


async def _tcp_attempt(host: str, port: int, timeout: float) -> TCPAttempt:
    """Perform one full TCP connect and retain a sanitized outcome."""
    started = time.perf_counter()
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return TCPAttempt("connected", round((time.perf_counter() - started) * 1000, 2))
    except ConnectionRefusedError:
        return TCPAttempt("refused", round((time.perf_counter() - started) * 1000, 2), "connection_refused")
    except (TimeoutError, asyncio.TimeoutError):
        return TCPAttempt("timeout", round((time.perf_counter() - started) * 1000, 2), "connect_timeout")
    except OSError as exc:
        # Store the stable exception class only. Platform-specific messages can
        # contain local network/interface details and are poor report evidence.
        return TCPAttempt("error", round((time.perf_counter() - started) * 1000, 2), type(exc).__name__)


async def _check_port(host: str, port: int, timeout: float) -> bool:
    """Backward-compatible single-attempt helper used by existing callers/tests."""
    return (await _tcp_attempt(host, port, timeout)).outcome == "connected"


def _state_from_initial(attempt: TCPAttempt) -> TCPState:
    if attempt.outcome == "refused":
        return TCPState.CLOSED
    if attempt.outcome == "timeout":
        return TCPState.FILTERED
    if attempt.outcome == "error":
        return TCPState.ERROR
    return TCPState.INCONSISTENT  # a single success is not final until reproduced


async def _confirm_tcp_result(host: str, port: int, timeout: float, initial: TCPAttempt) -> TCPPortResult:
    """Use two independent connects before making a definitive claim."""
    repeated = await _tcp_attempt(host, port, timeout)
    outcomes = (initial.outcome, repeated.outcome)
    attempts = (initial, repeated)
    if outcomes == ("connected", "connected"):
        return TCPPortResult(port, TCPState.OPEN, attempts, "high", "confirmed_open")
    if outcomes == ("refused", "refused"):
        return TCPPortResult(port, TCPState.CLOSED, attempts, "high", "confirmed_closed")
    if outcomes == ("timeout", "timeout"):
        # Silence cannot prove a port is closed: a firewall, packet loss, or
        # rate limiting produces the same observation.
        return TCPPortResult(port, TCPState.FILTERED, attempts, "medium", "filtered_or_no_response")
    if "error" in outcomes:
        return TCPPortResult(port, TCPState.ERROR, attempts, "low", "indeterminate")
    return TCPPortResult(port, TCPState.INCONSISTENT, attempts, "low", "inconsistent")


def _check_udp_port_sync(address: str, port: int, timeout: float) -> str:
    """Run one bounded UDP attempt against an already validated literal IP."""
    return send_udp_probe(address, port, payload_for_udp_port(port), timeout)


def _dedupe_preserve_order(ports: list[int]) -> list[int]:
    return list(dict.fromkeys(ports))


def _validated_custom_ports(raw_ports) -> list[int]:
    """Validate the internal custom-port contract without silently changing scope."""
    if not raw_ports:
        raise ValueError("custom port selection must contain at least one port")
    ports: list[int] = []
    for value in raw_ports:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
            raise ValueError(f"invalid custom TCP port: {value!r}")
        ports.append(value)
    return _dedupe_preserve_order(ports)


def _standard_mode_ports(settings) -> list[int]:
    """Return the configured base range plus the approved high-value extras."""
    return _dedupe_preserve_order(
        list(settings.SCANNER_PORT_SCAN_PORTS) + list(STANDARD_EXTRA) + [27017]
    )


def _resolve_port_plan(context: ScanContext, settings) -> tuple[list[int], int, float, str, str]:
    """Resolve TCP ports and timing while preserving the four existing modes."""
    mode = context.scan_options.get("port_scan_mode", "standard")
    if mode == "fast":
        ports = list(FAST)
        concurrency = min(settings.SCANNER_PORT_SCAN_CONCURRENCY, 100)
        timeout = settings.SCANNER_PORT_SCAN_TIMEOUT_SECONDS
    elif mode == "thorough":
        ports = list(range(1, 10_001)) + [27017]
        concurrency = max(settings.SCANNER_PORT_SCAN_CONCURRENCY, 500)
        timeout = min(settings.SCANNER_PORT_SCAN_TIMEOUT_SECONDS, 1.0)
    elif mode == "custom":
        ports = _validated_custom_ports(context.scan_options.get("custom_ports"))
        concurrency = min(settings.SCANNER_PORT_SCAN_CONCURRENCY, len(ports))
        timeout = settings.SCANNER_PORT_SCAN_TIMEOUT_SECONDS
    else:
        mode = "standard"
        ports = _standard_mode_ports(settings)
        concurrency = settings.SCANNER_PORT_SCAN_CONCURRENCY
        timeout = settings.SCANNER_PORT_SCAN_TIMEOUT_SECONDS
    return ports, concurrency, timeout, f"mode:{mode}", mode


async def _scan_tcp_ports(address: str, ports: list[int], concurrency: int, timeout: float) -> list[TCPPortResult]:
    """Scan one already validated address with bounded TCP concurrency."""
    semaphore = asyncio.Semaphore(concurrency)

    async def initial(port: int) -> tuple[int, TCPAttempt]:
        async with semaphore:
            return port, await _tcp_attempt(address, port, timeout)

    initial_results = await asyncio.gather(*(initial(port) for port in ports))

    async def classify(port: int, attempt: TCPAttempt) -> TCPPortResult:
        async with semaphore:
            return await _confirm_tcp_result(address, port, timeout, attempt)

    return sorted(await asyncio.gather(*(classify(port, attempt) for port, attempt in initial_results)), key=lambda item: item.port)


class PortScanner(ScannerModule):
    name = "port_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        settings = get_settings()
        ports, concurrency, timeout, port_list_source, mode = _resolve_port_plan(context, settings)
        addresses = list(dict.fromkeys(context.resolved_ips or (context.resolved_ip,)))
        all_address_mode = bool(context.scan_options.get("all_resolved_addresses", False))
        if all_address_mode and len(addresses) > _MAX_ALL_RESOLVED_ADDRESSES:
            return ModuleResult(
                module_name=self.name, status=ModuleStatus.FAILURE,
                summary="All-address TCP scan refused: DNS answer set exceeds the safety limit.",
                error_message=f"Refusing all-address mode for {len(addresses)} addresses; limit is {_MAX_ALL_RESOLVED_ADDRESSES}.",
                error_kind="address_scope_limit", retryable=False,
            )
        semaphore = asyncio.Semaphore(concurrency)
        total = len(ports)
        completed = [0]
        report_every = max(1, settings.SCANNER_PORT_SCAN_CONCURRENCY)

        async def initial_check(port: int) -> tuple[int, TCPAttempt]:
            async with semaphore:
                attempt = await _tcp_attempt(context.resolved_ip, port, timeout)
                completed[0] += 1
                if context.report_progress and (completed[0] % report_every == 0 or completed[0] == total):
                    await context.report_progress(completed[0], total)
                return port, attempt

        initial_results = await asyncio.gather(*(initial_check(port) for port in ports))

        # Every result is independently repeated. This costs an extra connect
        # attempt, but prevents a transient refusal/timeout from being stated
        # as a confirmed closed/filtered result.
        async def classify(port: int, initial: TCPAttempt) -> TCPPortResult:
            async with semaphore:
                confirmed = await _confirm_tcp_result(
                    context.resolved_ip, port, timeout, initial
                )
                # Real-time detail: fire the moment a port is actually
                # confirmed open (both independent connects succeeded),
                # not batched until the whole sweep finishes.
                if confirmed.state == TCPState.OPEN and context.report_detail:
                    service = _COMMON_PORT_SERVICES.get(port)
                    label = f" ({service})" if service else ""
                    await context.report_detail(f"Port {port}/tcp open{label}")
                return confirmed

        port_results = await asyncio.gather(*(classify(port, attempt) for port, attempt in initial_results))
        port_results = sorted(port_results, key=lambda item: item.port)
        per_address_results: dict[str, list[TCPPortResult]] = {context.resolved_ip: port_results}
        if all_address_mode:
            for address in addresses:
                if address != context.resolved_ip:
                    per_address_results[address] = await _scan_tcp_ports(address, ports, concurrency, timeout)

        open_ports = [item.port for item in port_results if item.state == TCPState.OPEN]
        inconsistent_ports = [item.port for item in port_results if item.state == TCPState.INCONSISTENT]
        filtered_ports = [item.port for item in port_results if item.state == TCPState.FILTERED]

        raw_data = {
            # Compatibility contract consumed by service_scanner.
            "open_ports": open_ports,
            "scanned_ports": ports,
            "inconsistent_ports": inconsistent_ports,
            "filtered_ports": filtered_ports,
            "tcp_results": [
                {
                    "port": item.port,
                    "state": item.state.value,
                    "transport_confidence": item.transport_confidence,
                    "verification_status": item.verification_status,
                    "verification_method": "two_independent_tcp_connect_attempts",
                    "attempts": [asdict(attempt) for attempt in item.attempts],
                }
                for item in port_results
            ],
            "scanned_ip": context.resolved_ip,
            "address_coverage": {
                "selected_address": context.resolved_ip,
                "mode": "all_validated_addresses" if all_address_mode else "single_validated_address",
                "scanned_addresses": list(per_address_results),
                "unscanned_addresses": [] if all_address_mode else [ip for ip in addresses if ip != context.resolved_ip],
                "limitation": "Only TCP port results are address-scoped; dependent service and UDP scanners remain selected-address only.",
            },
            "per_address_tcp": {
                address: {
                    "open_ports": [item.port for item in results if item.state == TCPState.OPEN],
                    "tcp_results": [{"port": item.port, "state": item.state.value,
                                     "verification_status": item.verification_status} for item in results],
                }
                for address, results in per_address_results.items()
            },
            "port_scan_mode": mode,
            "port_list_source": port_list_source,
            "verification_attempts_for_open_ports": 2,
            "verification_attempts_per_tcp_port": 2,
            "state_counts": {
                status: sum(1 for item in port_results if item.verification_status == status)
                for status in (
                    "confirmed_open", "confirmed_closed", "filtered_or_no_response",
                    "inconsistent", "indeterminate",
                )
            },
        }
        summary = (
            f"{len(open_ports)} reproducibly open TCP port(s) found out of {len(ports)} scanned; "
            f"{len(inconsistent_ports)} inconsistent response(s); "
            f"{len(filtered_ports)} filtered/no-response port(s). Every TCP result was checked twice."
        )

        if settings.SCANNER_UDP_SCAN_ENABLED:
            udp_open, udp_open_filtered, udp_results = await self._run_udp_scan(context, settings)
            raw_data["udp_open_ports"] = udp_open
            raw_data["udp_open_filtered_ports"] = udp_open_filtered
            raw_data["udp_scanned_ports"] = settings.SCANNER_UDP_SCAN_PORTS
            raw_data["udp_results"] = udp_results
            raw_data["udp_verification_attempts_per_port"] = 2
            summary += (
                f" UDP: {len(udp_open)} open, {len(udp_open_filtered)} open|filtered "
                f"out of {len(settings.SCANNER_UDP_SCAN_PORTS)} scanned."
            )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data=raw_data,
            summary=summary,
        )

    @staticmethod
    async def _run_udp_scan(context: ScanContext, settings) -> tuple[list[int], list[int], list[dict]]:
        await revalidate_before_connect(context.target_value)
        semaphore = asyncio.Semaphore(settings.SCANNER_UDP_SCAN_CONCURRENCY)

        async def bounded_check(port: int) -> tuple[int, tuple[str, str]]:
            async with semaphore:
                first = await asyncio.to_thread(
                    _check_udp_port_sync,
                    context.resolved_ip,
                    port,
                    settings.SCANNER_UDP_SCAN_TIMEOUT_SECONDS,
                )
                second = await asyncio.to_thread(
                    _check_udp_port_sync,
                    context.resolved_ip,
                    port,
                    settings.SCANNER_UDP_SCAN_TIMEOUT_SECONDS,
                )
                if first == second == "open" and context.report_detail:
                    service = _COMMON_PORT_SERVICES.get(port)
                    label = f" ({service})" if service else ""
                    await context.report_detail(f"Port {port}/udp open{label}")
                return port, (first, second)

        results = await asyncio.gather(*(bounded_check(port) for port in settings.SCANNER_UDP_SCAN_PORTS))
        details = []
        for port, attempts in results:
            if attempts == ("open", "open"):
                status, confidence = "confirmed_open", "high"
            elif attempts == ("closed", "closed"):
                status, confidence = "confirmed_closed", "high"
            elif attempts[0] != attempts[1]:
                status, confidence = "inconsistent", "low"
            else:
                status, confidence = "open_or_filtered", "low"
            details.append({
                "port": port,
                "state": status,
                "confidence": confidence,
                "attempts": list(attempts),
                "probe": "protocol_specific" if payload_for_udp_port(port) else "empty_datagram",
            })
        open_ports = sorted(item["port"] for item in details if item["state"] == "confirmed_open")
        open_filtered_ports = sorted(item["port"] for item in details if item["state"] == "open_or_filtered")
        return open_ports, open_filtered_ports, details
