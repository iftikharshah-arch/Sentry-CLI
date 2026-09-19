"""SMTP open-relay test.

Complementary to email_security_scanner.py, not a replacement: that
module checks sender-authentication POSTURE (is SPF/DKIM/DMARC
configured). This module checks whether the mail server itself will
actually relay mail for arbitrary third parties -- a distinct,
server-behavior question that DNS TXT lookups can't answer.

SAFETY BOUNDARY (read this before touching the protocol logic below):
This module NEVER sends SMTP DATA and NEVER causes an email to
actually be sent. It opens a raw SMTP conversation, sends EHLO, then
MAIL FROM / RCPT TO using two clearly-fake, RFC 2606 ".invalid"
addresses, and stops the instant it has an RCPT TO response code --
QUIT is sent immediately after, whichever way that response went. A
250 to RCPT TO is itself conclusive evidence of open-relay behavior;
actually completing a message send would add zero diagnostic value
while turning a passive probe into real (if harmless) traffic pushed
through someone else's mail infrastructure. See
`_probe_mx_host`/`run_relay_probe` below -- the string "DATA" does not
appear anywhere in this file outside of this docstring and test
assertions that check for its absence.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

import asyncio

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.security.target_validation import revalidate_before_connect

_SMTP_PORT = 25
_CONNECT_TIMEOUT = 8.0
_LINE_TIMEOUT = 8.0
_MAX_RESPONSE_LINES = 20  # sanity cap on multi-line SMTP responses (e.g. long EHLO capability lists)

# RFC 2606 reserved TLD -- guaranteed never to be a real, deliverable
# domain, so a "successful" relay test never actually reaches a real
# third party. Two DIFFERENT .invalid domains are used for the
# envelope sender and recipient specifically so an accepted RCPT TO
# demonstrates relaying for an unrelated third party, not just local
# acceptance of mail addressed to the target's own domain.
_RELAY_TEST_FROM = "relaytest-source@vscan-relay-source.invalid"
_RELAY_TEST_TO = "relaytest-dest@vscan-relay-dest.invalid"
_EHLO_NAME = "vscan-relay-test.invalid"


@dataclass(frozen=True)
class SmtpResponse:
    code: int | None  # None if the line(s) couldn't be parsed as a code
    lines: list[str]
    raw: str


@dataclass(frozen=True)
class RelayProbeResult:
    host: str
    outcome: str  # "relay_accepted" | "relay_denied" | "unreachable" | "protocol_error"
    banner: str | None = None
    ehlo_response: SmtpResponse | None = None
    mail_from_response: SmtpResponse | None = None
    rcpt_to_response: SmtpResponse | None = None
    error: str | None = None
    quit_sent: bool = False
    data_sent: bool = False  # always False; carried through explicitly so tests can assert on the result object, not just the code


class SmtpTransport(Protocol):
    """
    Minimal duck-typed transport the protocol logic below is written
    against, so the actual relay-negotiation logic
    (`run_relay_probe`) can be exercised in tests against a fake
    in-memory transport instead of a real socket -- the same
    "separate the pure protocol logic from the I/O" shape used by
    this codebase's other socket-level checks.
    """

    async def read_line(self) -> bytes:
        ...

    async def write_line(self, line: str) -> None:
        ...

    def close(self) -> None:
        ...


class _AsyncioSmtpTransport:
    """Real transport: thin wrapper over asyncio streams."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer

    async def read_line(self) -> bytes:
        return await asyncio.wait_for(self._reader.readline(), timeout=_LINE_TIMEOUT)

    async def write_line(self, line: str) -> None:
        self._writer.write((line + "\r\n").encode("ascii", errors="replace"))
        await self._writer.drain()

    def close(self) -> None:
        try:
            self._writer.close()
        except Exception:
            pass


async def _read_smtp_response(transport: "SmtpTransport") -> SmtpResponse:
    """
    Reads one full (possibly multi-line) SMTP response. A continuation
    line has '-' as the 4th character (e.g. "250-PIPELINING"); the
    final line of a response has ' ' there (e.g. "250 OK"). Bounded by
    _MAX_RESPONSE_LINES so a malformed/adversarial server can't make
    this loop forever.
    """
    lines: list[str] = []
    code: int | None = None
    for _ in range(_MAX_RESPONSE_LINES):
        raw_line = await transport.read_line()
        text = raw_line.decode(errors="replace").rstrip("\r\n")
        lines.append(text)
        if len(text) >= 4 and text[:3].isdigit():
            code = int(text[:3])
            if text[3] != "-":
                break
        else:
            # Unparseable line -- stop reading rather than looping on
            # garbage; the None code is the signal to the caller.
            break
    return SmtpResponse(code=code, lines=lines, raw="\n".join(lines))


async def run_relay_probe(transport: "SmtpTransport", host: str) -> RelayProbeResult:
    """
    The core protocol logic, deliberately transport-agnostic so it can
    be unit-tested against a fake transport with scripted responses.

    Stops immediately after reading the RCPT TO response. Sends QUIT
    unconditionally right after, whether RCPT TO was accepted or
    denied. Never constructs, references, or sends a DATA command --
    see module docstring.
    """
    try:
        banner = await _read_smtp_response(transport)
        if banner.code is None or banner.code >= 400:
            return RelayProbeResult(host=host, outcome="protocol_error", banner=banner.raw, error="no_valid_banner")

        await transport.write_line(f"EHLO {_EHLO_NAME}")
        ehlo_response = await _read_smtp_response(transport)
        if ehlo_response.code is None or ehlo_response.code >= 400:
            # Some servers only speak HELO; this is a soft protocol
            # deviation, not grounds to abort -- try HELO once before
            # giving up on this host.
            await transport.write_line(f"HELO {_EHLO_NAME}")
            ehlo_response = await _read_smtp_response(transport)
            if ehlo_response.code is None or ehlo_response.code >= 400:
                await transport.write_line("QUIT")
                return RelayProbeResult(
                    host=host, outcome="protocol_error", banner=banner.raw,
                    ehlo_response=ehlo_response, error="ehlo_and_helo_failed", quit_sent=True,
                )

        await transport.write_line(f"MAIL FROM:<{_RELAY_TEST_FROM}>")
        mail_from_response = await _read_smtp_response(transport)

        await transport.write_line(f"RCPT TO:<{_RELAY_TEST_TO}>")
        rcpt_to_response = await _read_smtp_response(transport)

        # Stop here per the safety boundary -- DATA is never sent.
        await transport.write_line("QUIT")

        if rcpt_to_response.code is not None and 200 <= rcpt_to_response.code < 300:
            outcome = "relay_accepted"
        elif rcpt_to_response.code is not None:
            outcome = "relay_denied"
        else:
            outcome = "protocol_error"

        return RelayProbeResult(
            host=host,
            outcome=outcome,
            banner=banner.raw,
            ehlo_response=ehlo_response,
            mail_from_response=mail_from_response,
            rcpt_to_response=rcpt_to_response,
            quit_sent=True,
            data_sent=False,
        )
    except (asyncio.TimeoutError, TimeoutError) as exc:
        return RelayProbeResult(host=host, outcome="unreachable", error=f"timeout: {type(exc).__name__}")
    except (ConnectionRefusedError, OSError) as exc:
        return RelayProbeResult(host=host, outcome="unreachable", error=f"{type(exc).__name__}: {exc}")


async def _probe_mx_host(host: str) -> RelayProbeResult:
    """Opens the real connection and delegates protocol logic to run_relay_probe."""
    # Rebinding/SSRF protection: the MX host is a resolved third-party
    # hostname distinct from context.target_value, so it gets its own
    # revalidation immediately before connect -- same intent as the
    # base-class binding requirement, applied to the actual host this
    # module is about to open a socket to. Flagged in the handoff for
    # gatekeeper review since no prior module needed this pattern.
    try:
        validated = await revalidate_before_connect(host)
    except Exception as exc:
        return RelayProbeResult(host=host, outcome="unreachable", error=f"blocked_or_unresolvable: {exc}")

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(validated.resolved_ip, _SMTP_PORT), timeout=_CONNECT_TIMEOUT
        )
    except (asyncio.TimeoutError, TimeoutError):
        return RelayProbeResult(host=host, outcome="unreachable", error="connect_timeout")
    except (ConnectionRefusedError, OSError) as exc:
        return RelayProbeResult(host=host, outcome="unreachable", error=f"{type(exc).__name__}: {exc}")

    transport = _AsyncioSmtpTransport(reader, writer)
    try:
        return await run_relay_probe(transport, host)
    finally:
        transport.close()


async def _resolve_mx_hosts(domain: str) -> tuple[list[str], str]:
    """Mirrors email_security_scanner.py's dns.asyncresolver usage. Returns (hosts, status)."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5
    try:
        answer = await resolver.resolve(domain, "MX")
        hosts = [str(r.exchange).rstrip(".") for r in sorted(answer, key=lambda r: r.preference)]
        return hosts, "resolved"
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], "no_mx_record"
    except (dns.exception.Timeout, dns.resolver.NoNameservers):
        return [], "resolver_error"
    except Exception:
        return [], "resolver_error"


def _relay_finding(accepted_hosts: list[RelayProbeResult]) -> FindingCandidate:
    evidence_lines = []
    for probe in accepted_hosts:
        evidence_lines.append(
            f"{probe.host}: MAIL FROM <{_RELAY_TEST_FROM}> -> "
            f"{probe.mail_from_response.raw if probe.mail_from_response else '?'}; "
            f"RCPT TO <{_RELAY_TEST_TO}> -> {probe.rcpt_to_response.raw if probe.rcpt_to_response else '?'}"
        )
    return FindingCandidate(
        category="smtp_open_relay",
        title="SMTP server accepts mail relaying for unrelated third-party addresses",
        description=(
            "One or more mail exchangers for this domain accepted a RCPT TO for a "
            "recipient address that belongs to neither the target domain nor the "
            "sending address's domain, without authentication. This confirms the "
            "server relayed (or was willing to relay) for arbitrary third parties "
            "under this specific test; it does not by itself confirm every possible "
            "relay path or downstream abuse scenario."
        ),
        severity="high",
        evidence="\n".join(evidence_lines),
        confidence="high",
        verification_status="confirmed",
        finding_type="misconfiguration",
        manual_verification_required=False,
        detection_method="Raw SMTP MAIL FROM/RCPT TO probe using two distinct .invalid envelope addresses, stopped before DATA",
        affected_url=f"smtp://{accepted_hosts[0].host}:{_SMTP_PORT}",
        root_cause_key="smtp_relay_scanner:open_relay",
    )


class SmtpRelayScanner(ScannerModule):
    name = "smtp_relay_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        if context.target_type == "ip":
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"note": "IP targets do not have domain-scoped MX records; open-relay test not applicable."},
                summary="IP target; SMTP open-relay test not applicable.",
            )

        domain = context.target_value.rstrip(".").lower()
        mx_hosts, mx_status = await _resolve_mx_hosts(domain)

        if mx_status != "resolved" or not mx_hosts:
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"mx_lookup_status": mx_status, "mx_hosts": []},
                summary=(
                    "No MX records found; open-relay test not applicable."
                    if mx_status == "no_mx_record"
                    else "MX lookup did not receive a real answer from the resolver; open-relay test skipped."
                ),
            )

        probes = await asyncio.gather(*(_probe_mx_host(host) for host in mx_hosts))

        if context.report_detail:
            for probe in probes:
                await context.report_detail(f"SMTP {probe.host}: {probe.outcome}")

        accepted = [p for p in probes if p.outcome == "relay_accepted"]
        denied = [p for p in probes if p.outcome == "relay_denied"]
        unreachable = [p for p in probes if p.outcome == "unreachable"]
        protocol_error = [p for p in probes if p.outcome == "protocol_error"]

        findings: list[FindingCandidate] = []
        if accepted:
            findings.append(_relay_finding(accepted))

        raw_data = {
            "mx_hosts_checked": mx_hosts,
            "results": {
                p.host: {
                    "outcome": p.outcome,
                    "banner": p.banner,
                    "mail_from_response": p.mail_from_response.raw if p.mail_from_response else None,
                    "rcpt_to_response": p.rcpt_to_response.raw if p.rcpt_to_response else None,
                    "error": p.error,
                    "quit_sent": p.quit_sent,
                    "data_sent": p.data_sent,
                }
                for p in probes
            },
        }

        summary = (
            f"{len(accepted)} of {len(mx_hosts)} MX host(s) appeared to accept relaying; "
            f"{len(denied)} correctly denied; {len(unreachable)} unreachable/timed out; "
            f"{len(protocol_error)} protocol error."
        )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data=raw_data,
            summary=summary,
            findings=findings,
        )
