"""
FTP Scanner -- Round 4, Prompt 8. FTP-specific checks that go beyond
service_scanner.py's existing passive banner grab + single anonymous-
login probe on port 21 (see that file's docstring/`_probe_ftp_anonymous`).

Scope split vs. service_scanner.py (read first, per SHARED CONTEXT):
service_scanner already does a minimal anonymous-login check as a side
effect of its general per-port enumeration pass, using bare
FindingCandidate(category=..., title=..., description=..., severity=...,
evidence=...) calls that predate this codebase's Round 3 METADATA
STANDARD (confidence/verification_status/finding_type/detection_method
are all left None there). This module is a distinct, independent
ScannerModule that:
  1. Only runs if port_scanner already confirmed 21/tcp open (its own
     dependency check, same pattern as exposed_service_scanner /
     Prompt 2 -- does not re-scan or re-open a port itself first).
  2. Re-does the anonymous-login check on its own connection (some
     duplication with service_scanner's probe is accepted here --
     each module's ScanContext.prior_results isolation, per base.py's
     "Isolation" note, means one module cannot assume another actually
     ran or reuse its live connection) but reports it with full,
     honest Round-3-standard metadata.
  3. Adds two checks service_scanner does not do at all: a known-
     vulnerable-banner match, and (optionally) a small number of
     common-default-credential attempts beyond just "anonymous".

KNOWN LIMITATION / OBSERVATION (per EFFICIENCY RULES §3 -- not fixed,
just noted for the gatekeeper): service_scanner.py's own anonymous-FTP
finding could arguably be superseded by this module's version, or the
two could be de-duplicated at the orchestrator/report layer. Not this
module's file to touch or decide.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.security.target_validation import revalidate_before_connect

_FTP_PORT = 21
_CONNECT_TIMEOUT_SECONDS = 5.0
_READ_TIMEOUT_SECONDS = 5.0
_GREETING_READ_BYTES = 512
_RESPONSE_READ_BYTES = 512

# Small, fixed cap on additional (non-anonymous) credential attempts,
# per SHARED CONTEXT's safety rules -- same spirit as Prompt 5's cap,
# scaled down further since this is a secondary check bolted onto an
# already-open-port-confirmed service, not the module's primary job.
_MAX_CREDENTIAL_ATTEMPTS = 5
_INTER_ATTEMPT_DELAY_SECONDS = 1.0

# --- PARALLELISM PROTOCOL: credentials.py (Prompt 5's contract) -----
# Not present in this sandbox (parallel session, per round doc). Stub
# the EXACT documented signature so this module's own logic and tests
# are correct today; Codex swaps in the real Prompt-5 file at
# integration time. See GATEKEEPER NEEDS in the handoff for the exact
# signature to verify against.
try:  # pragma: no cover - exercised implicitly by whichever branch runs
    from app.engine.scanners.credentials import common_credential_pairs  # type: ignore
except ImportError:
    def common_credential_pairs(service: str | None = None) -> list[tuple[str, str]]:
        """
        LOCAL STUB -- not the real Prompt 5 file. Matches its documented
        signature exactly: `common_credential_pairs(service: str | None
        = None) -> list[tuple[str, str]]`. A small, well-known default-
        credential list; "ftp" prioritizes anonymous/anonymous first
        since that's the single most common FTP default, though this
        module already checks true RFC 1635 anonymous login separately
        via `_check_anonymous_login` -- these pairs are for the
        *additional* common_credential_pairs check only.
        """
        general = [
            ("admin", "admin"),
            ("admin", "password"),
            ("admin", ""),
            ("root", "root"),
            ("root", "toor"),
            ("ftp", "ftp"),
            ("test", "test"),
            ("guest", "guest"),
            ("user", "user"),
            ("anonymous", "anonymous"),
        ]
        if service == "ftp":
            return [("anonymous", "anonymous"), ("ftp", "ftp")] + [
                pair for pair in general if pair not in {("anonymous", "anonymous"), ("ftp", "ftp")}
            ]
        return general


# --- Known-vulnerable FTP server banner list -------------------------
# Kept deliberately SHORT, per the prompt's instruction to only include
# entries with real, well-documented confidence -- not a general
# vulnerability-signature database. Matched against the raw 220
# greeting banner text.
@dataclass(frozen=True)
class _KnownVulnerableBanner:
    pattern: "re.Pattern[str]"
    label: str
    source_of_confidence: str


_KNOWN_VULNERABLE_BANNERS: tuple[_KnownVulnerableBanner, ...] = (
    _KnownVulnerableBanner(
        pattern=re.compile(r"vsftpd\s*2\.3\.4", re.IGNORECASE),
        label="vsftpd 2.3.4",
        source_of_confidence=(
            "The single most famous backdoored FTP server release: the "
            "publicly distributed vsftpd 2.3.4 source tarball was "
            "compromised between 2011-06-30 and 2011-07-03 to include a "
            "backdoor triggered by a ':)' smiley in the USER field, "
            "opening a root shell on TCP/6200. Widely documented "
            "(CVE-2011-2523; Metasploit module vsftpd_234_backdoor)."
        ),
    ),
    _KnownVulnerableBanner(
        pattern=re.compile(r"proftpd\s*1\.3\.3c", re.IGNORECASE),
        label="ProFTPD 1.3.3c",
        source_of_confidence=(
            "The official ProFTPD 1.3.3c source distribution hosted on "
            "the project's own mirror was compromised (Nov 2010) to "
            "include a backdoor granting a root shell to any connecting "
            "client. Widely documented; Metasploit module "
            "proftpd_133c_backdoor."
        ),
    ),
    _KnownVulnerableBanner(
        pattern=re.compile(r"wu-?ftpd\s*2\.6\.0", re.IGNORECASE),
        label="wu-ftpd 2.6.0",
        source_of_confidence=(
            "wu-ftpd 2.6.0 and earlier are affected by a well-documented, "
            "remotely exploitable off-by-one/format-string vulnerability "
            "class (e.g. CVE-2000-0573 and related CVEs) with public "
            "exploit code long available. Included as a historical, "
            "well-known case, not a novel claim."
        ),
    ),
)


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace").strip()


async def _open_ftp_connection(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
    try:
        return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=_CONNECT_TIMEOUT_SECONDS)
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return None


async def _read_line(reader: asyncio.StreamReader, n: int = _RESPONSE_READ_BYTES) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(n), timeout=_READ_TIMEOUT_SECONDS)
    except (TimeoutError, OSError, asyncio.TimeoutError):
        return b""


async def _close(writer: asyncio.StreamWriter) -> None:
    try:
        writer.write(b"QUIT\r\n")
        await writer.drain()
    except Exception:
        pass
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass


async def _grab_banner(host: str, port: int) -> str | None:
    """Open a fresh connection solely to capture the 220 greeting."""
    conn = await _open_ftp_connection(host, port)
    if conn is None:
        return None
    reader, writer = conn
    try:
        greeting = await _read_line(reader, _GREETING_READ_BYTES)
        return _decode(greeting) or None
    finally:
        await _close(writer)


async def _attempt_login(
    host: str, port: int, username: str, password: str
) -> tuple[str | None, str | None, bool]:
    """
    One login attempt on a fresh connection. Returns (greeting,
    final_response, succeeded). READ-ONLY: on success, nothing further
    is attempted on the session beyond QUIT (see SHARED CONTEXT's
    safety rules).
    """
    conn = await _open_ftp_connection(host, port)
    if conn is None:
        return None, None, False
    reader, writer = conn
    try:
        greeting_raw = await _read_line(reader, _GREETING_READ_BYTES)
        greeting = _decode(greeting_raw) or None

        writer.write(f"USER {username}\r\n".encode("ascii", errors="replace"))
        await writer.drain()
        user_resp_raw = await _read_line(reader)
        user_resp = _decode(user_resp_raw)

        if user_resp.startswith("230"):
            # Some servers accept USER alone (no password required).
            return greeting, user_resp, True
        if not user_resp.startswith("331"):
            # Username rejected outright (e.g. 530) -- no point sending PASS.
            return greeting, user_resp, False

        writer.write(f"PASS {password}\r\n".encode("ascii", errors="replace"))
        await writer.drain()
        pass_resp_raw = await _read_line(reader)
        pass_resp = _decode(pass_resp_raw)
        return greeting, pass_resp, pass_resp.startswith("230")
    finally:
        await _close(writer)


async def _check_anonymous_login(host: str, port: int) -> dict:
    """RFC 1635 standard anonymous-login check."""
    greeting, final_response, succeeded = await _attempt_login(
        host, port, "anonymous", "anon@example.invalid"
    )
    return {
        "check": "anonymous_login",
        "username_tried": "anonymous",
        "greeting": greeting,
        "final_response": final_response,
        "succeeded": succeeded,
    }


def _match_known_vulnerable_banner(banner: str | None) -> _KnownVulnerableBanner | None:
    if not banner:
        return None
    for entry in _KNOWN_VULNERABLE_BANNERS:
        if entry.pattern.search(banner):
            return entry
    return None


async def _try_credential_pairs(
    host: str, port: int, pairs: list[tuple[str, str]]
) -> dict:
    """
    Attempt at most _MAX_CREDENTIAL_ATTEMPTS pairs, stopping immediately
    on the first success. Skips the plain ("anonymous", "anonymous")-
    style pair since RFC 1635 anonymous login is already covered by
    `_check_anonymous_login` with a real invalid-looking email address;
    re-trying the exact same identity here would be redundant, not an
    additional signal.
    """
    attempted: list[dict] = []
    capped_pairs = [
        pair for pair in pairs if pair[0].lower() != "anonymous"
    ][:_MAX_CREDENTIAL_ATTEMPTS]

    for index, (username, password) in enumerate(capped_pairs):
        if index > 0:
            await asyncio.sleep(_INTER_ATTEMPT_DELAY_SECONDS)
        greeting, final_response, succeeded = await _attempt_login(host, port, username, password)
        attempted.append({
            "username": username,
            # Password intentionally omitted from raw_data's per-attempt
            # record for the *failed* attempts too, as a hygiene default
            # -- these are well-known public defaults, not target
            # secrets, but there's no reader benefit to echoing every
            # password string back, only to whether the pair worked.
            "final_response": final_response,
            "succeeded": succeeded,
        })
        if succeeded:
            return {
                "attempted": attempted,
                "cap": _MAX_CREDENTIAL_ATTEMPTS,
                "stopped_early": True,
                "succeeded_username": username,
                "succeeded_password": password,
            }
    return {
        "attempted": attempted,
        "cap": _MAX_CREDENTIAL_ATTEMPTS,
        "stopped_early": False,
        "succeeded_username": None,
        "succeeded_password": None,
    }


def _port_scanner_open_ftp(context: ScanContext) -> bool:
    prior = context.prior_results.get("port_scanner")
    if prior is None:
        return False
    open_ports = prior.raw_data.get("open_ports") or []
    return _FTP_PORT in open_ports


class FTPScanner(ScannerModule):
    name = "ftp_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        if not _port_scanner_open_ftp(context):
            prior = context.prior_results.get("port_scanner")
            reason = (
                "port_scanner's results were not available in prior_results"
                if prior is None
                else "port_scanner did not report 21/tcp as open"
            )
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"skipped": True, "reason": reason},
                summary=f"Skipped: {reason}.",
            )

        await revalidate_before_connect(context.target_value)
        host = context.resolved_ip
        port = _FTP_PORT
        affected_url = f"ftp://{context.target_value}:{port}/"
        findings: list[FindingCandidate] = []
        raw_data: dict = {}
        service_result = context.prior_results.get("service_scanner")
        prior_categories = {finding.category for finding in service_result.findings} if service_result else set()

        # --- Check 1: anonymous login -----------------------------------
        anon_result = await _check_anonymous_login(host, port)
        raw_data["anonymous_login_check"] = anon_result
        if anon_result["succeeded"] and "anonymous_ftp_login" not in prior_categories:
            findings.append(FindingCandidate(
                category="anonymous_ftp_login",
                title="Anonymous FTP login is permitted",
                description=(
                    f"The FTP server on {context.target_value}:{port} confirms accepting "
                    "a login using the standard 'anonymous' account (RFC 1635) with no "
                    "real credential. This is a long-standing, well-understood, serious "
                    "exposure class -- depending on the account's filesystem permissions "
                    "this can allow unauthorized read (and in some configurations write) "
                    "access to files on the server. The scanner confirmed the login "
                    "succeeded; it did not browse, download, or upload anything further."
                ),
                severity="high",
                evidence=(
                    f"Greeting: {anon_result['greeting']!r}; "
                    f"USER anonymous / PASS anon@example.invalid -> {anon_result['final_response']!r}"
                ),
                confidence="high",
                verification_status="confirmed_by_protocol_response",
                finding_type="confirmed_vulnerability",
                manual_verification_required=False,
                detection_method="ftp_anonymous_login_attempt_rfc1635",
                affected_url=affected_url,
                parameter_name=None,
                request_evidence={"commands": ["USER anonymous", "PASS anon@example.invalid"]},
                response_evidence={
                    "greeting": anon_result["greeting"],
                    "final_response": anon_result["final_response"],
                },
                root_cause_key=f"ftp_scanner:anonymous_login:{context.target_value}:{port}",
            ))
        elif anon_result["succeeded"]:
            raw_data["anonymous_login_finding_suppressed"] = "already reported by service_scanner"

        # --- Check 2: known-vulnerable banner ----------------------------
        # Reuse the anonymous-login attempt's greeting when we have one
        # (it's a real 220 banner already captured); otherwise grab a
        # fresh one so this check doesn't silently depend on check 1
        # having produced output.
        banner = anon_result.get("greeting") or await _grab_banner(host, port)
        raw_data["banner"] = banner
        matched = _match_known_vulnerable_banner(banner)
        if matched:
            findings.append(FindingCandidate(
                category="known_vulnerable_ftp_banner",
                title=f"FTP banner matches known-vulnerable version: {matched.label}",
                description=(
                    f"The FTP server on {context.target_value}:{port} presented a greeting "
                    f"banner matching '{matched.label}', a version with a well-documented, "
                    "publicly known backdoor/vulnerability history. This is a banner-string "
                    "match, not confirmed exploitation -- the scanner did not attempt to "
                    "trigger or verify the underlying issue, and banners can be "
                    "misconfigured, spoofed, or left unchanged after patching in rare "
                    "cases. Manual verification is recommended before treating this as a "
                    "confirmed compromise vector."
                ),
                severity="high",
                evidence=f"220 greeting: {banner!r}",
                confidence="medium",
                verification_status="unverified",
                finding_type="potential_vulnerability",
                manual_verification_required=True,
                detection_method="ftp_banner_known_vulnerable_version_string_match",
                affected_url=affected_url,
                parameter_name=None,
                request_evidence={"commands": []},
                response_evidence={"banner": banner, "matched_pattern": matched.label},
                root_cause_key=f"ftp_scanner:known_vulnerable_banner:{context.target_value}:{port}:{matched.label}",
            ))

        # --- Check 3: common default credentials (beyond anonymous) -----
        credential_result = await _try_credential_pairs(host, port, common_credential_pairs(service="ftp"))
        raw_data["credential_pair_check"] = credential_result
        if credential_result["succeeded_username"] is not None:
            findings.append(FindingCandidate(
                category="default_ftp_credentials",
                title="FTP server accepts a common default credential pair",
                description=(
                    f"The FTP server on {context.target_value}:{port} accepted a login "
                    "using one of a small, well-known set of default username/password "
                    "pairs. This is an unambiguous, severe finding -- an unauthenticated "
                    "attacker with no target-specific knowledge can log in. See raw_data "
                    "for the specific pair that succeeded; it is deliberately not repeated "
                    "here."
                ),
                severity="high",
                evidence=(
                    f"Default-credential pair category tried: common admin/root/service "
                    f"defaults -> login succeeded on attempt "
                    f"{len(credential_result['attempted'])} of {credential_result['cap']}"
                ),
                confidence="high",
                verification_status="confirmed_by_protocol_response",
                finding_type="confirmed_vulnerability",
                manual_verification_required=False,
                detection_method="ftp_common_default_credential_pair_attempt",
                affected_url=affected_url,
                parameter_name=None,
                request_evidence={"pairs_attempted": len(credential_result["attempted"]), "cap": credential_result["cap"]},
                response_evidence={"attempted": credential_result["attempted"]},
                root_cause_key=f"ftp_scanner:default_credentials:{context.target_value}:{port}",
            ))

        summary_parts = [
            "Anonymous login: " + ("SUCCEEDED" if anon_result["succeeded"] else "refused"),
            "Known-vulnerable banner: " + (matched.label if matched else "no match"),
            "Default credentials: " + (
                f"succeeded ({credential_result['succeeded_username']}/***)"
                if credential_result["succeeded_username"]
                else f"refused ({len(credential_result['attempted'])}/{credential_result['cap']} tried)"
            ),
        ]

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data=raw_data,
            summary="; ".join(summary_parts) + f". {len(findings)} finding(s).",
            findings=findings,
        )
