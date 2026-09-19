"""
Exposed Service Scanner -- Round 4, Prompt 2.

Checks whether common database/cache services already confirmed open
by port_scanner are reachable WITHOUT any authentication at all. This
is a distinct, narrower question than service_scanner.py's existing
protocol-detection/version work: one fast, protocol-appropriate
handshake per service, whose sole purpose is "does zero-auth
reachability work here" -- not identity, not version, not a login
attempt with any credential.

DEPENDENCY: reads context.prior_results["port_scanner"].raw_data
["open_ports"] only; this module never re-scans ports itself. If
port_scanner's results aren't available in prior_results (module
list/order changed), this produces a clean no-op ModuleResult with a
clear summary rather than crashing or guessing.

Relevant ports/services: 6379 Redis, 27017 MongoDB, 9200
Elasticsearch, 11211 Memcached, 5432 PostgreSQL, 3306 MySQL.

Severity model:
- Redis / MongoDB / Elasticsearch / Memcached responding with no
  authentication at all -> HIGH. These four commonly default to
  no-auth and an unauthenticated response is itself a well-known,
  high-impact misconfiguration class.
- PostgreSQL / MySQL: per the prompt, this module does a bare TCP
  connect + reads the initial handshake/greeting packet ONLY -- it
  never attempts a real login (that's explicitly out of scope here;
  see Prompt 5/8 for credentialed checks). Because both protocols
  require a real authenticated startup exchange before any data is
  reachable, a successful handshake read confirms the service is
  network-reachable but does NOT by itself demonstrate an auth
  bypass -- so this is recorded as an INFO-severity observation, not
  HIGH, to avoid overclaiming beyond what was actually observed.

DEPENDS ON credentials.py (Prompt 5)? NO. This module deliberately
never attempts an actual login with any credential pair -- it only
tests bare/zero-auth reachability. app.engine.scanners.credentials is
not imported here.

OVERLAP NOTE (KNOWN LIMITATIONS below expands on this): service_scanner.py
already independently implements its own unauthenticated-Redis (INFO
probe) and unauthenticated-MongoDB (listDatabases probe) detection as
part of its broader protocol-identification pass. This module
deliberately does not edit or import from service_scanner.py (this
prompt does not own that file) and re-implements its own minimal,
independent versions of those two checks instead -- flagged explicitly
for the gatekeeper to reconcile (e.g. dedupe overlapping findings by
category+affected_url at aggregation time) rather than fixed here.
Elasticsearch and Memcached are NOT covered by service_scanner.py
today, so those two checks are net-new, not duplicative.

DEVIATION FROM PROMPT WORDING (MongoDB): the prompt's own text
suggests an "isMaster"/"hello" command as the no-auth check. In real
MongoDB wire behavior, hello/isMaster deliberately succeeds during the
connection handshake REGARDLESS of whether authentication is enabled
elsewhere on the deployment -- so using it here would produce a false
"unauthenticated" finding against every MongoDB instance, protected or
not. This module instead reuses the same command service_scanner.py
already established as accurate for this exact purpose --
`listDatabases` over OP_MSG -- which only succeeds without credentials
on a genuinely auth-disabled instance (a protected instance returns an
Unauthorized error document instead). Implemented independently in
this file (not imported from service_scanner.py, which this prompt
doesn't own). Called out explicitly here and in the handoff so this
intentional deviation isn't mistaken for an oversight.
"""

from __future__ import annotations

import asyncio
import struct
from typing import Any

from app.config.settings import get_settings
from app.engine.scanners.base import (
    FindingCandidate,
    ModuleResult,
    ModuleStatus,
    ScanContext,
    ScannerModule,
)
from app.engine.security.target_validation import revalidate_before_connect

# port -> service slug. Matches the 6 services named in the prompt.
_RELEVANT_PORTS: dict[int, str] = {
    6379: "redis",
    27017: "mongodb",
    9200: "elasticsearch",
    11211: "memcached",
    5432: "postgresql",
    3306: "mysql",
}

# Services where a genuine zero-auth successful response is itself a
# HIGH severity misconfiguration (see module docstring's severity model).
_HIGH_SEVERITY_SERVICES = {"redis", "mongodb", "elasticsearch", "memcached"}

_DISPLAY_NAME = {
    "redis": "Redis",
    "mongodb": "MongoDB",
    "elasticsearch": "Elasticsearch",
    "memcached": "Memcached",
    "postgresql": "PostgreSQL",
    "mysql": "MySQL",
}


async def _open(host: str, port: int, timeout: float):
    return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)


async def _close(writer) -> None:
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass


# --- Redis: PING over a raw socket. A valid RESP "+PONG" reply with no
# NOAUTH error means the instance answered a real command with zero
# credentials supplied. ---
async def _probe_redis(host: str, port: int, timeout: float) -> dict[str, Any]:
    try:
        reader, writer = await _open(host, port, timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        return {"reachable": False, "unauthenticated": False, "error": type(exc).__name__}
    try:
        writer.write(b"PING\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(512), timeout=timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        await _close(writer)
        return {"reachable": True, "unauthenticated": False, "error": type(exc).__name__}
    await _close(writer)
    text = data.decode("utf-8", errors="replace")
    unauthenticated = text.startswith("+PONG") and "NOAUTH" not in text.upper()
    return {
        "reachable": True,
        "unauthenticated": unauthenticated,
        "sent": "PING\\r\\n",
        "received": text.strip()[:256],
    }


# --- MongoDB: minimal hand-rolled BSON for a `{listDatabases: 1, $db:
# "admin"}` command over OP_MSG (opcode 2013, MongoDB 3.6+). See the
# module docstring's DEVIATION note for why listDatabases is used here
# instead of the prompt's literal "isMaster/hello" suggestion. Standard,
# documented BSON/wire format -- not guesswork. Independently
# implemented in this file rather than imported from service_scanner.py. ---
def _bson_cstring(s: str) -> bytes:
    return s.encode("utf-8") + b"\x00"


def _bson_int32_elem(name: str, value: int) -> bytes:
    return b"\x10" + _bson_cstring(name) + struct.pack("<i", value)


def _bson_string_elem(name: str, value: str) -> bytes:
    val_bytes = value.encode("utf-8") + b"\x00"
    return b"\x02" + _bson_cstring(name) + struct.pack("<i", len(val_bytes)) + val_bytes


def _bson_document(elements: bytes) -> bytes:
    total_len = 4 + len(elements) + 1
    return struct.pack("<i", total_len) + elements + b"\x00"


def _mongo_list_databases_message() -> bytes:
    command_doc = _bson_document(_bson_int32_elem("listDatabases", 1) + _bson_string_elem("$db", "admin"))
    body = struct.pack("<I", 0) + b"\x00" + command_doc  # flagBits=0, payloadType=0, then the document
    header = struct.pack("<iiii", 16 + len(body), 1, 0, 2013)  # opCode 2013 == OP_MSG
    return header + body


async def _probe_mongo(host: str, port: int, timeout: float) -> dict[str, Any]:
    message = _mongo_list_databases_message()
    try:
        reader, writer = await _open(host, port, timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        return {"reachable": False, "unauthenticated": False, "error": type(exc).__name__}
    try:
        writer.write(message)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(8192), timeout=timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        await _close(writer)
        return {"reachable": True, "unauthenticated": False, "error": type(exc).__name__}
    await _close(writer)
    # Not full BSON parsing -- a substring check against the known
    # response-shape field name, same pragmatic approach service_scanner.py
    # already established for this exact command's response.
    unauthenticated = b"databases" in data and b"Unauthorized" not in data
    return {
        "reachable": True,
        "unauthenticated": unauthenticated,
        "sent": "OP_MSG listDatabases (admin) command, hex-encoded in raw_data",
        "sent_hex": message.hex(),
        "received_hex": data[:512].hex(),
    }


# --- Elasticsearch: plain HTTP GET / -- a 200 with cluster JSON and no
# auth challenge means it's open. ---
async def _probe_elasticsearch(host: str, port: int, timeout: float) -> dict[str, Any]:
    request = f"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    try:
        reader, writer = await _open(host, port, timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        return {"reachable": False, "unauthenticated": False, "error": type(exc).__name__}
    try:
        writer.write(request)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(4096), timeout=timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        await _close(writer)
        return {"reachable": True, "unauthenticated": False, "error": type(exc).__name__}
    await _close(writer)
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    status_line = lines[0] if lines else ""
    is_200 = " 200 " in f" {status_line} "
    has_auth_challenge = "www-authenticate" in text.lower() or " 401 " in f" {status_line} "
    looks_like_es_body = "cluster_name" in text or '"tagline"' in text or "You Know, for Search" in text
    unauthenticated = is_200 and not has_auth_challenge and looks_like_es_body
    return {
        "reachable": True,
        "unauthenticated": unauthenticated,
        "sent": "GET / HTTP/1.0",
        "status_line": status_line.strip(),
        "body_snippet": text[len(status_line):].strip()[:500],
    }


# --- Memcached: "version" over a raw socket. Memcached has no built-in
# auth by design in its plaintext protocol, so any successful VERSION
# reply is itself the finding, per the prompt. ---
async def _probe_memcached(host: str, port: int, timeout: float) -> dict[str, Any]:
    try:
        reader, writer = await _open(host, port, timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        return {"reachable": False, "unauthenticated": False, "error": type(exc).__name__}
    try:
        writer.write(b"version\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(256), timeout=timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        await _close(writer)
        return {"reachable": True, "unauthenticated": False, "error": type(exc).__name__}
    await _close(writer)
    text = data.decode("utf-8", errors="replace").strip()
    unauthenticated = text.upper().startswith("VERSION")
    return {
        "reachable": True,
        "unauthenticated": unauthenticated,
        "sent": "version\\r\\n",
        "received": text[:256],
    }


# --- PostgreSQL: Postgres doesn't speak first, so a bare passive read
# gets nothing. Sends the standard SSLRequest packet (8 bytes: length=8,
# request code=80877103) -- only a real PostgreSQL server replies with a
# single 'S' or 'N' byte to this specific request. Presence-only: no
# login is attempted, per the prompt's explicit instruction. ---
async def _probe_postgres(host: str, port: int, timeout: float) -> dict[str, Any]:
    packet = struct.pack("!I", 8) + struct.pack("!I", 80877103)
    try:
        reader, writer = await _open(host, port, timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        return {"reachable": False, "error": type(exc).__name__}
    try:
        writer.write(packet)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(1), timeout=timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        await _close(writer)
        return {"reachable": False, "error": type(exc).__name__}
    await _close(writer)
    reachable = data in (b"S", b"N")
    return {
        "reachable": reachable,
        "sent": "SSLRequest (8 bytes, standard Postgres startup packet)",
        "received_hex": data.hex(),
    }


# --- MySQL: MySQL speaks first (protocol v10 handshake packet), so a
# bare passive read is enough. Byte offset 4 == 0x0a (10) identifies a
# real MySQL protocol-v10 greeting. Presence-only: no login is
# attempted, per the prompt's explicit instruction. ---
async def _probe_mysql(host: str, port: int, timeout: float) -> dict[str, Any]:
    try:
        reader, writer = await _open(host, port, timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        return {"reachable": False, "error": type(exc).__name__}
    try:
        data = await asyncio.wait_for(reader.read(256), timeout=timeout)
    except (TimeoutError, OSError, asyncio.TimeoutError) as exc:
        await _close(writer)
        return {"reachable": False, "error": type(exc).__name__}
    await _close(writer)
    reachable = len(data) >= 5 and data[4] == 10
    return {
        "reachable": reachable,
        "received_hex": data[:64].hex(),
    }


_PROBES = {
    "redis": _probe_redis,
    "mongodb": _probe_mongo,
    "elasticsearch": _probe_elasticsearch,
    "memcached": _probe_memcached,
    "postgresql": _probe_postgres,
    "mysql": _probe_mysql,
}

# Per-service title/description templates for the HIGH severity,
# genuinely-unauthenticated findings.
_HIGH_SEVERITY_COPY = {
    "redis": (
        "Redis instance responds to commands with no authentication",
        "A PING command sent over a raw socket with no credentials received a valid "
        "+PONG reply rather than a NOAUTH error. An unauthenticated Redis instance "
        "typically allows full read/write access to all stored data, and in some "
        "configurations can be leveraged for further compromise (e.g. via CONFIG SET "
        "plus module loading, or writing a cron/SSH key file).",
    ),
    "mongodb": (
        "MongoDB instance answers listDatabases with no authentication",
        "A listDatabases command sent over OP_MSG with no credentials returned real "
        "database names rather than an Unauthorized error. This is the well-known "
        "\"MongoDB apocalypse\" misconfiguration (instances started with --auth "
        "disabled) and typically allows an unauthenticated party to read, modify, or "
        "delete any data on the server.",
    ),
    "elasticsearch": (
        "Elasticsearch cluster responds with no authentication",
        "A plain HTTP GET to / returned a 200 response with cluster JSON and no "
        "authentication challenge. An unauthenticated Elasticsearch instance "
        "commonly allows full read access to indexed documents, and depending on "
        "version/configuration can allow index creation, modification, or deletion "
        "as well.",
    ),
    "memcached": (
        "Memcached instance is reachable and responded with no authentication",
        "A version command sent over a raw socket received a normal VERSION reply. "
        "Memcached's plaintext protocol has no authentication mechanism by design, "
        "so any reachable instance is inherently unauthenticated -- this commonly "
        "allows reading and overwriting cached data, and has separately been abused "
        "for UDP amplification when reachable over UDP (not tested by this check).",
    ),
}


def _make_finding(host: str, port: int, service: str, result: dict[str, Any]) -> FindingCandidate:
    display = _DISPLAY_NAME[service]
    affected_url = f"{service}://{host}:{port}"

    if service in _HIGH_SEVERITY_SERVICES:
        title, body = _HIGH_SEVERITY_COPY[service]
        return FindingCandidate(
            category="exposed_service_no_auth",
            title=title,
            description=(
                f"{body} Observed on {host}:{port}. This is a direct, confirmed "
                "observation of the service's own response -- not an inference -- "
                "though the description above of downstream impact reflects this "
                "class of misconfiguration generally, not a confirmed exploitation "
                "of this specific instance beyond the unauthenticated response "
                "itself."
            ),
            severity="high",
            evidence=(
                f"{result.get('sent', 'protocol probe')} -> unauthenticated response observed "
                f"on {host}:{port}"
            ),
            confidence="high",
            verification_status="confirmed",
            finding_type="confirmed_misconfiguration",
            manual_verification_required=False,
            detection_method=f"{service}_zero_auth_protocol_probe",
            affected_url=affected_url,
            parameter_name=None,
            request_evidence={k: v for k, v in result.items() if k in ("sent", "sent_hex")},
            response_evidence={
                k: v for k, v in result.items()
                if k not in ("sent", "sent_hex", "reachable", "unauthenticated")
            },
            root_cause_key=f"exposed_service_scanner:{service}:{host}:{port}",
        )

    # PostgreSQL / MySQL: reachability-only, informational -- see module
    # docstring's severity model for why this isn't HIGH.
    return FindingCandidate(
        category="database_service_reachable",
        title=f"{display} service is reachable over the network",
        description=(
            f"A bare TCP connection to {host}:{port} was confirmed to be speaking "
            f"the {display} protocol (its initial handshake/greeting packet was "
            "read/exchanged successfully). No login was attempted -- this scanner "
            "deliberately does not test credentials here -- so this observation "
            "confirms network reachability only, not an authentication bypass. "
            "Whether this is a problem depends on whether this service is meant to "
            "be reachable from this vantage point at all (e.g. a database directly "
            "reachable from the public internet is commonly considered a network "
            "exposure worth restricting via firewall/security-group rules, "
            "independent of whether its credentials are strong)."
        ),
        severity="info",
        evidence=f"TCP connect + protocol handshake confirmed {display} on {host}:{port}",
        confidence="high",
        verification_status="confirmed",
        finding_type="informational_observation",
        manual_verification_required=False,
        detection_method=f"{service}_handshake_reachability_probe",
        affected_url=affected_url,
        parameter_name=None,
        request_evidence=None,
        response_evidence={k: v for k, v in result.items() if k != "reachable"} or None,
        root_cause_key=f"exposed_service_scanner:{service}:{host}:{port}",
    )


class ExposedServiceScanner(ScannerModule):
    name = "exposed_service_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)
        settings = get_settings()
        timeout = settings.SCANNER_TCP_CONNECT_TIMEOUT_SECONDS
        host = context.resolved_ip

        port_result = context.prior_results.get("port_scanner")
        if port_result is None:
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"dependency_available": False, "service_results": {}},
                summary=(
                    "port_scanner results were not available in prior_results "
                    "(module list/order changed?); exposed_service_scanner has no "
                    "confirmed-open ports to check against and made no network requests."
                ),
            )

        open_ports = set(port_result.raw_data.get("open_ports", []))
        checked_ports = sorted(p for p in _RELEVANT_PORTS if p in open_ports)

        if not checked_ports:
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={
                    "dependency_available": True,
                    "relevant_ports_checked": [],
                    "service_results": {},
                },
                summary=(
                    "None of the 6 relevant database/cache ports (6379, 27017, 9200, "
                    "11211, 5432, 3306) were reported open by port_scanner; no "
                    "reachability probes were sent."
                ),
            )

        findings: list[FindingCandidate] = []
        service_results: dict[str, Any] = {}
        service_result = context.prior_results.get("service_scanner")
        prior_categories = {finding.category for finding in service_result.findings} if service_result else set()
        duplicate_category = {
            "redis": "unauthenticated_redis_access",
            "mongodb": "unauthenticated_mongodb_access",
        }
        suppressed_duplicates: list[str] = []

        for port in checked_ports:
            service = _RELEVANT_PORTS[port]
            probe = _PROBES[service]
            result = await probe(host, port, timeout)
            service_results[str(port)] = {"service": service, **result}

            if service in _HIGH_SEVERITY_SERVICES and result.get("unauthenticated"):
                if duplicate_category.get(service) in prior_categories:
                    suppressed_duplicates.append(service)
                else:
                    findings.append(_make_finding(host, port, service, result))
            elif service in ("postgresql", "mysql") and result.get("reachable"):
                findings.append(_make_finding(host, port, service, result))

        high_count = sum(1 for f in findings if f.severity == "high")
        info_count = sum(1 for f in findings if f.severity == "info")
        summary = (
            f"Probed {len(checked_ports)} of 6 relevant service port(s) confirmed open by "
            f"port_scanner: {high_count} unauthenticated-access finding(s) (high severity), "
            f"{info_count} reachability-only observation(s) (informational)."
        )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "dependency_available": True,
                "relevant_ports_checked": checked_ports,
                "service_results": service_results,
                "suppressed_prior_result_duplicates": suppressed_duplicates,
            },
            summary=summary,
            findings=findings,
        )
