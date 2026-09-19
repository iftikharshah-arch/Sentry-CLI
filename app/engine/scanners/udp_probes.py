"""Deterministic, dependency-free UDP probe catalogue.

This module answers a single question for the (not-yet-wired) UDP scanner:
"if I'm going to send one UDP datagram at this port, what should it contain?"

It is intentionally passive-only:

* Every payload is a fixed, hand-built ``bytes`` constant. Nothing here reads
  the clock, the network, or any RNG, so the same port always produces the
  exact same bytes across processes and runs.
* No payload contains credentials, guessed secrets, or anything that could
  change state on the remote host (no writes, no auth attempts, no config
  changes, no deletions).
* Unknown ports return ``b""`` (an empty datagram) rather than guessing.

This module does not open sockets, does not know about ``asyncio``, and does
not import anything from the rest of the scanner engine. Task 04's UDP
transport helper is expected to import ``payload_for_udp_port`` (and
optionally the metadata helpers below) and do the actual send/receive work.

Safety notes for each protocol are documented next to its builder function
and summarized again in ``HANDOFF_round6_udp_probe_catalogue.md``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class ProbeType(StrEnum):
    """Coarse classification of what a probe is trying to learn."""

    QUERY = "query"          # protocol-level read/lookup request
    DISCOVERY = "discovery"  # multicast/broadcast-style discovery query
    EMPTY = "empty"          # deliberately empty; presence/response only


@dataclass(frozen=True)
class UDPProbeInfo:
    """Metadata describing the probe used for a given UDP port.

    ``payload`` is included here as well as via ``payload_for_udp_port`` so
    callers that already fetched metadata don't need a second lookup.
    """

    port: int
    protocol: str
    probe_type: ProbeType
    payload: bytes
    description: str


# ---------------------------------------------------------------------------
# Individual payload builders.
#
# Each builder returns a brand-new ``bytes`` object built from fixed literals
# only (no randomness, no environment/network/time lookups, no user input).
# ---------------------------------------------------------------------------


def _dns_query_payload() -> bytes:
    """A minimal, harmless DNS query: ``A? .`` (root, class IN, type A).

    Safety: standard recursive-desired lookup of the DNS root zone. This is
    the same kind of query any resolver sends constantly; it performs no
    zone transfer, no update, and touches no specific customer data.
    """
    header = (
        b"\x13\x37"  # transaction ID (fixed, arbitrary)
        b"\x01\x00"  # flags: standard query, recursion desired
        b"\x00\x01"  # QDCOUNT = 1
        b"\x00\x00"  # ANCOUNT = 0
        b"\x00\x00"  # NSCOUNT = 0
        b"\x00\x00"  # ARCOUNT = 0
    )
    # QNAME: root domain, encoded as a single zero length-octet.
    question = (
        b"\x00"        # root label
        b"\x00\x01"    # QTYPE = A
        b"\x00\x01"    # QCLASS = IN
    )
    return header + question


def _ntp_query_payload() -> bytes:
    """A normal NTPv3 client request (48-byte standard packet).

    Safety: this is exactly the request every NTP client sends on every
    sync; it does not attempt monlist or any other stateful/administrative
    NTP mode. Byte 0 = LI(00) VN(011) Mode(011 = client) = 0x1B, remaining
    47 bytes are zero as a stock client would send when it has no prior
    reference state.
    """
    return b"\x1b" + b"\x00" * 47


def _tftp_probe_payload() -> bytes:
    """Deliberately empty. TFTP has no safe, stateless "are you there" op.

    Safety: every TFTP opcode that gets a substantive reply is either a Read
    Request (which pulls a real file, so we would need to guess a filename
    and would trigger an actual file transfer) or a Write Request (which is
    a state-changing upload). Neither is acceptable to send unprompted, so
    this probe intentionally sends nothing rather than pick a stand-in
    opcode. Documented as an unsupported/empty probe.
    """
    return b""


def _snmp_probe_payload() -> bytes:
    """Deliberately empty. SNMP discovery requires a community string.

    Safety: any SNMP GetRequest/GetNextRequest needs a community string to
    get a meaningful reply, and this catalogue must never guess, iterate, or
    embed credential-like material (including "public", the common SNMP
    default, which is still a credential in the protocol's own terms). No
    single community-free payload yields a defensible discovery response, so
    this returns an empty datagram instead of embedding one.
    """
    return b""


def _ike_probe_payload() -> bytes:
    """Deliberately empty. No safe stateless IKE probe is available.

    Safety: a well-formed IKEv1/IKEv2 SA_INIT proposal requires choosing
    cipher/DH/auth transforms and is the first step of a key-exchange
    handshake; sending one begins a negotiation with the remote host rather
    than performing a passive presence check. To avoid initiating any
    negotiation or authentication step, no payload is sent.
    """
    return b""


def _ssdp_discovery_payload() -> bytes:
    """A compact SSDP M-SEARCH discovery query (HTTPU over UDP).

    Safety: this is the standard multicast discovery request UPnP control
    points send to find devices; it only asks devices to announce
    themselves (``ssdp:all``) and issues no SOAP action, no subscription,
    and no device control command.
    """
    return (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 1\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode("ascii")


def _mdns_query_payload() -> bytes:
    """A harmless mDNS query for local services (``_services._dns-sd._udp.local``).

    Safety: this is the standard "list service types available on this
    segment" meta-query used for local-network service discovery; it does
    not target a specific device, user, or credential-bearing record.
    """
    header = (
        b"\x00\x00"  # transaction ID: 0 per mDNS convention (queries use 0)
        b"\x00\x00"  # flags: standard query
        b"\x00\x01"  # QDCOUNT = 1
        b"\x00\x00"  # ANCOUNT = 0
        b"\x00\x00"  # NSCOUNT = 0
        b"\x00\x00"  # ARCOUNT = 0
    )

    def _label(text: str) -> bytes:
        raw = text.encode("ascii")
        return bytes([len(raw)]) + raw

    qname = (
        _label("_services")
        + _label("_dns-sd")
        + _label("_udp")
        + _label("local")
        + b"\x00"
    )
    question = qname + b"\x00\x0c" + b"\x00\x01"  # QTYPE = PTR, QCLASS = IN
    return header + question


# ---------------------------------------------------------------------------
# Port registry and public API.
# ---------------------------------------------------------------------------

_DNS_PAYLOAD = _dns_query_payload()
_TFTP_PAYLOAD = _tftp_probe_payload()
_NTP_PAYLOAD = _ntp_query_payload()
_SNMP_PAYLOAD = _snmp_probe_payload()
_IKE_PAYLOAD = _ike_probe_payload()
_SSDP_PAYLOAD = _ssdp_discovery_payload()
_MDNS_PAYLOAD = _mdns_query_payload()

_EMPTY_DESCRIPTION_SUFFIX = " (no safe stateless probe; intentionally empty)"

_PROBE_CATALOGUE: dict[int, UDPProbeInfo] = {
    53: UDPProbeInfo(
        port=53,
        protocol="dns",
        probe_type=ProbeType.QUERY,
        payload=_DNS_PAYLOAD,
        description="Minimal DNS A query for the root zone.",
    ),
    69: UDPProbeInfo(
        port=69,
        protocol="tftp",
        probe_type=ProbeType.EMPTY,
        payload=_TFTP_PAYLOAD,
        description="TFTP has no safe read/write-free probe" + _EMPTY_DESCRIPTION_SUFFIX,
    ),
    123: UDPProbeInfo(
        port=123,
        protocol="ntp",
        probe_type=ProbeType.QUERY,
        payload=_NTP_PAYLOAD,
        description="Standard NTPv3 client time request.",
    ),
    161: UDPProbeInfo(
        port=161,
        protocol="snmp",
        probe_type=ProbeType.EMPTY,
        payload=_SNMP_PAYLOAD,
        description="SNMP requires a community string" + _EMPTY_DESCRIPTION_SUFFIX,
    ),
    500: UDPProbeInfo(
        port=500,
        protocol="ike",
        probe_type=ProbeType.EMPTY,
        payload=_IKE_PAYLOAD,
        description="IKE has no probe that avoids starting a negotiation"
        + _EMPTY_DESCRIPTION_SUFFIX,
    ),
    1900: UDPProbeInfo(
        port=1900,
        protocol="ssdp",
        probe_type=ProbeType.DISCOVERY,
        payload=_SSDP_PAYLOAD,
        description="Compact SSDP M-SEARCH discovery query (ssdp:all).",
    ),
    5353: UDPProbeInfo(
        port=5353,
        protocol="mdns",
        probe_type=ProbeType.DISCOVERY,
        payload=_MDNS_PAYLOAD,
        description="mDNS query for advertised local service types.",
    ),
}

_EMPTY_PAYLOAD: bytes = b""


def payload_for_udp_port(port: int) -> bytes:
    """Return the deterministic probe payload to send to ``port``.

    Unknown ports (anything not in the catalogue) return an empty datagram
    (``b""``) rather than a guessed payload.
    """
    probe = _PROBE_CATALOGUE.get(port)
    return probe.payload if probe is not None else _EMPTY_PAYLOAD


def probe_info_for_udp_port(port: int) -> UDPProbeInfo | None:
    """Return full probe metadata for ``port``, or ``None`` if unknown."""
    return _PROBE_CATALOGUE.get(port)


def known_udp_ports() -> tuple[int, ...]:
    """Return the sorted tuple of ports this catalogue has a probe for."""
    return tuple(sorted(_PROBE_CATALOGUE))

