"""Unit tests for the deterministic UDP probe catalogue.

No network access is used or required anywhere in this file.
"""

from __future__ import annotations

from app.engine.scanners.udp_probes import (
    ProbeType,
    known_udp_ports,
    payload_for_udp_port,
    probe_info_for_udp_port,
)

_REQUIRED_PORTS = {53, 69, 123, 161, 500, 1900, 5353}

# Ports whose safety rules forbid a substantive payload; they must be empty.
_EMPTY_PORTS = {69, 161, 500}

# Small, generous ceiling to catch any accidental oversized/blob payload.
_MAX_PAYLOAD_SIZE = 512


def test_required_ports_present():
    known = set(known_udp_ports())
    assert _REQUIRED_PORTS.issubset(known)


def test_unknown_port_returns_empty_bytes():
    for port in (1, 7, 9999, 65535, 0):
        assert payload_for_udp_port(port) == b""


def test_unknown_port_metadata_is_none():
    assert probe_info_for_udp_port(9999) is None
    assert probe_info_for_udp_port(1) is None


def test_dns_payload_is_exact_and_minimal():
    payload = payload_for_udp_port(53)
    assert payload == (
        b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x01\x00\x01"
    )
    # QDCOUNT == 1, ANCOUNT/NSCOUNT/ARCOUNT == 0 (a query, not a response).
    assert payload[4:6] == b"\x00\x01"
    assert payload[6:12] == b"\x00\x00" * 3


def test_ntp_payload_is_exact_standard_client_request():
    payload = payload_for_udp_port(123)
    assert len(payload) == 48
    assert payload[0] == 0x1B  # LI=0, VN=3, Mode=3 (client)
    assert payload[1:] == b"\x00" * 47


def test_ssdp_payload_is_discovery_only():
    payload = payload_for_udp_port(1900)
    text = payload.decode("ascii")
    assert text.startswith("M-SEARCH * HTTP/1.1\r\n")
    assert "ssdp:discover" in text
    assert "ST: ssdp:all" in text
    # Must not contain any SOAP action / control verb.
    for forbidden in ("SOAPACTION", "NOTIFY", "SUBSCRIBE", "PUT ", "POST "):
        assert forbidden not in text


def test_mdns_payload_queries_service_types_only():
    payload = payload_for_udp_port(5353)
    assert payload.startswith(b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    assert b"_services" in payload
    assert b"_dns-sd" in payload
    assert b"_udp" in payload
    assert b"local" in payload
    # QTYPE = PTR (0x000c) is the last four bytes before... verify tail.
    assert payload.endswith(b"\x00\x0c\x00\x01")


def test_tftp_snmp_ike_are_deliberately_empty():
    for port in _EMPTY_PORTS:
        assert payload_for_udp_port(port) == b""
        info = probe_info_for_udp_port(port)
        assert info is not None
        # Compared by value (not identity) so this stays correct even if
        # another test in this module reloads udp_probes and produces a
        # structurally-identical-but-distinct ProbeType class object.
        assert info.probe_type.value == ProbeType.EMPTY.value


def test_snmp_payload_has_no_community_string_material():
    payload = payload_for_udp_port(161)
    assert payload == b""
    info = probe_info_for_udp_port(161)
    # Guard against a future edit smuggling the classic default community
    # string ("public") into the payload or its description.
    assert b"public" not in payload
    assert "public" not in info.description


def test_all_probe_payloads_are_small():
    for port in known_udp_ports():
        payload = payload_for_udp_port(port)
        assert len(payload) <= _MAX_PAYLOAD_SIZE


def test_payloads_are_deterministic_across_calls():
    for port in known_udp_ports():
        first = payload_for_udp_port(port)
        second = payload_for_udp_port(port)
        assert first == second
        assert first is not None


def test_payloads_are_deterministic_across_fresh_interpreter():
    # Import the module in a brand-new subprocess and confirm the bytes
    # match exactly -- guards against any hidden dependence on process
    # state, time, or randomness (rather than just this process's cache).
    import subprocess
    import sys

    script = (
        "from app.engine.scanners.udp_probes import payload_for_udp_port as f; "
        "print(repr(sorted((p, f(p)) for p in "
        f"{sorted(_REQUIRED_PORTS)!r})))"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=True,
    )
    expected = repr(
        sorted((p, payload_for_udp_port(p)) for p in _REQUIRED_PORTS)
    )
    assert result.stdout.strip() == expected


def test_metadata_matches_payload_for_every_known_port():
    for port in known_udp_ports():
        info = probe_info_for_udp_port(port)
        assert info is not None
        assert info.port == port
        assert info.payload == payload_for_udp_port(port)
        assert isinstance(info.probe_type, ProbeType)
        assert info.protocol  # non-empty string
        assert info.description  # non-empty string


def test_no_obvious_credential_material_in_any_payload():
    suspicious_tokens = (b"public", b"private", b"admin", b"password", b"secret")
    for port in known_udp_ports():
        payload = payload_for_udp_port(port)
        lowered = payload.lower()
        for token in suspicious_tokens:
            assert token not in lowered


def test_tftp_probe_sends_no_read_or_write_request():
    # TFTP opcodes: 1=RRQ (read), 2=WRQ (write). An empty payload cannot
    # contain either, but this test pins that guarantee explicitly.
    payload = payload_for_udp_port(69)
    assert payload == b""
    assert b"\x00\x01" not in payload
    assert b"\x00\x02" not in payload


def test_ike_probe_initiates_no_negotiation():
    payload = payload_for_udp_port(500)
    assert payload == b""
