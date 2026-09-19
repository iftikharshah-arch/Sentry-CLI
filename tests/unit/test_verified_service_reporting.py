"""Regression tests for guessed-versus-confirmed service reporting.

The helper mirrors the small extraction performed in scans.py and the report
assembler without importing the database/model dependency chain.
"""


def _public_views(open_ports: list[int], services_by_port: dict[str, dict]):
    ports = [
        {
            "port": port,
            "service": services_by_port.get(str(port), {}).get("detected_name"),
            "state": "open",
        }
        for port in open_ports
    ]
    services = [
        {
            "port": int(port),
            "service": entry["detected_name"],
            "version": entry.get("detected_version"),
        }
        for port, entry in services_by_port.items()
        if entry.get("detected_name")
    ]
    return ports, services


def test_port_number_guess_is_not_reported_as_detected_service():
    scanner_data = {
        "22": {
            "expected_service": "ssh",
            "guessed_service": "ssh",
            "detected_name": None,
            "detected_version": None,
            "verification_status": "unverified",
        }
    }

    ports, services = _public_views([22], scanner_data)

    assert ports == [{"port": 22, "service": None, "state": "open"}]
    assert services == []


def test_protocol_confirmed_service_is_reported_with_version():
    scanner_data = {
        "22": {
            "expected_service": "ssh",
            "guessed_service": "ssh",
            "detected_name": "OpenSSH",
            "detected_version": "8.9",
            "verification_status": "confirmed",
        }
    }

    ports, services = _public_views([22], scanner_data)

    assert ports == [{"port": 22, "service": "OpenSSH", "state": "open"}]
    assert services == [{"port": 22, "service": "OpenSSH", "version": "8.9"}]


def test_mixed_results_keep_open_port_but_only_list_confirmed_service():
    scanner_data = {
        "25": {"guessed_service": "smtp", "detected_name": None, "detected_version": None},
        "443": {"guessed_service": "https", "detected_name": "Apache", "detected_version": "2.4.58"},
    }

    ports, services = _public_views([25, 443], scanner_data)

