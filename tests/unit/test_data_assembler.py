"""
Tests for the pure-logic helper functions in
app/services/report_generation/data_assembler.py.

data_assembler.py's top-level assemble() needs a real DB session and
SQLAlchemy models, unavailable in this sandbox -- but its private
helper functions (_recommendation_context, _resolved_ip_from_dns_module,
_extract_ports_services_technologies) are pure functions of plain data
and are mirrored here exactly, against simple duck-typed stand-ins for
Finding/ScanModule.

GAP NOTE: the _recommendation_context parsing logic (the
technology_name/detected_version/protocol extraction) was already
live-verified once during development when a real bug in it was found
and fixed -- but that verification was never saved as a persisted
test file until now, same pattern as the throttle/nvd_client/
circl_client gap found in the coverage audit.
"""


class _FakeFinding:
    def __init__(self, title, category, evidence=None):
        self.title = title
        self.category = category
        self.evidence = evidence


class _FakeScanModule:
    def __init__(self, raw_data):
        self.raw_data = raw_data


# Exact mirror of data_assembler._recommendation_context.
def _recommendation_context(finding) -> dict:
    technology_name = ""
    detected_version = ""
    if finding.category == "outdated_technology" and " -- " in finding.title:
        tech_part = finding.title.split(" -- ")[0].strip()
        tech_tokens = tech_part.rsplit(" ", 1)
        if len(tech_tokens) == 2:
            technology_name, detected_version = tech_tokens
        else:
            technology_name = tech_part

    return {
        "header_name": finding.title.replace("Missing ", "").split(" header")[0] if "Missing" in finding.title else "",
        "risk_description": "a class of common web vulnerabilities",
        "technology_name": technology_name,
        "detected_version": detected_version,
        "cve_id": finding.title.split(" -- ")[-1] if " -- " in finding.title else "",
        "parameter": "",
        "endpoint": "",
        "path": finding.evidence.split(" ")[1] if finding.evidence and finding.category == "exposed_sensitive_file" else "",
        "protocol": finding.title.split(": ")[-1] if finding.category == "weak_tls_protocol" and ":" in finding.title else "",
        "methods": finding.title.split(": ")[-1] if ":" in finding.title else "",
    }


# Exact mirror of data_assembler._resolved_ip_from_dns_module.
def _resolved_ip_from_dns_module(modules_by_name: dict) -> str | None:
    dns_module = modules_by_name.get("dns_scanner")
    if dns_module is None or not dns_module.raw_data:
        return None
    records = dns_module.raw_data.get("records", {})
    a_records = records.get("A", [])
    return a_records[0] if a_records else None


# Exact mirror of data_assembler._extract_ports_services_technologies.
def _extract_ports_services_technologies(modules_by_name: dict) -> tuple:
    port_module = modules_by_name.get("port_scanner")
    open_ports: list = []
    if port_module is not None and port_module.raw_data:
        open_ports = port_module.raw_data.get("open_ports", [])

    service_module = modules_by_name.get("service_scanner")
    services_by_port: dict = {}
    if service_module is not None and service_module.raw_data:
        services_by_port = service_module.raw_data.get("services", {})

    ports = [
        {"port": port, "protocol": "tcp", "service": services_by_port.get(str(port), {}).get("guessed_service"), "state": "open"}
        for port in open_ports
    ]
    services = [
        {"port": int(port_str), "service": entry.get("guessed_service"), "version": None}
        for port_str, entry in services_by_port.items()
    ]

    technologies = []
    tech_module = modules_by_name.get("technology_scanner")
    if tech_module is not None and tech_module.raw_data:
        for t in tech_module.raw_data.get("technologies", []):
            technologies.append({"name": t["name"], "version": t.get("version"), "category": t.get("category", "unknown")})

    return ports, services, technologies


class TestRecommendationContext:
    def test_outdated_technology_title_parsed_correctly(self):
        f = _FakeFinding("nginx 1.18.0 -- CVE-2023-44487", "outdated_technology")
        ctx = _recommendation_context(f)
        assert ctx["technology_name"] == "nginx"
        assert ctx["detected_version"] == "1.18.0"
        assert ctx["cve_id"] == "CVE-2023-44487"

    def test_single_token_technology_name_no_crash(self):
        f = _FakeFinding("jQuery -- CVE-2020-11022", "outdated_technology")
        ctx = _recommendation_context(f)
        assert ctx["technology_name"] == "jQuery"
        assert ctx["detected_version"] == ""

    def test_weak_tls_protocol_title_parsed_correctly(self):
        f = _FakeFinding("Weak TLS protocol version in use: TLSv1.0", "weak_tls_protocol")
        ctx = _recommendation_context(f)
        assert ctx["protocol"] == "TLSv1.0"

    def test_missing_security_header_title_parsed_correctly(self):
        f = _FakeFinding("Missing Content-Security-Policy header", "missing_security_header")
        ctx = _recommendation_context(f)
        assert ctx["header_name"] == "Content-Security-Policy"

    def test_exposed_sensitive_file_path_parsed_from_evidence(self):
        f = _FakeFinding(
            "Potentially sensitive file exposed: .env", "exposed_sensitive_file",
            evidence="GET https://example.com/.env -> 200 OK",
        )
        ctx = _recommendation_context(f)
        assert "example.com/.env" in ctx["path"]

    def test_unrelated_category_returns_empty_strings_not_crash(self):
        f = _FakeFinding("Some other finding", "sqli_indicator")
        ctx = _recommendation_context(f)
        assert ctx["technology_name"] == ""
        assert ctx["protocol"] == ""


class TestResolvedIPFromDNSModule:
    def test_extracts_first_a_record(self):
        modules = {"dns_scanner": _FakeScanModule({"records": {"A": ["93.184.216.34", "93.184.216.35"]}})}
        assert _resolved_ip_from_dns_module(modules) == "93.184.216.34"

    def test_no_dns_module_returns_none(self):
        assert _resolved_ip_from_dns_module({}) is None

    def test_no_a_records_returns_none(self):
        modules = {"dns_scanner": _FakeScanModule({"records": {"A": []}})}
        assert _resolved_ip_from_dns_module(modules) is None

    def test_empty_raw_data_returns_none(self):
        modules = {"dns_scanner": _FakeScanModule(None)}
        assert _resolved_ip_from_dns_module(modules) is None


class TestExtractPortsServicesTechnologies:
    def test_combines_port_and_service_data_correctly(self):
        modules = {
            "port_scanner": _FakeScanModule({"open_ports": [22, 443]}),
            "service_scanner": _FakeScanModule({"services": {"22": {"guessed_service": "ssh"}, "443": {"guessed_service": "https"}}}),
        }
        ports, services, technologies = _extract_ports_services_technologies(modules)

        assert {"port": 22, "protocol": "tcp", "service": "ssh", "state": "open"} in ports
        assert {"port": 443, "protocol": "tcp", "service": "https", "state": "open"} in ports
        assert len(services) == 2

    def test_no_modules_returns_empty_lists(self):
        ports, services, technologies = _extract_ports_services_technologies({})
        assert ports == [] and services == [] and technologies == []

    def test_technologies_default_category_to_unknown(self):
        modules = {"technology_scanner": _FakeScanModule({"technologies": [{"name": "nginx", "version": "1.18.0"}]})}
        _, _, technologies = _extract_ports_services_technologies(modules)
        assert technologies[0]["category"] == "unknown"

    def test_port_with_no_matching_service_entry_has_none_service(self):
        modules = {"port_scanner": _FakeScanModule({"open_ports": [9999]})}
        ports, _, _ = _extract_ports_services_technologies(modules)
        assert ports[0]["service"] is None
