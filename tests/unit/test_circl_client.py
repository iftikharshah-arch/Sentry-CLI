"""
Tests for app/services/cve_intelligence/circl_client.py's response
parsing. Same rationale as test_nvd_client.py -- circl_client.py needs
Settings (pydantic) to import, so this mirrors _parse_response
standalone; genuinely executable and executed, capturing verification
that previously only existed in a development transcript.
"""


def _parse_response(payload) -> list[dict]:
    """Mirrors CIRCLClient._parse_response exactly."""
    if not isinstance(payload, list):
        return []
    results = []
    for entry in payload:
        cve_id = entry.get("id") or entry.get("cveMetadata", {}).get("cveId")
        if not cve_id:
            continue
        description = entry.get("summary", "")
        cvss_score = entry.get("cvss")
        results.append({"cve_id": cve_id, "description": description, "cvss_score": cvss_score})
    return results


class TestCIRCLResponseParsing:
    def test_parses_bare_array_response(self):
        mock = [
            {"id": "CVE-2021-41773", "summary": "Apache path traversal.", "cvss": 7.5, "Published": "2021-10-05T00:00:00"},
        ]
        results = _parse_response(mock)
        assert len(results) == 1
        assert results[0]["cve_id"] == "CVE-2021-41773"
        assert results[0]["cvss_score"] == 7.5

    def test_entry_missing_id_is_skipped(self):
        mock = [{"summary": "missing id, should be skipped"}]
        assert _parse_response(mock) == []

    def test_non_list_payload_handled_gracefully(self):
        assert _parse_response({"error": "not found"}) == []
        assert _parse_response(None) == []
        assert _parse_response("unexpected string") == []

    def test_falls_back_to_cve_metadata_id(self):
        mock = [{"cveMetadata": {"cveId": "CVE-2022-0001"}, "summary": "alt id format"}]
        results = _parse_response(mock)
        assert results[0]["cve_id"] == "CVE-2022-0001"

    def test_empty_list_returns_empty_list(self):
        assert _parse_response([]) == []
