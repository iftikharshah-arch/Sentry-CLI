"""
Tests for app/services/cve_intelligence/nvd_client.py's response parsing.

nvd_client.py imports Settings (pydantic) via get_settings(), so the
real module cannot be imported in this sandbox -- NVDClient's parsing
methods are static/pure functions of a dict, mirrored standalone here
exactly as they appear in the source (copy verified line-by-line
against nvd_client.py). This is genuinely executable and was executed
during development; capturing it as a real test file now, correcting
a gap where that verification existed only in a development transcript.

UNVERIFIED: the actual HTTP call to the live NVD API. Only the JSON
parsing logic is covered here.
"""

from datetime import datetime


# Mirrors NVDClient._parse_response / _extract_cvss / _extract_version_range
# exactly -- see app/services/cve_intelligence/nvd_client.py.
def _extract_cvss(metrics: dict) -> tuple:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            cvss_data = entries[0].get("cvssData", {})
            return cvss_data.get("baseScore"), cvss_data.get("vectorString")
    return None, None


def _extract_version_range(configurations: list) -> dict | None:
    for config in configurations:
        for node in config.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                if not cpe_match.get("vulnerable", True):
                    continue
                has_range = any(
                    cpe_match.get(k)
                    for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
                )
                if has_range:
                    return {
                        "start_including": cpe_match.get("versionStartIncluding"),
                        "start_excluding": cpe_match.get("versionStartExcluding"),
                        "end_including": cpe_match.get("versionEndIncluding"),
                        "end_excluding": cpe_match.get("versionEndExcluding"),
                    }
    return None


def _parse_response(payload: dict) -> list[dict]:
    results = []
    for vuln in payload.get("vulnerabilities", []):
        cve_data = vuln.get("cve", {})
        cve_id = cve_data.get("id")
        if not cve_id:
            continue
        description = ""
        for desc in cve_data.get("descriptions", []):
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        cvss_score, cvss_vector = _extract_cvss(cve_data.get("metrics", {}))
        published_date = None
        published_raw = cve_data.get("published")
        if published_raw:
            try:
                published_date = datetime.fromisoformat(published_raw.replace("Z", "+00:00")).date()
            except ValueError:
                published_date = None
        version_range = _extract_version_range(cve_data.get("configurations", []))
        results.append({
            "cve_id": cve_id, "description": description, "cvss_score": cvss_score,
            "cvss_vector": cvss_vector, "published_date": published_date, "version_range": version_range,
        })
    return results


class TestNVDResponseParsing:
    def test_parses_realistic_response(self):
        mock_response = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2023-44487",
                        "descriptions": [
                            {"lang": "es", "value": "Descripcion en espanol"},
                            {"lang": "en", "value": "HTTP/2 Rapid Reset vulnerability."},
                        ],
                        "published": "2023-10-10T14:15:00.000",
                        "metrics": {
                            "cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}]
                        },
                        "configurations": [
                            {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.25.3"}]}]}
                        ],
                    }
                },
                {"cve": {"descriptions": []}},  # missing id -- should be skipped
            ]
        }

        results = _parse_response(mock_response)

        assert len(results) == 1
        r = results[0]
        assert r["cve_id"] == "CVE-2023-44487"
        assert r["description"] == "HTTP/2 Rapid Reset vulnerability."  # English preferred over Spanish
        assert r["cvss_score"] == 7.5
        assert r["version_range"]["end_excluding"] == "1.25.3"
        assert r["published_date"].year == 2023

    def test_empty_vulnerabilities_returns_empty_list(self):
        assert _parse_response({"vulnerabilities": []}) == []

    def test_missing_vulnerabilities_key_returns_empty_list(self):
        assert _parse_response({}) == []

    def test_cvss_v2_fallback_when_v31_absent(self):
        metrics = {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0, "vectorString": "AV:N/AC:L/Au:N/C:P/I:N/A:N"}}]}
        score, vector = _extract_cvss(metrics)
        assert score == 5.0

    def test_no_cvss_data_returns_none_none(self):
        assert _extract_cvss({}) == (None, None)

    def test_non_vulnerable_cpe_match_ignored_for_version_range(self):
        configs = [{"nodes": [{"cpeMatch": [{"vulnerable": False, "versionEndExcluding": "9.9.9"}]}]}]
        assert _extract_version_range(configs) is None
