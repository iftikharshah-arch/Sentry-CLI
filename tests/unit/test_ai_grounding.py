from app.services.ai_intelligence.grounding import find_ungrounded_claims


def test_accepts_identifiers_present_in_context():
    context = {
        "target": "203.0.113.8",
        "cves": [{"cve_id": "CVE-2024-12345"}],
        "evidence": "Observed at https://example.test/login",
    }
    text = "CVE-2024-12345 was linked to 203.0.113.8 at https://example.test/login."
    assert find_ungrounded_claims(text, context) == []


def test_rejects_invented_cve_ip_and_url():
    violations = find_ungrounded_claims(
        "CVE-2025-99999 affects 198.51.100.7; see https://invented.test/advisory.",
        {"target": "example.test", "cves": []},
    )
    assert {(item.claim_type, item.value) for item in violations} == {
        ("cve", "CVE-2025-99999"),
        ("ip_address", "198.51.100.7"),
        ("url", "https://invented.test/advisory"),
    }


def test_version_numbers_are_not_mistaken_for_ip_addresses():
    assert find_ungrounded_claims("Apache version 2.4.49 was observed.", {}) == []
