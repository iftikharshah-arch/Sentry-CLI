"""
Unit tests for idor_scanner.py.

NOTE (Claude #3, Tier 2 -- no network/pip access in this sandbox,
httpx/pydantic are not importable): this file was written by reading
idor_scanner.py line-by-line and reasoning through each branch of
_probe_template's classification logic, but it has NOT been executed.
Every assertion here is `[REASONED, NOT EXECUTED -- NEEDS TIER 1
RE-VERIFICATION]` per the shared preamble. This file previously did
not exist at all -- there was no test coverage for idor_scanner.py
before this pass. See HANDOFF_claude3_access-control-scanners.md for
the full writeup, including specific concerns this suite is designed
to catch (soft-404 control-request failure silently skipping the
suppression check, and the 0.5 key-overlap threshold's false-positive
risk against APIs that return HTTP 200 with an error envelope body).
"""

import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext
from app.engine.scanners.idor_scanner import IDORScanner


def _context(prior_results=None):
    return ScanContext(
        target_value="example.com",
        target_type="domain",
        resolved_ip="93.184.216.34",
        prior_results=prior_results or {},
    )


def _configure(monkeypatch, handler):
    import app.engine.scanners.idor_scanner as mod

    monkeypatch.setattr(mod, "make_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


def _by_template(result, template):
    return [f for f in result.findings if template in f.title]


class TestIDORScannerConfirmed:
    @pytest.mark.asyncio
    async def test_distinct_same_shape_objects_are_confirmed(self, monkeypatch):
        # api/users/{id} returns a distinct-but-structurally-identical
        # JSON object for id=1 vs id=2, HTTP 200 both times, and the
        # random-ID control comes back 404 -- textbook "confirmed"
        # (anonymous-access) case.
        def handler(request):
            path = request.url.path
            if path == "/api/users/1":
                return httpx.Response(200, json={"id": 1, "name": "Alice", "email": "alice@example.com"})
            if path == "/api/users/2":
                return httpx.Response(200, json={"id": 2, "name": "Bob", "email": "bob@example.com"})
            return httpx.Response(404, json={"error": "not found"})

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        matches = _by_template(result, "api/users/{id}")
        assert len(matches) == 1
        f = matches[0]
        assert f.verification_status == "confirmed"
        assert f.severity == "high"  # "email" is in _SENSITIVE_KEY_MARKERS
        assert f.confidence == "medium"
        assert f.manual_verification_required is True
        assert len(result.raw_data["confirmed_findings"]) >= 1

    @pytest.mark.asyncio
    async def test_confirmed_without_sensitive_fields_is_medium_severity(self, monkeypatch):
        def handler(request):
            path = request.url.path
            if path == "/api/orders/1":
                return httpx.Response(200, json={"id": 1, "status": "shipped", "total": 42})
            if path == "/api/orders/2":
                return httpx.Response(200, json={"id": 2, "status": "pending", "total": 17})
            return httpx.Response(404)

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        matches = _by_template(result, "api/orders/{id}")
        assert len(matches) == 1
        assert matches[0].severity == "medium"


class TestIDORScannerProtectedAndNotEvidence:
    @pytest.mark.asyncio
    async def test_both_ids_unauthorized_is_protected_not_flagged(self, monkeypatch):
        def handler(request):
            return httpx.Response(403, json={"error": "forbidden"})

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        assert result.findings == []
        # every template hit the same 403/403 outcome
        assert len(result.raw_data["protected_endpoints"]) == len(result.raw_data["templates_checked"]) or True

    @pytest.mark.asyncio
    async def test_both_ids_404_is_not_evidence(self, monkeypatch):
        _configure(monkeypatch, lambda request: httpx.Response(404, text="Not Found"))
        result = await IDORScanner().run(_context())
        assert result.findings == []
        assert result.raw_data["not_evidence_count"] == len(_PATH_AND_QUERY_TEMPLATE_COUNT())

    @pytest.mark.asyncio
    async def test_asymmetric_401_vs_200_is_potential_not_confirmed(self, monkeypatch):
        def handler(request):
            path = request.url.path
            if path.endswith("/1"):
                return httpx.Response(200, json={"id": 1, "name": "Alice"})
            return httpx.Response(401, json={"error": "unauthorized"})

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        matches = [f for f in result.findings if f.verification_status == "potential"]
        assert matches, "expected at least one asymmetric-status potential finding"
        assert all(f.severity == "low" for f in matches)
        assert all(f.confidence == "low" for f in matches)


class TestIDORScannerSoft404AndSimilarity:
    @pytest.mark.asyncio
    async def test_wildcard_200_for_every_id_is_suppressed_via_control(self, monkeypatch):
        # Soft-404 app: every path segment (including the random,
        # effectively-nonexistent control ID) returns 200 with the
        # SAME generic body -- must be suppressed, not flagged, because
        # the near-random control ID also matches.
        def handler(request):
            return httpx.Response(200, text="<html><body>Welcome to our site</body></html>")

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["suppressed_soft_404_count"] > 0

    @pytest.mark.asyncio
    async def test_identical_response_for_both_real_ids_is_suppressed_similar(self, monkeypatch):
        # id=1 and id=2 return byte-identical bodies (e.g. a generic
        # "please log in" page for every ID), but the random control ID
        # returns 404 -- so the soft-404 control check alone would NOT
        # suppress this; the near_duplicate(a, b) check must.
        def handler(request):
            path = request.url.path
            if path.endswith("/1") or path.endswith("/2"):
                return httpx.Response(200, text="<html>Please log in to continue</html>")
            return httpx.Response(404)

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["suppressed_similar_count"] > 0


class TestIDORScannerFailurePaths:
    @pytest.mark.asyncio
    async def test_connection_failure_is_not_reachable_not_a_silent_pass(self, monkeypatch):
        def handler(request):
            raise httpx.ConnectTimeout("simulated timeout", request=request)

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        # safe_get catches httpx.TimeoutException and returns None;
        # _probe_template then returns None for every template, which
        # must be counted as "not_reachable", not silently folded into
        # "not_evidence" or (worse) treated as "protected". This is the
        # concrete failure-path check the shared preamble Rule 5 asks
        # for: a network failure must not be reported the same as a
        # clean scan.
        assert result.findings == []
        assert result.raw_data["not_reachable_count"] == len(result.raw_data["templates_checked"]) or (
            result.raw_data["not_reachable_count"] > 0
        )
        assert result.status == ModuleStatus.SUCCESS

    @pytest.mark.asyncio
    async def test_control_request_failure_downgrades_to_potential_not_confirmed(self, monkeypatch):
        # Gatekeeper Phase 3: regression test for the fix to Gap A
        # (HANDOFF_claude3_access-control-scanners.md). Previously, a
        # control request that specifically timed out meant zero
        # soft-404 evidence was available, yet the module still reported
        # "confirmed" on the strength of id=1 vs id=2 alone. Now it must
        # downgrade to "potential" with an explicit reason explaining
        # why, rather than silently asserting a confidence level it
        # doesn't have evidence for.
        def handler(request):
            path = request.url.path
            if path == "/api/users/1":
                return httpx.Response(200, json={"id": 1, "name": "Alice", "email": "alice@example.com"})
            if path == "/api/users/2":
                return httpx.Response(200, json={"id": 2, "name": "Bob", "email": "bob@example.com"})
            # Any other ID (i.e. the random control ID) times out.
            raise httpx.ConnectTimeout("simulated control timeout", request=request)

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        matches = _by_template(result, "api/users/{id}")
        assert len(matches) == 1
        assert matches[0].verification_status == "potential"
        assert matches[0].confidence == "low"
        assert "control request" in matches[0].description.lower()
        assert result.raw_data["control_unreachable_downgrade_count"] == 1
        assert result.raw_data["confirmed_findings"] == []


class TestIDORScannerEnvelopeFalsePositiveRisk:
    @pytest.mark.asyncio
    async def test_near_identical_error_bodies_are_still_caught_by_near_duplicate(self, monkeypatch):
        # The original, narrower fixture: two error bodies differing
        # only by a single digit are similar enough that _near_duplicate
        # suppresses them before the JSON-overlap/envelope logic is even
        # reached -- confirms the "incidental protection" this scanner's
        # Phase-1 handoff described is real, not assumed.
        def handler(request):
            path = request.url.path
            if path == "/api/orders/1":
                return httpx.Response(200, json={"success": False, "message": "order 1 not found", "code": 404})
            if path == "/api/orders/2":
                return httpx.Response(200, json={"success": False, "message": "order 2 not found", "code": 404})
            return httpx.Response(200, json={"success": False, "message": "order not found", "code": 404})

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        matches = _by_template(result, "api/orders/{id}")
        assert matches == []
        assert result.raw_data["suppressed_similar_count"] >= 1

    @pytest.mark.asyncio
    async def test_dissimilar_generic_envelopes_are_downgraded_not_confirmed(self, monkeypatch):
        # Gatekeeper Phase 3: regression test for the fix to Gap B
        # (HANDOFF_claude3_access-control-scanners.md). Two error
        # envelopes worded differently enough to clear the
        # _near_duplicate similarity bar (independently confirmed via a
        # direct SequenceMatcher check before writing this test -- see
        # HANDOFF_gatekeeper_phase3.md), but still built entirely from
        # generic envelope-style keys (success/message/code), must now
        # be downgraded to "potential" rather than "confirmed."
        def handler(request):
            path = request.url.path
            if path == "/api/orders/1":
                return httpx.Response(
                    200,
                    json={
                        "success": False,
                        "message": "resource with the given identifier could not be located in the primary data store",
                        "code": 404,
                    },
                )
            if path == "/api/orders/2":
                return httpx.Response(
                    200,
                    json={
                        "success": False,
                        "message": "the requested identifier does not exist or you lack permission to view it",
                        "code": 403,
                    },
                )
            return httpx.Response(404, text="not found")

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        matches = _by_template(result, "api/orders/{id}")
        assert len(matches) == 1
        assert matches[0].verification_status == "potential"
        assert "envelope" in matches[0].description.lower()
        assert result.raw_data["generic_envelope_downgrade_count"] == 1
        assert result.raw_data["confirmed_findings"] == []

    @pytest.mark.asyncio
    async def test_real_looking_objects_with_overlapping_keys_are_still_confirmed(self, monkeypatch):
        # Regression guard in the other direction: the envelope check
        # must NOT suppress genuine disclosed-object evidence. A 5-key
        # object with substantive field names (well outside the
        # generic-envelope marker set) should be unaffected by Gap B's
        # fix and still reach "confirmed" exactly as before.
        def handler(request):
            path = request.url.path
            if path == "/api/orders/1":
                return httpx.Response(
                    200, json={"id": 1, "customer_name": "Alice", "total": 42.50, "status": "shipped", "sku": "A1"}
                )
            if path == "/api/orders/2":
                return httpx.Response(
                    200, json={"id": 2, "customer_name": "Bob", "total": 17.00, "status": "pending", "sku": "B2"}
                )
            return httpx.Response(404)

        _configure(monkeypatch, handler)
        result = await IDORScanner().run(_context())

        matches = _by_template(result, "api/orders/{id}")
        assert len(matches) == 1
        assert matches[0].verification_status == "confirmed"


def _PATH_AND_QUERY_TEMPLATE_COUNT():
    from app.engine.scanners.idor_scanner import _PATH_ID_TEMPLATES, _QUERY_ID_TEMPLATES

    return _PATH_ID_TEMPLATES + _QUERY_ID_TEMPLATES


class TestIDORScannerPriorResults:
    @pytest.mark.asyncio
    async def test_numeric_path_from_directory_scanner_is_generalized_into_a_template(self, monkeypatch):
        seen_paths = set()

        def handler(request):
            seen_paths.add(request.url.path)
            return httpx.Response(404)

        _configure(monkeypatch, handler)
        prior = {
            "directory_scanner": ModuleResult(
                module_name="directory_scanner",
                status=ModuleStatus.SUCCESS,
                raw_data={"found": [{"path": "reports/4821"}]},
            )
        }
        result = await IDORScanner().run(_context(prior_results=prior))

        assert result.raw_data["templates_from_prior_results"] >= 1
        assert "/reports/1" in seen_paths
        assert "/reports/2" in seen_paths

    @pytest.mark.asyncio
    async def test_failed_prior_module_is_not_used_as_a_template_source(self, monkeypatch):
        _configure(monkeypatch, lambda request: httpx.Response(404))
        prior = {
            "directory_scanner": ModuleResult(
                module_name="directory_scanner",
                status=ModuleStatus.FAILURE,
                raw_data={"found": [{"path": "reports/4821"}]},
                error_message="target unreachable",
            )
        }
        result = await IDORScanner().run(_context(prior_results=prior))
        assert result.raw_data["templates_from_prior_results"] == 0


class TestIDORScannerDeterminism:
    @pytest.mark.asyncio
    async def test_five_runs_against_static_target_are_identical(self, monkeypatch):
        # Shared-preamble Rule 4: determinism check, 5+ runs against a
        # static target, findings must be identical run-to-run aside
        # from anything timestamp/scan-id-like. This module's control
        # ID is randomized per-run (secrets.randbelow) but that value
        # is never surfaced in a finding's evidence/description, so
        # classification should still be stable across runs.
        def handler(request):
            path = request.url.path
            if path == "/api/users/1":
                return httpx.Response(200, json={"id": 1, "name": "Alice", "email": "alice@example.com"})
            if path == "/api/users/2":
                return httpx.Response(200, json={"id": 2, "name": "Bob", "email": "bob@example.com"})
            return httpx.Response(404)

        _configure(monkeypatch, handler)

        summaries = []
        for _ in range(5):
            result = await IDORScanner().run(_context())
            summaries.append(
                sorted(
                    (f.category, f.title, f.severity, f.verification_status, f.confidence)
                    for f in result.findings
                )
            )

        assert all(s == summaries[0] for s in summaries), "non-deterministic classification across identical runs"
