"""
NVD API client -- CVE_CORRELATION.md section 3 (Path A, Path B), section 7 (rate limiting).

Field paths below (vulnerabilities[].cve.{descriptions,metrics,configurations},
cvssMetricV31[0].cvssData.{baseScore,vectorString}, cpeMatch[].{vulnerable,
versionStart/EndIncluding/Excluding}) have been checked field-for-field
against real, current NVD API 2.0 documentation and response examples
and are correct. A live call still hasn't been made from this specific
sandbox (its egress proxy blocks nvd.nist.gov directly), so this is
schema-verified, not execution-verified -- parsing stays defensive
(every field access goes through .get() with a fallback, malformed
entries are skipped rather than crashing) as a result.
"""

from datetime import date, datetime
from typing import Any

import httpx

from app.config.settings import get_settings
from app.core.logging import get_logger
from app.services.cve_intelligence.throttle import AsyncThrottle, backoff_sleep
from app.services.cve_intelligence.version_matching import VersionRange

logger = get_logger("app.cve.nvd")

# CVE_CORRELATION.md section 7: ~5 req/30s without a key, ~50 req/30s with one.
_NO_KEY_MIN_INTERVAL_SECONDS = 30 / 5
_WITH_KEY_MIN_INTERVAL_SECONDS = 30 / 50
_MAX_RETRIES_ON_429 = 4

# Process-wide, not per-instance: scans run concurrently with no
# limiter on how many can be in flight at once (see ScanManager /
# scans.py -- no semaphore anywhere), and a fresh NVDClient is created
# per scan (via CVECorrelator's __init__). A per-instance throttle
# would let N concurrent scans each independently pace themselves at
# the full rate, sending up to N times NVD's real, shared, per-key
# limit in aggregate. Sharing one throttle here keeps the actual
# outbound rate bounded regardless of how many scans are running.
_shared_throttle = AsyncThrottle(_NO_KEY_MIN_INTERVAL_SECONDS)


class NVDResult:
    def __init__(
        self,
        *,
        cve_id: str,
        description: str,
        cvss_score: float | None,
        cvss_vector: str | None,
        published_date: date | None,
        raw_data: dict[str, Any],
        version_range: VersionRange | None,
        # --- Knowledge Center additions (Claude D) -- additive kwargs,
        # all default to a "not present" value so every existing call
        # site (correlator.py, unmodified) keeps working unchanged. ---
        cwe_ids: list[str] | None = None,
        last_modified_date: date | None = None,
        cvss_submetrics: dict[str, str | None] | None = None,
        references: list[dict[str, Any]] | None = None,
    ) -> None:
        self.cve_id = cve_id
        self.description = description
        self.cvss_score = cvss_score
        self.cvss_vector = cvss_vector
        self.published_date = published_date
        self.raw_data = raw_data
        self.version_range = version_range  # only populated for CPE-match (Path A) results
        self.cwe_ids = cwe_ids or []
        self.last_modified_date = last_modified_date
        # keys: attack_vector, attack_complexity, privileges_required,
        # user_interaction, scope, confidentiality_impact,
        # integrity_impact, availability_impact -- any/all may be None
        # (CVSS v2-only CVEs don't have most of these; even v3 records
        # occasionally omit a field).
        self.cvss_submetrics = cvss_submetrics or {}
        self.references = references or []


class NVDClient:
    def __init__(self) -> None:
        settings = get_settings()
        has_key = bool(settings.NVD_API_KEY)
        self._throttle = _shared_throttle
        self._throttle.set_rate(_WITH_KEY_MIN_INTERVAL_SECONDS if has_key else _NO_KEY_MIN_INTERVAL_SECONDS)

    async def search_by_cpe(self, vendor: str, product: str, version: str) -> list[NVDResult] | None:
        """
        Path A. Returns None (not []) on total failure (unreachable/
        exhausted retries) so the correlator can distinguish "queried,
        zero results" from "could not query" -- the latter should fall
        through to Path C, the former should not.
        """
        cpe_match = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
        return await self._query({"cpeName": cpe_match})

    async def search_by_keyword(self, technology_name: str, version: str) -> list[NVDResult] | None:
        """Path B."""
        return await self._query({"keywordSearch": f"{technology_name} {version}"})

    async def get_by_id(self, cve_id: str) -> NVDResult | None:
        """
        CVE Knowledge Center (Claude D): fetch a single CVE by exact ID
        for the detail page / cache-miss backfill. New method, not used
        by the scan-time correlator -- that path never needs to look up
        a CVE it doesn't already have a name/version match for.
        """
        payload = await self._query_raw({"cveId": cve_id})
        if payload is None:
            return None
        results = self._parse_response(payload)
        return results[0] if results else None

    async def search(
        self,
        *,
        keyword: str | None = None,
        cve_id: str | None = None,
        cwe_id: str | None = None,
        cvss_v3_severity: str | None = None,
        pub_start_date: datetime | None = None,
        pub_end_date: datetime | None = None,
        start_index: int = 0,
        results_per_page: int = 20,
    ) -> tuple[list[NVDResult], int]:
        """
        CVE Knowledge Center (Claude D): general search/filter against
        the live NVD API, using the parameters NVD's own API 2.0
        already supports natively (this project has no bulk CVE
        ingestion pipeline -- see docs/CVE_KNOWLEDGE_CENTER.md -- so
        "search all CVEs" means querying NVD directly, not a local
        index). Returns (results, total_results) so callers can
        paginate against NVD's real total, not just len(results).

        pub_start_date/pub_end_date: NVD requires both-or-neither and
        rejects a range over 120 days -- validated by the caller
        (app/services/cve_knowledge/service.py), not here, so this
        client stays a thin, honest wrapper around NVD's own rules
        rather than silently clamping a range the caller didn't ask for.
        """
        params: dict[str, str] = {
            "startIndex": str(start_index),
            "resultsPerPage": str(min(results_per_page, 2000)),  # NVD's own hard cap
        }
        if keyword:
            params["keywordSearch"] = keyword
        if cve_id:
            params["cveId"] = cve_id
        if cwe_id:
            params["cweId"] = cwe_id
        if cvss_v3_severity:
            params["cvssV3Severity"] = cvss_v3_severity.upper()
        if pub_start_date and pub_end_date:
            params["pubStartDate"] = pub_start_date.isoformat()
            params["pubEndDate"] = pub_end_date.isoformat()

        payload = await self._query_raw(params)
        if payload is None:
            return [], 0
        return self._parse_response(payload), int(payload.get("totalResults", 0))

    async def _query(self, params: dict[str, str]) -> list[NVDResult] | None:
        payload = await self._query_raw(params)
        if payload is None:
            return None
        try:
            return self._parse_response(payload)
        except (KeyError, ValueError, TypeError) as exc:
            # Defensive: malformed/unexpected schema should not crash
            # the scan -- log loudly (this is exactly the kind of
            # thing that needs a human to look at) and treat as "no
            # results" rather than propagating.
            logger.exception("nvd_response_parse_failed", extra={"params": params, "error": str(exc)})
            return []

    async def _query_raw(self, params: dict[str, str]) -> dict[str, Any] | None:
        """
        Shared HTTP/throttle/retry plumbing, factored out of the
        original _query so get_by_id/search (Claude D additions) can
        also read totalResults from the raw payload -- _query itself
        is untouched in behavior (still returns list | None), kept as
        a thin wrapper for search_by_cpe/search_by_keyword so neither
        existing call site changed.
        """
        settings = get_settings()
        headers = {"apiKey": settings.NVD_API_KEY} if settings.NVD_API_KEY else {}

        for attempt in range(_MAX_RETRIES_ON_429 + 1):
            await self._throttle.wait()
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    response = await client.get(settings.NVD_API_BASE_URL, params=params, headers=headers)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                logger.warning("nvd_request_failed", extra={"error": str(exc), "params": params})
                return None

            if response.status_code == 429:
                logger.info("nvd_rate_limited_backing_off", extra={"attempt": attempt})
                await backoff_sleep(attempt)
                continue

            if response.status_code != 200:
                logger.warning(
                    "nvd_unexpected_status", extra={"status_code": response.status_code, "params": params}
                )
                return None

            try:
                return response.json()
            except ValueError as exc:
                logger.exception("nvd_response_not_json", extra={"params": params, "error": str(exc)})
                return None

        logger.warning("nvd_exhausted_retries", extra={"params": params})
        return None

    @staticmethod
    def _parse_response(payload: dict[str, Any]) -> list[NVDResult]:
        results: list[NVDResult] = []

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

            cvss_score, cvss_vector = NVDClient._extract_cvss(cve_data.get("metrics", {}))
            cvss_submetrics = NVDClient._extract_cvss_submetrics(cve_data.get("metrics", {}))

            published_date = NVDClient._parse_iso_date(cve_data.get("published"))
            last_modified_date = NVDClient._parse_iso_date(cve_data.get("lastModified"))

            version_range = NVDClient._extract_version_range(cve_data.get("configurations", []))
            cwe_ids = NVDClient._extract_cwe_ids(cve_data.get("weaknesses", []))
            references = [
                {"url": ref.get("url"), "source": ref.get("source"), "tags": ref.get("tags", [])}
                for ref in cve_data.get("references", [])
                if ref.get("url")
            ]

            results.append(
                NVDResult(
                    cve_id=cve_id,
                    description=description,
                    cvss_score=cvss_score,
                    cvss_vector=cvss_vector,
                    published_date=published_date,
                    raw_data=vuln,
                    version_range=version_range,
                    cwe_ids=cwe_ids,
                    last_modified_date=last_modified_date,
                    cvss_submetrics=cvss_submetrics,
                    references=references,
                )
            )

        return results

    @staticmethod
    def _parse_iso_date(raw: str | None) -> date | None:
        if not raw:
            return None
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).date()
        except ValueError:
            return None

    @staticmethod
    def _extract_cwe_ids(weaknesses: list[dict[str, Any]]) -> list[str]:
        cwe_ids: list[str] = []
        for weakness in weaknesses:
            for desc in weakness.get("description", []):
                value = desc.get("value")
                # NVD uses the literal string "NVD-CWE-noinfo" / "NVD-CWE-Other"
                # for unmapped weaknesses -- exclude those, they aren't a
                # real CWE identifier a user could look up or filter by.
                if value and value.startswith("CWE-"):
                    cwe_ids.append(value)
        return cwe_ids

    @staticmethod
    def _extract_cvss_submetrics(metrics: dict[str, Any]) -> dict[str, str | None]:
        # Only cvssMetricV31/V30 carry these sub-fields (a structured
        # dict, not just a vector string) -- CVSS v2 entries fall back
        # to all-None here, which is correct (v2 doesn't have Scope,
        # for instance) rather than guessed.
        for key in ("cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key, [])
            if entries:
                data = entries[0].get("cvssData", {})
                return {
                    "attack_vector": data.get("attackVector"),
                    "attack_complexity": data.get("attackComplexity"),
                    "privileges_required": data.get("privilegesRequired"),
                    "user_interaction": data.get("userInteraction"),
                    "scope": data.get("scope"),
                    "confidentiality_impact": data.get("confidentialityImpact"),
                    "integrity_impact": data.get("integrityImpact"),
                    "availability_impact": data.get("availabilityImpact"),
                }
        return {}

    @staticmethod
    def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None]:
        # Prefer the most recent CVSS version available; NVD provides
        # multiple metric versions on newer CVEs.
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key, [])
            if entries:
                cvss_data = entries[0].get("cvssData", {})
                return cvss_data.get("baseScore"), cvss_data.get("vectorString")
        return None, None

    @staticmethod
    def _extract_version_range(configurations: list[dict[str, Any]]) -> VersionRange | None:
        # Take the first vulnerable CPE match with any version-range
        # info -- a CVE can have multiple affected configurations, but
        # for a single detected (name, version) pair the first
        # applicable range is a reasonable simplification. A more
        # thorough implementation would match the CPE match string's
        # vendor/product exactly before trusting its range; not done
        # here to keep this pass scoped, flagged as a refinement.
        for config in configurations:
            for node in config.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    if not cpe_match.get("vulnerable", True):
                        continue
                    has_range = any(
                        cpe_match.get(k)
                        for k in (
                            "versionStartIncluding",
                            "versionStartExcluding",
                            "versionEndIncluding",
                            "versionEndExcluding",
                        )
                    )
                    if has_range:
                        return VersionRange(
                            start_including=cpe_match.get("versionStartIncluding"),
                            start_excluding=cpe_match.get("versionStartExcluding"),
                            end_including=cpe_match.get("versionEndIncluding"),
                            end_excluding=cpe_match.get("versionEndExcluding"),
                        )
        return None
