"""
CIRCL CVE Search client -- CVE_CORRELATION.md section 3 (Path C), section 7.

Same "not execution-verified from this sandbox" caveat as nvd_client.py
applies here (cve.circl.lu is also outside this sandbox's egress
allowlist). The endpoint path itself (/api/search/{vendor}/{product})
is confirmed current against CIRCL's own documentation as of this
review. One thing that couldn't be confirmed: CIRCL's underlying
service migrated from cve-search to "Vulnerability-Lookup" software,
documented by its own maintainers as "mostly backwards compatible,"
not identical -- so the exact response envelope shape (bare array vs.
some wrapper) is a residual, flagged risk, not a confirmed fact either
way. The defensive parsing below (isinstance check, .get() fallbacks,
graceful [] on parse failure) is deliberately conservative because of
that uncertainty, not because of a known problem.

Per section 3: "CIRCL doesn't provide the same structured CPE
version-range data NVD does in this workflow" -- so unlike NVDResult,
there's no version_range field here at all; every CIRCL match is
capped at MEDIUM confidence by the correlator regardless of version
match specificity (see correlator.py).
"""

from datetime import date, datetime
from typing import Any

import httpx

from app.config.settings import get_settings
from app.core.logging import get_logger
from app.services.cve_intelligence.throttle import AsyncThrottle, backoff_sleep

logger = get_logger("app.cve.circl")

# CVE_CORRELATION.md section 7: "conservative minimum delay ... rather
# than assuming no limit exists." No published rate limit for CIRCL to
# calibrate against -- picking a conservative 1 req/2s, since this path
# is a fallback (naturally low volume) and there's nothing in the spec
# to anchor a more precise number to. Flagged as my own assumption, not
# a documented CIRCL limit.
_MIN_INTERVAL_SECONDS = 2.0
_MAX_RETRIES_ON_429 = 3

# Process-wide, not per-instance -- see nvd_client.py's identical fix
# for the full reasoning (scans run concurrently with no limiter, and
# a fresh CIRCLClient is created per scan).
_shared_throttle = AsyncThrottle(_MIN_INTERVAL_SECONDS)


class CIRCLResult:
    def __init__(
        self,
        *,
        cve_id: str,
        description: str,
        cvss_score: float | None,
        published_date: date | None,
        raw_data: dict[str, Any],
    ) -> None:
        self.cve_id = cve_id
        self.description = description
        self.cvss_score = cvss_score
        self.published_date = published_date
        self.raw_data = raw_data


class CIRCLClient:
    def __init__(self) -> None:
        self._throttle = _shared_throttle

    async def search(self, vendor: str, product: str) -> list[CIRCLResult] | None:
        """Path C. Returns None on total failure, [] on a clean zero-result response."""
        settings = get_settings()
        url = f"{settings.CIRCL_API_BASE_URL}/search/{vendor}/{product}"

        for attempt in range(_MAX_RETRIES_ON_429 + 1):
            await self._throttle.wait()
            try:
                async with httpx.AsyncClient(timeout=15.0) as client:
                    response = await client.get(url)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                logger.warning("circl_request_failed", extra={"error": str(exc), "url": url})
                return None

            if response.status_code == 429:
                logger.info("circl_rate_limited_backing_off", extra={"attempt": attempt})
                await backoff_sleep(attempt)
                continue

            if response.status_code == 404:
                return []  # CIRCL 404s for an unknown vendor/product -- a clean "no results," not an error.

            if response.status_code != 200:
                logger.warning("circl_unexpected_status", extra={"status_code": response.status_code, "url": url})
                return None

            try:
                return self._parse_response(response.json())
            except (KeyError, ValueError, TypeError) as exc:
                logger.exception("circl_response_parse_failed", extra={"url": url, "error": str(exc)})
                return []

        logger.warning("circl_exhausted_retries", extra={"url": url})
        return None

    @staticmethod
    def _parse_response(payload: Any) -> list[CIRCLResult]:
        # CIRCL's search endpoint returns a bare JSON array of CVE
        # objects, not a wrapped {"results": [...]} envelope.
        if not isinstance(payload, list):
            return []

        results: list[CIRCLResult] = []
        for entry in payload:
            cve_id = entry.get("id") or entry.get("cveMetadata", {}).get("cveId")
            if not cve_id:
                continue

            description = entry.get("summary", "")
            cvss_score = entry.get("cvss")

            published_date = None
            published_raw = entry.get("Published") or entry.get("published")
            if published_raw:
                try:
                    published_date = datetime.fromisoformat(published_raw.replace("Z", "+00:00")).date()
                except ValueError:
                    published_date = None

            results.append(
                CIRCLResult(
                    cve_id=cve_id, description=description, cvss_score=cvss_score, published_date=published_date,
                    raw_data=entry,
                )
            )

        return results
