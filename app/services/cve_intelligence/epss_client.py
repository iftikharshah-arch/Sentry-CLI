"""
EPSS client -- FIRST.org Exploit Prediction Scoring System API.

New in this pass (CVE Knowledge Center, Claude D). A different provider
from NVD/CIRCL (api.first.org, not nvd.nist.gov or cve.circl.lu), so
this is its own file rather than bolted onto nvd_client.py -- same
"one client file per external provider" pattern CVE_CORRELATION.md
already establishes for NVD vs. CIRCL.

Endpoint and field names below (GET /data/v1/epss?cve=..., response
`data[].{epss,percentile}` as decimal-string fields) are correct
against FIRST.org's public documentation as of this pass. Like
nvd_client.py's own header, this is schema-verified, not
execution-verified -- no network egress was available in this sandbox
to make a real call. Parsing stays defensive for the same reason.

EPSS scores a CVE's probability of exploitation in the next 30 days
(0.0-1.0) -- distinct from CVSS, which scores severity if exploited,
not likelihood.

STATUS: this client is a correctly-shaped interface/adapter, not an
active integration. Per explicit team direction, backend capabilities
that aren't yet an approved, in-scope integration (EPSS, exploit
intelligence, AI summaries, advanced correlation) get their contract
built -- so CVE Knowledge Center's schema/API already has nullable
`epss_score`/`epss_percentile` fields ready to receive real data --
but are not wired into the default request path as if the integration
were already decided and working. See app/services/cve_knowledge/
service.py::get_detail for the exact one-line hook point where this
client would be called once EPSS integration is actually approved.
"""

from typing import Any

import httpx

from app.core.logging import get_logger

logger = get_logger("app.cve.epss")

_EPSS_API_URL = "https://api.first.org/data/v1/epss"
_TIMEOUT_SECONDS = 10.0


class EPSSResult:
    def __init__(self, *, cve_id: str, epss_score: float, percentile: float) -> None:
        self.cve_id = cve_id
        self.epss_score = epss_score
        self.percentile = percentile


class EPSSClient:
    """
    No throttle/API key -- FIRST.org's public EPSS endpoint is
    unauthenticated and not documented as rate-limited the way NVD is
    (CVE_CORRELATION.md §7). If that assumption turns out wrong under
    real Knowledge Center traffic (many CVE detail views in quick
    succession), add a throttle here matching nvd_client.py's pattern
    -- not preemptively added without evidence it's needed.
    """

    async def get_by_id(self, cve_id: str) -> EPSSResult | None:
        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS) as client:
                response = await client.get(_EPSS_API_URL, params={"cve": cve_id})
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            logger.warning("epss_request_failed", extra={"cve_id": cve_id, "error": str(exc)})
            return None

        if response.status_code != 200:
            logger.warning("epss_unexpected_status", extra={"cve_id": cve_id, "status_code": response.status_code})
            return None

        try:
            payload = response.json()
        except ValueError as exc:
            logger.exception("epss_response_not_json", extra={"cve_id": cve_id, "error": str(exc)})
            return None

        return self._parse(cve_id, payload)

    @staticmethod
    def _parse(cve_id: str, payload: dict[str, Any]) -> EPSSResult | None:
        data = payload.get("data", [])
        if not data:
            return None
        entry = data[0]
        try:
            return EPSSResult(
                cve_id=cve_id,
                epss_score=float(entry["epss"]),
                percentile=float(entry["percentile"]),
            )
        except (KeyError, ValueError, TypeError) as exc:
            logger.exception("epss_response_parse_failed", extra={"cve_id": cve_id, "error": str(exc)})
            return None
