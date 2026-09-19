"""
CVE Correlator -- CVE_CORRELATION.md sections 1, 3, 5, 6, 8. The main
orchestration entry point for the CVE engine.

Implements the exact Path A -> B -> C workflow from section 3, the
confidence table from section 5, offline/degraded behavior from
section 6, and the write-through cache from section 8 (every live
match gets upserted into the local cves table; checking the cache
*before* the search itself is explicitly out of Phase-1 scope per
section 8, not silently missing -- see the comment in correlate()).
"""

import json
from dataclasses import dataclass
from pathlib import Path as FilePath

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.repositories.cve_repository import CVERepository
from app.services.cve_intelligence.circl_client import CIRCLClient
from app.services.cve_intelligence.nvd_client import NVDClient
from app.services.cve_intelligence.version_matching import (
    MatchQuality,
    VersionRange,
    check_version_against_range,
)

logger = get_logger("app.cve.correlator")

_MAPPINGS_PATH = FilePath(__file__).parent / "cpe_mappings.json"


@dataclass(frozen=True)
class CVEMatch:
    """
    One (technology, CVE) correlation result, ready for the orchestrator
    to persist as a Finding + FindingCVE link (confidence goes on the
    link per ADR-0013).
    """

    cve_id: str
    description: str
    cvss_score: float | None
    cvss_vector: str | None
    published_date: object  # date | None
    raw_data: dict
    source: str  # 'NVD' | 'CIRCL'
    confidence: str  # 'HIGH' | 'MEDIUM' | 'LOW'
    technology_name: str
    technology_version: str | None
    source_module: str = "technology_scanner"
    reportable: bool = False
    match_basis: str = "candidate_only"


def _load_cpe_mappings() -> dict[str, dict[str, str]]:
    with open(_MAPPINGS_PATH) as f:
        data = json.load(f)
    return {k: v for k, v in data.items() if not k.startswith("_")}


class CVECorrelator:
    def __init__(self, session: AsyncSession | None = None) -> None:
        """Create a correlator; omit session for the database-free CLI path."""
        self.session = session
        self.cve_repo = CVERepository(session) if session is not None else None
        self.nvd_client = NVDClient()
        self.circl_client = CIRCLClient()
        self._cpe_mappings = _load_cpe_mappings()

    async def correlate(self, technologies: list[dict], source_module: str = "technology_scanner") -> list[CVEMatch]:
        """
        `technologies` is a list of {"name": str, "version": str|None}
        dicts -- the shape both technology_scanner's raw_data
        ["technologies"] and service_scanner's raw_data
        ["detected_technologies"] use, specifically so either can be
        passed here without a translation layer. `source_module`
        records which scanner's output this call is correlating, so
        the orchestrator can attribute resulting Finding rows to the
        right scan_module (§7 no longer treats correlation as
        exclusively downstream of technology_scanner).

        Section 3: "No result from any path: the technology is still
        recorded as detected ... no finding/CVE link is created" --
        this returns an empty list for that technology, never a
        fabricated entry.
        """
        all_matches: list[CVEMatch] = []
        nvd_totally_unreachable = True  # tracked to decide section 6's "both unreachable -> skip" case
        circl_totally_unreachable = True

        # Duplicate handling: technology_scanner can legitimately report
        # the same (name, version) pair twice from two different
        # detection signals under different categories (e.g. a Server
        # header and a misconfigured X-Powered-By header both naming
        # the same software) -- CVE correlation only reads name/version
        # and ignores category, so without this, such a case would run
        # correlation twice and create duplicate Finding rows for the
        # exact same CVE. Deduping here, not in technology_scanner
        # itself, so its raw multi-signal output (used for the live
        # `technologies` field, ADR-0019) is untouched.
        seen: set[tuple[str, str | None]] = set()
        deduped_technologies: list[dict] = []
        for tech in technologies:
            key = (tech.get("name", "").strip().lower(), tech.get("version"))
            if key in seen:
                continue
            seen.add(key)
            deduped_technologies.append(tech)

        for tech in deduped_technologies:
            # New fingerprint records explicitly gate correlation. Older
            # service-scanner records have no key and retain compatibility.
            if tech.get("cve_eligible") is False:
                continue
            name = tech.get("name", "").strip().lower()
            version = tech.get("version")
            if not name or not version:
                continue  # can't correlate without both a name and a version to check

            matches, nvd_reached, circl_reached = await self._correlate_one(name, version, source_module)
            nvd_totally_unreachable = nvd_totally_unreachable and not nvd_reached
            circl_totally_unreachable = circl_totally_unreachable and not circl_reached
            all_matches.extend(matches)

        # Write-through cache: every CVE actually returned from a live
        # NVD/CIRCL call gets upserted into the local cves table
        # (section 8's cache), so future report/dashboard reads and
        # the section 6 "previously cached rows are still usable"
        # guarantee have something real to serve from. This does NOT
        # implement the section-8-acknowledged missing optimization
        # (skipping the SEARCH step itself using a cached
        # technology+version -> cve_id mapping) -- that gap is
        # explicitly documented as out of Phase-1 scope in the spec,
        # not something silently left out here.
        if self.cve_repo is not None:
            for match in all_matches:
                await self.cve_repo.upsert(
                    cve_id=match.cve_id, description=match.description, cvss_score=match.cvss_score,
                    cvss_vector=match.cvss_vector, source=match.source, published_date=match.published_date,
                    raw_data=match.raw_data,
                )

        if technologies and nvd_totally_unreachable and circl_totally_unreachable:
            # Section 6: both sources unreachable for the whole scan.
            # Skip, don't fail -- the caller (ScanManager) treats an
            # empty match list as "detected but unmatched" regardless,
            # so no special return value is needed here beyond logging
            # this clearly for operators.
            logger.warning(
                "cve_correlation_unavailable",
                extra={"detail": "Both NVD and CIRCL were unreachable for this scan."},
            )

        return all_matches

    async def _correlate_one(
        self, name: str, version: str, source_module: str
    ) -> tuple[list[CVEMatch], bool, bool]:
        """
        Returns (matches, nvd_was_reachable, circl_was_reachable).

        circl_reachable defaults True and is only ever set False if
        CIRCL is actually CALLED and fails -- for a technology with no
        CPE mapping, CIRCL is never called at all (its search also
        needs vendor/product, same as NVD's Path A), so it stays True
        by default. This is deliberate: an unmapped technology should
        not make the scan-level "was CIRCL unreachable" signal look
        like CIRCL is down when CIRCL was simply never applicable.
        """
        mapping = self._cpe_mappings.get(name)
        nvd_reachable = True
        circl_reachable = True

        if mapping is not None:
            # Path A
            nvd_results = await self.nvd_client.search_by_cpe(mapping["vendor"], mapping["product"], version)
            if nvd_results is None:
                nvd_reachable = False
            elif nvd_results:
                return (
                    [self._to_match_from_nvd(r, name, version, path="A", source_module=source_module) for r in nvd_results],
                    nvd_reachable,
                    circl_reachable,
                )
            # Path A returned zero results (or was unreachable) -> fall through to Path B.

        # Path B -- keyword fallback
        nvd_keyword_results = await self.nvd_client.search_by_keyword(name, version)
        if nvd_keyword_results is None:
            nvd_reachable = False
        elif nvd_keyword_results:
            return (
                [self._to_match_from_nvd(r, name, version, path="B", source_module=source_module) for r in nvd_keyword_results],
                nvd_reachable,
                circl_reachable,
            )

        # Path C -- CIRCL fallback. Section 3: "used when NVD is
        # unreachable, rate-limited, or errors on both paths above" --
        # interpreted here as "NVD gave us nothing usable," which
        # covers both the unreachable case and the reachable-but-zero-
        # results case (falling through to CIRCL in the zero-results
        # case too is a reasonable reading, not explicitly disallowed
        # by the spec, and means a real "not in NVD" technology still
        # gets a CIRCL attempt rather than silently giving up).
        if mapping is not None:
            circl_results = await self.circl_client.search(mapping["vendor"], mapping["product"])
            if circl_results is None:
                circl_reachable = False
            elif circl_results:
                return (
                    [self._to_match_from_circl(r, name, version, source_module=source_module) for r in circl_results],
                    nvd_reachable,
                    circl_reachable,
                )

        return [], nvd_reachable, circl_reachable

    def _to_match_from_nvd(self, result, name: str, version: str, *, path: str, source_module: str) -> CVEMatch:
        confidence = self._score_nvd_confidence(result.version_range, version, path=path)
        reportable = False
        match_basis = "nvd_keyword_candidate"
        if path == "A" and result.version_range is None:
            match_basis = "cpe_product_match_without_affected_version_range"
        elif path == "A":
            quality = check_version_against_range(version, result.version_range)
            if quality == MatchQuality.EXACT:
                reportable = True
                match_basis = "cpe_exact_version_confirmed"
            elif quality == MatchQuality.IN_RANGE:
                reportable = True
                match_basis = "cpe_affected_version_range_confirmed"
            elif quality == MatchQuality.OUT_OF_RANGE:
                match_basis = "cpe_version_out_of_range"
            else:
                match_basis = "cpe_version_unparseable"
        return CVEMatch(
            cve_id=result.cve_id, description=result.description, cvss_score=result.cvss_score,
            cvss_vector=result.cvss_vector, published_date=result.published_date, raw_data=result.raw_data,
            source="NVD", confidence=confidence, technology_name=name, technology_version=version,
            source_module=source_module, reportable=reportable, match_basis=match_basis,
        )

    def _to_match_from_circl(self, result, name: str, version: str, *, source_module: str) -> CVEMatch:
        # CIRCL's product search does not verify the detected version against
        # the CVE's affected range. Preserve it as cache/candidate metadata,
        # but never create a vulnerability finding from it.
        return CVEMatch(
            cve_id=result.cve_id, description=result.description, cvss_score=result.cvss_score,
            cvss_vector=None, published_date=result.published_date, raw_data=result.raw_data,
            source="CIRCL", confidence="LOW", technology_name=name, technology_version=version,
            source_module=source_module, reportable=False, match_basis="circl_product_only_candidate",
        )

    @staticmethod
    def _score_nvd_confidence(version_range: VersionRange | None, detected_version: str, *, path: str) -> str:
        """Section 5's confidence table, for the NVD paths."""
        if path == "B":
            return "LOW"  # keyword fallback -- name/version string proximity only

        # Path A
        if version_range is None:
            return "MEDIUM"  # CPE/name matched, but no version-range data to confirm against
        quality = check_version_against_range(detected_version, version_range)
        if quality in (MatchQuality.EXACT, MatchQuality.IN_RANGE):
            return "HIGH"
        if quality == MatchQuality.UNPARSEABLE:
            return "MEDIUM"  # matched via CPE, version comparison just inconclusive
        # OUT_OF_RANGE from a Path A result would be unusual (NVD
        # already filtered to vulnerable configurations), but handled
        # explicitly rather than falling through silently.
        return "LOW"
