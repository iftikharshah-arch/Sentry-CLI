"""
CVE affected-assets query -- Finding -> FindingCVE -> Scan -> Target,
LEFT JOIN Asset -> Target for enrichment.

Originally built on the Target/Scan/Finding chain alone as an interim
design, before the Asset Management model existed (see git history /
prior version of this file, and docs/CVE_KNOWLEDGE_CENTER.md §3's
changelog). Asset has now landed (app/models/asset.py, Claude B) --
reconciled here per that section's own upgrade plan, which is why this
update matches it closely rather than being a redesign:

  - `Target` remains the join's backbone. Every CVE-on-a-scanned-host
    fact still comes from Finding/FindingCVE/Scan/Target -- unchanged,
    still the correct source of "was this CVE found," regardless of
    whether the target has ever been formalized into an Asset.
  - `Asset` is joined LEFT, not INNER: a `Target` scanned ad-hoc (never
    added to Asset Management) must still show up here with `asset_*`
    fields simply null, not silently disappear from the list.
  - Ownership scoping deliberately stays on `Scan.created_by`, NOT
    `Asset.owner_id` -- confirmed by reading app/api/v1/assets.py
    (`Asset.owner_id` is set to whoever *created the asset entry*,
    independent of who ran a scan against it). Gating this endpoint
    on Asset ownership would incorrectly hide a CVE from someone who
    legitimately ran the scan that found it, just because a *different*
    user happens to own the Asset record for that target. "Did my scan
    find this" and "do I own this inventory entry" are different
    questions; this endpoint answers the first one, same as before.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select

from app.models.asset import Asset
from app.models.cve import FindingCVE
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.target import Target


@dataclass
class AffectedAsset:
    target_id: uuid.UUID
    target_value: str
    target_type: str
    first_detected: datetime
    last_detected: datetime
    latest_scan_id: uuid.UUID
    latest_finding_confirmed: bool
    finding_count: int
    # New, all nullable -- None means "no Asset entry wraps this
    # Target," not "Asset exists with empty fields." A Target that's
    # never been added to Asset Management is a normal, expected case
    # (see module docstring), not missing data.
    asset_id: uuid.UUID | None
    asset_name: str | None
    environment: str | None
    is_favorite: bool | None


class CVEAffectedAssetsRepository:
    def __init__(self, session) -> None:
        self.session = session

    async def list_for_cve(
        self, cve_id: uuid.UUID, *, owner_id: uuid.UUID | None = None
    ) -> list[AffectedAsset]:
        """
        owner_id=None returns every target across every user's scans
        (caller must already hold VIEW_ALL_SCANS -- enforced by the
        API layer per the same pattern as GET /scans and the
        dashboard, not re-checked here). owner_id=<uuid> scopes to
        that user's own scans only, matching Scan.created_by -- see
        module docstring for why this stays Scan.created_by rather
        than switching to Asset.owner_id now that Asset exists.
        """
        query = (
            select(
                Target.id,
                Target.value,
                Target.target_type,
                func.min(Finding.created_at).label("first_detected"),
                func.max(Finding.created_at).label("last_detected"),
                func.count(Finding.id).label("finding_count"),
                Asset.id,
                Asset.name,
                Asset.environment,
                Asset.is_favorite,
            )
            .select_from(FindingCVE)
            .join(Finding, Finding.id == FindingCVE.finding_id)
            .join(Scan, Scan.id == Finding.scan_id)
            .join(Target, Target.id == Scan.target_id)
            .outerjoin(Asset, Asset.target_id == Target.id)
            .where(FindingCVE.cve_id == cve_id)
            .group_by(Target.id, Target.value, Target.target_type, Asset.id, Asset.name, Asset.environment, Asset.is_favorite)
        )
        if owner_id is not None:
            query = query.where(Scan.created_by == owner_id)

        rows = (await self.session.execute(query)).all()
        if not rows:
            return []

        results: list[AffectedAsset] = []
        for (
            target_id,
            target_value,
            target_type,
            first_detected,
            last_detected,
            finding_count,
            asset_id,
            asset_name,
            environment,
            is_favorite,
        ) in rows:
            latest = await self._latest_finding_for_target(cve_id, target_id, owner_id=owner_id)
            results.append(
                AffectedAsset(
                    target_id=target_id,
                    target_value=target_value,
                    target_type=target_type,
                    first_detected=first_detected,
                    last_detected=last_detected,
                    latest_scan_id=latest.scan_id,
                    latest_finding_confirmed=latest.confirmed,
                    finding_count=finding_count,
                    asset_id=asset_id,
                    asset_name=asset_name,
                    environment=environment,
                    is_favorite=is_favorite,
                )
            )
        return results

    async def _latest_finding_for_target(
        self, cve_id: uuid.UUID, target_id: uuid.UUID, *, owner_id: uuid.UUID | None
    ) -> Finding:
        query = (
            select(Finding)
            .join(FindingCVE, FindingCVE.finding_id == Finding.id)
            .join(Scan, Scan.id == Finding.scan_id)
            .where(FindingCVE.cve_id == cve_id, Scan.target_id == target_id)
            .order_by(Finding.created_at.desc())
            .limit(1)
        )
        if owner_id is not None:
            query = query.where(Scan.created_by == owner_id)
        result = await self.session.execute(query)
        return result.scalar_one()
