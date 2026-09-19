"""Scan module repository -- all `scan_modules` table access goes through here."""

from sqlalchemy import select

from app.models.scan_module import ScanModule
from app.repositories.base import BaseRepository


class ScanModuleRepository(BaseRepository[ScanModule]):
    model = ScanModule

    async def get_by_scan_and_name(self, scan_id, module_name: str) -> ScanModule | None:
        result = await self.session.execute(
            select(ScanModule).where(
                ScanModule.scan_id == scan_id, ScanModule.module_name == module_name
            )
        )
        return result.scalar_one_or_none()
