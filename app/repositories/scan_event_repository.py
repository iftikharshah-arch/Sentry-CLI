"""Persistence operations for live scan event replay."""
import uuid

from sqlalchemy import delete, func, select, text

from app.models.scan_event import ScanEvent
from app.repositories.base import BaseRepository


class ScanEventRepository(BaseRepository[ScanEvent]):
    model = ScanEvent

    async def append(self, scan_id: uuid.UUID, payload: dict, *, keep: int = 500) -> dict:
        # Serialize only event sequence allocation. Locking the parent Scan row
        # here can deadlock with the orchestrator, which publishes from a
        # separate session while its scan transaction is still active.
        await self.session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:scan_id))"),
            {"scan_id": str(scan_id)},
        )
        result = await self.session.execute(select(func.coalesce(func.max(ScanEvent.sequence), 0)).where(ScanEvent.scan_id == scan_id))
        sequence = int(result.scalar_one()) + 1
        persisted = {**payload, "event_sequence": sequence}
        self.session.add(ScanEvent(scan_id=scan_id, sequence=sequence, payload=persisted))
        await self.session.flush()
        cutoff = sequence - keep
        if cutoff > 0:
            await self.session.execute(delete(ScanEvent).where(ScanEvent.scan_id == scan_id, ScanEvent.sequence <= cutoff))
        await self.session.commit()
        return persisted

    async def after(self, scan_id: uuid.UUID, sequence: int, *, limit: int = 500) -> list[dict]:
        result = await self.session.execute(
            select(ScanEvent.payload)
            .where(ScanEvent.scan_id == scan_id, ScanEvent.sequence > sequence)
            .order_by(ScanEvent.sequence.asc())
            .limit(limit)
        )
        return list(result.scalars().all())
