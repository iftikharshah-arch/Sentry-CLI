"""Password history repository -- all `password_history` table access goes through here."""

import uuid

from sqlalchemy import delete, select

from app.models.password_history import PasswordHistory
from app.repositories.base import BaseRepository
from app.security.passwords import verify_password


class PasswordHistoryRepository(BaseRepository[PasswordHistory]):
    model = PasswordHistory

    async def list_recent_hashes(self, user_id: uuid.UUID, *, limit: int) -> list[str]:
        result = await self.session.execute(
            select(PasswordHistory.password_hash)
            .where(PasswordHistory.user_id == user_id)
            .order_by(PasswordHistory.created_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())

    async def is_reused(self, user_id: uuid.UUID, *, candidate_password: str, history_size: int) -> bool:
        """True if `candidate_password` matches any of the user's last `history_size` password hashes."""
        for old_hash in await self.list_recent_hashes(user_id, limit=history_size):
            if verify_password(candidate_password, old_hash):
                return True
        return False

    async def record(self, user_id: uuid.UUID, *, password_hash: str, keep: int) -> None:
        """
        Adds `password_hash` to the user's history, then prunes anything
        beyond the most recent `keep` rows -- history_size is a rolling
        window, not an ever-growing log (this is a security control, not
        an audit trail; see the model's docstring for that distinction).
        """
        await self.add(PasswordHistory(user_id=user_id, password_hash=password_hash))

        keep_ids_result = await self.session.execute(
            select(PasswordHistory.id)
            .where(PasswordHistory.user_id == user_id)
            .order_by(PasswordHistory.created_at.desc())
            .limit(keep)
        )
        keep_ids = [row[0] for row in keep_ids_result.all()]
        if keep_ids:
            await self.session.execute(
                delete(PasswordHistory).where(
                    PasswordHistory.user_id == user_id, PasswordHistory.id.not_in(keep_ids)
                )
            )
