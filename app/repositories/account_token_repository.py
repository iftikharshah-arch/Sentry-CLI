"""
Account token repository -- all `account_tokens` table access goes
through here. Backs both Forgot Password's reset token and Profile
Management's email-change verification token (see
app/models/account_token.py's docstring for why one table/repository
covers both).
"""

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models.account_token import AccountToken, AccountTokenPurpose
from app.repositories.base import BaseRepository


def _hash_token(raw_token: str) -> str:
    """
    SHA-256, not Argon2 -- identical reasoning to
    RefreshTokenRepository.hash_token: these are high-entropy random
    values already, not passwords, so a fast deterministic hash is
    correct here and is what makes an indexed lookup-by-hash possible.
    """
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class AccountTokenRepository(BaseRepository[AccountToken]):
    model = AccountToken

    async def create(
        self,
        *,
        user_id: uuid.UUID,
        purpose: AccountTokenPurpose,
        ttl_minutes: int,
        metadata: dict | None = None,
    ) -> tuple[AccountToken, str]:
        """Returns (row, raw_token) -- the raw value is never persisted; the caller emails it and discards it."""
        raw_token = secrets.token_urlsafe(32)
        token = AccountToken(
            user_id=user_id,
            purpose=purpose.value,
            token_hash=_hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes),
            token_metadata=metadata,
        )
        await self.add(token)
        return token, raw_token

    async def get_valid_by_raw_token(self, raw_token: str, *, purpose: AccountTokenPurpose) -> AccountToken | None:
        """
        Returns the token row only if it exists, matches `purpose`, is
        unused, and is not expired. Single-use is enforced by the
        caller marking it used (see `mark_used`) inside the same
        transaction that acts on it -- never here, since a read-only
        lookup shouldn't have side effects.
        """
        result = await self.session.execute(
            select(AccountToken).where(
                AccountToken.token_hash == _hash_token(raw_token),
                AccountToken.purpose == purpose.value,
            ).with_for_update()
        )
        token = result.scalar_one_or_none()
        if token is None or token.is_used:
            return None
        if token.expires_at < datetime.now(timezone.utc):
            return None
        return token

    async def mark_used(self, token: AccountToken) -> None:
        token.used_at = datetime.now(timezone.utc)
        await self.session.flush()

    async def invalidate_all_for_user(self, user_id: uuid.UUID, *, purpose: AccountTokenPurpose) -> None:
        """
        Marks every still-valid token of `purpose` for this user as used,
        without needing the raw value -- called when a new token is
        issued (so an old, un-consumed reset link silently stops
        working once a newer one is requested) and after a successful
        reset (belt-and-suspenders in case more than one was ever
        outstanding).
        """
        now = datetime.now(timezone.utc)
        result = await self.session.execute(
            select(AccountToken).where(
                AccountToken.user_id == user_id,
                AccountToken.purpose == purpose.value,
                AccountToken.used_at.is_(None),
            )
        )
        for token in result.scalars():
            token.used_at = now
        await self.session.flush()
