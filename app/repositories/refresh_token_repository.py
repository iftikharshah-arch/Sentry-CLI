"""
Refresh token repository.

Tokens are stored as hashes only, per DATABASE_SCHEMA.md §3
`refresh_tokens.token_hash` -- never the raw token. Lookups hash the
incoming token and match on that.
"""

import hashlib
import uuid
from datetime import datetime, timezone

from sqlalchemy import select

from app.models.refresh_token import RefreshToken
from app.repositories.base import BaseRepository


def hash_token(raw_token: str) -> str:
    """
    SHA-256 hash for refresh token storage/lookup.

    Not Argon2: refresh tokens are already high-entropy random values
    (unlike passwords), so a fast, deterministic hash is appropriate
    here and is what makes an indexed equality lookup possible at all.
    Argon2's per-hash random salt would make lookup-by-hash impossible.
    """
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class RefreshTokenRepository(BaseRepository[RefreshToken]):
    model = RefreshToken

    async def get_valid_by_raw_token(self, raw_token: str) -> RefreshToken | None:
        token_hash = hash_token(raw_token)
        result = await self.session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash).with_for_update()
        )
        token = result.scalar_one_or_none()

        if token is None:
            return None
        if token.revoked:
            return None
        if token.expires_at < datetime.now(timezone.utc):
            return None

        return token

    async def get_by_raw_token_regardless_of_validity(self, raw_token: str) -> RefreshToken | None:
        """
        KI-003: unlike get_valid_by_raw_token, does not filter out a
        revoked or expired token -- returns it anyway, or None if the
        hash genuinely doesn't exist at all. Callers use this to
        distinguish "never existed" from "found but already revoked",
        which get_valid_by_raw_token collapses into the same None
        either way. That distinction matters: a revoked token being
        presented again specifically means someone has a copy of a
        token the legitimate user has already rotated past -- the
        pattern of a stolen-and-replayed token, not just an expired
        session (see AuthService.refresh's use of this).
        """
        token_hash = hash_token(raw_token)
        result = await self.session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        )
        return result.scalar_one_or_none()

    async def revoke(self, token: RefreshToken) -> None:
        token.revoked = True
        await self.session.flush()

    async def revoke_all_for_user(self, user_id: uuid.UUID) -> None:
        result = await self.session.execute(
            select(RefreshToken).where(
                RefreshToken.user_id == user_id, RefreshToken.revoked.is_(False)
            )
        )
        for token in result.scalars():
            token.revoked = True
        await self.session.flush()

    async def list_active_for_user(self, user_id: uuid.UUID) -> list[RefreshToken]:
        """
        "Active sessions" (GET /auth/sessions) -- every non-revoked,
        non-expired refresh token for this user. A refresh token *is*
        a session in this architecture (ADR-0004): there is no separate
        sessions table, so this listing is a filtered view of
        `refresh_tokens`, newest first.
        """
        result = await self.session.execute(
            select(RefreshToken)
            .where(
                RefreshToken.user_id == user_id,
                RefreshToken.revoked.is_(False),
                RefreshToken.expires_at > datetime.now(timezone.utc),
            )
            .order_by(RefreshToken.created_at.desc())
        )
        return list(result.scalars().all())

    async def get_by_id_for_user(self, token_id: uuid.UUID, *, user_id: uuid.UUID) -> RefreshToken | None:
        """Ownership-scoped lookup for DELETE /auth/sessions/{id} -- a user may only revoke their own session."""
        result = await self.session.execute(
            select(RefreshToken).where(RefreshToken.id == token_id, RefreshToken.user_id == user_id)
        )
        return result.scalar_one_or_none()

    async def touch_last_used(self, token: RefreshToken) -> None:
        token.last_used_at = datetime.now(timezone.utc)
        await self.session.flush()
