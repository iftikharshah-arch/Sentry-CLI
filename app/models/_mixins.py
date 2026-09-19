"""
Shared model building blocks.

Not part of DATABASE_SCHEMA.md itself — this is implementation
plumbing so every model doesn't repeat the same UUID PK boilerplate.
Column names/types on each concrete model still match the schema doc
exactly.
"""

import uuid

from sqlalchemy import UUID, text
from sqlalchemy.orm import Mapped, mapped_column


class UUIDPrimaryKeyMixin:
    """
    DATABASE_SCHEMA.md specifies `default gen_random_uuid()` (a DB-level
    default, via the pgcrypto extension) rather than an app-side default —
    honoring that literally so the migration matches the spec exactly.
    See alembic/versions/0001_initial_schema.py for the pgcrypto
    extension setup this depends on.
    """

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
    )
