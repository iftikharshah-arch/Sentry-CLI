"""
Database engine/session plumbing.

Connection setup only. Models, tables, and schema now exist per
DATABASE_SCHEMA.md and live in app/models/ and app/repositories/;
this module stays scoped to engine/session plumbing so that ownership
split stays clean.
"""

from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.config.settings import get_settings


class Base(DeclarativeBase):
    """
    Shared declarative base for future ORM models.

    Intentionally empty. Table definitions belong to whoever implements
    against the approved DATABASE_SCHEMA.md, not to this bootstrap file.
    """


def create_engine() -> AsyncEngine:
    settings = get_settings()
    return create_async_engine(
        settings.DATABASE_URL.get_secret_value(),
        echo=settings.DATABASE_ECHO,
        pool_size=settings.DATABASE_POOL_SIZE,
        max_overflow=settings.DATABASE_MAX_OVERFLOW,
        # Perf pass (Claude B): validate pooled connections before reuse
        # and recycle them periodically, so a connection Postgres (or an
        # intermediary) has silently closed doesn't surface as a request
        # failure. Pure pool-health config -- no query/schema change.
        pool_pre_ping=settings.DATABASE_POOL_PRE_PING,
        pool_recycle=settings.DATABASE_POOL_RECYCLE_SECONDS,
        future=True,
    )


engine: AsyncEngine = create_engine()

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding a request-scoped async session."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """
    FastAPI dependency returning the session FACTORY (not a session)
    for code paths that need to open their own session outside the
    request lifecycle -- specifically, background scan orchestration
    (see app/api/v1/scans.py), which cannot reuse the request-scoped
    session because it outlives the request/response cycle.

    Routing this through a dependency (rather than importing the
    module-level AsyncSessionLocal directly) means tests can override
    it the same way they override get_db_session, so background tasks
    started during a test actually hit the test database instead of
    silently falling back to whatever DATABASE_URL was active at
    process import time.
    """
    return AsyncSessionLocal
