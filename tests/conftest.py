"""
Shared pytest fixtures.

Provides an isolated Settings instance, an httpx AsyncClient bound to
the FastAPI app, and an async DB session/engine pointed at a test
database. No fixtures here assume a schema or specific models — once
Claude A's DATABASE_SCHEMA.md exists and models are implemented,
model-specific factory fixtures should go in tests/conftest.py or a
per-domain conftest, not be invented here.
"""

# Postponed annotation evaluation -- required by the DB-stack-optional
# import guard immediately below (see Gatekeeper Tier-1 fix note): the
# DB-fixture return-type annotations (AsyncEngine, AsyncSession, ...)
# must not be evaluated at function-definition time when the
# sqlalchemy import itself was skipped, or defining the fixtures at
# all would raise NameError before pytest even gets to decide whether
# any test needs them.
from __future__ import annotations

from collections.abc import AsyncGenerator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.config.settings import Settings, get_settings

# Gatekeeper Tier-1 fix (see HANDOFF_gatekeeper_tier1_verification.md,
# Finding #6): this whole block used to be unconditional module-level
# imports. That meant `pytest tests/unit/` couldn't even start
# collecting -- not just DB-backed tests failing, the entire run
# refusing to begin -- for anyone who installed `pip install .[cli]`
# (the documented, scanner-only install command) without also
# installing the full requirements.txt (fastapi/sqlalchemy/etc.),
# even though the vast majority of tests/unit/ (every scanner-engine
# test) needs none of this. Made optional: DB-backed fixtures below
# now skip cleanly with a clear reason instead of crashing collection
# for every test in the suite.
try:
    from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

    from app.db.session import Base, get_db_session, get_session_factory
    from app.main import create_app

    # Populates Base.metadata with every table. Required before
    # create_all/drop_all below -- without this import, metadata is
    # empty and test_engine silently creates zero tables.
    import app.models  # noqa: F401,E402

    _DB_STACK_AVAILABLE = True
    _DB_STACK_IMPORT_ERROR: Exception | None = None
except ImportError as _exc:  # pragma: no cover - exercised by omission
    _DB_STACK_AVAILABLE = False
    _DB_STACK_IMPORT_ERROR = _exc


@pytest.fixture(autouse=True)
def _reset_rate_limiters():
    """
    Autouse: the login/change-password/refresh/scan-creation rate
    limiters (app/core/rate_limit.py) are in-process singletons with no
    per-test reset of their own -- without this, tests that log in (or
    hit any route sharing a limiter) enough times within one pytest
    process trip 429s in later, unrelated tests, flakily and
    order-dependently. See `_SlidingWindowLimiter.reset`'s docstring.
    """
    from app.core.rate_limit import reset_all_rate_limiters

    reset_all_rate_limiters()
    yield
    reset_all_rate_limiters()


@pytest.fixture(scope="session")
def test_settings() -> Settings:
    """
    Settings overridden for the test environment. Reads from
    `.env.test` if present via the same Settings mechanism, with a
    safe in-memory-friendly default DATABASE_URL for SQLite-free
    Postgres test runs (adjust once CI infra is defined).
    """
    return Settings(
        ENVIRONMENT="testing",
        DEBUG=True,
        JWT_SECRET_KEY="test-secret-key-not-for-production",
        LOG_JSON=False,
        DATABASE_URL="postgresql+asyncpg://postgres:postgres@localhost:5432/vulnscanner_test",
    )


@pytest_asyncio.fixture
async def test_engine(test_settings: Settings) -> AsyncGenerator[AsyncEngine, None]:
    if not _DB_STACK_AVAILABLE:
        pytest.skip(f"DB stack (sqlalchemy/fastapi) not installed: {_DB_STACK_IMPORT_ERROR}")
    engine = create_async_engine(test_settings.DATABASE_URL.get_secret_value(), future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def db_session(test_engine: AsyncEngine) -> AsyncGenerator[AsyncSession, None]:
    session_factory = async_sessionmaker(bind=test_engine, expire_on_commit=False)
    async with session_factory() as session:
        yield session
        await session.rollback()


@pytest_asyncio.fixture
async def admin_user(db_session: AsyncSession):
    from app.models.user import User
    from app.security.passwords import hash_password

    user = User(
        username="testadmin",
        email="testadmin@example.com",
        password_hash=hash_password("correct-horse-battery-staple"),
        # 'admin' was Phase 1's only role value; the IAM/RBAC migration
        # (0005_iam_rbac_and_audit) maps every existing 'admin' row to
        # 'super_admin' as its closest equivalent, and 'admin' itself is
        # no longer a recognized value once app.security.roles.Role is
        # the source of truth -- role_has_permission("admin", ...) would
        # return False for every permission (see roles.py's own
        # docstring: unknown role strings return False, not raise). Kept
        # in sync with that same equivalence so this fixture (used
        # throughout the existing suite for "the" authenticated user)
        # keeps having full access rather than silently losing it.
        role="super_admin",
    )
    db_session.add(user)
    await db_session.flush()
    return user


@pytest_asyncio.fixture
async def standard_user(db_session: AsyncSession):
    """A second, distinct user with the least-privileged role -- for RBAC
    tests that need "someone who is NOT admin_user and owns nothing"."""
    from app.models.user import User
    from app.security.passwords import hash_password

    user = User(
        username="teststandard",
        email="teststandard@example.com",
        password_hash=hash_password("correct-horse-battery-staple"),
        role="standard_user",
    )
    db_session.add(user)
    await db_session.flush()
    return user


@pytest_asyncio.fixture
async def security_analyst_user(db_session: AsyncSession):
    """Has view_all_scans + control_any_scan, but not manage_users/view_audit_log."""
    from app.models.user import User
    from app.security.passwords import hash_password

    user = User(
        username="testanalyst",
        email="testanalyst@example.com",
        password_hash=hash_password("correct-horse-battery-staple"),
        role="security_analyst",
    )
    db_session.add(user)
    await db_session.flush()
    return user


@pytest_asyncio.fixture
async def auditor_user(db_session: AsyncSession):
    """Has view_all_scans but deliberately NOT control_any_scan -- the
    read-only role IAM_AND_RBAC.md's design intent depends on."""
    from app.models.user import User
    from app.security.passwords import hash_password

    user = User(
        username="testauditor",
        email="testauditor@example.com",
        password_hash=hash_password("correct-horse-battery-staple"),
        role="auditor",
    )
    db_session.add(user)
    await db_session.flush()
    return user


def _auth_headers_for(user) -> dict[str, str]:
    from app.security.tokens import create_access_token

    token = create_access_token(subject=str(user.id))
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def auth_headers(admin_user) -> dict[str, str]:
    """
    Mints a valid access token directly instead of performing a real
    HTTP login round-trip. Doing the login via `client.post(...)`
    inside an *async fixture* (rather than inside the test body) is
    what caused "Future attached to a different loop" errors across
    the suite -- pytest-asyncio drives async fixture setup via a
    separate `event_loop.run_until_complete()` call, distinct from
    how the test body itself is executed, and chaining fixtures that
    each make I/O calls compounds the mismatch. create_access_token
    needs no DB/event-loop-sensitive I/O, so a plain sync fixture
    sidesteps the whole problem. The real login flow itself is still
    covered end-to-end by tests/integration/test_auth.py.
    """
    return _auth_headers_for(admin_user)


@pytest.fixture
def standard_user_headers(standard_user) -> dict[str, str]:
    return _auth_headers_for(standard_user)


@pytest.fixture
def security_analyst_headers(security_analyst_user) -> dict[str, str]:
    return _auth_headers_for(security_analyst_user)


@pytest.fixture
def auditor_headers(auditor_user) -> dict[str, str]:
    return _auth_headers_for(auditor_user)


@pytest_asyncio.fixture
async def client(test_settings: Settings, test_engine: AsyncEngine, db_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_db_session] = lambda: db_session

    # Background scan orchestration opens its own session (it outlives
    # the request). Point it at the same test engine, not the real
    # AsyncSessionLocal -- see get_session_factory's docstring.
    test_session_factory = async_sessionmaker(bind=test_engine, expire_on_commit=False)
    app.dependency_overrides[get_session_factory] = lambda: test_session_factory

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac

    app.dependency_overrides.clear()


async def async_noop_revalidate(target_value: str) -> None:
    """
    Shared mock for app.engine.security.target_validation.revalidate_before_connect
    in scanner unit tests. That function became `async def` when the
    blocking-DNS-in-event-loop bug was fixed (Claude A's code review) --
    every scanner test that used to monkeypatch it with a plain
    `lambda v: None` needs an awaitable replacement instead, or
    `await revalidate_before_connect(...)` inside the scanner raises
    `TypeError: object NoneType can't be used in 'await' expression`.
    """
    return None
