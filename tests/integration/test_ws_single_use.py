"""
WS-ticket single-use enforcement, tested through the real WebSocket
handshake -- directly answers Claude C's flagged concern ("confirm the
ws-ticket single-use enforcement actually rejects a reused ticket --
easy to get wrong on a first implementation").

TOOLING NOTE: httpx.AsyncClient (used everywhere else in this suite)
does not support the WebSocket protocol at all. This uses
starlette.testclient.TestClient instead, which is sync and manages
its own event loop per request. Mixing a sync TestClient with this
project's async (pytest-asyncio) DB fixtures is a known source of
"attached to a different event loop" errors -- confirmed here, and
fixed by giving TestClient's own requests a dedicated, request-scoped
session bound to test_engine (see sync_test_client below) rather than
sharing the outer async db_session fixture across the thread/loop
boundary.
"""

import asyncio
import uuid

import pytest

from app.config.settings import get_settings
from app.db.session import get_db_session, get_session_factory
from app.main import create_app
from app.models.target import Target
from app.models.user import User
from app.security.passwords import hash_password


@pytest.fixture
def sync_test_client(test_settings):
    """
    Separate from the `client` fixture in conftest.py (that one is an
    async httpx.AsyncClient and cannot open a WebSocket at all).

    Deliberately does NOT reuse the outer test's `db_session`/
    `test_engine` fixtures for request handling. TestClient runs every
    request through its own background thread with its own event loop
    (an anyio BlockingPortal), so anything created against the outer
    (pytest-asyncio) loop -- including `test_engine` itself, whose
    connection pool carries loop affinity from creation time, not just
    individual sessions opened from it -- produces "Future attached to
    a different loop" errors the moment a query runs. The fix is to
    build a dedicated engine *lazily*, the first time it's actually
    needed inside a request. By then we're already executing inside
    TestClient's portal thread/loop, so the pool binds to the correct
    loop instead of the outer test's.
    """
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from starlette.testclient import TestClient

    lazy: dict = {}

    def _ensure_factory():
        if "factory" not in lazy:
            engine = create_async_engine(test_settings.DATABASE_URL.get_secret_value(), future=True)
            lazy["engine"] = engine
            lazy["factory"] = async_sessionmaker(bind=engine, expire_on_commit=False)
        return lazy["factory"]

    async def _get_request_scoped_session():
        factory = _ensure_factory()
        async with factory() as session:
            try:
                yield session
            except Exception:
                await session.rollback()
                raise

    app = create_app()
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_db_session] = _get_request_scoped_session
    app.dependency_overrides[get_session_factory] = _ensure_factory

    with TestClient(app) as tc:
        yield tc

    app.dependency_overrides.clear()

    # Dispose the lazily-created engine (see _ensure_factory above) --
    # previously never closed, leaking an asyncpg connection pool per
    # test that used this fixture. The engine's connections are bound
    # to TestClient's portal thread/loop, which is already closed by
    # the time we get here, so disposal needs its own fresh loop rather
    # than the outer (pytest-asyncio) test loop.
    if "engine" in lazy:
        asyncio.run(lazy["engine"].dispose())


class TestWSTicketSingleUseEnforcement:
    @pytest.mark.asyncio
    async def test_reused_ticket_is_rejected_on_second_connection_attempt(
        self, sync_test_client, db_session
    ):
        # Seed a user and target directly (this test exercises the WS
        # layer, not the full auth/target HTTP flow already covered
        # elsewhere).
        user = User(
            username="wstest", email="wstest@example.com",
            password_hash=hash_password("pw"), role="admin",
        )
        db_session.add(user)
        await db_session.flush()

        target = Target(value="8.8.8.8", target_type="ip", created_by=user.id)
        db_session.add(target)
        await db_session.flush()
        await db_session.commit()

        login = sync_test_client.post(
            "/api/v1/auth/login", json={"username": "wstest", "password": "pw"}
        )
        access_token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {access_token}"}

        scan_response = sync_test_client.post(
            "/api/v1/scans", json={"target_id": str(target.id)}, headers=headers
        )
        scan_id = scan_response.json()["id"]

        ticket_response = sync_test_client.post(f"/api/v1/scans/{scan_id}/ws-ticket", headers=headers)
        ticket = ticket_response.json()["ticket"]

        # First connection: ticket should be valid and get consumed.
        with sync_test_client.websocket_connect(f"/api/v1/scans/{scan_id}/ws?ticket={ticket}") as ws1:
            pass  # connection succeeding (no exception) is the assertion

        # Second connection attempt with the SAME ticket: must be
        # rejected -- this is the exact behavior Claude C asked to be
        # verified, not just assumed from the unit-level ticket store
        # tests (which don't exercise the real route/handshake).
        with pytest.raises(Exception):
            with sync_test_client.websocket_connect(f"/api/v1/scans/{scan_id}/ws?ticket={ticket}"):
                pass  # should not get here -- reused ticket must be rejected

    @pytest.mark.asyncio
    async def test_missing_ticket_is_rejected(self, sync_test_client, db_session):
        user = User(
            username="wstest2", email="wstest2@example.com",
            password_hash=hash_password("pw"), role="admin",
        )
        db_session.add(user)
        await db_session.flush()
        target = Target(value="8.8.4.4", target_type="ip", created_by=user.id)
        db_session.add(target)
        await db_session.flush()
        await db_session.commit()

        login = sync_test_client.post(
            "/api/v1/auth/login", json={"username": "wstest2", "password": "pw"}
        )
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        scan_response = sync_test_client.post(
            "/api/v1/scans", json={"target_id": str(target.id)}, headers=headers
        )
        scan_id = scan_response.json()["id"]

        with pytest.raises(Exception):
            with sync_test_client.websocket_connect(f"/api/v1/scans/{scan_id}/ws"):
                pass
