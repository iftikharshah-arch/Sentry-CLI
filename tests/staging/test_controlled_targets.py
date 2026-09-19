import pytest
from httpx import ASGITransport, AsyncClient

from tests.staging.controlled_targets import negative_app, positive_app


@pytest.mark.asyncio
async def test_positive_and_negative_targets_remain_distinguishable():
    async with AsyncClient(transport=ASGITransport(app=positive_app), base_url="http://positive") as positive:
        sql = await positive.get("/", params={"q": "'"})
        env = await positive.get("/.env")
        redirect = await positive.get("/redirect", params={"next": "https://example.invalid/probe"}, follow_redirects=False)
        listing = await positive.get("/listing/")

    async with AsyncClient(transport=ASGITransport(app=negative_app), base_url="http://negative") as negative:
        safe_sql = await negative.get("/", params={"q": "'"})
        missing_env = await negative.get("/.env")
        safe_redirect = await negative.get("/redirect", params={"next": "https://example.invalid/probe"}, follow_redirects=False)
        blocked_listing = await negative.get("/listing/")

    assert sql.status_code == 500 and "PostgreSQL syntax error" in sql.text
    assert safe_sql.status_code == 200 and "PostgreSQL syntax error" not in safe_sql.text
    assert env.status_code == 200 and missing_env.status_code == 404
    assert redirect.headers["location"].startswith("https://example.invalid")
    assert safe_redirect.headers["location"] == "/safe"
    assert "Index of" in listing.text and blocked_listing.status_code == 403
