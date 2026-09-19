"""Paired positive/negative HTTP targets for scanner staging verification.

These applications contain deliberate, harmless response patterns. Bind them
to loopback/private CI networking only; they are test fixtures, not services.
"""

from html import escape

from fastapi import FastAPI, Query
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse

positive_app = FastAPI(title="VScan controlled positive target")
negative_app = FastAPI(title="VScan controlled negative target")


@positive_app.get("/", response_class=HTMLResponse)
async def positive_root(q: str = Query(default="")):
    if "'" in q:
        return HTMLResponse("PostgreSQL syntax error at or near supplied input", status_code=500)
    return HTMLResponse(f"<html><body>{q}</body></html>")


@negative_app.get("/", response_class=HTMLResponse)
async def negative_root(q: str = Query(default="")):
    return HTMLResponse(f"<html><body>{escape(q)}</body></html>")


@positive_app.get("/.env", response_class=PlainTextResponse)
async def positive_env():
    return "APP_ENV=staging\nDATABASE_URL=postgresql://example.invalid/test"


@negative_app.get("/.env", response_class=PlainTextResponse, status_code=404)
async def negative_env():
    return "Not found"


@positive_app.get("/redirect")
async def positive_redirect(next: str):
    return RedirectResponse(next, status_code=302)


@negative_app.get("/redirect")
async def negative_redirect(next: str):
    return RedirectResponse("/safe", status_code=302)


@positive_app.get("/listing/", response_class=HTMLResponse)
async def positive_listing():
    return "<html><title>Index of /listing</title><a href='../'>Parent Directory</a></html>"


@negative_app.get("/listing/", response_class=PlainTextResponse, status_code=403)
async def negative_listing():
    return "Forbidden"
