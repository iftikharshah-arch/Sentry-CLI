# Backend Installation Guide (Local Development)

For deploying to a real environment, see `DEPLOYMENT_GUIDE.md` instead. This guide is for running the backend directly on a development machine, without Docker — the same setup used throughout this project's actual development and testing, and the basis for every "executed" claim in `RELEASE_READINESS_REPORT.md`.

---

## 1. Prerequisites

- Python 3.11+ (the `Dockerfile` uses 3.11; this has also been extensively run and tested under 3.12 with no compatibility issues found — no Python 3.12-only syntax exists anywhere in the codebase, checked directly).
- PostgreSQL 16 (or a recent compatible version) reachable from your machine.
- `pip`.

## 2. Set up a virtual environment

```bash
cd backend/
python3 -m venv venv
source venv/bin/activate   # or venv\Scripts\activate on Windows
pip install --upgrade pip
```

## 3. Install dependencies

```bash
pip install -r requirements.txt
```

**Note on PDF generation:** WeasyPrint (used for PDF reports) needs native system libraries beyond what `pip install` provides — Cairo, Pango, GdkPixbuf. On Debian/Ubuntu:

```bash
sudo apt-get install -y libcairo2 libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf2.0-0 libffi-dev shared-mime-info fonts-dejavu-core
```

On macOS: `brew install cairo pango gdk-pixbuf libffi`. Without these, `pip install weasyprint` succeeds, but PDF generation crashes at runtime the first time it's actually used — confirmed directly during this project's release-hardening pass, and the reason the `Dockerfile` explicitly installs these (see `DEPLOYMENT_GUIDE.md`).

**Note on `pydyf`:** `requirements.txt` pins `pydyf<0.11.0` specifically. This is required — `weasyprint`'s own dependency spec doesn't upper-bound `pydyf`, and versions `0.11.0+` have a breaking API change that crashes PDF generation outright (`AttributeError: 'super' object has no attribute 'transform'`; a real, confirmed upstream issue, Kozea/WeasyPrint#2620). Do not remove or loosen this pin without re-testing PDF generation.

## 4. Set up PostgreSQL

```bash
createdb vulnscanner          # or vulnscanner_test for running the test suite
```

## 5. Configure environment variables

```bash
cp ../configuration/.env.example .env
```

Edit `.env` — at minimum, set `JWT_SECRET_KEY` to something real (even for local dev; a placeholder is fine as long as `ENVIRONMENT` isn't `production` — see `DEPLOYMENT_GUIDE.md` §2 for the production requirements). The default `DATABASE_URL` in `.env.example` assumes a local Postgres on the default port with `postgres`/`postgres` credentials — adjust to match your actual local setup.

## 6. Run migrations

```bash
cd ../database
DATABASE_URL="postgresql+asyncpg://postgres:postgres@localhost:5432/vulnscanner" \
JWT_SECRET_KEY="local-dev-secret" \
PYTHONPATH=../backend alembic upgrade head
```

This has been run and verified repeatedly against a real database throughout this project — including a full round-trip (`upgrade head` → `downgrade base` → `upgrade head` again) with zero errors, and `alembic check` reporting zero drift between the models and the migration history.

## 7. Seed an admin user (optional, for local login testing)

```bash
cd ../backend
ADMIN_USERNAME=admin ADMIN_PASSWORD=change-me-locally ADMIN_EMAIL=admin@example.com \
python -m app.db.seed
```

## 8. Run the application

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

`--reload` is appropriate here — this is the local-dev-only invocation. (Contrast with `DEPLOYMENT_GUIDE.md`, where `--reload` was specifically removed from the base Docker Compose file for being unsuitable in a real deployment.)

Visit `http://localhost:8000/docs` for the interactive API documentation (Swagger UI) — this path gets a deliberately relaxed Content-Security-Policy so its own CDN-loaded JS/CSS actually works, rather than the strict `default-src 'none'` applied to every other response (see `ThreatModel.md` §7).

## 9. Run the test suite

```bash
createdb vulnscanner_test   # separate DB from the dev one above
cd tests/
PYTHONPATH=../backend pytest -c pytest.ini --rootdir=..
```

The full suite (`tests/unit` + `tests/integration`) takes roughly 2-2.5 minutes and requires the real `vulnscanner_test` database — this project's test suite does not mock the database layer; everything runs against real PostgreSQL. Expect **276 passed** (216 unit, 60 integration) on a clean run, per the state as of the release-engineering pass — re-run `alembic upgrade head` against `vulnscanner_test` first if starting from a database that doesn't already have the schema (some of the integration test fixtures create their own schema per-test and don't require this, but it's a safe first step regardless).

For a coverage report:

```bash
PYTHONPATH=../backend pytest -c pytest.ini --rootdir=.. --cov=../backend/app --cov-report=term-missing
```

## 10. Common issues

| Symptom | Likely cause |
|---|---|
| `RuntimeError: JWT_SECRET_KEY must be set...` on startup | `ENVIRONMENT=production` is set but `JWT_SECRET_KEY` is still the placeholder or under 32 characters. Set a real one, or unset `ENVIRONMENT`/set it to something other than `production` for local dev. |
| `RuntimeError: DEBUG=true in production` | Same idea — `ENVIRONMENT=production` with `DEBUG=true` (the `.env.example` default). Set `DEBUG=false` for anything claiming to be production. |
| PDF generation crashes with `OSError: no library called "cairo" was found` | Missing WeasyPrint system libraries — see §3 above. |
| PDF generation crashes with `AttributeError: 'super' object has no attribute 'transform'` | `pydyf` got upgraded past `0.11.0` somehow, undoing the pin in `requirements.txt`. Reinstall with `pip install "pydyf<0.11.0"`. |
| Tests hang or fail with `RuntimeError: ... attached to a different loop` | If you've modified `tests/conftest.py`'s fixtures — this project deliberately avoids `starlette.middleware.base.BaseHTTPMiddleware` and any pattern that mixes a sync `TestClient` with async DB fixtures bound to a different event loop, both confirmed real sources of exactly this error during earlier development. |
