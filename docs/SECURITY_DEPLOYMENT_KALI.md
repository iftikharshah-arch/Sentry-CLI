# Secure Linux and Kali deployment

## Standalone CLI on Kali

Use Python 3.11 or newer and an isolated environment:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip ca-certificates
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install '.[cli]'
vulnscan doctor
```

Run the scanner as an unprivileged user. Do not use `sudo vulnscan`.
Only scan systems for which you have explicit authorization.

Private laboratory ranges remain blocked unless the operator explicitly
sets `VULNSCAN_ALLOWED_TEST_RANGES`. Never enable that variable on a
multi-user internet-facing API. Cloud metadata addresses remain blocked
even when a broad laboratory range is configured.

## Multi-user API

Production startup requires:

- `ENVIRONMENT=production`
- a random `JWT_SECRET_KEY` of at least 32 bytes
- `DEBUG=false`
- explicit HTTPS frontend origins in `CORS_ALLOWED_ORIGINS`
- `EMAIL_PROVIDER=smtp` and a valid `SMTP_HOST`
- `UVICORN_WORKERS=1`

This release deliberately refuses multiple Uvicorn workers. Rate limits,
WebSocket tickets, and scan coordination are process-local. Scaling to
multiple workers requires a shared Redis-backed implementation first.

Apply migrations before starting the application:

```bash
alembic -c database/alembic.ini upgrade head
python -m app.db.seed
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

Terminate TLS at a hardened reverse proxy. Do not expose Uvicorn or
PostgreSQL directly to the internet. The supplied Compose configuration
binds both to `127.0.0.1` by default, drops Linux capabilities, enables
`no-new-privileges`, uses a read-only root filesystem, and supplies a
restricted temporary filesystem.

`/metrics`, OpenAPI, Swagger UI, and ReDoc are disabled by default in
production. Enable metrics only on an internal network-protected listener.

## Verification before release

```bash
python -m compileall -q app
pytest tests/unit
pytest tests/integration
pip-audit -r requirements.txt
bandit -r app -q
docker compose -f docker/docker-compose.yml config --quiet
docker build -f Dockerfile.cli -t vulnscan-cli .
docker run --rm --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges vulnscan-cli doctor
```

Use a dedicated disposable PostgreSQL database for integration tests.
Never point the test configuration at production data.
