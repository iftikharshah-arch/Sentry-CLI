# --- Builder stage ---
# Perf pass (Claude B): split into builder + runtime stages. The
# previous single-stage build kept build-essential, libpq-dev, and
# libffi-dev (compilers + headers) in the SHIPPED image forever, even
# though they're only needed once, at `pip install` time, to build
# wheels for any dependency without a prebuilt wheel for this platform.
# Compiling into an isolated venv here and copying just that venv into
# a clean runtime stage below cuts the final image size substantially
# and removes a compiler toolchain from the production attack surface,
# with no change to what actually runs.
#
# NOT built/tested in this environment -- this sandbox has no `docker`
# binary (same standing limitation already noted in
# backend/docker/docker-compose.yml's own header comment). Reviewed
# line-by-line against WeasyPrint's documented runtime deps and Debian
# package names; recommend a real `docker build` + `/health` +
# `POST /reports` (PDF path, exercises WeasyPrint) smoke test before
# merge -- see TRANSFER_PACKAGE.md.
FROM python:3.11-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Build-time only: compilers + dev headers for any dependency that
# needs to compile a C extension (argon2-cffi, cryptography, etc.).
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libpq-dev \
        libffi-dev \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# --- Runtime stage ---
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /app

# Runtime-only shared libraries -- no compilers, no -dev headers.
#
# libcairo2, libpango-1.0-0, libpangocairo-1.0-0, libgdk-pixbuf2.0-0,
# shared-mime-info: WeasyPrint's documented REQUIRED runtime deps
# ("can not be installed with pip and need to be installed from your
# platform's packages"). Unchanged from the previous single-stage
# Dockerfile.
#
# libpq5, libffi8: the RUNTIME (non-dev) counterparts of libpq-dev /
# libffi-dev above -- cffi-based packages (argon2-cffi, cryptography)
# and asyncpg's libpq-linked paths need the shared library present at
# import/run time, not just at compile time.
#
# fonts-dejavu-core: unchanged -- default font so rendered PDF text
# doesn't fall back to missing-glyph boxes.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libcairo2 \
        libpango-1.0-0 \
        libpangocairo-1.0-0 \
        libgdk-pixbuf2.0-0 \
        libpq5 \
        libffi8 \
        shared-mime-info \
        fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /bin/bash appuser

COPY --from=builder --chown=appuser:appuser /opt/venv /opt/venv
COPY --chown=appuser:appuser . .

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=3)" || exit 1

# UVICORN_WORKERS (Claude B / perf pass): opt-in multi-worker support
# for production, default unchanged at 1. Phase 1 architecture
# (ARCHITECTURE.md §6) assumes a single backend process for in-memory
# WebSocket state (app/websocket/manager.py's module-level singleton)
# -- raising this above 1 would split that state across processes and
# silently break WS broadcast for clients connected to a different
# worker. Left at 1 by default for exactly that reason; only raise it
# once/if a shared pub-sub backend (Redis, per that module's own
# docstring) replaces the in-memory manager.
ENV UVICORN_WORKERS=1
# Integration review (Claude E): `CMD uvicorn ... --workers ${UVICORN_WORKERS}`
# (shell form) would make /bin/sh PID 1 instead of uvicorn -- sh does
# not forward SIGTERM to its child by default, so `docker stop` would
# never signal uvicorn at all, wait out the full stop timeout, then
# SIGKILL it: no graceful shutdown, in-flight requests and open
# WebSocket connections dropped hard instead of closed cleanly. The
# original single-stage Dockerfile used exec-form CMD specifically to
# avoid this. `exec` inside a `sh -c` string replaces the shell
# process image with uvicorn (same PID), which restores correct
# signal handling while still letting the shell substitute
# ${UVICORN_WORKERS} before that replacement happens.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers ${UVICORN_WORKERS}"]
