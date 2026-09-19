"""
Alembic environment script.

Wired to pull the DB URL from application Settings so there's a single
source of truth for the connection string.

BUG-005 fix: `app.models` used to NOT be imported here, so
`Base.metadata` (used as `target_metadata` below) was always empty for
autogenerate purposes -- `alembic revision --autogenerate` would have
silently produced an empty migration despite 9 real tables existing,
because nothing had ever registered them onto Base.metadata in this
process. This is the same bug class already caught and fixed once in
tests/conftest.py (same root cause: importing the models module is
what populates SQLAlchemy's metadata registry, and nothing else does
it implicitly).
"""

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.ext.asyncio import async_engine_from_config

from app.config.settings import get_settings
from app.db.session import Base

# Populates Base.metadata with every table -- see module docstring
# (BUG-005). Required before target_metadata is used below.
import app.models  # noqa: F401,E402

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Use the same Settings resolution/default as the running application.
# The previous hard-coded fallback named a different database
# (vulnerability_scanner vs vulnscanner), making migrations fail on a
# correctly configured local installation whenever DATABASE_URL was unset.
config.set_main_option("sqlalchemy.url", get_settings().DATABASE_URL.get_secret_value())

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
