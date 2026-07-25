"""Alembic environment — drives migrations against the async engine (Phase 8, BACKEND-01).

The URL comes from FRAUDSAFE_DATABASE_URL via `backend.db.database_url()`, which is the SAME seam
(and the same postgres:// -> postgresql+asyncpg:// normalization) the application uses, so a
migration can never run against a different database than the app. No credentials live in
alembic.ini.
"""
from __future__ import annotations

import asyncio
import os
import sys
from logging.config import fileConfig

from alembic import context
from sqlalchemy.ext.asyncio import create_async_engine

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend import db as _db              # noqa: E402  (path set above)
from backend.repository import Base        # noqa: E402  — the SSOT for the schema

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _url() -> str:
    url = _db.database_url()
    if not url:
        raise SystemExit(
            f"{_db.ENV_URL} is not set — Alembic has no database to migrate. "
            "Set it to your Postgres URL, e.g. "
            "postgresql+asyncpg://postgres:pw@localhost:5432/fraudsafe"
        )
    return url


def run_migrations_offline() -> None:
    """Emit SQL to stdout without connecting (`alembic upgrade head --sql`)."""
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True,
                      dialect_opts={"paramstyle": "named"}, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


def _do_run_migrations(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


async def _run_async_migrations() -> None:
    engine = create_async_engine(_url(), echo=False, pool_pre_ping=True)
    try:
        async with engine.connect() as connection:
            await connection.run_sync(_do_run_migrations)
            await connection.commit()
    finally:
        await engine.dispose()


def run_migrations_online() -> None:
    asyncio.run(_run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
