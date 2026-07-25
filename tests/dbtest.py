"""Shared Postgres test seam for the store-touching suites (Phase 8, BACKEND-01 / D-02).

Phase 8 moved persistence from JSON files to Postgres, so the suites that exercise REAL store
operations (devices, families, the audit log, the review queue) now need a database. The detection
and eval suites do NOT — they never call a store function and must keep running offline, which is
what protects the sacred `eval_harness.py` FPR gate from ever depending on a database.

Usage in a store-touching suite:

    import dbtest                                   # tests/ is sys.path[0] when run as a script

    def run() -> int:
        if not dbtest.available():
            return dbtest.skip("test_whatever")      # loud skip, exit 0
        dbtest.reset_schema()                        # pristine tables for this run
        ...

`available()` is False when FRAUDSAFE_DATABASE_URL is unset, and the suite SKIPS LOUDLY (prints why,
exits 0) rather than failing — a developer without a local Postgres is not blocked, but nobody can
mistake a skip for a pass. CI sets the env var against a real Postgres service, so these suites run
for real on every push and stay meaningful required checks.

Point it at a scratch database — `reset_schema()` DROPS every FraudSafe table:

    FRAUDSAFE_DATABASE_URL=postgresql+asyncpg://postgres:pw@localhost:5432/fraudsafe_test
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

URL_ENV = "FRAUDSAFE_DATABASE_URL"


class SkipTest(Exception):
    """Raised by @needs_db to mark a single test as skipped (not failed) with no database.

    Suites whose runner iterates `test_*` functions (tests/test_detection.py) catch this and print a
    `skip` line, so the DB-dependent cases stand out instead of silently vanishing into a pass.
    """


def available() -> bool:
    """True when a test database is configured."""
    return bool((os.environ.get(URL_ENV) or "").strip())


def needs_db(fn):
    """Mark a single test as requiring Postgres — skipped (loudly) when none is configured."""
    def wrapper(*a, **kw):
        if not available():
            raise SkipTest(f"needs {URL_ENV}")
        return fn(*a, **kw)
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    wrapper.__wrapped__ = fn
    wrapper.needs_db = True
    return wrapper


def skip(suite: str) -> int:
    """Print a loud, unmistakable skip notice and return the exit code to use (0)."""
    print(f"  SKIPPED {suite}: no {URL_ENV} configured — this suite exercises real store "
          f"operations and needs Postgres.")
    print(f"          Set {URL_ENV} (e.g. postgresql+asyncpg://postgres:pw@localhost:5432/"
          f"fraudsafe_test) to run it. CI always runs it against a Postgres service.")
    return 0


def reset_schema() -> None:
    """Drop and recreate every FraudSafe table so each run starts pristine.

    Uses the ORM metadata rather than Alembic for speed; `tests/test_store_postgres.py` separately
    proves the Alembic migration itself upgrades and downgrades cleanly, so the schema the app ships
    is still verified through the real migration path.
    """
    from backend import db, repository

    async def _go() -> None:
        engine = db.get_engine()
        assert engine is not None, "reset_schema() called without a configured database"
        async with engine.begin() as conn:
            await conn.run_sync(repository.Base.metadata.drop_all)
            await conn.run_sync(repository.Base.metadata.create_all)

    db.run_sync(_go)
