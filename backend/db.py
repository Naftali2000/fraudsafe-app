"""Async database seam: the engine/session factory behind backend.store (Phase 8, BACKEND-01).

The JSON-file store became Postgres, but the `store.py` interface did NOT change — this module is
the seam that makes that possible. It owns exactly three things:

  • the async SQLAlchemy engine, built LAZILY from FRAUDSAFE_DATABASE_URL;
  • the async_sessionmaker every repository call opens a session from;
  • `run_sync()`, which drives an async repository coroutine from FraudSafe's SYNCHRONOUS callers.

Why run_sync (and not "just make the handlers async"): every FastAPI handler in backend/main.py is a
plain `def` (a deliberate, load-bearing convention — see CLAUDE.md "Endpoints ... defined as plain
def (sync) handlers"), and store.py is called synchronously from those handlers, from tools/, and
from tests. Converting the whole request path to async would be a far larger, riskier change than
the persistence swap this phase is scoped to. So the async engine is driven from a dedicated
background event loop on its own thread, and sync callers block on the result. One loop, one thread,
created once — the engine's connection pool lives entirely inside it, which is exactly what asyncpg
requires (its connections are bound to the loop that created them).

The FRAUDSAFE_DATABASE_URL seam is also the test-isolation boundary (08-CONTEXT D-02): when the env
var is UNSET this module is completely inert — `configured()` is False and NO engine, thread, or
connection is ever created. That is what keeps the detection/eval suite (eval_harness.py,
test_detection.py, test_corroboration.py …) database-free and offline, so the sacred FPR gate never
needs a Postgres to run.

Env:
  FRAUDSAFE_DATABASE_URL — SQLAlchemy async URL, e.g. postgresql+asyncpg://user:pw@host:5432/db
                           (a bare postgres://... or postgresql://... URL — what Render hands you —
                           is normalized to the asyncpg driver automatically). Unset = no database.
"""
from __future__ import annotations

import asyncio
import atexit
import os
import threading
from typing import Any, Awaitable, Callable, TypeVar

from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine, AsyncSession

ENV_URL = "FRAUDSAFE_DATABASE_URL"

_T = TypeVar("_T")

_engine: AsyncEngine | None = None
_sessionmaker: async_sessionmaker[AsyncSession] | None = None
_engine_lock = threading.Lock()

_loop: asyncio.AbstractEventLoop | None = None
_loop_thread: threading.Thread | None = None
_loop_lock = threading.Lock()


class DatabaseNotConfigured(RuntimeError):
    """Raised when a data operation is attempted with no FRAUDSAFE_DATABASE_URL.

    Deliberately LOUD. The pre-Phase-8 JSON store degraded silently (a missing/unreadable file read
    back as `[]`), which is the exact silent-data-loss class BACKEND-06 closes — so an unconfigured
    database must never look like "no data", it must look like a broken deployment.
    """


def database_url() -> str:
    """The configured URL, normalized to the asyncpg driver, or "" when unset.

    Render (and most managed Postgres providers) hand out `postgres://...` or `postgresql://...`.
    SQLAlchemy needs an explicit async driver, so both are rewritten to `postgresql+asyncpg://`.
    A URL that already names a driver (`postgresql+asyncpg://`) is passed through untouched.
    """
    raw = (os.environ.get(ENV_URL) or "").strip()
    if not raw:
        return ""
    if raw.startswith("postgres://"):
        return "postgresql+asyncpg://" + raw[len("postgres://"):]
    if raw.startswith("postgresql://"):
        return "postgresql+asyncpg://" + raw[len("postgresql://"):]
    return raw


def configured() -> bool:
    """True when a database URL is set. Read at CALL time (never cached at import) so tests can set
    or clear the env var per-case, mirroring the FRAUDSAFE_DATA_DIR seam this replaces."""
    return bool(database_url())


def _ensure_loop() -> asyncio.AbstractEventLoop:
    """The dedicated background event loop the engine and all its connections live on."""
    global _loop, _loop_thread
    if _loop is not None:
        return _loop
    with _loop_lock:
        if _loop is not None:
            return _loop
        loop = asyncio.new_event_loop()
        thread = threading.Thread(target=loop.run_forever, name="fraudsafe-db", daemon=True)
        thread.start()
        _loop, _loop_thread = loop, thread
        return loop


def get_engine() -> AsyncEngine | None:
    """The async engine, or None when no database is configured.

    Built lazily and exactly once. `pool_pre_ping` makes a connection recycled by the provider (Render
    free tiers drop idle connections) fail fast and be replaced rather than surfacing as a mid-request
    error. `echo` stays False — the URL carries credentials and query logs would carry message
    content, so neither may ever reach the logs.
    """
    global _engine, _sessionmaker
    url = database_url()
    if not url:
        return None
    if _engine is not None:
        return _engine
    with _engine_lock:
        if _engine is not None:
            return _engine
        engine = create_async_engine(
            url,
            echo=False,              # never log SQL: params carry message content + the URL carries creds
            pool_pre_ping=True,      # drop dead connections instead of failing a live request
            pool_size=5,
            max_overflow=5,
            pool_recycle=1800,
        )
        _engine = engine
        _sessionmaker = async_sessionmaker(engine, expire_on_commit=False)
        return _engine


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    """The session factory. Raises DatabaseNotConfigured when no URL is set."""
    if get_engine() is None:
        raise DatabaseNotConfigured(
            f"No database configured: set {ENV_URL} (e.g. postgresql+asyncpg://user:pw@host/db). "
            "FraudSafe refuses to serve data operations without one rather than silently "
            "returning empty results."
        )
    assert _sessionmaker is not None  # set together with _engine under the same lock
    return _sessionmaker


def run_sync(factory: Callable[[], Awaitable[_T]]) -> _T:
    """Run an async repository coroutine from synchronous code and return its result.

    Takes a zero-arg factory (not a coroutine object) so nothing is created unless there is a loop to
    run it on — an un-awaited coroutine would otherwise leak a RuntimeWarning on the error path.

    Refuses to run when called from inside a running event loop: blocking on the background loop from
    within another loop is a deadlock waiting to happen, and it would mean a caller became async
    without this seam being revisited.
    """
    if not configured():
        raise DatabaseNotConfigured(
            f"No database configured: set {ENV_URL}. (Import of backend.store is intentionally "
            "database-free; only data operations require a connection.)"
        )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        pass                                   # the normal case: a plain sync caller
    else:
        raise RuntimeError(
            "db.run_sync() called from inside a running event loop. FraudSafe's request path is "
            "synchronous by design; await the repository coroutine directly instead."
        )
    loop = _ensure_loop()
    return asyncio.run_coroutine_threadsafe(factory(), loop).result()


def dispose() -> None:
    """Tear down the engine + background loop. For tests and clean shutdown; safe to call twice."""
    global _engine, _sessionmaker, _loop, _loop_thread
    engine, loop = _engine, _loop
    _engine = _sessionmaker = None
    if engine is not None and loop is not None:
        try:
            asyncio.run_coroutine_threadsafe(engine.dispose(), loop).result(timeout=10)
        except Exception:                      # best-effort teardown — never mask the real error
            pass
    if loop is not None:
        loop.call_soon_threadsafe(loop.stop)
        if _loop_thread is not None:
            _loop_thread.join(timeout=5)
    _loop = _loop_thread = None


atexit.register(dispose)
