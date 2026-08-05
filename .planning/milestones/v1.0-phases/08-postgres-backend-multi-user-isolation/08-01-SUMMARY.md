---
phase: 08-postgres-backend-multi-user-isolation
plan: 01
status: complete
requirements: [BACKEND-01]
date: 2026-07-25
commits: [9abca06, 02e3e06, baa017b, 6196c1a]
---

# 08-01 Summary — Postgres store behind the unchanged `store.py` [BACKEND-01]

## What shipped

- **`backend/db.py`** — lazy async engine + `async_sessionmaker` from `FRAUDSAFE_DATABASE_URL`
  (normalizing Render's `postgres://` to `postgresql+asyncpg://`). Completely **inert when unset**:
  no engine, thread, or connection. `run_sync()` drives async repository coroutines from the
  synchronous request path on one dedicated background loop — chosen over converting the whole API
  to async, because plain-`def` handlers are a load-bearing repo convention and that rewrite is far
  larger than the persistence swap this phase scopes.
- **`backend/repository.py`** — six SQLAlchemy 2.0 typed models. Identity/lookup keys are plaintext
  indexed columns; every personal or message-derived field lives in a Fernet-encrypted `payload`
  blob through the same `security.encrypt/decrypt` path. Preserves store semantics verbatim: global
  `LOG_CAP` trim, `enqueue_review` fail-closed + refuse-don't-evict cap, ownership-gated
  `set_user_action`/`get_verdict_family`, consent upsert.
- **`backend/store.py`** — same 25 public functions, same signatures, same business logic; only the
  `_read`/`_write` JSON I/O was replaced. `backend/main.py` untouched.
- **Alembic** — `alembic.ini`, async `migrations/env.py` (URL from the same `backend.db` seam, so a
  migration can't target a different database than the app; SQLAlchemy logging pinned to WARNING
  because statement params carry message content), and `0001_initial_schema`.
- **`tests/dbtest.py`** + ports of the 5 store-touching suites, `tests/test_store_postgres.py` (10
  parity checks), CI Postgres service, and render/env/deploy wiring.

## Decisions honored

- **D-02** — detection/eval suites stay DB-free. `eval_harness.py` runs with **no database** and its
  output is **byte-identical** to the pre-phase baseline (EN FPR 2.0%, HE 2.9%, recall 100%/100%,
  red-team 96.4%). The file is untouched.
- **P1-6 deliberately unchanged** — `leave_family` still promotes `members[0]` with no consent step;
  a regression test pins that behavior so the swap can't silently alter it.
- **P0-2 / P1-10 closed as a side effect** — writes are transactional; device lookup is a
  primary-key hit with `token_hash` indexed.

## Findings worth remembering

1. **`Verdict.created_at` is an ISO-8601 `str`, not an epoch float** (`schema.py:80`). The column
   was typed `Float`, so every `add_log` raised an asyncpg `DataError`. **This was caught only by
   running against a real database** — it is invisible to static review and to any SQLite-ish
   stand-in. Column and writer are now `String(40)`; ordering was already on `seq`.
2. **The swap broke 5 suites, including the required `detection-tests` check.** They exercise real
   store operations, so they now need Postgres. Fixed by the `dbtest` seam (loud skips locally) plus
   a real Postgres service in CI — a skip must never be able to masquerade as a pass inside a
   required check, so the CI job asserts the database answers `select 1` before running anything.
3. `test_store_files_are_encrypted_on_disk` asserted on `store.DEVICE_FILE` bytes and was obsolete;
   it is now `test_store_records_are_encrypted_at_rest`, asserting the DB payload column is
   ciphertext.

## Verification

| Gate | Result |
|---|---|
| Full suite **with** PostgreSQL 16.14 | **16/16 suites PASS** (`test_detection` 96/96) |
| Full suite **without** a database | **14/14 PASS** (`test_detection` 91/91 + 5 loud skips) |
| `test_store_postgres.py` | 10/10 checks |
| `alembic upgrade head` → `downgrade base` → `upgrade head` | clean, verified on real Postgres |
| `eval_harness.py` | **PASS, byte-identical to baseline**, DB-free |
| `git diff tests/eval_harness.py` | empty (sacred file untouched) |

## Environment note (for the next session)

PostgreSQL 16.14 was installed locally via winget (service `postgresql-x64-16`, running). Scratch DB
`fraudsafe_test`, superuser password `fraudsafe_dev` — **local dev only**, never a deployed
credential. Run store tests with:

```
FRAUDSAFE_DATABASE_URL=postgresql+asyncpg://postgres:fraudsafe_dev@localhost:5432/fraudsafe_test
```

## Follow-ups

- `DEPLOY.md` documents `tools/migrate_json_to_postgres.py` — **built in 08-02**, not yet present.
- 08-03 (tenant choke point) and 08-04 (fail-closed crypto) build on this schema.
