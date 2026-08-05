---
phase: 08-postgres-backend-multi-user-isolation
plan: 02
status: complete
requirements: [BACKEND-02]
date: 2026-07-26
commits: [4ada22f]
---

# 08-02 Summary — JSON→Postgres migrator [BACKEND-02]

## What shipped

`tools/migrate_json_to_postgres.py` (`migrate` / `verify` / `backup` / `downgrade`) and
`tests/test_migration.py` (6 checks).

Ordering is the safety property, and it is deliberate:

1. **Read every source first.** A file that exists but cannot be decrypted **aborts** before
   anything is written or backed up — a corrupt source must never be migrated as an empty store
   (the P0-1 failure mode).
2. **Back up immutably, before any write.** Sources are copied **byte-for-byte** (they are already
   Fernet-encrypted, so nothing is ever decrypted to disk) into a timestamped read-only directory
   with a sha256 manifest. The source JSON is **never deleted**.
3. **Insert per store, in one transaction**, through the repository's own models and `_enc`, so
   migrated rows are encrypted exactly like live writes.
4. **Verify — mandatory.** Row counts **and** per-record field checksums, normalized to a fixed key
   list so an omitted optional key can't masquerade as a difference. Any mismatch fails the run
   non-zero.
5. **`downgrade`** restores sources from the newest backup, verifying each file's sha256 **before**
   restoring, then empties the tables.

**Idempotent:** an already-migrated store whose checksums match is skipped; a non-empty store that
does *not* match refuses rather than duplicating.

## D-01 honored (near-empty is the expected case)

Verification **runs in full on an empty store** — 0 == 0 with two empty checksum sets is a real
pass, never a skipped check. `test_near_empty_store_passes_with_checks_run` includes an explicit
**non-vacuity** case proving the same `verify()` fails when the source has rows the database lacks.

## Findings

- **Same-second backups collided.** Two runs inside one second produced the same directory name, and
  the files there are read-only *by design*, so the copy raised `PermissionError`. Each run now gets
  its own suffixed snapshot.
- The migrator caches `FRAUDSAFE_DATA_DIR` at import; the test accounts for that by re-importing.
- Read-back uses `Scope.operator()` (added in 08-03) — the migrator legitimately spans every tenant
  because it verifies the whole store, and it is offline tooling, never an `/api/*` route.

## Verification

6/6 checks against PostgreSQL 16.14: round-trip (migrate → verify → ciphertext-at-rest → downgrade),
tampered row fails verification, corrupt source aborts, near-empty verifies for real, idempotent
re-run, and the CLI's non-zero exit contract. Runs in CI's required job.
