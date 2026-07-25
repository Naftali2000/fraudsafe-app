# Phase 8 — Discussion Log

**Date:** 2026-07-25
**Mode:** discuss (default), efficient single-question-per-area

Human-reference audit trail. Not consumed by downstream agents (they read `08-CONTEXT.md`).

## Areas selected for discussion

User selected all four presented gray areas: Migration cutover & live data, Dev/test DB
parity, Fail-closed escape hatch, Isolation posture + P1-6 scope.

## Area 1 — Migration cutover & live data (BACKEND-02)

- **Options:** near-empty one-shot migrate (recommended) / real-data big-bang + brief
  downtime / real-data zero-downtime dual-write.
- **Selected:** Near-empty, one-shot migrate. → **D-01**
- **Notes:** Grounded in live `/api/health` (`key_source:"file"`, no configured secret) and
  the user's stated intent to deploy "at the end" — implies no real user data yet. Full
  BACKEND-02 verification/backup/downgrade machinery still built, exercised on trivial data.

## Area 2 — Dev/test DB parity (BACKEND-01)

- **Options:** Postgres for store tests + detection tests DB-free (recommended) / SQLite
  fallback everywhere / Postgres everywhere.
- **Selected:** Postgres for store tests; detection & eval tests stay DB-free. → **D-02**
- **Notes:** Preserves the offline `py tests/*.py` idiom and the byte-identical
  `eval_harness.py` gate; avoids SQLite↔Postgres dialect drift.

## Area 3 — Fail-closed crypto escape hatch (BACKEND-06 / P0-3, P0-1)

- **Options:** env flag default-on in prod/non-loopback (recommended) / always fail closed /
  auto-detect loopback.
- **Selected:** `FRAUDSAFE_REQUIRE_ENCRYPTION`, default-on in production/non-loopback,
  explicit dev/demo override. → **D-03**
- **Notes:** Refuse boot on reduced_plaintext/missing secret in prod; corrupt reads fail
  loudly (quarantine + `store_status: degraded`), closing P0-1. Mirrors `enqueue_review`.

## Area 4 — Isolation posture + P1-6 scope (BACKEND-03)

- **Options:** defer P1-6, keep phase focused (recommended) / fold P1-6 in.
- **Selected:** Defer P1-6; isolation = single repository choke point + negative authz
  tests. → **D-04** (+ P1-6 to Deferred Ideas).
- **Notes:** P1-6 is family-governance behavior, its own concern; Postgres rewrite of
  `leave_family` preserves current behavior rather than silently changing it.

## Deferred ideas

- P1-6 family head-transfer consent (own small task / family-governance phase).
- Phase 9 scope (Redis, singleton removal, structured logging, health/ready probes).

## Claude's discretion (noted, not asked)

SQLAlchemy 2.0 async schema, Alembic structure, connection pooling, indexed-lookup design
(P1-10), transactional atomic writes (P0-2).
