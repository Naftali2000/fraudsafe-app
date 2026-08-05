# Phase 8: Postgres Backend & Multi-User Isolation - Context

**Gathered:** 2026-07-25
**Status:** Ready for planning

<domain>
## Phase Boundary

Replace the JSON-file store with Postgres (SQLAlchemy 2.0 async + Alembic) **behind the
unchanged `store.py` interface**, migrated without data loss, with proven per-tenant
isolation and fail-closed crypto. Covers **BACKEND-01, BACKEND-02, BACKEND-03, BACKEND-06**.

The `Verdict`/`Signal` contract and the public `store.py` function surface (the ~16
functions callers in `backend/main.py` use) stay INVARIANT — this is a persistence-layer
swap, not an API change. Redis/singleton removal, structured logging, and health/ready
probes are **Phase 9 (BACKEND-04/05), out of scope here.**

</domain>

<decisions>
## Implementation Decisions

### Migration cutover & live data (BACKEND-02)
- **D-01:** Treat the migration as a **near-empty, one-shot** cutover. Live
  `/api/health` shows `key_source:"file"` and deployment is deferred to "the end," so
  there is little/no real user data on Render yet. Still BUILD the full BACKEND-02
  machinery — row-count + field-checksum verification, immutable pre-cutover backup of
  the source JSON, and a tested downgrade path — but run it **once, offline**, against a
  near-empty store. **No dual-write / zero-downtime complexity.** The verification code is
  required and must fail loudly on any mismatch even when the dataset is trivial.

### Dev/test DB parity (BACKEND-01)
- **D-02:** **Store-touching tests run against a real Postgres** (Docker locally / a CI
  Postgres service); **detection & eval tests stay DB-free.** The detection suite
  (`eval_harness.py`, `test_detection.py`, `test_corroboration.py`, `test_adaptive_url_indicator.py`)
  does not touch `store.py` — it isolates via the `FRAUDSAFE_DATA_DIR` seam and must keep
  running offline with no database, preserving the fast, no-pytest `py tests/*.py` idiom
  and the sacred `eval_harness.py` byte-identical gate. Only store-touching tests
  (`test_capture_queue.py`, `test_review_export.py`, security/store tests) bind Postgres.
  Rejected: SQLite-fallback-everywhere (dialect drift on JSONB/upserts could escape tests);
  Postgres-required-for-any-test (too heavy on this Windows/OneDrive setup).

### Fail-closed crypto (BACKEND-06 / prompt P0-3, P0-1)
- **D-03:** Gate boot on an explicit env flag: **`FRAUDSAFE_REQUIRE_ENCRYPTION`,
  default-ON in production / non-loopback**, overridable for local dev + the loopback demo.
  When required and `security.encryption_status() == "reduced_plaintext"` (or the secret is
  missing) → **refuse to boot** rather than store plaintext. Corrupt reads **fail loudly**
  (quarantine + raise, surface `store_status: degraded` on `/api/health`) rather than
  returning `[]` — closing the P0-1 silent-data-loss path in `store.py:_read`. Mirror the
  existing `enqueue_review` fail-closed discipline (`store.py:485`). Do not brick
  `start.bat` / the demo — the override path is explicit and tested.

### Isolation posture (BACKEND-03)
- **D-04:** Enforce tenancy at a **single repository choke point** — every `/api/*` route's
  data access scoped to the authenticated device/family in one place, with **negative authz
  tests** proving device B cannot read device A's data. Keep the existing per-call
  `device_id` ownership pattern (`set_user_action` / `verdict_family_for` already do
  device-scoped matching) as the semantic contract the choke point centralizes.

### Claude's Discretion
- SQLAlchemy 2.0 async schema/model design, Alembic migration structure, connection-pool
  config, the indexed-lookup design that replaces the linear device scan (prompt P1-10),
  and atomic-write semantics (prompt P0-2 — intrinsic to Postgres transactions). These are
  technical implementation choices for research/planning.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Requirements & roadmap
- `.planning/REQUIREMENTS.md` §BACKEND — BACKEND-01/02/03/06 definitions (the locked scope)
- `.planning/ROADMAP.md` §"Phase 8" (lines ~205-217) — goal + 4 success criteria
- `.planning/STATE.md` — current position; invariants (store.py interface stable, FPR sacred)

### Code to preserve/extend
- `backend/store.py` — the ~16-function interface that MUST stay invariant; `_read`/`_write`
  (P0-1/P0-2 targets), `verify_device` linear scan (P1-10), `enqueue_review` fail-closed
  template (line ~485), `leave_family` (P1-6, DEFERRED — see deferred ideas)
- `backend/security.py` — `encrypt`/`decrypt`, `encryption_status()` (returns
  `reduced_plaintext` when crypto absent), `secret_salt()`; the fail-closed gate hooks here
- `backend/main.py` — `_auth()` helper + `/api/*` routes that the isolation choke point scopes
- `backend/schema.py` — `Verdict`/`Signal` contract (invariant)

### Backlog source (informational, not scope)
- `C:\Users\nafta\OneDrive\Documents\Claud projects\FraudSafe Opus Action Prompt.md` — the
  P0/P1 backlog; P0-1/P0-2/P0-3/P1-10 map onto this phase's BACKEND-01/06, P1-6 deferred.

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `backend/store.py` module-level `threading.RLock` (`_lock`) and the `_read`/`_write`
  helper indirection: every function already funnels through these two helpers, so the
  Postgres swap has ONE internal seam to replace, not 16 call sites.
- `FRAUDSAFE_DATA_DIR` env seam (`store.py:33`, `adaptive.py:40`) — the isolation seam tests
  already use; the Postgres equivalent is a `DATABASE_URL`-style seam for store tests.
- `enqueue_review` (`store.py:480-493`) — the canonical fail-closed pattern (refuses to
  write when `encryption_status() != "encrypted_at_rest"`); BACKEND-06 generalizes it.
- `security.encryption_status()` / `secret_salt()` — the boot-gate inputs already exist.

### Established Patterns
- Device-scoped ownership checks already exist (`set_user_action`, `verdict_family_for`,
  `get_log(device_id=...)`) — BACKEND-03's choke point centralizes this existing semantics.
- Legacy-tolerant reads (`_read` tries decrypt → plaintext → []) — the migration must
  preserve read-back of the pre-migration encrypted JSON to compute checksums.

### Integration Points
- `backend/main.py` `_auth()` is the natural attach point for the tenant-scoping context.
- `render.yaml` gains a Postgres service (managed Postgres); `FRAUDSAFE_DATA_DIR`/disk
  usage narrows to the migration backup + the `.fraudsafe.key` fallback.

</code_context>

<specifics>
## Specific Ideas

- "Build the BACKEND-02 verification machinery even though the dataset is near-empty" — the
  checksum/row-count/downgrade code is the deliverable, exercised now on trivial data so
  it's proven before real data ever lands.
- Keep the detection/eval test suite fully offline — do not make Postgres a dependency of
  running `py tests/eval_harness.py`.

</specifics>

<deferred>
## Deferred Ideas

- **P1-6 — family head-transfer consent** (`store.py:leave_family` silently promotes
  `members[0]` to head with no consent). Reviewed and **deferred**: it's a family-governance
  behavior change, not persistence/isolation. Note for the backlog as its own small task
  (quick-task or a family-governance phase). The Postgres rewrite of `leave_family` should
  preserve current behavior, not silently change it.
- Phase 9 territory (explicitly out): Redis for rate-limit/LLM-cache, removing
  `MODEL`/`TRACKER`/`LIMITER` singletons, structured logging, `/healthz` + `/readyz`.

</deferred>

---

*Phase: 8-postgres-backend-multi-user-isolation*
*Context gathered: 2026-07-25*
