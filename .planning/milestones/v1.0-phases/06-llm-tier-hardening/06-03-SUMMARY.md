---
phase: 06-llm-tier-hardening
plan: 03
subsystem: infra
tags: [redis, render-key-value, fail-fast, never-block, connection-pool, tdd, infra]

# Dependency graph
requires:
  - phase: 06-01
    provides: redis==8.0.1 pinned in the runtime tier (the client lib get_redis() builds on)
  - phase: 01-foundation
    provides: the guarded-import + lazy-singleton + graceful-degradation idioms (security._get_fernet, llm_intent._client, rdap_intel/ml_signal guarded imports)
provides:
  - "backend/redis_client.py get_redis() -> Redis | None: one pooled, FAIL-FAST (0.3s connect/read timeouts + zero retries), memoized, SHARED Redis client from REDIS_URL; None when unset/absent → callers fail closed to the offline verdict (D-01/D-08)"
  - "render.yaml Render Key Value provisioning: fraudsafe-kv keyvalue service (free, allkeys-lru, ipAllowList: [] internal-only) + REDIS_URL via fromService.connectionString + optional FRAUDSAFE_METRICS_TOKEN / FRAUDSAFE_LLM_DAILY_CAP"
  - "tests/test_redis_client.py: 3 unit tests proving unset→None, memoized-miss (no re-probe), fail-fast kwargs — no live Redis / no network"
affects: [06-04 governance wrapper (imports get_redis for cache→budget→metrics), 06-05 /api/metrics (reads counters via get_redis), 09 stateless ops (BACKEND-04 reuses get_redis for the rate-limiter/cache)]

# Tech tracking
tech-stack:
  added: []   # no new deps — redis==8.0.1 was pinned in 06-01; this plan is its FIRST runtime use
  patterns:
    - "Fail-fast Redis construction: short socket_connect_timeout/socket_timeout (0.3s) + retry=Retry(NoBackoff(), retries=0) as the never-block ceiling on every Redis op (06-RESEARCH Pitfall 1)"
    - "Shared backend-root connection seam (get_redis) owned once, reused across phases (Phase 9 BACKEND-04) — build-once memoized singleton with a _tried miss-memo so a missing URL is not re-probed"
    - "render.yaml keyvalue provisioning + fromService.connectionString env injection (secret never committed)"

key-files:
  created: [backend/redis_client.py, tests/test_redis_client.py]
  modified: [render.yaml]

key-decisions:
  - "Fail-fast kwargs (socket_connect_timeout/socket_timeout 0.3s, retry=Retry(NoBackoff(), retries=0)) — redis-py 8.0 defaults (5s timeout + 10 retries/backoff) would hang the never-block live verdict for many seconds on an unreachable Redis; 0.3s + 0 retries surface an outage in ~0.3s → fail closed to offline (Pitfall 1, D-01/D-08)"
  - "None when REDIS_URL unset, MEMOIZED via _tried (probed at most once, no per-request re-read); guarded `from redis import Redis` degrades to None if redis is absent — callers fail closed, never crash"
  - "Deliberately SHARED at the backend root so Phase 9 (BACKEND-04) reuses it — directly discharges the STATE cross-phase Redis-reuse blocker; max_connections=16 bounds the pool (T-06-03c)"
  - "render.yaml: fraudsafe-kv keyvalue (allkeys-lru, ipAllowList: [] internal-only, V9/T-06-03b) + REDIS_URL fromService; live Render blueprint-schema reconfirm of plan name/ipAllowList deferred to DEPLOY (no Render network at build time; same posture as 05-07's feed-key re-pin)"
  - "LLM-01 + LLM-02 left PENDING (honesty gate, same lineage as 06-01/06-02) — this plan ships only the connection SEAM + KV provisioning; the request cache (LLM-01) and per-device budget (LLM-02) land in 06-04/06-05"

patterns-established:
  - "Fail-fast never-block client: aggressive explicit socket timeouts + zero retries on any store touched by the live verdict path, degrading closed to offline"
  - "Shared, memoized, guarded-import connection singleton owned once at the backend root for cross-phase reuse"

requirements-completed: []   # LLM-01/LLM-02 are CONTRIBUTED-to here (the Redis seam + KV wiring they will use) but stay PENDING until the serve-path cache/budget behaviors land in 06-04/06-05 — honesty gate

# Metrics
duration: ~6min
completed: 2026-07-22
---

# Phase 6 Plan 03: Fail-Fast Redis Client Seam Summary

**A shared, fail-fast `backend/redis_client.py` — one pooled `get_redis()` built from `REDIS_URL` with 0.3s connect/read timeouts and zero retries (so a Redis outage surfaces in ~0.3s, not the redis-py 8.0 default 10-retry/5s hang), returning `None` when unset so callers fail closed to offline — plus `render.yaml` Render Key Value provisioning, with the eval harness byte-identical.**

## Performance

- **Duration:** ~6 min
- **Started:** 2026-07-22T21:55:39Z
- **Completed:** 2026-07-22T22:02:00Z
- **Tasks:** 2 (Task 1 TDD RED→GREEN; Task 2 config)
- **Files modified:** 3 (2 created, 1 modified)

## Accomplishments
- `get_redis() -> Redis | None`: one pooled, fail-fast, memoized, SHARED Redis singleton — `Redis.from_url(url, socket_connect_timeout=0.3, socket_timeout=0.3, retry=Retry(NoBackoff(), retries=0), health_check_interval=0, max_connections=16, decode_responses=True)`.
- Fail CLOSED to offline: `None` when `REDIS_URL` is unset (memoized via `_tried`, no re-probe) and if `redis` is not installed (guarded import) — callers skip the LLM, never crash, never block (D-01/D-08).
- `render.yaml` provisions the `fraudsafe-kv` `type: keyvalue` service (free, `allkeys-lru`, `ipAllowList: []` internal-only) and injects `REDIS_URL` via `fromService.connectionString`; existing web/disk/health config untouched. Optional `FRAUDSAFE_METRICS_TOKEN` (generateValue) + `FRAUDSAFE_LLM_DAILY_CAP` "50" added.
- `tests/test_redis_client.py` (3/3) proves the properties with NO live Redis and NO network — the redis symbols are mocked through the module seam.
- All phase gates green and the eval harness byte-identical (sha256 unchanged) — the tier is inert with no `REDIS_URL`.

## Task Commits

Each task was committed atomically:

1. **Task 1 (RED): failing test for the get_redis seam** - `c958079` (test)
2. **Task 1 (GREEN): fail-fast pooled get_redis() implementation** - `e23bc7c` (feat)
3. **Task 2: provision Render Key Value + wire REDIS_URL** - `bdc07ee` (chore)

**Plan metadata:** this commit (docs: complete plan — SUMMARY + STATE + ROADMAP)

_Note: Task 1 is TDD, so it has a test→feat commit pair (RED gate then GREEN gate)._

## Files Created/Modified
- `backend/redis_client.py` (created) - Fail-fast, memoized, shared `get_redis() -> Redis | None` from `REDIS_URL`; the single Redis lifecycle owner for 06-04/06-05 and Phase 9.
- `tests/test_redis_client.py` (created) - 3 standalone unit tests (unset→None, memoized-miss, fail-fast kwargs) in the `test_rdap_intel.py` idiom; no live Redis/network.
- `render.yaml` (modified) - Added `fraudsafe-kv` keyvalue service + `REDIS_URL` fromService + optional metrics-token/budget-cap env; existing service intact.

## Decisions Made
- **Fail-fast over redis-py defaults (D-08 correctness):** built the client with 0.3s connect/read timeouts and `retry=Retry(NoBackoff(), retries=0)` because redis-py 8.0 defaults (5s timeout, 10 retries with backoff) would hang the live verdict for many seconds on an unreachable Redis (06-RESEARCH Pitfall 1). This is the load-bearing find of the plan.
- **Fail closed + memoized (D-01):** `None` when `REDIS_URL` unset or `redis` absent; memoized via `_tried` so a missing URL is probed at most once. Callers treat "no store" as "skip the LLM → offline."
- **Shared seam for Phase 9:** placed at the backend root and documented as the one `get_redis()` that 06-04 (governor), 06-05 (metrics), and Phase 9 (BACKEND-04 rate-limiter/cache) all reach through — discharges the STATE cross-phase Redis-reuse blocker.
- **LLM-01/LLM-02 kept PENDING (honesty gate):** the standard flow would `requirements mark-complete` the plan's frontmatter IDs, but this plan delivers only the connection seam + KV provisioning — the actual request cache (LLM-01) and per-device budget (LLM-02) behaviors do not exist until the 06-04 governor / 06-05 wiring. Marking them complete now would be a false status (identical to the 06-01/06-02 partial-delivery decisions). REQUIREMENTS.md left unchanged.

## Deviations from Plan

**Code/config: None — the plan's three artifacts were built exactly as written** (get_redis with the specified fail-fast kwargs; the three named tests; the render.yaml keyvalue + REDIS_URL wiring + optional envs). No Rule 1–3 auto-fixes were required.

**Process deviations (documented, not code changes):**
- **Render blueprint-schema live reconfirm deferred to deploy.** Task 2 asked to "confirm the keyvalue `plan` name and `ipAllowList` key against the current Render blueprint schema at execution time." There is no Render network access at build time, so the documented, CITED values (`render.com/docs/blueprint-spec`: `type: keyvalue`, `plan: free`, `ipAllowList` required, `fromService.property: connectionString`) were used and the LIVE reconfirm is flagged as a deploy-time human step — the same posture the project took for 05-07's deferred feed-key re-pin. The YAML parses and carries every required key today.
- **STATE.md reconciled manually after flaky gsd-sdk sub-commands.** `state.record-metric` and `state.record-session` failed argument parsing on this machine (record-metric errored "phase, plan, and duration required"; record-session set the timestamp but not `stopped_at`), and `state.update-progress` overwrote the deliberate phase-based **55%** progress line with the plan-based **93%** bar. STATE.md was corrected by hand: `completed_plans` 42→43, the honest phase-based progress line + discrepancy NOTE restored, the metric row and 06-03 decisions added, `stopped_at` updated. `state.advance-plan` (Plan 3→4) worked correctly (phase 06 is non-decimal, so the known decimal-phase advance bug did not apply).

## Threat Mitigations (plan threat_model — all present)
- **T-06-03a (DoS on Redis outage):** fail-fast client (0.3s timeouts + 0 retries) → outage surfaces in ~0.3s → D-01 fail-closed → offline. ✓
- **T-06-03b (REDIS_URL exposure):** `ipAllowList: []` internal-only; `REDIS_URL` injected via `fromService`, never committed. ✓
- **T-06-03c (pool exhaustion):** `max_connections=16` bounds the pool (free KV ~100 conns, one instance). ✓

No new security surface beyond the plan's threat model → no threat flags.

## Known Stubs
None. `get_redis()` returning `None` when unconfigured is the intentional, documented fail-closed contract (D-01), not a stub — the offline engine runs exactly as it does today with no Redis.

## Issues Encountered
- gsd-sdk `state.record-metric` / `state.record-session` argument parsing failed on this machine, and `state.update-progress` clobbered the honest phase-based progress line — both resolved by manual STATE.md reconciliation (see Process deviations). No impact on the code artifacts or gates.

## User Setup Required
`render.yaml` declares three env vars the blueprint fills on deploy: `REDIS_URL` (auto-injected from the `fraudsafe-kv` Key Value service — no manual step), `FRAUDSAFE_METRICS_TOKEN` (auto-generated; consumed by the 06-05 `/api/metrics` gate), and `FRAUDSAFE_LLM_DAILY_CAP` (defaults to "50", tune in the dashboard). Deploy-time human step: reconfirm the free Key Value `plan` name + `ipAllowList` key against the live Render blueprint schema when the blueprint is applied.

## Next Phase Readiness
- **06-04 (governance wrapper)** can now `from .. import redis_client; redis_client.get_redis()` for the cache → budget → metrics store; the breaker hook from 06-02 is already in place.
- **06-05** reads the `metrics:*` counters through the same seam and gates `/api/metrics` with `FRAUDSAFE_METRICS_TOKEN`.
- No blockers. The eval harness stays byte-identical (the tier is inert without `REDIS_URL`), so the FP budget is untouched.

## Self-Check: PASSED
- Files exist: `backend/redis_client.py` ✓, `tests/test_redis_client.py` ✓, `render.yaml` ✓
- Commits exist: `c958079` (test) ✓, `e23bc7c` (feat) ✓, `bdc07ee` (chore) ✓
- Gates: `test_redis_client` 3/3 ✓, `test_detection` 96/96 ✓, `eval_harness` PASS + byte-identical (sha256 `77b36c39…`) ✓, `test_verdict_quality` OK ✓
- `grep -c "socket_connect_timeout=0.3" backend/redis_client.py` = 1 ✓

---
*Phase: 06-llm-tier-hardening*
*Completed: 2026-07-22*
