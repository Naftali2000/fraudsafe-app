---
phase: 09-stateless-api-tier-ops
status: complete
requirements: [BACKEND-04, BACKEND-05]
date: 2026-07-26
commits: [4a17f69, 8feb889, 3913999]
---

# Phase 9 Summary — Stateless API Tier & Ops

## 09-01 — shared rate limits [BACKEND-04]
All six limiters share one Redis sliding window (sorted set, one pipelined round trip,
`fs:rl:{name}:{key}` with a window TTL). `allow(key)` signature and every limit/window unchanged, so
no call site moved. **Why it matters:** per-process windows gave an attacker N× the limit on N
instances and reset every deploy — and `REGISTER_LIMITER` is the Sybil defense the k=5 corroboration
gate rests on. Fails soft to the in-process window with `/api/health` reporting
`rate_limit: "local_only"` (D-03).

## 09-02 — shared detection state [BACKEND-04]
Split by lifetime rather than forcing both into Redis (D-01):
- **adaptive weights → Postgres** (new encrypted `adaptive_state` row, Alembic 0002). Earned over
  days via k=5 corroboration; the free-tier Redis has no persistence and a flush would erase them.
- **conversation arcs → Redis** with the tracker's TTL. Fixes a real multi-instance bug: message 2
  of a pig-butchering arc landing on an instance that never saw message 1 made the escalation
  invisible. Sender keys hashed; only non-content arc fields stored (canary-tested).

Both fail soft (D-02) — an outage degrades learning/arc-joining, never detection.

**The load-bearing safeguard:** shared state is used only while `_MODEL_FILE` points at the
production default. `eval_harness._reset_adaptive()` isolates a pristine model by *rebinding* that
path, and the harness is sacred/byte-identical so it cannot pass a flag. Without this guard a
configured database would have leaked live learned weights into eval runs and moved the FPR budget.
Test-enforced.

## 09-03 — observability [BACKEND-05]
JSON logs with a propagated `request_id`; **content is never written**, not redacted (D-04) —
redaction fails permanently on the first missed pattern. Ids appear only as salted hashes.
`/healthz` is liveness and does no I/O (a dependency-sensitive liveness probe restarts a healthy
fleet during an outage); `/readyz` returns 503 with coarse reasons.

## Verification
| Gate | Result |
|---|---|
| Full suite **with** PostgreSQL 16.14 | **19/19** |
| Full suite **without** a database | **19/19** |
| `eval_harness` | **PASS, byte-identical**, with AND without a database |
| Content canary | green (real `analyze()`, DEBUG capture, non-vacuity paired) |

## Verification of the shared paths — CLOSED 2026-07-26
The Redis paths could not be verified locally (no Redis on this Windows box; winget offers only a
2016-era 3.0 port), so they were shipped with an explicit caveat. **That caveat is now resolved:**
CI run #49 (`6217112`) passed `Detection & security tests` in 1m 23s with the `redis:7` service
alongside `postgres:16`, so `test_rate_limit_shared` (cross-instance + cross-restart) and the arc
cases in `test_shared_detection_state` executed for real. BACKEND-04's shared paths are proven.
