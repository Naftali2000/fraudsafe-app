# Phase 9: Stateless API Tier & Ops - Context

**Gathered:** 2026-07-26
**Status:** Ready for planning

<domain>
## Phase Boundary

Make the API tier **stateless and observable** so it can run as a horizontally scaled fleet:
in-process state moves to shared stores, and structured logging + health/ready probes make it
operable. Covers **BACKEND-04, BACKEND-05**.

In scope: the six `RateLimiter` instances, `adaptive.MODEL`, `conversation.TRACKER`, structured
logging with request IDs + PII scrubbing, `/healthz` + `/readyz`, and proof that rate limits survive
a simulated multi-instance restart.

Out of scope: anything on-device (Phase 10), the LLM request cache (already Redis-backed in Phase 6),
and the `Verdict`/`Signal` contract + `store.py` interface, which stay invariant.

</domain>

<decisions>
## Implementation Decisions

### Where the singletons live (BACKEND-04)
- **D-01:** Split by actual lifetime rather than forcing both into Redis.
  **`adaptive.MODEL` → Postgres** (durable): learned weights are corroborated over days by k=5
  distinct devices and are currently a JSON file that cannot span instances. Redis free tier has
  **no persistence**, so a flush would silently erase everything the community built — unacceptable
  for the one thing the learning loop accumulates. **`conversation.TRACKER` → Redis** (ephemeral):
  per-sender arc state is inherently TTL'd and disposable, which is exactly Redis's shape.
- **D-02:** The detection path must not regress on latency or FPR. Shared-state reads on the live
  path are cached in-process with a short TTL and **fail soft to the in-process value** — the engine
  must never block on Redis/Postgres for a verdict (the "latency promise" in CLAUDE.md). A shared
  store being down degrades learning, never detection.

### Rate limiting under failure
- **D-03:** **Redis-backed limiters with an in-process fallback.** When Redis is unreachable the
  limiter keeps enforcing per-instance and `/api/health` reports `rate_limit: "local_only"` so the
  degradation is visible. Protection continues; the honesty rule is satisfied. Rejected fail-closed
  (a Redis blip would take scam protection offline for real users) and fail-open (an attacker gets
  unlimited registration/ingest during an outage).

### Structured logging (BACKEND-05)
- **D-04:** **Content never enters logs at all**, rather than being redacted after the fact. No
  message text, sender, or preview is ever logged; device/family ids appear only as short **salted
  hashes** (reusing `security.secret_salt()` — the same basis as the k-anon feed). Every request
  carries a request ID for correlation. Rejected regex-redaction of full logs: one missed pattern
  leaks real message content, and this product's whole promise is that content stays private.

### Claude's Discretion
Redis key schema and TTLs, the sliding-window algorithm for the distributed limiter, the in-process
cache TTL for shared detection state, log formatter/JSON shape, and the exact readiness criteria for
`/readyz`.

</decisions>

<canonical_refs>
## Canonical References

- `.planning/REQUIREMENTS.md` §BACKEND — BACKEND-04/05 (the locked scope)
- `.planning/ROADMAP.md` §"Phase 9" — goal + 4 success criteria
- `backend/security.py` — `RateLimiter` (:236) and the six instances (`LIMITER` :258,
  `REGISTER_LIMITER` :266, `JOIN_LIMITER` :269, `CAPTURE_LIMITER` :276, `INGEST_LIMITER` :285,
  `REGISTER_CHALLENGE_LIMITER` :293); `secret_salt()` for the log-id hashing basis
- `backend/redis_client.py` — `get_redis()` seam from Phase 6 (fails closed to None cleanly)
- `backend/detection/adaptive.py` — `AdaptiveModel` + `MODEL` (:528); `_load`/`_save` are the seam
  that moves to Postgres; `CORROBORATION_K`/`MAX_WEIGHT`/`LEARN_RATE` caps must stay unweakened
- `backend/detection/conversation.py` — `ConversationTracker` + `TRACKER` (:201)
- `backend/repository.py` — `Scope` choke point + the models pattern to extend for adaptive state
- `backend/main.py` — `_auth()`, `/api/health`, and the import-time startup hooks
- `tests/eval_harness.py` — SACRED; `_reset_adaptive()` (:62) rebinds the adaptive singleton and
  MUST keep working offline with no Redis and no Postgres

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `redis_client.get_redis()` — the established "optional backend, returns None cleanly" shape.
- `llm_governor` (Phase 6) already does Redis budget counters + a circuit breaker — the precedent
  for bounded, fail-soft Redis use on a live path.
- `repository.py` models + `Scope` — the pattern for a durable adaptive-state table.
- `eval_harness._reset_adaptive()` — the isolation seam; any adaptive refactor must preserve it.

### Established Patterns
- Optional backends fail CLOSED to the offline behavior and report honestly in `/api/health`
  (`feeds:"unconfigured"`, `data_at_rest`, `store_status`) — `rate_limit:"local_only"` joins them.
- Config read at CALL time (`register_pow_enabled`, `require_encryption`) so tests can toggle.

### Integration Points
- `security.LIMITER` et al. are called from `_auth()` and specific routes — swapping the backend
  behind the same `.allow(key)` API means no route changes.
- `/api/health` gains `rate_limit`; `/healthz` + `/readyz` are new unauthenticated endpoints.

</code_context>

<specifics>
## Specific Ideas

- Keep the `RateLimiter.allow(key)` signature so call sites are untouched — swap only the backend.
- The eval harness must keep running with NO Redis and NO Postgres. This is the hard constraint that
  shapes the adaptive refactor: shared state is an *optional* backing for the in-process model, not a
  required dependency.

</specifics>

<deferred>
## Deferred Ideas

- Async campaign-clustering worker off the request path (SCALE2-01, 100k+ users) — not this milestone.
- Per-region CDN feed edges / batched LLM sharpening (SCALE2-02).
- P1-6 family head-transfer consent (still deferred from Phase 8).

</deferred>

---

*Phase: 9-stateless-api-tier-ops*
*Context gathered: 2026-07-26*
