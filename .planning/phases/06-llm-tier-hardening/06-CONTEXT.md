# Phase 6: LLM Tier Hardening - Context

**Gathered:** 2026-07-22
**Status:** Ready for planning

<domain>
## Phase Boundary

Wrap the existing opt-in cloud LLM adjudication tier (`llm_intent.adjudicate`) in **governance**: a
Redis request cache, a per-device daily usage budget, a hard timeout + async circuit breaker on every
call, and real cost/escalation metrics — so the tier **never blocks the live verdict and never runs away
on cost**. Introduces Redis (Render Key Value) for the cache + budget.

In scope: a governance wrapper around `adjudicate` (cache → budget → timed/circuit-broken call →
metrics), the Redis integration, a `/api/metrics` admin endpoint, `render.yaml` Key Value wiring.
**Out of scope:** the LLM's judgment quality / the SYSTEM prompt content (unchanged); the offline
engine; any change to the FPR budget; the Postgres migration (Phase 8).
</domain>

<decisions>
## Implementation Decisions

### Redis (cache + budget store)
- **D-01:** Use **Render's managed Key Value** (Redis-compatible) as the request-cache + budget store
  (`REDIS_URL` env, wired in `render.yaml`; the small free tier fits a request cache). **When Redis is
  unreachable, FAIL-CLOSED on budget** — treat the device as over-budget → **skip the LLM and return the
  offline rules/ML verdict**. This never blocks the verdict (the offline engine is instant) and is
  cost-safe (a Redis outage can't cause uncapped LLM spend); the cache is simply unavailable during the
  outage. (User chose cost-safety over LLM coverage during outages.)

### Budget (per-device daily usage cap on the paid LLM)
- **D-02:** The per-device daily budget is a **COUNT of LLM adjudication calls**, default **~50**,
  **env-configurable** (e.g. `FRAUDSAFE_LLM_DAILY_CAP`). Over the cap → the engine **degrades gracefully
  to the rules/ML verdict** (the message is still fully screened, just without the AI second opinion).
- **D-04:** **Cache hits are FREE — they do NOT count against the budget** (a cache hit makes no LLM
  call). An over-budget device still receives cached verdicts. **Order of operations: cache → (on miss)
  budget check → (if under) LLM call.** Only a real API invocation decrements the daily budget.

### Cache (Redis request cache)
- **D-03:** Redis request cache keyed on **`(normalized_text, model, prompt_version)`** with a **24h
  TTL** and **normalized-exact matching** — rely on the existing `normalize.py` de-obfuscation
  (homoglyphs / zero-width / leetspeak already collapse to the same key) for the "near-identical" case.
  **No fuzzy / trigram / embedding matching** (avoids conflating genuinely different scams).
- **D-06:** **`prompt_version` is an auto-derived hash of the `SYSTEM` prompt** (e.g. a short sha256
  prefix), NOT a hand-bumped constant — any edit to the prompt auto-invalidates the cache, so a prompt
  change can never serve stale adjudications. Zero-maintenance; fits the no-stale-data honesty discipline.

### Timeout & circuit breaker (never-block governance)
- **D-05:** Every LLM call has a **~3s hard timeout**; on timeout, fall to the offline verdict. The call
  is wrapped in an **async circuit breaker** — an open circuit (or a timeout) goes **straight to the
  offline engine and never blocks** the live verdict. Exact breaker thresholds (failure count/rate to
  open, cooldown, half-open probe) are **Claude's discretion / research**.

### Metrics (honest, real)
- **D-07:** Emit **structured log lines per LLM call** (real, greppable in Render logs) **plus a
  rate-limited admin `/api/metrics`** JSON endpoint exposing **cumulative cost + escalation-rate**
  (fraction of messages that hit the LLM), mirroring the existing `/api/coverage` rate-limited public
  endpoint. **Real data only** (honesty gate) — never fabricated. Escalation-rate spike alerting is
  deferred (just emit the number for now).

### Carried invariants (restated for the planner)
- **D-08:** The LLM tier stays **opt-in** (`FRAUDSAFE_CLOUD_AI=1` + `ANTHROPIC_API_KEY`) and the live
  verdict **must never block** — cache miss, over-budget, Redis-down, timeout, or open circuit all fall to
  the offline rules/ML engine, never a hang. This governing invariant overrides any cost/coverage tradeoff.

### Claude's Discretion
- Circuit-breaker thresholds + half-open probe policy; the Redis client lib + serialization + connection
  pooling; budget-counter key namespacing + daily rollover (TTL/date-keyed).
- The exact `/api/metrics` schema + the escalation-rate window; token-cost estimation for the cost metric
  (budget is call-count, so the cost figure is informational).
- Precisely where the cache/budget/timeout wrapper integrates in `orchestrator.py`'s escalation path.
</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Phase scope & requirements
- `.planning/ROADMAP.md` §"Phase 6: LLM Tier Hardening" — goal + 4 success criteria.
- `.planning/REQUIREMENTS.md` — **LLM-01…LLM-04** (the locked requirements).

### Code this phase governs / connects to
- `backend/detection/llm_intent.py` — the tier being governed (`adjudicate`, the isolated `_raw_call`
  seam, `_client`, `_pick_model`, `MODEL`/`MODEL_HARD`, `SYSTEM` — the source for the `prompt_version`
  hash).
- `backend/detection/orchestrator.py` — where escalation to the LLM is decided + the cloud-AI opt-in gate
  (`cloud_ai_enabled` / `FRAUDSAFE_CLOUD_AI`); the governance wrapper plugs in here.
- `backend/detection/normalize.py` — the de-obfuscation that makes `normalized_text` a stable cache key.
- `backend/main.py` — `/api/coverage` rate-limited public endpoint (the analog for `/api/metrics`);
  `_load_dotenv` module-load; `LIMITER` wiring.
- `backend/security.py` — `LIMITER` (rate-limit the metrics endpoint); the env-secret pattern for `REDIS_URL`.
- `backend/store.py` — existing persistence pattern (note: budget/cache live in Redis, NOT the store).
- `requirements.txt` — a Redis client is a NEW runtime dep → gate behind the `audit_deps.py` pip-audit gate.
- `render.yaml` — add the Render Key Value service + `REDIS_URL`.

### Codebase maps
- `.planning/codebase/INTEGRATIONS.md`, `.planning/codebase/ARCHITECTURE.md`.
</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `llm_intent._raw_call` — the isolated API seam; the cache/budget/timeout wrapper is unit-testable by
  mocking it (the established `_raw_call` mock idiom).
- `/api/coverage` (rate-limited public JSON endpoint) + `security.LIMITER` — the exact model for `/api/metrics`.
- The opt-in graceful-degrade pattern (`FRAUDSAFE_CLOUD_AI` + missing `ANTHROPIC_API_KEY` → offline) — the
  shape the Redis-down fail-closed and over-budget degrade mirror.
- `normalize.py` — normalized text for the cache key (already collapses obfuscation variants).

### Established Patterns
- **Graceful-degradation over hard failure** — Redis-down / timeout / open-circuit / over-budget all fall
  to the offline engine; the verdict never blocks (the sacred latency invariant).
- **Opt-in tiers + env config with justification comments** (mirror the cloud-AI + calibration discipline).
- **No fabricated data** (honesty gate) — the metrics endpoint emits only real, measured values.
- **New dependency discipline** — the Redis client pins behind the fail-closed `audit_deps.py` gate
  (mirrors Phase-5 `whodap`; slopcheck + pip-audit before it lands).

### Integration Points
- A governance wrapper (cache → budget → timed/circuit-broken `adjudicate` → metrics) invoked from
  `orchestrator.py`'s escalation path.
- A new rate-limited admin `GET /api/metrics` in `main.py`.
- `render.yaml`: a Render Key Value service exporting `REDIS_URL`.
</code_context>

<specifics>
## Specific Ideas

- **Load-bearing nuance:** fail-closed-on-budget means a Redis outage yields **no LLM (offline only), NOT
  a blocked verdict** — the user deliberately chose cost-safety over AI coverage during outages.
- **Auto-hashed `prompt_version`** keeps cached verdicts honest across prompt edits with zero maintenance
  (nothing to forget to bump).
- **Cache hits are free** and served even to over-budget devices (order: cache → budget → call).
- The **~3s hard timeout** is the live-path latency budget for a worried user who just tapped a link.
</specifics>

<deferred>
## Deferred Ideas

- **Fuzzy / embedding near-match caching** — chose normalized-exact for now (D-03).
- **Dollar-cost budgeting** — chose call-count (D-02); revisit if per-user cost variance grows.
- **Escalation-rate spike alerting / warning threshold** — just emit the metric for now (D-07).
- **Family-shared budget** — roadmap locks per-device budgeting.

---

*Phase: 6-llm-tier-hardening*
*Context gathered: 2026-07-22*
