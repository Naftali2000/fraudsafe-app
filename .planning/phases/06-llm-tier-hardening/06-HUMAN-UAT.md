---
status: partial
phase: 06-llm-tier-hardening
source: [06-VERIFICATION.md]
started: 2026-07-23T07:14:01Z
updated: 2026-07-23T07:41:00Z
---

## Current Test

[awaiting human testing — all items require the live Render deployment]

## Tests

### 1. Deploy the render.yaml blueprint → Redis provisioned
expected: Applying the updated `render.yaml` on Render auto-creates the `fraudsafe-kv` Key Value service and injects `REDIS_URL` into the web service. After deploy, `get_redis()` returns a live client (no startup crash on a well-formed URL).
result: [pending]

### 2. Live request-cache hit (LLM-01)
expected: With `FRAUDSAFE_CLOUD_AI=1` + `ANTHROPIC_API_KEY` set, submitting two identical (or homoglyph-obfuscated) messages that escalate → the first calls the LLM, the second is served from the Redis cache (free, no second Anthropic call). `metrics:escalated` moves on both.
result: [pending]

### 3. Live per-device budget degrade (LLM-02)
expected: With a small `FRAUDSAFE_LLM_DAILY_CAP`, exceeding the cap for one device → subsequent escalations degrade gracefully to the offline rules/ML verdict (no LLM call, no hang). A cache hit is still served over budget.
result: [pending]

### 4. Live /api/metrics honesty (LLM-04, D-07)
expected: With `FRAUDSAFE_METRICS_TOKEN` set, `GET /api/metrics` + matching `X-Metrics-Token` returns real `analyzed/escalated/escalation_rate/cost_usd_cumulative`. No/wrong token → 404. Redis down → `available:false` (never a fabricated 0).
result: [pending]

### 5. Ungoverned vision tier — scope decision (out-of-plan, flagged by 06-VERIFICATION.md)
expected: Decide whether `backend/detection/vision.py:58` (`POST /api/analyze-image`) should be routed through the same budget + circuit-breaker + cost/escalation governance as the text tier, or accepted as-is. Today it inherits only the shared `timeout=3.0/max_retries=0` (never blocks) and is bounded by auth + the per-IP rate limiter, but has no per-device budget, no breaker, and no cost metrics — a second cost door when cloud AI is on.
result: ✅ RESOLVED (2026-07-23) — decision: **GOVERN it** (not accept-as-is). Plan 06-06 (gap-closure) routed `vision.py` through `llm_governor.governed_vision`: the SHARED per-device daily budget (combined `FRAUDSAFE_LLM_DAILY_CAP`), its own `'llm-vision'` circuit breaker, honest cost/escalation metrics, and an image-content cache; `device_id` is now threaded into `/api/analyze-image`. The second cost door is closed. Gates green (test_vision_governance 10/10, test_llm_governance 13/13, eval_harness BYTE-IDENTICAL). See `06-06-SUMMARY.md` / `06-06-PLAN.md`. This item required a product/scope judgment (not the live Render deploy), so it is closed here rather than deferred to deploy with items 1-4.

## Summary

total: 5
passed: 1
issues: 0
pending: 4
skipped: 0
blocked: 0

Item 5 (vision-tier scope decision) is RESOLVED by Plan 06-06 — the vision tier is now governed. Items 1-4 remain pending the by-design live Render deployment.

## Gaps
