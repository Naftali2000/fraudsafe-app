---
phase: 06-llm-tier-hardening
plan: 06
subsystem: infra
tags: [redis, purgatory, circuit-breaker, budget, vision, anthropic, cache, metrics, tdd]

# Dependency graph
requires:
  - phase: 06-llm-tier-hardening
    provides: "06-04 llm_governor (cache/budget/breaker/cost machinery, _call_breakered, _cost_usd, _redis seam, _BREAKER factory) + 06-05 device_id threading pattern + IN-02 security.secret_salt"
provides:
  - "governed_vision — the vision tier (POST /api/analyze-image) under the SAME governance as the text tier"
  - "shared _reserve_budget/_refund_budget helpers (one combined per-device daily cap across text + vision)"
  - "_call_vision_breakered on a SEPARATE 'llm-vision' circuit off the shared purgatory factory"
  - "image-content cache (_vision_cache_key: salted sha256 of the image hash; stores only the assessment JSON)"
  - "vision._raw_vision_call — the RAISING vision seam (usage-returning) the breaker/governor wrap"
  - "device_id threaded through orchestrator.analyze_image from the authed /api/analyze-image route"
affects: [deploy, render, phase-7-learning, vision, metrics]

# Tech tracking
tech-stack:
  added: []   # reuses the Phase-6 redis==8.0.1 / purgatory==3.0.1 runtime tier — no new dependency
  patterns:
    - "Shared atomic budget helpers (_reserve_budget/_refund_budget) reused by BOTH paid tiers on one llm:budget key"
    - "A second circuit off the SAME factory via a distinct name ('llm-vision') so one tier's outage can't open the other's circuit"
    - "Module-END guarded import (from . import vision) to expose vision.SYSTEM/MODEL/_raw_vision_call without an import cycle"
    - "Image-content cache = salted sha256(sha256(image) | model | prompt_version); store ONLY the assessment JSON, never the image"
    - "RAISING seam (_raw_vision_call) isolated so the breaker SEES failures; the swallowing analyze_image is never breaker-wrapped (Pitfall 3)"

key-files:
  created:
    - "tests/test_vision_governance.py — FakeRedis + _raw_vision_call-mock suite (10 tests) for budget/breaker/cache/cost/fail-closed"
  modified:
    - "backend/detection/vision.py — _raw_vision_call raising seam + _signals_from_assessment + device_id + governor routing"
    - "backend/detection/llm_governor.py — _reserve_budget/_refund_budget + VISION_PROMPT_VERSION + _vision_cache_key + _call_vision_breakered + governed_vision"
    - "backend/detection/orchestrator.py — analyze_image signature + device_id passthrough (critical floor + score UNCHANGED)"
    - "backend/main.py — /api/analyze-image threads device_id=dev['id']"

key-decisions:
  - "The vision tier SHARES the text tier's llm:budget:{device}:{YYYYMMDD} key (one combined FRAUDSAFE_LLM_DAILY_CAP bounds TOTAL per-device cloud spend across both paid doors)"
  - "A SEPARATE 'llm-vision' circuit off the shared _BREAKER factory so a vision-API outage never opens the text ('llm-adjudicate') circuit"
  - "governed_vision returns None on every fail-closed path -> vision.analyze_image returns the empty-signal neutral (the pre-governance API-failure fallback), the most behavior-preserving choice"
  - "metrics:analyzed is incremented once per governed_vision call that reaches the tier (the honest denominator), not only on success — keeps escalation_rate in [0,1] and consistent with the text tier"

patterns-established:
  - "Second-paid-door governance: reuse the first tier's cache/budget/breaker/metrics via shared helpers + a distinct circuit name, never a copy-paste of the budget logic"

requirements-completed: [LLM-02, LLM-03, LLM-04]

# Metrics
duration: 35min
completed: 2026-07-23
---

# Phase 6 Plan 06: Govern the Vision Tier Summary

**The second paid Anthropic door (POST /api/analyze-image) is now cached, budgeted (shared combined cap), circuit-broken on its own 'llm-vision' circuit, and honestly metered — a cloud-on image flood can no longer run away on cost — with the vision critical-danger floor and the offline eval byte-identical.**

## Performance

- **Duration:** ~35 min
- **Started:** 2026-07-23T07:05Z (approx)
- **Completed:** 2026-07-23T07:41Z
- **Tasks:** 2 (both TDD)
- **Files modified:** 4 + 1 created

## Accomplishments
- Closed 06-VERIFICATION human-item 5: the ungoverned `vision.py:58` direct Anthropic call is now routed through `llm_governor.governed_vision` (cache → shared budget → 'llm-vision' breaker → honest cost/metrics).
- Factored the atomic budget reserve/refund out of `governed_adjudicate` into shared `_reserve_budget`/`_refund_budget` helpers — behavior-preserving (text governance stays 13/13) — so text + vision draw down ONE combined per-device daily cap.
- Added an image-content cache that serves an identical resubmitted image free, storing only the assessment JSON (never the image), keyed on a salted hash of the image.
- Threaded the server-issued `device_id` from the authed `/api/analyze-image` route through `orchestrator.analyze_image` into `vision.analyze_image` — a None identity fails closed to the offline neutral signal.

## Task Commits

Each task was committed atomically (TDD):

1. **Task 1: FakeRedis vision-governance suite (RED)** - `ac6093d` (test)
2. **Task 2: Govern the vision tier (seam + governor path + thread device_id) (GREEN)** - `d06ebfb` (feat)

**Plan metadata:** (this commit) (docs: complete plan)

## Files Created/Modified
- `tests/test_vision_governance.py` (created) - 10 FakeRedis + `_raw_vision_call`-mock tests: cache-hit-is-free, budget-caps, shared-budget, device_id-None-inert, redis-down-fails-closed, breaker-opens, timeout-falls-offline, failure-not-cached, cost-from-usage, and a full `vision.analyze_image` end-to-end wiring test.
- `backend/detection/vision.py` - extracted the RAISING seam `_raw_vision_call` (now returns usage tokens) and `_signals_from_assessment`; added `device_id`; routes the cloud call through `governed_vision` via a WR-01-narrowed guarded import (governor absent → one direct call); a None result → the neutral offline fallback.
- `backend/detection/llm_governor.py` - `_reserve_budget`/`_refund_budget` (shared), `VISION_PROMPT_VERSION` (module-end cycle-safe import of vision), `_vision_cache_key`, `_call_vision_breakered` ('llm-vision' circuit), and `governed_vision` (total / never-raises, fails closed to None on every path).
- `backend/detection/orchestrator.py` - `analyze_image` gains `device_id: str | None = None` and passes it into `vision.analyze_image`; the critical-danger floor and `score()` fusion below are UNCHANGED.
- `backend/main.py` - `/api/analyze-image` passes `device_id=dev["id"]` (server-issued, from `_auth`).

## Decisions Made
- **Shared budget key (combined cap):** the vision tier reserves/refunds the SAME `llm:budget:{device}:{YYYYMMDD}` key as the text tier, so `FRAUDSAFE_LLM_DAILY_CAP` caps TOTAL per-device cloud spend. Proven by `test_vision_shares_text_budget` (a text used=true call then a vision call draw the key to 2).
- **Separate circuit, shared factory:** `_call_vision_breakered` opens `_BREAKER.get_breaker("llm-vision")` — independent of the text tier's `"llm-adjudicate"` — so a sick vision API stops being paid without tripping text adjudication.
- **Neutral fallback = the empty-signal (API-failure) return:** when `governed_vision` returns None (device_id None, Redis down, over budget, breaker open, timeout, any error), `vision.analyze_image` returns `[], None, None, None, False, {}`, exactly what a bare API failure returned before this tier was governed — the most behavior-preserving mapping (avoids introducing a new caution signal on a degraded path).
- **Module-end vision import:** `from . import vision` is placed at the END of `llm_governor.py` so `VISION_PROMPT_VERSION = sha256(vision.SYSTEM)[:12]` and the vision seam resolve without an import cycle (vision imports `llm_intent`, never `llm_governor`, at top level).

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 2 - Honest metric] metrics:analyzed counts every tier-reaching image, not only successes**
- **Found during:** Task 2 (governed_vision metrics)
- **Issue:** The plan action grouped `metrics:analyzed` under the "on success" record step. But `metrics:analyzed` is the escalation-rate DENOMINATOR shared with the text tier, where it is incremented once per cloud-eligible analysis (in the orchestrator), NOT only on the ones that escalate. Emitting it only on a successful vision call would let `metrics:escalated` (which also moves on cache hits) exceed `metrics:analyzed`, pushing the reported `escalation_rate` above 1.0 in vision-heavy traffic — a dishonest-looking number.
- **Fix:** `governed_vision` increments `metrics:analyzed` once, best-effort, immediately after the `device_id`/Redis guards (before the cache lookup), so it counts a cache hit, a real call, an over-budget degrade and a failure alike — the true denominator, keeping `escalation_rate` in [0,1] and consistent with the text tier's orchestrator-level counter. The must-have ("metrics:analyzed/escalated/cost_usd move ... for a real vision call") still holds — they do move on a real call, plus honestly on the other tier-reaching paths.
- **Files modified:** backend/detection/llm_governor.py
- **Verification:** `test_vision_cost_from_usage` (cost_usd + escalated move on a real call; unknown model → None); `test_vision_device_id_none_inert` proves a None caller never touches `metrics:analyzed`.
- **Committed in:** `d06ebfb` (Task 2 commit)

---

**Total deviations:** 1 auto-fixed (1 honest-metric refinement)
**Impact on plan:** The refinement makes a shared metric honest without changing any must-have; all other work followed the plan's exact edit sites. No scope creep.

## Issues Encountered
None. The behavior-preserving budget-helper refactor kept `test_llm_governance` at 13/13 on the first run, and `eval_harness` was byte-identical without adjustment (vision is not in the offline eval, as the invariants predicted).

## Verification (all gates green)

| Gate | Result |
|------|--------|
| `py tests/test_vision_governance.py` | 10/10 passed |
| `py tests/test_llm_governance.py` | 13/13 passed (budget-helper refactor behavior-preserving) |
| `py tests/test_llm_intent_hardening.py` | 6/6 passed |
| `py tests/test_redis_client.py` | 4/4 passed |
| `py tests/test_detection.py` | 96/96 passed |
| `py tests/eval_harness.py` | BYTE-IDENTICAL — sha256 `77b36c39545d5269f1c8d82d4062830ff964be2efb07ee2e9bb0f40bcce0957c` (== pre-change baseline) |
| `py tests/test_verdict_quality.py` | OK — 66 user-facing strings pass |
| `py tools/fit_calibration.py --check` | drift clean; FIT/FULL EN fpr 0.000 crit 1.000, HE fpr 0.000 crit 1.000 |
| `grep -n "device_id=dev" backend/main.py` | /api/analyze (L181) + /api/analyze-image (L199) only — NOT report/feedback/contribute |
| orchestrator.analyze_image diff | limited to signature + docstring + the `device_id=device_id` passthrough (critical floor + score untouched) |

## Threat Flags
None — no new network surface. `/api/analyze-image` already existed and was already `_auth`-gated + IP-rate-limited; this plan removes an ungoverned cost door (T-06-06a) rather than adding surface. The image cache stores only the assessment JSON (a salted image-hash key), and the structured log carries model/tokens/cost/device but no image bytes or raw text (T-06-06c mitigated).

## User Setup Required
None beyond Phase 6's existing deploy steps — the vision cache/budget/metrics activate with the SAME Render Key Value (`REDIS_URL`), `FRAUDSAFE_LLM_DAILY_CAP`, and `FRAUDSAFE_CLOUD_AI` already introduced this phase. No new env var or secret.

## Next Phase Readiness
- Both paid Anthropic doors (text + image) are now governed; 06-VERIFICATION human-item 5 is resolved (see 06-HUMAN-UAT.md item 5).
- Phase 6 is fully closed (6/6 plans incl. this gap-closure). Remaining is the by-design live-deploy verification on Render (UAT items 1-4), then Phase 7.

## Self-Check: PASSED

- FOUND: `tests/test_vision_governance.py`
- FOUND: `.planning/phases/06-llm-tier-hardening/06-06-SUMMARY.md`
- FOUND commit `ac6093d` (Task 1, RED test)
- FOUND commit `d06ebfb` (Task 2, GREEN — all 4 impl files present in the commit)

---
*Phase: 06-llm-tier-hardening*
*Completed: 2026-07-23*
