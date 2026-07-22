---
phase: 06
slug: llm-tier-hardening
status: draft
nyquist_compliant: false
wave_0_complete: false
created: 2026-07-22
---

# Phase 06 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.
> Populated from `06-RESEARCH.md` §Validation Architecture. Task IDs are assigned by the planner;
> the requirement→test targets below are fixed.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Plain-Python test scripts (no `pytest` dep); runnable standalone or via pytest |
| **Config file** | none — scripts self-bootstrap `FRAUDSAFE_DATA_DIR` to a tempdir + pop `ANTHROPIC_API_KEY` (see `eval_harness.py` / `test_rdap_intel.py`) |
| **Quick run command** | `py tests/test_llm_governance.py` |
| **Full suite command** | `py tests/eval_harness.py && py tests/test_detection.py && py tests/test_verdict_quality.py && py tools/compile_detection.py && py tools/fit_calibration.py --check` |
| **Estimated runtime** | quick ~5 s · full suite ~60 s (estimate — refine after Wave 0) |

---

## Sampling Rate

- **After every task commit:** `py tests/test_llm_governance.py` + `py tests/test_detection.py`
- **After every plan wave:** the full suite (eval_harness + detection + verdict_quality + compile + fit `--check`)
- **Before `/gsd:verify-work`:** full suite green — **`eval_harness` FPR/recall budgets are never a knob** and must stay byte-identical (the governor is additive + opt-in-off in the harness)
- **Max feedback latency:** ~60 seconds

---

## Per-Task Verification Map

> Task IDs (`06-NN-NN`), Plan, and Wave are assigned by the planner. Requirement, Test Type,
> Automated Command, and File-Exists are fixed by research and MUST be preserved.

| Task ID | Plan | Wave | Requirement | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|-----------------|-----------|-------------------|-------------|--------|
| planner | — | — | LLM-01 | salted cache key | 2nd identical/obfuscated msg → cache hit, `_raw_call` once, **budget untouched** | unit | `py tests/test_llm_governance.py::cache_hit_is_free` | ❌ W0 | ⬜ pending |
| planner | — | — | LLM-01 | — | Cache key changes when `SYSTEM` prompt changes (D-06) → miss | unit | `...::prompt_version_invalidates` | ❌ W0 | ⬜ pending |
| planner | — | — | LLM-01 | no failure-caching | A `{"used": False}` failure is NOT cached | unit | `...::failures_not_cached` | ❌ W0 | ⬜ pending |
| planner | — | — | LLM-02 | budget cap | (N+1)th real call blocked → `{"used": False}`; cached hit still served over budget (D-04) | unit | `...::budget_caps_calls` | ❌ W0 | ⬜ pending |
| planner | — | — | LLM-02 | never-block | Over-budget device → verdict still returned via offline engine (no hang) | unit | `...::over_budget_degrades` | ❌ W0 | ⬜ pending |
| planner | — | — | LLM-03 | breaker | `_raw_call` raising repeatedly opens the breaker; while open, no `_raw_call`, instant offline | unit | `...::breaker_opens_and_shortcircuits` | ❌ W0 | ⬜ pending |
| planner | — | — | LLM-03 | timeout | `_raw_call` raises `APITimeoutError` → offline, no raise out of `analyze` | unit | `...::timeout_falls_offline` | ❌ W0 | ⬜ pending |
| planner | — | — | LLM-01/02 (D-01) | fail-closed | Redis unreachable (`get_redis()` → None/raising) → skip LLM, offline verdict | unit | `...::redis_down_fails_closed` | ❌ W0 | ⬜ pending |
| planner | — | — | LLM-04 | honest cost | Cost = real `usage` × per-model price; unknown model → `None` | unit | `...::cost_from_usage` | ❌ W0 | ⬜ pending |
| planner | — | — | LLM-04 | no fabricated data | `metrics:analyzed`/`escalated` move; `/api/metrics` returns them; Redis-down → `available:false` | unit | `...::metrics_endpoint_honest` | ❌ W0 | ⬜ pending |
| planner | — | — | all | additive/opt-in-off | **`eval_harness` byte-identical** with the governor present (LLM opt-in-off + no `REDIS_URL`) | integration | `py tests/eval_harness.py` | ✅ stay green | ⬜ pending |
| planner | — | — | all | regression | `test_detection` (incl. `test_cloud_ai_off_by_default`, `test_prompt_injection_wrapping`) still green | integration | `py tests/test_detection.py` | ✅ extend | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

- [ ] `tests/test_llm_governance.py` — cache-free-hit, prompt-version-invalidation, failures-not-cached, budget-cap, over-budget-degrade, breaker-open, timeout-offline, redis-down-fail-closed, cost-from-usage, metrics-endpoint-honest (with a `FakeRedis` double + `_raw_call` mock — no real Redis/network)
- [ ] `backend/redis_client.py` — fail-fast `get_redis()` seam (shared, Phase-9-reusable)
- [ ] `backend/detection/llm_governor.py` — `governed_adjudicate()` + `PROMPT_VERSION` + cost table + breaker singleton
- [ ] `backend/detection/llm_intent.py` — `_client()` `timeout`/`max_retries=0`; `_raw_call` returns `usage`; `adjudicate` uses the breakered call
- [ ] `backend/detection/orchestrator.py` — `analyze(..., device_id=None)`; swap to `governed_adjudicate`; `metrics:analyzed` incr
- [ ] `backend/main.py` — thread `device_id` into `analyze`; `GET /api/metrics`
- [ ] `render.yaml` — `type: keyvalue` service + `REDIS_URL` fromService; optional `FRAUDSAFE_METRICS_TOKEN`, `FRAUDSAFE_LLM_DAILY_CAP`
- [ ] `requirements.txt` — `redis==8.0.1`, `purgatory==3.0.1` **behind the package-legitimacy `checkpoint:human-verify` (slopcheck + fail-closed pip-audit)**

*(No new test framework or fixtures beyond the FakeRedis double; existing eval/detection infra is reused.)*

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| `redis` + `purgatory` package legitimacy | LLM-01/03 | slopcheck couldn't run on 3.14; both `[ASSUMED]` | slopcheck `scan --pkg pypi redis`/`purgatory` + `py tests/audit_deps.py`; approve the `checkpoint:human-verify` before the pins land |
| Redis + metrics deploy activation | LLM-01/02/04 | Needs the Render Key Value service + secrets (operator) | Set `REDIS_URL` (Render Key Value), `FRAUDSAFE_METRICS_TOKEN`, `FRAUDSAFE_LLM_DAILY_CAP`; confirm `/api/metrics` returns real counters and cache hits are served |

*All engine behaviors have automated verification (FakeRedis + `_raw_call` mock); the rows above are external/ops confirmations.*

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 60s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
