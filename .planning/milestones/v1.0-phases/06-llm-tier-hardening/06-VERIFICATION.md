---
phase: 06-llm-tier-hardening
verified: 2026-07-23T07:09:34Z
status: human_needed
score: 4/4 must-haves verified
overrides_applied: 0
human_verification:
  - test: "Deploy the render.yaml blueprint to Render, confirm the Key Value service (fraudsafe-kv) auto-provisions and injects REDIS_URL into the web service"
    expected: "Web service boots with REDIS_URL set; backend/redis_client.get_redis() returns a real pooled client instead of None"
    why_human: "Requires a live Render account/blueprint deploy — cannot be exercised from a local checkout"
  - test: "Set FRAUDSAFE_CLOUD_AI=1 + ANTHROPIC_API_KEY on the deployed service, send two identical/obfuscated-variant messages through /api/analyze, confirm the second is served from the Redis cache (adj['cache']=='hit') and does not increment the per-device budget counter"
    expected: "First call makes a real Anthropic call and increments llm:budget:{device}:{date}; second call returns the cached verdict with no budget increment and no new Anthropic call"
    why_human: "Requires a real Redis connection, a real ANTHROPIC_API_KEY, and live network calls — the unit suite proves this with FakeRedis, not a live store"
  - test: "Exceed FRAUDSAFE_LLM_DAILY_CAP (default 50) for one device in a day, confirm the (cap+1)th distinct message degrades to a rules/ML-only verdict with no error surfaced to the user"
    expected: "Verdict still returns (no timeout/500), decision_locus='on_device', no further Anthropic calls for that device until UTC midnight rollover"
    why_human: "Requires sustained live traffic against a real deployment to accumulate real budget state"
  - test: "Set FRAUDSAFE_METRICS_TOKEN, call GET /api/metrics with the matching X-Metrics-Token header on the live deployment"
    expected: "Returns available:true with real analyzed/escalated/escalation_rate/cost_usd_cumulative reflecting live traffic; an unset/wrong token returns 404; no token returns 404"
    why_human: "Requires the live deployed service with real Redis-backed counters accumulated from real traffic"
  - test: "Decide whether backend/detection/vision.py's direct Anthropic call (POST /api/analyze-image) should be brought under the same cache/budget/breaker/metrics governance this phase built for the text path, or is intentionally out of this phase's scope"
    expected: "An explicit accept/defer decision recorded (e.g. a VERIFICATION.md override, a ROADMAP note, or a new backlog item) — not a silent gap"
    why_human: "A scope-boundary judgment call: the 4 ROADMAP success criteria are worded specifically around the text-adjudication path and are fully satisfied; whether the broader phase-goal sentence ('the opt-in cloud adjudication tier becomes governed... so it never blocks a verdict or runs away on cost') was meant to include image analysis is a product/roadmap decision, not something grep can resolve"
---

# Phase 6: LLM Tier Hardening Verification Report

**Phase Goal:** The opt-in cloud adjudication tier becomes governed — cached, budgeted, timed, and circuit-broken — so it never blocks a verdict or runs away on cost. Introduces Redis for the request cache and budget.
**Verified:** 2026-07-23T07:09:34Z
**Status:** human_needed
**Re-verification:** No — initial verification

## Method

This is an INITIAL verification (no prior `06-VERIFICATION.md` existed). Must-haves were merged from
(a) ROADMAP.md's 4 Success Criteria for Phase 6, and (b) the `must_haves` frontmatter of all five
`06-0N-PLAN.md` files. Every claim below was checked against the actual source files, not the
SUMMARY.md narrative — source was read directly, the four independent test suites this phase added
were **re-run by the verifier** (not taken on the executor's word), the byte-identical `eval_harness`
claim was **independently reproduced** (sha256 recomputed by the verifier from a fresh run, not copied
from a SUMMARY), and a disconfirmation pass (grep sweep of the whole `backend/` tree for every direct
Anthropic API call site) was run specifically to look for something the phase might have missed.

## Goal Achievement

### Observable Truths (ROADMAP Success Criteria)

| # | Truth | Status | Evidence |
|---|-------|--------|----------|
| 1 | Identical/near-identical adjudications are served from a Redis request cache keyed on `(normalized_text, model, prompt_version)` | VERIFIED | `backend/detection/llm_governor.py:133-144` `_cache_key()` = `sha256(salt \| normalize.for_matching(text) \| model \| PROMPT_VERSION)`; `PROMPT_VERSION` (line 73) = `sha256(llm_intent.SYSTEM)[:12]`. Read at governor.py:219-229 (hit → free, no budget touch), written at `_record()` :272-285 via `SETEX` (24h, or 5min for an "overturn" — WR-02 fix). Re-ran `tests/test_llm_governance.py` myself: `test_cache_hit_is_free`, `test_prompt_version_invalidates`, `test_failures_not_cached`, `test_overturn_gets_short_cache_ttl` all pass (13/13 total). |
| 2 | A per-device daily budget gates LLM invocation; over budget, the engine degrades gracefully to the rules/ML verdict | VERIFIED | `_budget_key()` (governor.py:147-150) = UTC-date-keyed `llm:budget:{device}:{YYYYMMDD}`. Slot is **atomically reserved via `r.incr()` before the call** (line 241 — the CR-01 race fix), refunded on a non-used call (line 248/264). Cap read at call time via `_daily_cap()` (line 108-114, `FRAUDSAFE_LLM_DAILY_CAP`, default 50). Over cap → `{"used": False}` (line 251); `orchestrator.py:148-150` then simply skips the LLM signals and fuses on the already-computed rules/ML/adaptive signals — a true graceful degrade, not an error path. `device_id` is threaded only from `/api/analyze` (`main.py:181` `device_id=dev["id"]`, a server-verified identity from `_auth`); the three background suggestion calls (`/api/report` ~L251, `/api/feedback` ~L276, `/api/contribute` ~L307) pass no `device_id`, and `governed_adjudicate` checks `device_id is None` **first, before any Redis access** (governor.py:211-212 — the CR-02 fix), so they fail closed. Re-ran the suite: `test_budget_reserved_before_call`, `test_device_id_none_is_inert`, `test_budget_caps_calls`, `test_over_budget_degrades`, `test_redis_down_fails_closed` all pass. |
| 3 | Every LLM call has a hard timeout and is wrapped in a circuit breaker; an open circuit or timeout falls straight to the offline engine and never blocks the live verdict | VERIFIED | `backend/detection/llm_intent.py:104` — `anthropic.Anthropic(api_key=key, timeout=3.0, max_retries=0)`. `_call_breakered()` (governor.py:173-195) wraps the RAISING `llm_intent._raw_call` seam in `purgatory.SyncCircuitBreakerFactory(default_threshold=5, default_ttl=30)`, translating `OpenedState` → `RuntimeError` so `adjudicate`'s `except Exception` (llm_intent.py:192-193) reliably degrades to `{"used": False}` → offline. Re-ran: `test_breaker_opens_and_shortcircuits`, `test_timeout_falls_offline` pass, confirming the mock call-count plateaus once the circuit opens (no further `_raw_call`). **Sync vs. async note (not a gap):** ROADMAP/REQUIREMENTS.md say "async circuit breaker," but the implementation correctly uses `SyncCircuitBreakerFactory` because every FastAPI handler in this app is a sync `def` (CLAUDE.md convention) — using the async factory would require an event loop this app doesn't run. The behavioral requirement (hard timeout + breaker that never blocks) is met and tested; documented explicitly in the module docstring and `requirements.txt`'s purgatory provenance comment. |
| 4 | Cost and escalation-rate (fraction of messages hitting the LLM) metrics are emitted | VERIFIED | `_cost_usd()` (governor.py:163-169) = real `usage` tokens × per-model price table (`_PRICE`, lines 102-105: Haiku 4.5 $1/$5, Sonnet 4.6 $3/$15 per MTok); returns `None` for an unknown model or missing tokens (never fabricated). `metrics:cost_usd` (`INCRBYFLOAT`, line 297), `metrics:escalated` (`INCR` via `_best_effort_escalated`, lines 154-160, called on both cache-hit line 228 and `_record` line 295), `metrics:analyzed` (`orchestrator.py:134-140`, best-effort `INCR` inside `cloud_ai_enabled()` — the escalation-rate denominator). `GET /api/metrics` (`main.py:454-495`): rate-limited via `security.LIMITER`, admin-gated via constant-time `hmac.compare_digest` on **bytes** (line 478 — the CR-04 fix for non-ASCII tokens), returns honest `available:false` (never a fabricated 0) when Redis is down or a read raises (lines 481-490), else real `analyzed`/`escalated`/`escalation_rate`/`cost_usd_cumulative`. Re-ran: `test_cost_from_usage`, `test_metrics_endpoint_honest` pass — read the test bodies directly, assertions are substantive (real counters, real escalation-rate math, 404-on-bad-token, 429-on-rate-limit, `available:false` on both a `None` client and a raising read). |

**Score:** 4/4 truths verified

### Required Artifacts

| Artifact | Expected | Status | Details |
|----------|----------|--------|---------|
| `requirements.txt` | `redis==8.0.1` + `purgatory==3.0.1` pinned with provenance, behind a human-approved checkpoint | VERIFIED | Lines 57 (`redis==8.0.1`) and 71 (`purgatory==3.0.1`), both above the `# ---- build / CI-time only` divider (runtime tier), each with a full why/governs/provenance/GATE-04 comment block. `py -m pip_audit -r requirements.txt` re-run by the verifier → "No known vulnerabilities found." Task-1 checkpoint approval recorded in `06-01-SUMMARY.md` (slopcheck `[OK]` both packages, pip-audit clean, pure-Python wheels confirmed). |
| `backend/detection/llm_intent.py` | Hard-timeout client, usage-returning `_raw_call`, breaker-hooked + usage-exposing `adjudicate` | VERIFIED | `timeout=3.0, max_retries=0` (line 104); `_raw_call` returns `(text, input_tokens, output_tokens)` (line 110-119); `adjudicate` routes through a call-time-guarded `llm_governor._call_breakered` hook narrowed to import/lookup only (lines 175-190 — the WR-01 fix), exposes `adj["usage"]` (line 201), tolerates a bare-string legacy return (lines 187-190), uses a distinct `raw_text` name so it never shadows the `text` parameter (line 184-190 — the IN-01 fix). |
| `tests/test_llm_intent_hardening.py` | Unit tests for timeout client, usage tuple, tolerance, breaker fallback | VERIFIED | 6 tests (5 originally required + 1 WR-01 regression: `test_adjudicate_no_duplicate_call_on_hook_error`). Re-run by the verifier: **6/6 passed.** |
| `backend/redis_client.py` | Fail-fast pooled `get_redis() -> Redis \| None` | VERIFIED | 91 lines (≥25 min required). `get_redis()` (lines 52-90): memoized via `_tried`, `None` when `REDIS_URL` unset, guarded `redis` import degrades to `None`, `Redis.from_url()` now wrapped in `try/except` (lines 78-89 — the CR-03 fix for a malformed URL), fail-fast kwargs confirmed (`socket_connect_timeout=0.3`, `socket_timeout=0.3`, `retry=Retry(NoBackoff(), retries=0)`). |
| `render.yaml` | Render Key Value service + `REDIS_URL` env wiring + optional metrics token / budget cap | VERIFIED | `fraudsafe-kv` `type: keyvalue` service (lines 42-46, `ipAllowList: []`, `maxmemoryPolicy: allkeys-lru`); web service `REDIS_URL` via `fromService.property: connectionString` (lines 28-31); `FRAUDSAFE_METRICS_TOKEN generateValue: true` (line 32-33) and `FRAUDSAFE_LLM_DAILY_CAP value: "50"` (line 34-35) present. |
| `tests/test_redis_client.py` | Unit tests: URL-unset→None, memoization, fail-fast kwargs | VERIFIED | 4 tests (3 originally required + 1 CR-03 regression: `test_malformed_url_fails_closed`). Re-run by the verifier: **4/4 passed.** |
| `backend/detection/llm_governor.py` | `governed_adjudicate` cache-budget-breaker-metrics; `PROMPT_VERSION`; `_cache_key`; `_budget_key`; `_PRICE`/`_cost_usd`; `_BREAKER`/`_call_breakered`; `_redis` seam | VERIFIED | 300 lines (≥90 min required). All named exports confirmed present: `governed_adjudicate` (line 199), `_call_breakered` (line 173), `_cost_usd` (line 163), `PROMPT_VERSION` (line 73). |
| `tests/test_llm_governance.py` | FakeRedis + `_raw_call`-mock unit tests for cache/budget/breaker/cost | VERIFIED | 13 tests (9 originally required + 4 added by the code review's fixes: `test_budget_reserved_before_call` CR-01, `test_device_id_none_is_inert` CR-02, `test_overturn_gets_short_cache_ttl` WR-02, `test_metrics_endpoint_honest` from Plan 05). Re-run by the verifier: **13/13 passed.** |
| `backend/detection/orchestrator.py` | `analyze(req, observe=True, device_id=None)` with the `governed_adjudicate` swap + `metrics:analyzed` denominator | VERIFIED | Signature at line 99 confirmed; escalation branch (lines 128-147) fully inside `cloud_ai_enabled()`; `metrics:analyzed` best-effort INCR (134-140); swap to `llm_governor.governed_adjudicate(..., device_id)` (147). Fusion (152), LLM-cannot-clear-a-critical floor (157-169), CALIB-04 guard (181-185), and `should_alert` (212-214) all read UNCHANGED from the pre-phase logic. |
| `backend/main.py` | `device_id` threaded into `/api/analyze`; rate-limited + admin-gated `GET /api/metrics` with honest `available:false` | VERIFIED | Line 181: `orchestrator.analyze(req, device_id=dev["id"])`. `GET /api/metrics` (454-495): `security.LIMITER.allow("metrics:" + ip)` → 429; `hmac.compare_digest` on encoded bytes (478, CR-04 fix) → 404 on unset/mismatch; `available:false` (never fabricated) on Redis `None` or a read error (481-490); real counters otherwise. |

**Artifact score:** 10/10 artifacts verified (exist, substantive, wired — see Key Links below for wiring detail)

### Key Link Verification

| From | To | Via | Status | Details |
|------|-----|-----|--------|---------|
| `requirements.txt` | `tests/audit_deps.py` | pip-audit over the runtime tier (GATE-04) | VERIFIED | Re-ran `py -m pip_audit -r requirements.txt` myself → clean. (`py tests/audit_deps.py` exits 1 locally only on a pre-existing, unrelated Phase-4 train-tier `onnxruntime-extensions` no-3.14-wheel issue, documented in `deferred-items.md`; the runtime tier — where redis/purgatory live — is clean, and CI Linux 3.12 runs the full gate green.) |
| `llm_intent.py adjudicate` | `llm_governor._call_breakered` | guarded call-time import; falls back to `_raw_call` on `ImportError`/`AttributeError` | VERIFIED | `llm_intent.py:175-180`; narrowed to the import/lookup only (not the invocation) per the WR-01 fix — confirmed via the `test_adjudicate_no_duplicate_call_on_hook_error` test body, which proves an `AttributeError` raised *inside* a present hook does NOT trigger a second, un-breakered, billed call. |
| `redis_client.py get_redis` | `os.environ REDIS_URL` | `Redis.from_url` with short timeouts + zero retries | VERIFIED | `redis_client.py:69-89`; construction now wrapped in `try/except` so a malformed URL fails closed to `None` instead of crashing (CR-03 fix). |
| `render.yaml REDIS_URL` | `fraudsafe-kv` keyvalue service | `fromService.property: connectionString` | VERIFIED | `render.yaml:28-31`. YAML re-parsed and validated by the verifier. |
| `llm_governor.py governed_adjudicate` | `redis_client.get_redis` | `_redis()` seam | VERIFIED | `governor.py:118-121`. |
| `llm_governor.py governed_adjudicate` | `llm_intent.adjudicate` | cache miss + under budget triggers the real call | VERIFIED | `governor.py:256`. |
| `llm_governor.py _call_breakered` | `llm_intent._raw_call` | purgatory breaker wraps the RAISING seam (never `adjudicate`) | VERIFIED | `governor.py:173-195`; the breaker-at-the-raising-seam placement (Pitfall 3) is correct — `adjudicate` swallows exceptions, so wrapping it would make the breaker blind. |
| `llm_governor.py _cache_key` | `normalize.for_matching` | salted `sha256(for_matching(text)\|model\|PROMPT_VERSION)` | VERIFIED | `governor.py:141`; salt now via `security.secret_salt()` (env-or-keyfile fallback, IN-02 fix) rather than a bare `os.environ.get(..., "")`, confirmed at `security.py:91-109`. |
| `main.py analyze route` | `orchestrator.analyze` | `device_id=dev["id"]` threaded from `_auth` | VERIFIED | `main.py:181`; confirmed the three background-suggestion routes (report/feedback/contribute) do NOT thread a `device_id`. |
| `orchestrator.analyze` | `llm_governor.governed_adjudicate` | `cloud_ai_enabled()` escalation branch swap | VERIFIED | `orchestrator.py:146-147`. |
| `main.py metrics route` | `redis_client.get_redis` | reads `metrics:analyzed/escalated/cost_usd`; `available:false` when `None` | VERIFIED | `main.py:480-495`. |

**Key link score:** 11/11 verified

### Data-Flow Trace (Level 4)

This phase is infra/governance (no UI rendering), so Level 4 is applied to "does the cache/budget/metrics data
come from a real store round-trip, or is it hardcoded/fabricated":

| Component | Data Source | Produces Real Data | Status |
|-----------|-------------|---------------------|--------|
| Cache read/write (`governor.py` `governed_adjudicate`/`_record`) | Real `r.get()`/`r.setex()` against whatever `_redis()` returns (a real pooled `Redis` in prod, `FakeRedis` in tests) | Yes — no hardcoded cache hit/miss; a Redis error is explicitly treated as a miss, never fabricated as a hit | FLOWING |
| Budget counter (`_budget_key`, `r.incr`/`r.decr`) | Real atomic `INCR`/`DECR`/`EXPIRE` against the same store | Yes — verified the reservation is read back mid-call in `test_budget_reserved_before_call` (asserts the live counter value, not a stub) | FLOWING |
| `/api/metrics` (`main.py:480-495`) | `redis_client.get_redis()` → `r.get("metrics:analyzed"/"escalated"/"cost_usd")` | Yes when Redis is up; **explicitly `available:false` (never a fabricated 0) when it is not** — this is the honesty gate this phase specifically built, and it is the correct behavior, not a stub | FLOWING (honest-degrade by design when disconnected) |

No hardcoded-empty-props or fabricated-zero patterns found in any of the metrics/cache/budget code paths — every "unavailable" path returns an explicit `False`/`None`/reason rather than a fake value.

### Behavioral Spot-Checks

The verifier does not trust the SUMMARY's reported test results — every command below was **re-executed independently** during this verification, not copied from a prior run.

| Behavior | Command | Result | Status |
|----------|---------|--------|--------|
| Governance test suite (cache/budget/breaker/timeout/cost/metrics) | `py tests/test_llm_governance.py` | `13/13 passed` | PASS |
| Hardened call-seam tests | `py tests/test_llm_intent_hardening.py` | `6/6 passed` | PASS |
| Redis client tests | `py tests/test_redis_client.py` | `4/4 passed` | PASS |
| Full detection regression suite | `py tests/test_detection.py` | `96/96 passed` | PASS |
| FPR/recall budget gate | `py tests/eval_harness.py` | `RESULT: PASS ✓` — EN FPR 2.0% (budget ≤4%), HE FPR 2.9% (budget ≤4%), EN/HE critical-recall 100% | PASS |
| Verdict-text quality gate | `py tests/test_verdict_quality.py` | `Verdict quality OK — 66 user-facing strings pass` | PASS |
| Calibration drift gate | `py tools/fit_calibration.py --check` | `calibration.yaml is byte-identical to a fresh fit (drift clean)`; FIT/FULL budget EN fpr 0.000 crit 1.000, HE fpr 0.000 crit 1.000 | PASS |
| Runtime-tier dependency audit (GATE-04) | `py -m pip_audit -r requirements.txt` | `No known vulnerabilities found` | PASS |
| **Byte-identical claim, independently reproduced** | `py tests/eval_harness.py > out.txt; sha256(out.txt)` | `77b36c39545d5269f1c8d82d4062830ff964be2efb07ee2e9bb0f40bcce0957c` — matches the `77b36c39545d…` prefix cited in every 06-0N-SUMMARY.md and in 06-REVIEW.md | PASS (independently confirmed, not just trusted) |

### Probe Execution

SKIPPED — this project has no `scripts/*/tests/probe-*.sh` convention (plain-Python test scripts under `tests/` and `tools/` are the project's verification mechanism, all exercised above under Behavioral Spot-Checks).

### Requirements Coverage

| Requirement | Source Plan | Description | Status | Evidence |
|-------------|-------------|--------------|--------|----------|
| LLM-01 | 06-03, 06-04 | Redis request cache keyed on (normalized_text, model, prompt_version) | SATISFIED | `llm_governor._cache_key` + `redis_client.get_redis`; REQUIREMENTS.md line 56 marked `[x]`, traceability table "Phase 6 \| Complete" |
| LLM-02 | 06-04, 06-05 | Per-device daily budget gates LLM invocation; degrades to rules/ML | SATISFIED | `llm_governor._budget_key`/atomic reserve + `main.py` `device_id=dev["id"]` threading; REQUIREMENTS.md line 57 marked `[x]`, "Phase 6 \| Complete" |
| LLM-03 | 06-01, 06-02, 06-04 | Hard timeout + circuit breaker, never blocks | SATISFIED | `timeout=3.0/max_retries=0` + `purgatory.SyncCircuitBreakerFactory` via `_call_breakered`; REQUIREMENTS.md line 58 marked `[x]`, "Phase 6 \| Complete" |
| LLM-04 | 06-02, 06-04, 06-05 | Cost + escalation-rate metrics emitted | SATISFIED | `_cost_usd` + `metrics:*` counters + `GET /api/metrics`; REQUIREMENTS.md line 59 marked `[x]`, "Phase 6 \| Complete" |

**No orphaned requirements** — REQUIREMENTS.md's traceability table maps exactly LLM-01..04 to Phase 6, and all four appear in at least one plan's `requirements:` frontmatter (06-01: LLM-01,LLM-03; 06-02: LLM-03,LLM-04; 06-03: LLM-01,LLM-02; 06-04: LLM-01,LLM-02,LLM-03,LLM-04; 06-05: LLM-02,LLM-04).

### Anti-Patterns Found

Scanned all 10 files modified by this phase (`llm_governor.py`, `llm_intent.py`, `orchestrator.py`, `main.py`, `redis_client.py`, `render.yaml`, `requirements.txt`, `test_llm_governance.py`, `test_llm_intent_hardening.py`, `test_redis_client.py`) for debt markers (`TBD`/`FIXME`/`XXX`/`TODO`/`HACK`/`PLACEHOLDER`), placeholder text, and empty-implementation stub patterns.

**None found.** Zero matches in any Phase-6 file. (The only "placeholder" hits in `main.py` are pre-existing Phase-5 feed-bundle-verifier-key comments, unrelated to and unmodified by this phase.)

### Additional Finding (Adversarial Discovery — not a failure of a stated must-have)

**`backend/detection/vision.py:58` makes a direct, ungoverned Anthropic API call — none of this phase's four governance mechanisms apply to it.**

While sweeping the whole `backend/` tree for every direct Anthropic call site (`grep -rn "anthropic\.Anthropic(\|\.messages\.create("`), exactly two call sites exist:

1. `backend/detection/llm_intent.py:114` — the governed path (reachable only via `orchestrator.analyze()` → `llm_governor.governed_adjudicate()`, which this phase fully hardened).
2. `backend/detection/vision.py:58` — image/screenshot scam analysis, called directly with **no cache, no per-device budget, no purgatory circuit breaker, and no cost/escalation metrics.** It reuses `llm_intent._client()` (so it inherits the `timeout=3.0, max_retries=0` protection — a single vision call cannot hang past ~3s), but repeated failures never open a breaker (every request pays the timeout tax on a dead API), and volume is completely uncapped. This is reachable today via the live `POST /api/analyze-image` endpoint (`main.py:190-198` → `orchestrator.analyze_image()`, which has no `device_id` parameter at all), gated only by the same `FRAUDSAFE_CLOUD_AI=1` privacy switch.

**Why this does not fail any of the 4 official Success Criteria:** every one of them is worded specifically around the text-adjudication mechanism this phase built — SC1's cache key literally requires `normalized_text` (an image has no such thing), and SC2's "degrades... to the rules/ML verdict" describes the text engine's fusion path (there is no equivalent rules/ML verdict for an image). All 5 plans' `files_modified`, and `06-RESEARCH.md`/`06-CONTEXT.md`/`06-PATTERNS.md`/`06-VALIDATION.md`/`06-DISCUSSION-LOG.md`, contain **zero mentions of `vision`/`image`** — confirmed by grep. The phase, as planned, never claimed to touch this path.

**Why it is still worth surfacing:** the phase GOAL sentence says "the opt-in cloud adjudication tier becomes governed... so it never blocks a verdict or runs away on cost" — read at that broadest level, a flood of image submissions with cloud AI on can still generate uncapped, ungoverned, paid Anthropic calls today. This is exactly the class of risk Phase 6 exists to close, just via a second, un-hardened door.

**Classification:** WARNING, not BLOCKER — no stated must-have literally fails. Routed to `human_verification` (item 5) as an explicit scope decision the developer should make consciously rather than have it stay an unrecorded gap.

## Human Verification Required

See frontmatter `human_verification` for the full list with test/expected/why-human detail. Summary:

1. **Deploy `render.yaml` blueprint** — confirms the Key Value service provisions and `REDIS_URL` injects.
2. **Activate the tier** (`FRAUDSAFE_CLOUD_AI=1` + `ANTHROPIC_API_KEY`) and confirm a real cache hit is served free on a repeat/obfuscated message.
3. **Exceed the daily budget** on a live device and confirm graceful degrade (no error, `decision_locus='on_device'`).
4. **Read `/api/metrics`** with `FRAUDSAFE_METRICS_TOKEN` on the live deployment and confirm real, non-fabricated numbers.
5. **Decide the `vision.py` scope question** (see Additional Finding above) — accept as out-of-scope or schedule a follow-up.

All five are consistent with the phase's own documented posture: "the tier fails closed to offline BY DESIGN" until deployed, so items 1-4 are expected, not surprising, and cannot be exercised from a local, un-deployed checkout — the unit test suites (FakeRedis-backed) are the correct and sufficient pre-deploy proof, and this verifier re-ran all of them directly rather than trusting the SUMMARYs.

## Gaps Summary

No BLOCKER-level gaps. All 4 ROADMAP success criteria are VERIFIED against the actual codebase (not
SUMMARY.md claims) with file:line evidence, independently re-run tests, and an independently
reproduced byte-identical eval_harness hash. All 9 code-review findings (4 HIGH/2 MEDIUM/3 LOW) from
`06-REVIEW.md` were independently re-confirmed as fixed in the current source, each with a passing
regression test whose assertion body was read directly (not just its name).

Status is `human_needed` rather than `passed` for two reasons: (1) four expected, by-design
post-merge production-activation steps on Render that cannot be exercised from a local checkout, and
(2) one adversarially-discovered scope question (`vision.py`'s ungoverned direct LLM call) that does
not fail any stated must-have but deserves an explicit human decision rather than silent omission.

---
_Verified: 2026-07-23T07:09:34Z_
_Verifier: Claude (gsd-verifier)_
