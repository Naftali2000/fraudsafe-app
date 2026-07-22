---
phase: 06-llm-tier-hardening
plan: 04
subsystem: detection
tags: [llm, governance, redis-cache, circuit-breaker, purgatory, per-device-budget, cost-metrics, never-block, honesty-gate, tdd, detection]

# Dependency graph
requires:
  - phase: 06-01
    provides: redis==8.0.1 + purgatory==3.0.1 pinned in the runtime tier (this plan is purgatory's FIRST runtime use)
  - phase: 06-02
    provides: the hardened llm_intent seam — _raw_call is the single RAISING seam returning (text, in_tok, out_tok); adjudicate routes _raw_call through a guarded call-time llm_governor._call_breakered hook; timeout=3.0/max_retries=0 client
  - phase: 06-03
    provides: backend/redis_client.get_redis() -> Redis | None (fail-fast, memoized, shared) reached through the governor's _redis() seam
  - phase: 03-detection
    provides: normalize.for_matching (obfuscation-collapsing de-obfuscation) + FRAUDSAFE_SECRET (the cache-key salt, LEARN-05)
provides:
  - "backend/detection/llm_governor.py governed_adjudicate(text, channel, engine_result, lang, device_id) -> dict: TOTAL cache → budget → breaker-wrapped adjudicate → honest metrics; every non-used exit returns {\"used\": False} → offline (D-08)"
  - "PROMPT_VERSION = sha256(llm_intent.SYSTEM)[:12] (D-06 auto-invalidation); _cache_key (FRAUDSAFE_SECRET-salted sha256(for_matching(text)|model|PROMPT_VERSION), llm:adj:v1: prefix, D-03); _budget_key (UTC-date-keyed llm:budget:{id}:{YYYYMMDD}, D-02); _daily_cap (FRAUDSAFE_LLM_DAILY_CAP read at call time)"
  - "_BREAKER purgatory SyncCircuitBreakerFactory(threshold=5, ttl=30) singleton + _call_breakered wrapping the RAISING llm_intent._raw_call (Pitfall 3), translating OpenedState → RuntimeError; purgatory-absent degrades to a direct call"
  - "_PRICE + _cost_usd(model, in_tok, out_tok) -> float | None (real usage × per-model price, None for unknown model/tokens); best-effort metrics:escalated + metrics:cost_usd; a structured per-call log with NO raw text"
  - "tests/test_llm_governance.py: 9 unit tests (FakeRedis + _raw_call mock, no real Redis/network) covering cache/budget/breaker/timeout/cost/fail-closed"
affects: [06-05 orchestrator swap (calls governed_adjudicate on the live path + threads device_id) + /api/metrics (reads metrics:* counters)]

# Tech tracking
tech-stack:
  added: []   # redis==8.0.1 + purgatory==3.0.1 were pinned in 06-01; this plan is purgatory's FIRST runtime use
  patterns:
    - "Breaker-at-the-RAISING-seam (Pitfall 3): the circuit breaker wraps llm_intent._raw_call, NEVER adjudicate (which swallows exceptions to {used:false}, so a breaker around it would count zero failures and never open)"
    - "OpenedState → RuntimeError translation: purgatory's open-circuit signal is re-raised as a plain exception so adjudicate's `except Exception` engages the offline fallback WITHOUT invoking _raw_call — version-robust across OpenedState's base class"
    - "Salted, prompt-versioned GLOBAL request cache: sha256(SECRET|for_matching(text)|model|PROMPT_VERSION); a hit serves any device with no budget/cost (D-04); only real used=true adjudications are cached (Pitfall 4)"
    - "UTC-date-keyed per-device INCR budget that fails CLOSED on any Redis error / missing device_id / over cap (D-01/D-02); cap read at call time"
    - "Honest cost-or-None + no-raw-text structured logging (LLM-04/D-07); a total never-block wrapper (rdap_intel/ml_signal off-path discipline)"

key-files:
  created: [backend/detection/llm_governor.py, tests/test_llm_governance.py]
  modified: []

key-decisions:
  - "Breaker wraps the RAISING _raw_call, not adjudicate (Pitfall 3/D-05) — adjudicate swallows exceptions to {used:false}, so a breaker around it would never count a failure and never open"
  - "Empirical correction to 06-RESEARCH: on the INSTALLED purgatory 3.0.1, OpenedState IS an Exception subclass (introspected), so adjudicate's `except Exception` already catches an open circuit — but _call_breakered STILL translates OpenedState → RuntimeError as version-robust belt-and-suspenders (a bare-BaseException OpenedState would otherwise escape adjudicate and break never-block)"
  - "Salted, prompt-versioned, GLOBAL cache (no device_id in the key) so a hit serves ANY device free (D-04); PROMPT_VERSION = sha256(SYSTEM)[:12] auto-invalidates on a prompt edit (D-06); only used=true is cached (Pitfall 4)"
  - "Order cache → budget → call, and budget fails CLOSED on Redis None / GET error / device_id None / over cap → {used:false} (D-01/D-02); cap read at call time via FRAUDSAFE_LLM_DAILY_CAP"
  - "Cost is real-from-usage or None (never a fabricated price for an unknown model); the structured per-call log carries model/tokens/cost/device but NO raw message text (V7/D-07)"
  - "LLM-01 + LLM-03 CLOSED here (06-01/06-02 STATE notes designate 06-04 as their closer; the breaker + 3s timeout are live on the current adjudicate serve path); LLM-02 + LLM-04 stay PENDING for 06-05 (budget gates live calls only once the orchestrator threads device_id; metrics need /api/metrics + the analyzed denominator) — honesty gate"

patterns-established:
  - "Circuit-broken optional cloud tier: breaker at the single RAISING seam, control-flow signal translated to a normal exception, total {used:false} fallback"
  - "Secret-salted, prompt-version-invalidated request cache with free-on-hit semantics and failure-never-cached discipline"

requirements-completed: [LLM-01, LLM-03]   # LLM-02 + LLM-04 stay PENDING until the 06-05 orchestrator swap (device_id threading) + /api/metrics endpoint — honesty gate

# Metrics
duration: ~40min
completed: 2026-07-22
---

# Phase 6 Plan 04: LLM Governance Wrapper Summary

**`backend/detection/llm_governor.py` — the phase centerpiece: `governed_adjudicate` wraps the opt-in cloud tier as a cached, per-device-budgeted, circuit-broken, cost-metered call that NEVER blocks the live verdict (every failure path returns `{"used": False}` → offline) and NEVER overspends (fail-closed budget, failures never cached). The purgatory breaker wraps the RAISING `_raw_call` (not `adjudicate`), and its `OpenedState` open-circuit signal is translated to a normal `RuntimeError` so the offline fallback engages without a real API call. TDD RED→GREEN×2: `tests/test_llm_governance.py` 9/9, `test_detection` 96/96, `eval_harness` byte-identical, `test_verdict_quality` OK.**

## Performance

- **Duration:** ~40 min
- **Completed:** 2026-07-22
- **Tasks:** 3 (Task 1 TDD RED suite; Task 2 GREEN cache/budget/fail-closed core; Task 3 GREEN breaker + cost/metrics)
- **Files:** 2 (2 created, 0 modified)

## Accomplishments
- `governed_adjudicate(text, channel, engine_result, lang, device_id)` — the single public entry the 06-05 orchestrator will call: `cache → budget → breaker-wrapped adjudicate → record → metrics`, TOTAL (never raises into the caller; every non-used exit → `{"used": False}` → offline, D-08).
- **LLM-01 cache:** a GLOBAL, `FRAUDSAFE_SECRET`-salted `sha256(for_matching(text)\x00model\x00PROMPT_VERSION)` key (`llm:adj:v1:` prefix) with a 24h SETEX; `PROMPT_VERSION = sha256(SYSTEM)[:12]` auto-invalidates on a prompt edit (D-06); obfuscation variants collapse via `normalize.for_matching` (D-03); a hit is FREE — no budget, no cost, served to any device even over budget (D-04); only a real `used=true` adjudication is cached (Pitfall 4).
- **LLM-02 budget:** a UTC-date-keyed per-device INCR counter `llm:budget:{id}:{YYYYMMDD}` (rolls at midnight, ~48h TTL), cap read at call time via `FRAUDSAFE_LLM_DAILY_CAP` (default 50); fails CLOSED to `{"used": False}` on Redis `None` / a GET error / `device_id is None` / over cap (D-01/D-02).
- **LLM-03 breaker + timeout:** `_call_breakered` wraps the RAISING `llm_intent._raw_call` with a purgatory `SyncCircuitBreakerFactory(threshold=5, ttl=30)` in-memory singleton (independent of Redis health); an open circuit raises `OpenedState` WITHOUT running `_raw_call`, translated to a `RuntimeError` so `adjudicate`'s `except Exception` falls offline; a timeout is counted and re-raised unchanged (Pitfall 3); purgatory-absent degrades to a direct call.
- **LLM-04 cost/metrics:** `_cost_usd` = real `usage` × per-model price (Haiku 4.5 $1/$5, Sonnet 4.6 $3/$15 per MTok), `None` for an unknown model or missing tokens (honest); a structured per-call log carries model/tokens/cost/device with NO raw message text (V7/D-07); best-effort `metrics:escalated` (a cache hit is a zero-cost escalation) + `metrics:cost_usd`.
- `tests/test_llm_governance.py` (9/9) proves every behavior with a hand-rolled `FakeRedis` + a mocked `_raw_call` — no real Redis, no network, no new test dependency.

## Task Commits

Each task was committed atomically:

1. **Task 1 (RED): failing Wave-0 governor suite** - `6ded75f` (test)
2. **Task 2 (GREEN): cache + budget + fail-closed core** - `26858ac` (feat)
3. **Task 3 (GREEN): circuit breaker + timeout + cost/escalation metrics** - `3a32ae9` (feat)

**Plan metadata:** this commit (docs: complete plan — SUMMARY + STATE + ROADMAP + REQUIREMENTS)

_Note: this plan is plan-level TDD — a `test(...)` RED-gate commit precedes two `feat(...)` GREEN-gate commits (6/9 core, then 9/9)._

## Files Created/Modified
- `backend/detection/llm_governor.py` (created) - The governance wrapper: `governed_adjudicate`, `PROMPT_VERSION`, `_cache_key`/`_budget_key`/`_daily_cap`, `_redis` seam, `_BREAKER`/`_call_breakered`, `_PRICE`/`_cost_usd`, best-effort metrics. Never wired into the live path (06-05 does the orchestrator swap).
- `tests/test_llm_governance.py` (created) - 9 standalone unit tests (FakeRedis + `_raw_call` mock) in the `test_rdap_intel.py`/`test_redis_client.py` idiom; a `__main__` runner with name-substring filters so a task can gate its slice.

## Decisions Made
- **Breaker at the RAISING seam (Pitfall 3/D-05):** the breaker wraps `_raw_call`, never `adjudicate` — `adjudicate` swallows every exception into `{"used": False}`, so a breaker around it would see only "success" and never open. Cache/budget/metrics wrap `adjudicate`; the breaker wraps `_raw_call`.
- **OpenedState translation (empirical correction to 06-RESEARCH):** the research asserted `OpenedState` is a `BaseException` that `except Exception` would miss. Introspecting the INSTALLED purgatory 3.0.1 shows `issubclass(OpenedState, Exception) == True`, so `adjudicate` would already catch it — but `_call_breakered` still translates `OpenedState → RuntimeError`. This is version-robust belt-and-suspenders: were a future purgatory to make `OpenedState` a bare `BaseException`, an untranslated raise would escape `adjudicate` and break the never-block invariant. Verified empirically that the open breaker short-circuits WITHOUT invoking `_raw_call` (the mock call-count plateaus at the threshold).
- **Free-on-hit, failure-never-cached (D-04/Pitfall 4):** cache → budget → call ordering makes a hit free (no budget/cost) and served even to an over-budget device; only `adj.get("used")` triggers SETEX+INCR, so a transient timeout can never poison the cache with "no verdict" for 24h.
- **Honest cost (LLM-04/D-07):** `_cost_usd` returns `None` for an unknown model or missing token counts rather than fabricating a price; the greppable structured log is the source of truth and never carries raw message text.
- **LLM-01 + LLM-03 CLOSED; LLM-02 + LLM-04 kept PENDING (honesty gate):** 06-01/06-02 STATE notes designate 06-04 as the closer for LLM-01 (the cache is the governance-wrapper deliverable) and LLM-03 (the breaker + 3s timeout are LIVE on the current serve path — the orchestrator already calls `llm_intent.adjudicate`, which routes `_raw_call` through `_call_breakered`). LLM-02 (budget) only GATES live calls once 06-05 threads `device_id` into `governed_adjudicate`, and LLM-04 (metrics) needs the 06-05 `/api/metrics` endpoint + the `metrics:analyzed` denominator — 06-05 frontmatter is `[LLM-02, LLM-04]`. Marking those two now would be a false status.

## Deviations from Plan

**Code: None — the plan's two artifacts were built exactly as written across the three TDD tasks** (the nine fixed test names + FakeRedis + `_reset`; `governed_adjudicate` with the specified cache/budget/breaker/cost behaviors; `_call_breakered` wrapping `_raw_call` with the `OpenedState` translation; `_cost_usd` real-or-None). No Rule 1–3 auto-fixes were required — the Plan-02 seam and Plan-03 Redis client were already in place, so the module dropped in cleanly.

**Process deviations (documented, not code changes):**
- **Empirical `OpenedState` finding (belt-and-suspenders, not a spec change):** 06-RESEARCH claimed `OpenedState` is a `BaseException` that `except Exception` misses; the installed purgatory 3.0.1 makes it an `Exception` subclass. The plan's prescribed translation (`OpenedState → RuntimeError`) was implemented regardless — it is correct and robust in BOTH cases — and the finding is recorded here and in STATE so the phase record stays honest.
- **STATE.md reconciled by hand + gsd-sdk used for ROADMAP/REQUIREMENTS.** Per the project's standing guidance (and the 06-03 precedent that `state.update-progress` clobbers the deliberate phase-based 55% line with an overstated plan-based bar), STATE.md was patched by hand (`completed_plans` 43→44, Current Position 4/5→5/5, the honest 55% progress line + discrepancy NOTE preserved, the metric row + 06-04 decision + session fields added). `roadmap.update-plan-progress 06 06-04 complete` (→ 4/5) and `requirements.mark-complete LLM-01 LLM-03` both ran cleanly on the integer phase (no decimal-phase bug).

## Threat Mitigations (plan threat_model — all present)
- **T-06-04a (poisoned cache serves a false "safe"):** only real `used=true` adjudications are cached; the salted key + private Redis block targeted injection; the orchestrator's "LLM can't clear a critical" floor (unchanged, Plan 05) still floors a critical scam even on a poisoned hit. ✓
- **T-06-04b (Redis outage → uncapped spend / hung verdict):** fail-closed budget (D-01) on any Redis error + the Plan-03 fail-fast client → offline within ~0.3s; a failure is never cached. ✓
- **T-06-04c (unique-message flood → runaway cost):** per-device daily cap (D-02) + free-on-repeat cache + the breaker (a sick API stops being paid after 5 failures). ✓
- **T-06-04d (Redis dump reveals adjudicated messages):** keys are `FRAUDSAFE_SECRET`-salted sha256; no raw text stored (LEARN-05). ✓
- **T-06-04e (breaker/counter races):** accepted — atomic Redis INCR for budget; the in-memory breaker is statistical (benign near-threshold races), documented. ✓
- **T-06-04f (slow API ties up workers):** `timeout=3.0` + `max_retries=0` (Plan 02) bounds each call; the breaker stops calling a dead API (D-05). ✓
- **T-06-04g (raw text in metric logs):** the structured log carries model/tokens/cost/device only — no raw content (V7). ✓

No new security surface beyond the plan's threat model → no threat flags.

## Known Stubs
None. `governed_adjudicate` returning `{"used": False}` on any degraded path is the intentional, documented fail-closed/never-block contract (D-08), not a stub — the caller falls to the offline engine exactly as the app runs today with cloud AI off. The module is deliberately not yet invoked on the live path (the 06-05 orchestrator swap does that); this is the planned wave boundary, not an unfinished stub.

## Issues Encountered
- 06-RESEARCH's `OpenedState`-is-a-BaseException claim did not match the installed purgatory 3.0.1 (it is an `Exception` subclass). Resolved by empirical introspection before writing; the plan's `OpenedState → RuntimeError` translation is correct either way and was kept. No impact on the artifacts or gates.
- gsd-sdk `state.*` write verbs remain fragile on this machine (the 06-03-documented behavior), so STATE.md was reconciled by hand; the `roadmap.*` and `requirements.*` verbs worked correctly.

## User Setup Required
None for this plan (the governor is opt-in-off and unwired). Activating the tier in production is a 06-05 + deploy concern: the Render Key Value (`REDIS_URL`, provisioned in 06-03), `FRAUDSAFE_CLOUD_AI=1` + `ANTHROPIC_API_KEY` (existing opt-in), and optionally `FRAUDSAFE_LLM_DAILY_CAP` / `FRAUDSAFE_METRICS_TOKEN`.

## Next Phase Readiness
- **06-05 (the final Phase-6 plan)** can now swap the orchestrator escalation branch from `llm_intent.adjudicate(...)` to `llm_governor.governed_adjudicate(text, channel, result, lang, device_id)`, thread `dev["id"]` from `main.py`'s `_auth` into `analyze(..., device_id=...)` (closing LLM-02's live budget gate), and add the rate-limited admin `GET /api/metrics` reading `metrics:escalated`/`metrics:cost_usd`/`metrics:analyzed` (closing LLM-04). The breaker hook (06-02) and the `get_redis` seam (06-03) are already in place.
- No blockers. `eval_harness` stays byte-identical (the tier is inert without `REDIS_URL` / cloud-AI off), so the FP budget is untouched.

## Self-Check: PASSED
- Files exist: `backend/detection/llm_governor.py` ✓, `tests/test_llm_governance.py` ✓
- Commits exist: `6ded75f` (test) ✓, `26858ac` (feat) ✓, `3a32ae9` (feat) ✓
- Gates: `test_llm_governance` 9/9 ✓, `test_detection` 96/96 ✓, `eval_harness` PASS + byte-identical (output sha256 `77b36c39545d`, unchanged from 06-03) ✓, `test_verdict_quality` OK ✓
- `grep -n "_raw_call" backend/detection/llm_governor.py` shows the breaker wraps `_raw_call` (not `adjudicate`) ✓; `grep "for_matching\|FRAUDSAFE_SECRET\|llm:adj:v1:\|llm:budget:"` present ✓
- Requirements: LLM-01 ✓ + LLM-03 ✓ marked Complete; LLM-02 / LLM-04 correctly still Pending (06-05)

---
*Phase: 06-llm-tier-hardening*
*Completed: 2026-07-22*
