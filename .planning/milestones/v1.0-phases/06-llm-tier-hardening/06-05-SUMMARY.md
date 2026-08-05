---
phase: 06-llm-tier-hardening
plan: 05
subsystem: detection
tags: [llm, governance, orchestrator-wiring, device-id, metrics-endpoint, escalation-rate, admin-gate, honesty-gate, never-block, rate-limit, tdd, detection, api]

# Dependency graph
requires:
  - phase: 06-04
    provides: "backend/detection/llm_governor.governed_adjudicate(text, channel, engine_result, lang, device_id) — the TOTAL cache→budget→breaker→metrics wrapper (every non-used exit → {\"used\": False}); the metrics:escalated / metrics:cost_usd counters"
  - phase: 06-03
    provides: "backend/redis_client.get_redis() -> Redis | None — the fail-fast, memoized, SHARED client (None when REDIS_URL unset → callers fail closed)"
  - phase: 06-02
    provides: "the hardened llm_intent seam (timeout=3.0/max_retries=0 client, _raw_call returns usage, adjudicate routes through the _call_breakered hook)"
  - phase: 03.1-app-ux-detection-makeover
    provides: "/api/coverage rate-limited public GET template; health() honest-unknown precedent (age_hours ... if built_at else None); security.LIMITER; the hmac.compare_digest constant-time idiom (security.token_matches)"
provides:
  - "orchestrator.analyze(req, observe=True, device_id=None): the whole cloud tier now lives INSIDE cloud_ai_enabled() — a best-effort metrics:analyzed INCR (escalation-rate denominator, LLM-04) then the swap from llm_intent.adjudicate to llm_governor.governed_adjudicate(..., device_id). Fusion / critical-floor / CALIB-04 / should_alert UNCHANGED."
  - "backend/main.py /api/analyze threads the SERVER-issued dev['id'] as the budget identity (LLM-02); the /api/report, /api/feedback, /api/contribute background review-suggestion analyze() calls pass NO device_id → governor fails closed → they never bill a device (Pitfall 6)."
  - "GET /api/metrics: rate-limited via security.LIMITER (429 on deny), admin-gated by a constant-time hmac.compare_digest vs FRAUDSAFE_METRICS_TOKEN (404 when unset OR mismatched — hides existence), HONEST available:false when Redis is down (never a fabricated 0). Reads metrics:analyzed/escalated/cost_usd via redis_client (a NEW import in main.py)."
  - "tests/test_llm_governance.py metrics_endpoint_honest — the 10th governance test (route exercised directly via the redis_client.get_redis seam; no live server)."
affects: [Phase 7 learning loop reuses metrics:* + get_redis; deploy activation reads /api/metrics with X-Metrics-Token]

# Tech tracking
tech-stack:
  added: []   # no new deps — redis==8.0.1 + purgatory==3.0.1 were pinned in 06-01; this plan only wires existing seams together
  patterns:
    - "Whole-tier-inside-the-gate (D-08): the metrics:analyzed INCR AND the governed_adjudicate swap both live inside `if cloud_ai_enabled():`, with call-time `from .. import redis_client` / `from . import llm_governor` imports, so the pure-offline path makes NO Redis round-trip and never imports the governor/breaker machinery — eval_harness stays byte-identical"
    - "Server-issued budget identity, fail-closed background paths (LLM-02/Pitfall 6): only /api/analyze threads dev['id']; every background review-suggestion analyze() passes device_id=None so the governor fails closed and can never bill a user's daily budget"
    - "404-not-401 admin gate (D-07): an unset OR mismatched FRAUDSAFE_METRICS_TOKEN both 404 (constant-time hmac.compare_digest) so the endpoint's existence is hidden from the public, mirroring the fail-closed security posture"
    - "Honest-or-nothing metrics (D-07): available:false + reason when get_redis() is None or a read raises — never a fabricated 0 (mirrors health()'s honest-unknown age_hours)"

key-files:
  created: []
  modified: [backend/detection/orchestrator.py, backend/main.py, tests/test_llm_governance.py]

key-decisions:
  - "The ENTIRE cloud tier is gated by cloud_ai_enabled() — both the metrics:analyzed denominator INCR and the governed_adjudicate swap. Call-time imports of redis_client/llm_governor mean a cloud-off box (eval harness) never even imports the governor, guaranteeing byte-identical offline behavior (D-08)"
  - "device_id=dev['id'] is threaded ONLY into the /api/analyze call; the three background review-suggestion analyze() calls (report/feedback/contribute) deliberately pass no device_id so governed_adjudicate fails closed and a background suggestion never burns a user's daily budget (LLM-02, Pitfall 6, 06-RESEARCH Open Question 3)"
  - "GET /api/metrics returns 404 (not 401) on an unset/mismatched token so it hides its own existence; available:false (never a fake 0) when Redis is down — the D-07 honesty gate, mirroring health()"
  - "Diff kept strictly to the signature + the escalation branch (orchestrator) and the four call sites + one endpoint (main.py): the noisy-OR fusion, the LLM-cannot-clear-a-critical floor, the CALIB-04 guard, and should_alert are untouched (they also bound a poisoned cache hit)"
  - "LLM-02 + LLM-04 CLOSED here — the budget now GATES live calls (device_id flows to governed_adjudicate) and the metrics denominator + admin endpoint exist; with 06-04's LLM-01/LLM-03 this closes all four Phase-6 requirements"

patterns-established:
  - "Optional cloud tier wired behind a single opt-in gate with call-time imports, so the offline path is provably inert (no import, no Redis touch)"
  - "Sensitive-ops JSON endpoint: rate-limit → constant-time admin token (404 on fail) → honest available:false when the backing store is down"

requirements-completed: [LLM-02, LLM-04]

# Metrics
duration: ~20min
completed: 2026-07-22
---

# Phase 6 Plan 05: Request-Path Wiring + Honest GET /api/metrics Summary

**The governor goes LIVE and the tier is closed. `orchestrator.analyze` gains an optional `device_id=None` and now runs the whole cloud tier inside `cloud_ai_enabled()` — a best-effort `metrics:analyzed` INCR (the escalation-rate denominator) then a swap from the direct `llm_intent.adjudicate` to `llm_governor.governed_adjudicate(..., device_id)`. `/api/analyze` threads the server-issued `dev["id"]` as the budget identity; the report/feedback/contribute background suggestions pass none so they fail closed and never bill a user (Pitfall 6). A new rate-limited, admin-token-gated (`hmac.compare_digest` vs `FRAUDSAFE_METRICS_TOKEN`, 404 when unset/mismatched), and HONEST (`available:false` when Redis is down, never a fabricated 0) `GET /api/metrics` reports real cost + escalation rate. Everything below the swap — fusion, the LLM-cannot-clear-a-critical floor, CALIB-04, `should_alert` — is untouched, so `eval_harness` stays BYTE-IDENTICAL. TDD (T1 wiring feat; T2 RED→GREEN): `test_llm_governance` 10/10, `test_detection` 96/96, `verdict_quality` OK, `compile_detection` + `fit_calibration --check` green. LLM-02 + LLM-04 CLOSED → all four LLM-0x done → Phase 6 COMPLETE (5/5).**

## Performance

- **Duration:** ~20 min
- **Completed:** 2026-07-22
- **Tasks:** 2 (Task 1 — device_id + governed_adjudicate swap + metrics:analyzed denominator, a single wiring `feat`; Task 2 — the honest `GET /api/metrics`, TDD RED→GREEN)
- **Files:** 3 (0 created, 3 modified)

## Accomplishments
- **LLM-04 denominator + the live swap (Task 1):** `analyze(req, observe=True, device_id=None)` now wraps the whole cloud tier in `if cloud_ai_enabled():` — a best-effort `metrics:analyzed` INCR (call-time `from .. import redis_client`, total try/except so it can never raise or block) then, on `_should_escalate(...)`, a `from . import llm_governor` and `adj = llm_governor.governed_adjudicate(text, req.channel, result, req.lang, device_id)`. The `{"used": False}` default, the `used_llm` handling, the noisy-OR fusion, the critical-signal floor, the CALIB-04 guard, and `should_alert` are all exactly as before.
- **LLM-02 budget identity (Task 1):** `/api/analyze`'s non-blocked branch now calls `orchestrator.analyze(req, device_id=dev["id"])` — the server-issued id from `_auth`, never request free-text. The `/api/report`, `/api/feedback`, `/api/contribute` background review-suggestion `analyze()` calls were left with NO device_id and each got a comment naming why: a background suggestion has no billing identity, so `governed_adjudicate` fails closed and it never burns the user's daily budget (Pitfall 6).
- **D-07 honest metrics endpoint (Task 2):** `GET /api/metrics` mirrors `/api/coverage` (`security.LIMITER.allow("metrics:" + ip)` → 429), then admin-gates on a constant-time `hmac.compare_digest(x_metrics_token or "", FRAUDSAFE_METRICS_TOKEN)` — an unset OR mismatched token both raise 404 (hide existence, fail closed). It reads `metrics:analyzed/escalated/cost_usd` via `redis_client.get_redis()` (a NEW import in `main.py`) and returns `{"available": False, "reason": ...}` when the client is None or a read raises — never a fabricated 0 — else `available:true` with `analyzed`, `escalated`, `escalation_rate = round(escalated/analyzed, 4) if analyzed else 0.0`, and `cost_usd_cumulative = round(cost, 4)`.
- **The 10th governance test:** `metrics_endpoint_honest` exercises the route function directly (no live server) via the `redis_client.get_redis` seam and the module's existing `FakeRedis`/`ErrorRedis` doubles — asserting available:true with real counters + the right escalation_rate, 404 on unset/wrong/missing token, `available:false` on both a None client and a raising read, and 429 on a denied limiter.
- **Sacred invariant held:** `eval_harness.py` output is BYTE-IDENTICAL (sha256 `77b36c39545d`, unchanged since 06-03/06-04) because cloud is off and `device_id=None` in the harness keep the tier fully inert.

## Task Commits

Each task was committed atomically with explicit `git add` paths (never `git add -A`):

1. **Task 1 (feat): thread device_id + swap escalation to governed_adjudicate + metrics:analyzed denominator** — `54fd074` (`backend/detection/orchestrator.py`, `backend/main.py`)
2. **Task 2 (RED): failing metrics_endpoint_honest** — `c6039df` (`tests/test_llm_governance.py`)
3. **Task 2 (GREEN): rate-limited, admin-gated, honest GET /api/metrics** — `85c46b3` (`backend/main.py`)

**Plan metadata:** this commit (docs: complete plan — SUMMARY + STATE + ROADMAP + REQUIREMENTS)

_Task 1 had no new behavior test (its contract is that the existing gates — eval_harness byte-identical + test_detection — stay green), so it is a single `feat`. Task 2 added new behavior and followed TDD RED (`test`) → GREEN (`feat`)._

## Files Created/Modified
- `backend/detection/orchestrator.py` (modified) — `analyze` signature gains `device_id: str | None = None`; the escalation region is restructured so the whole cloud tier sits inside `cloud_ai_enabled()` (metrics:analyzed INCR + the `governed_adjudicate` swap). Nothing below the swap changed (+29 lines, all in the signature + escalation branch).
- `backend/main.py` (modified) — `import hmac`; `redis_client` added to the package import; `/api/analyze` threads `device_id=dev["id"]`; the three background-suggestion call sites gained fail-closed comments; new `GET /api/metrics` endpoint after `/api/coverage`.
- `tests/test_llm_governance.py` (modified) — the header docstring now lists ten behaviors; appended `test_metrics_endpoint_honest` (reuses the module's FakeRedis/ErrorRedis doubles + a minimal request stub; save/restore of the token env, the get_redis seam, and LIMITER.allow in a finally).

## Decisions Made
- **Whole tier inside the gate, call-time imports (D-08):** both the `metrics:analyzed` INCR and the `governed_adjudicate` swap live inside `if cloud_ai_enabled():`, and `redis_client`/`llm_governor` are imported at call time. A cloud-off box never imports the governor or touches Redis, so the offline verdict path is provably unchanged and `eval_harness` is byte-identical. This is a slightly tighter structure than 06-RESEARCH's Code Example (which called `get_redis()` twice); the implementation calls it once and guards `if r is not None`.
- **Server-issued budget identity; background paths fail closed (LLM-02, Pitfall 6):** only `/api/analyze` passes `dev["id"]`. The review-suggestion `analyze()` calls in report/feedback/contribute pass no device_id, so a background suggestion can never bill a user's daily budget (06-RESEARCH Open Question 3 recommendation). Verified by `grep "device_id=dev" backend/main.py` showing it on the /api/analyze line only.
- **404-not-401 admin gate + honest available:false (D-07):** an unset OR mismatched `FRAUDSAFE_METRICS_TOKEN` both 404 (constant-time compare) so the endpoint's existence stays hidden; a down Redis returns `available:false` with a reason, never a fabricated 0 — the honesty gate, mirroring `health()`'s honest-unknown `age_hours`.
- **Diff discipline:** the change is strictly the `analyze` signature + the escalation branch (orchestrator) and the four call sites + the one endpoint + two imports (main.py). The fusion, the LLM-cannot-clear-a-critical floor, CALIB-04, and `should_alert` are untouched — they also bound a poisoned cache hit (a poisoned "safe" still floors to danger on a critical signal).
- **LLM-02 + LLM-04 CLOSED:** the budget now gates live calls (device_id reaches `governed_adjudicate`) and the escalation-rate denominator + admin metrics endpoint exist. Together with 06-04's LLM-01/LLM-03 this closes all four Phase-6 requirements.

## Deviations from Plan

**Code: None — both tasks were built exactly as the plan's `<interfaces>` specified.** No Rule 1–3 auto-fixes were required: the 06-02 breaker hook, the 06-03 `get_redis` seam, and the 06-04 `governed_adjudicate` wrapper were all in place, so this plan was pure wiring and the offline path stayed inert as designed.

**Process deviations (documented, not code changes):**
- **STATE.md reconciled by hand; gsd-sdk used for ROADMAP/REQUIREMENTS.** Per the 06-03/06-04 precedent (the `state.*` write verbs are fragile on this box and `state.update-progress` clobbers the deliberate phase-based progress line with an overstated plan-based bar), STATE.md was patched by hand: `completed_plans` 44→45, `completed_phases` 6→7, `percent` 55→64 (the HONEST phase-based figure — 7/11 phases — with the NOTE that the plan-based bar overstates preserved), Current Position → Phase 6 COMPLETE, plus the P05 metric row, three 06-05 decisions, and the session timestamp. `roadmap.update-plan-progress 06 06-05 complete` and `requirements.mark-complete LLM-02 LLM-04` both ran cleanly on the integer phase (no decimal-phase bug); the ROADMAP plan/phase checkboxes were then hand-ticked (the verb tracks progress metadata, not the checklist).
- **Phase marked COMPLETE pending /gsd:verify-work.** All 5 plans and all 4 LLM-0x requirements are closed, so the phase's build is done; `/gsd:verify-work 06` is the remaining verification gate (noted in STATE, not additional build work).

## Threat Mitigations (plan threat_model — all present)
- **T-06-05a (/api/metrics leaks spend/traffic):** rate-limited like /api/coverage + admin-gated by a constant-time `hmac.compare_digest`; 404 when the token is unset/mismatched. ✓
- **T-06-05b (budget keyed on attacker-controlled id):** the budget id is the SERVER-issued `dev["id"]` from `_auth`, never request free-text; background suggestions pass `device_id=None` → fail closed. ✓
- **T-06-05c (a poisoned/over-confident LLM clears a critical scam):** the unchanged critical-signal floor in `analyze` means the LLM can never clear a critical danger — this also bounds a poisoned cache hit. ✓ (accept — already mitigated)
- **T-06-05d (metrics:analyzed INCR on every cloud-eligible analyze):** best-effort try/except, only inside `cloud_ai_enabled()`; the pure-offline path makes no Redis round-trip. ✓
- **T-06-05e (fabricated metrics when Redis down):** honest `available:false` (never a fake 0), mirroring health()'s honest-unknown precedent. ✓

No new security surface beyond the plan's threat model → no threat flags.

## Known Stubs
None. `/api/metrics` returning `available:false` when Redis is down is the intentional, documented honesty contract (D-07), not a stub — it is the honest "unknown" the plan requires. The device_id=None background-suggestion paths returning offline verdicts is the intended fail-closed behavior (Pitfall 6), not unfinished work.

## Verification (all green)
- `py tests/test_llm_governance.py` — **10/10** including `metrics_endpoint_honest`.
- `py tests/eval_harness.py` — **PASS + BYTE-IDENTICAL** (output sha256 `77b36c39545d`, unchanged from 06-04; cloud off + device_id None keep the tier inert).
- `py tests/test_detection.py` — **96/96** (incl. `test_cloud_ai_off_by_default`, `test_prompt_injection_wrapping`).
- `py tests/test_verdict_quality.py` — **OK** (66 user-facing strings; no version leakage).
- `py tools/compile_detection.py` — all generated files **unchanged**; `py tools/fit_calibration.py --check` — budgets green (EN/HE FPR 0.000, critical 1.000).
- `grep "device_id=dev" backend/main.py` → only the /api/analyze line; `grep "governed_adjudicate\|metrics:analyzed" backend/detection/orchestrator.py` → both inside the cloud gate.

## User Setup Required
Activation is a deploy-time step (human_needed, post-merge), unchanged from the plan:
- Provision the Render Key Value (Plan 06-03 blueprint) so `REDIS_URL` is injected; set `FRAUDSAFE_CLOUD_AI=1` + `ANTHROPIC_API_KEY` to turn the tier on.
- Set `FRAUDSAFE_METRICS_TOKEN` (Render `generateValue`) and read `/api/metrics` with the `X-Metrics-Token` header; until it is set the endpoint 404s (fail closed) by design.
- Optionally set `FRAUDSAFE_LLM_DAILY_CAP` to tune the per-device budget.
Until deployed, the tier fails closed to the offline engine by design.

## Next Phase Readiness
- **Phase 6 COMPLETE (5/5 plans; LLM-01..LLM-04 all closed).** The remaining gate is `/gsd:verify-work 06`.
- **Phase 7 (Learning Loop & Community Feed)** can reuse the shared `redis_client.get_redis()` seam and the `metrics:*` counters. No blockers; `eval_harness` stays byte-identical (the tier is inert without `REDIS_URL` / cloud-AI off), so the FP budget is untouched.

## Self-Check: PASSED
- Files exist: `backend/detection/orchestrator.py` ✓, `backend/main.py` ✓, `tests/test_llm_governance.py` ✓
- Commits exist: `54fd074` (feat, Task 1) ✓, `c6039df` (test/RED, Task 2) ✓, `85c46b3` (feat/GREEN, Task 2) ✓
- Gates: `test_llm_governance` 10/10 ✓, `test_detection` 96/96 ✓, `eval_harness` PASS + byte-identical (sha256 `77b36c39545d`) ✓, `test_verdict_quality` OK ✓, `compile_detection` unchanged ✓, `fit_calibration --check` green ✓
- Guardrails: `grep "device_id=dev" backend/main.py` → /api/analyze only ✓; `governed_adjudicate` + `metrics:analyzed` inside `cloud_ai_enabled()` ✓; fusion/critical-floor/CALIB-04/should_alert unchanged ✓
- Requirements: LLM-02 ✓ + LLM-04 ✓ marked Complete (all four LLM-0x now closed)

---
*Phase: 06-llm-tier-hardening*
*Completed: 2026-07-22*
