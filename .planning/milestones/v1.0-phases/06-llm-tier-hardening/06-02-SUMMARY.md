---
phase: 06-llm-tier-hardening
plan: 02
subsystem: detection
tags: [anthropic, llm, circuit-breaker, timeout, never-block, cost-metering, tdd]

# Dependency graph
requires:
  - phase: 06-01
    provides: purgatory==3.0.1 pinned (the sync circuit-breaker lib the breaker hook will use) + redis==8.0.1
  - phase: 01-foundation
    provides: the existing isolated llm_intent seam (_client / _raw_call / adjudicate) + prompt-injection wrapping
provides:
  - "Hard-timed Anthropic client: anthropic.Anthropic(api_key, timeout=3.0, max_retries=0) — a single ~3s attempt, no SDK-default 10-min/2-retry blow-up (D-05)"
  - "_raw_call returns (text, input_tokens, output_tokens) so the governor can price the call honestly (LLM-04), and stays the single RAISING breaker seam"
  - "adjudicate routes _raw_call through a swappable call-time breaker hook (llm_governor._call_breakered), degrades to a direct _raw_call on ImportError/AttributeError, tolerates tuple OR bare-string returns, and exposes adj['usage']"
affects: [06-04 governance wrapper (breaker singleton + cost/escalation metrics), 06-05 request-path wiring + /api/metrics]

# Tech tracking
tech-stack:
  added: []   # no new deps — the Anthropic client is only reconfigured (timeout/max_retries)
  patterns:
    - "Hard-timeout + no-retry client construction as the never-block ceiling (D-05, Pitfall 2)"
    - "Call-time guarded breaker-hook import with graceful ImportError/AttributeError fallback (no module-level import — avoids the llm_governor<->llm_intent circular)"
    - "Tuple/bare-string return tolerance so the legacy _raw_call mock seam stays valid while usage plumbing is added"

key-files:
  created: [tests/test_llm_intent_hardening.py]
  modified: [backend/detection/llm_intent.py]

key-decisions:
  - "Hard-timed the Anthropic client (timeout=3.0, max_retries=0) — the SDK default 10-min/2-retry would hang the never-block live verdict (D-05, Pitfall 2)"
  - "Kept _raw_call as the single RAISING seam (breaker counts real failures) and made it return the usage tuple; adjudicate normalizes tuple-or-string and exposes adj['usage'] (None = honest-unknown cost)"
  - "Breaker hook is a CALL-TIME guarded import (from . import llm_governor) with a direct-_raw_call fallback — no module-level import (would be circular)"
  - "LLM-03 + LLM-04 left PENDING (honesty gate) — 06-02 hardens the seam only; breaker engagement is 06-04 and metric emission is 06-04/06-05"

patterns-established:
  - "Never-block hard-timeout client: aggressive explicit timeout + max_retries=0 on any cloud call on the live verdict path"
  - "Swappable governance hook via call-time guarded import + graceful degradation, so a later plan's wrapper engages automatically with zero coupling today"

requirements-completed: []   # LLM-03/LLM-04 are CONTRIBUTED-to here but stay PENDING until serve-path wiring (06-04/06-05) — honesty gate

# Metrics
duration: ~8min
completed: 2026-07-22
---

# Phase 6 Plan 02: LLM Call-Seam Hardening Summary

**Hardened the isolated `llm_intent` seam so it is ready to be governed: a ~3s no-retry Anthropic client (never-block), a usage-returning `_raw_call`, and a breaker-hooked, usage-exposing `adjudicate` that degrades gracefully when the governor is absent — all with the eval harness byte-identical.**

## Performance

- **Duration:** ~8 min
- **Started:** 2026-07-22T21:39:29Z
- **Completed:** 2026-07-22T21:46:30Z
- **Tasks:** 2 (TDD: RED test → GREEN implementation)
- **Files modified:** 2 (1 created, 1 modified)

## Accomplishments
- `_client()` now builds `anthropic.Anthropic(api_key=key, timeout=3.0, max_retries=0)` — a single ~3s attempt with no retries, so a slow/failing cloud API can no longer hang the user-facing verdict (the SDK default is a 10-minute timeout with 2 retries). This is the D-05 / Pitfall-2 never-block ceiling.
- `_raw_call()` returns the `(text, input_tokens, output_tokens)` tuple (real token usage for honest per-call cost, LLM-04) while staying the single RAISING seam a circuit breaker will wrap.
- `adjudicate()` prefers a swappable call-time breaker hook (`llm_governor._call_breakered`) and degrades to a direct `_raw_call` on `ImportError`/`AttributeError`; it normalizes both the new tuple and a legacy bare-string return, and sets `adj['usage']` (None counts = honest-unknown cost). The outer `try/except Exception → {"used": False}` is preserved.
- New `tests/test_llm_intent_hardening.py` (5 tests, no new test dependency, runs via `py tests/test_llm_intent_hardening.py`) proves each property; RED before Task 2, GREEN after.
- Regression gates all green and the offline engine untouched: **eval_harness byte-identical** (sha256 `77b36c39…` unchanged), `test_detection` 96/96 (prompt-injection wrapping + cloud-AI-off-by-default still green), `test_verdict_quality` pass.

## Task Commits

Each task was committed atomically (plan-level TDD: RED → GREEN):

1. **Task 1: Wave-0 tests for the hardened call seam** — `faaad85` (test) — RED gate (4/5 fail pending Task 2)
2. **Task 2: Harden _client, _raw_call, and adjudicate** — `38aed3d` (feat) — GREEN gate (5/5 tests + all regression suites green)

**Plan metadata:** this SUMMARY + STATE.md + ROADMAP.md are the final `docs(06-02)` commit.

_TDD gate sequence verified in git log: a `test(...)` commit (faaad85) precedes the `feat(...)` commit (38aed3d)._

## Files Created/Modified
- `tests/test_llm_intent_hardening.py` (created) — 5 focused unit tests: hard-timeout/no-retry client, `_raw_call` usage tuple, `adjudicate` usage exposure, bare-string tolerance, breaker-hook graceful degradation. Mirrors `test_rdap_intel.py` isolation bootstrap + standalone `__main__` runner; no fakeredis / no pytest-only fixtures.
- `backend/detection/llm_intent.py` (modified) — three additive edits: (1) `_client()` timeout=3.0/max_retries=0 with a never-block justification comment; (2) `_raw_call()` returns the usage tuple; (3) `adjudicate()` breaker-hook + tuple/string normalization + `data['usage']`. The `_neutralize_envelope_tags` wrapping and the `_raw_call` mock seam are unchanged.

## Decisions Made
- **Never-block ceiling via the client, not a wrapper.** `timeout=3.0, max_retries=0` at the SDK is the simplest correct hard bound — it raises a real exception the breaker (06-04) will count, and leaks no thread (RESEARCH Pattern 4, chosen over a `ThreadPoolExecutor` wrap).
- **Breaker at `_raw_call`, not `adjudicate`.** `_raw_call` is kept as the single layer that RAISES so 06-04's breaker can count genuine API/timeout failures; error-swallowing stays in `adjudicate` (Pitfall 3). Error-swallowing was deliberately NOT moved into `_raw_call`.
- **Call-time guarded import only.** `from . import llm_governor` lives inside `adjudicate` (not module-level) because `llm_governor` will import `llm_intent` — a module-level import would be circular. `ImportError`/`AttributeError` → direct `_raw_call`, so the seam works today (llm_governor does not exist yet) and auto-engages the breaker once 06-04 lands.
- **Bare-string tolerance is load-bearing.** `test_prompt_injection_wrapping` mocks `_raw_call` to return a bare string; `adjudicate` treats a non-tuple return as `text` with `in_tok = out_tok = None`, so that test (and the whole eval harness) stays byte-identical.
- **LLM-03 / LLM-04 stay PENDING (honesty gate).** This plan hardens the seam; the purgatory breaker singleton + `_call_breakered` engage at serve time in 06-04, and cost/escalation metric EMISSION (`/api/metrics`, Redis counters) is 06-04/06-05. Nothing consumes the usage or the hook at serve time yet, so marking either requirement complete would be a false status — consistent with 06-01 (which recorded "LLM-03 closes in 06-04") and the 05-0x foundation plans. REQUIREMENTS.md keeps both `Phase 6 | Pending`.

## Deviations from Plan

None - plan executed exactly as written. All three edits were the minimal additive changes the plan prescribed; no Rule 1-4 auto-fixes were required (no bugs, missing critical functionality, blockers, or architectural changes discovered).

## Issues Encountered
- **gsd-sdk write-handlers rejected positional args.** `state.record-metric` and `state.add-decision` returned `"… required"` errors (the CLI expects a different arg convention than the workflow's positional form; the package lives in the fragile npx-cache shim noted in project memory). `state.advance-plan` (plan 2→3) and `state.update-progress` succeeded. Resolved by making the remaining STATE.md updates (metric row context, both decisions, session, honest progress-bar note, `completed_plans` 41→42) via direct edits — this executor owns STATE.md/ROADMAP.md in sequential mode. `state.update-progress` had also overwritten the honest 55% phase-based progress note with a bare plan-based "91%"; restored the honest note (the plan-based bar overstates the milestone because phases 7-10 plans are uncounted).
- **roadmap.update-plan-progress counts SUMMARY files on disk**, so it read 1/5 until this SUMMARY existed; the per-plan checkbox is not managed by the handler. Finalized ROADMAP deterministically (06-02 → `[x]`, count → 2/5) after writing this file.

## Known Stubs
None. `adj['usage'] = {"input_tokens": None, "output_tokens": None}` on a bare-string return is an intentional honest-unknown cost signal (documented in the plan and code comment), not an unwired stub — every real API path returns real token counts.

## TDD Gate Compliance
Compliant. `test(06-02)` (faaad85) precedes `feat(06-02)` (38aed3d) in git log. RED was genuine (4/5 tests failed on the pre-change code: client-timeout, usage-tuple, adjudicate-usage, breaker-degrade); the only pre-passing test (bare-string tolerance) still passes, a valid regression guard. No REFACTOR commit was needed (the edits were already minimal and clean).

## Threat Flags
None new. The outbound Anthropic call already existed; this plan only bounds it (T-06-02a mitigated: timeout=3.0/max_retries=0). The prompt-injection surface (T-06-02b) is unchanged — `_neutralize_envelope_tags` + `<message_to_analyze>` framing intact, `test_prompt_injection_wrapping` green. `adj['usage']` (T-06-02c) is integer token counts only, no message text. No new endpoint, auth path, file access, or schema change.

## Self-Check: PASSED
- FOUND: `tests/test_llm_intent_hardening.py`
- FOUND: `backend/detection/llm_intent.py`
- FOUND commit: `faaad85` (test — RED gate)
- FOUND commit: `38aed3d` (feat — GREEN gate)
- Verified: `grep -c "max_retries=0"` = 1, same line contains `timeout=3.0`; no module-level `import llm_governor` (only the call-time `from . import`); eval_harness sha256 `77b36c39…` identical before/after.

## Next Phase Readiness
- **06-03** (fail-fast `get_redis()` + Render Key Value wiring) and **06-04** (governance wrapper) can proceed: `_raw_call` is the RAISING seam ready for the purgatory breaker, `adjudicate` already calls `llm_governor._call_breakered` (auto-engages once that module exists), and `adj['usage']` carries the tokens the cost metric needs.
- No blockers. The offline engine and eval harness are provably unaffected (byte-identical), so the false-positive budget is untouched.

---
*Phase: 06-llm-tier-hardening*
*Completed: 2026-07-22*
