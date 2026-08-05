---
phase: 06-llm-tier-hardening
plan: 01
subsystem: infra
tags: [redis, purgatory, circuit-breaker, dependency-pinning, supply-chain, pip-audit, requirements, llm-tier]

# Dependency graph
requires:
  - phase: 05-url-threat-intelligence
    provides: the package-legitimacy blocking-checkpoint precedent (whodap, 05-06 Task 1) + the two-tier fail-closed audit_deps.py gate (GATE-04)
provides:
  - redis==8.0.1 pinned in the runtime tier (Render Key Value client for the LLM request cache, per-device budget, and metrics counters)
  - purgatory==3.0.1 pinned in the runtime tier (sync circuit breaker for the cloud LLM tier)
  - whodap-style provenance comments recording the 06-01 human-approved slopcheck + pip-audit evidence and GATE-04 coverage
affects: [06-02, 06-03, 06-04, 06-05, phase-09-stateless-ops]

# Tech tracking
tech-stack:
  added: [redis==8.0.1, purgatory==3.0.1]
  patterns:
    - Package-legitimacy blocking checkpoint (gate=blocking-human, never auto-approvable) precedes every new runtime pin
    - Runtime-tier pip-audit clean is the load-bearing per-pin check; optional extras deliberately NOT requested to keep the net-new audit surface minimal

key-files:
  created: []
  modified: [requirements.txt]

key-decisions:
  - "redis==8.0.1 + purgatory==3.0.1 pinned in the RUNTIME tier ONLY after the human-approved Task-1 blocking package-legitimacy checkpoint (never auto-approvable, gate=blocking-human, the Phase-5 whodap precedent)"
  - "LLM-01/LLM-03 left PENDING (honesty gate) — this plan pins the dependency substrate only; the consuming features ship in 06-02..06-05"
  - "audit_deps.py fails LOCALLY only on the pre-existing Phase-4 train-tier onnxruntime-extensions==0.15.2 (no py3.14 wheel); the runtime tier is clean and CI Linux 3.12 runs the full gate green"

patterns-established:
  - "Every new runtime dependency is pinned behind a blocking package-legitimacy checkpoint and carries a provenance comment mirroring the whodap/onnxruntime block voice (why + what it governs + slopcheck/pip-audit provenance + GATE-04 coverage)"

requirements-completed: []  # LLM-01/LLM-03 are CONTRIBUTED-TO but NOT completed here (honesty gate — deps only; features are 06-02..06-05). REQUIREMENTS.md keeps both Phase 6 | Pending.

# Metrics
duration: ~20min
completed: 2026-07-23
---

# Phase 6 Plan 01: LLM-Tier Dependency Pinning Summary

**redis==8.0.1 (Render Key Value client) and purgatory==3.0.1 (sync circuit breaker) pinned into the runtime tier of requirements.txt with whodap-style provenance comments, gated behind a human-approved slopcheck + pip-audit legitimacy checkpoint, with the runtime-tier audit clean under the fail-closed GATE-04.**

## Performance

- **Duration:** ~20 min
- **Started:** 2026-07-23
- **Completed:** 2026-07-23
- **Tasks:** 2 (Task 1 = human-approved blocking checkpoint; Task 2 = the pin)
- **Files modified:** 1 (`requirements.txt`)

## Accomplishments

- Pinned `redis==8.0.1` and `purgatory==3.0.1` in the RUNTIME tier of `requirements.txt` (above the `# ---- build / CI-time only` divider — lines 57 and 71, divider at 73), each preceded by a justification/provenance comment block in the exact voice of the whodap (Phase 5) and onnxruntime (Phase 4) blocks.
- Each comment names what the dep governs (redis -> `backend/redis_client.py` cache/budget/metrics for LLM-01/02/04; purgatory -> `backend/detection/llm_governor.py` sync circuit breaker for LLM-03/D-05), the 06-01 checkpoint provenance (slopcheck [OK], pip-audit clean, pure-Python `py3-none-any` wheel, 0 OSV advisories), and GATE-04 coverage.
- Recorded that redis's optional `hiredis`/PyJWT/OpenTelemetry extras and purgatory's optional redis shared-state backend are deliberately NOT requested, so the net-new audit surface is exactly these two pure-Python packages.
- Verified the runtime-tier dependency audit is clean with both new pins present: `py -m pip_audit -r requirements.txt` -> "No known vulnerabilities found" (exit 0).
- Confirmed both packages import on the local Python 3.14 box (redis 8.0.1, purgatory OK).

## Task 1 — Package-Legitimacy Checkpoint (human-approved, blocking)

Task 1 is a `checkpoint:human-verify` with `gate="blocking-human"` — never auto-approvable even under `workflow.auto_advance`, mirroring the Phase-5 whodap precedent (05-06 Task 1). The orchestrator ran the checkpoint and the user explicitly approved it. Evidence gathered 2026-07-23:

- `slopcheck scan --pkg pypi redis` -> **[OK]** (not slop / not a typosquat)
- `slopcheck scan --pkg pypi purgatory` -> **[OK]**
- Wheels downloaded: `redis-8.0.1-py3-none-any.whl`, `purgatory-3.0.1-py3-none-any.whl` — both pure-Python `py3-none-any`, no native build step, no postinstall script
- `pip-audit` on `redis==8.0.1` + `purgatory==3.0.1` -> "No known vulnerabilities found"
- Both `pip install`-ed and import-verified on the local 3.14 env
- Registries confirmed: pypi.org/project/redis (official Redis Inc., github.com/redis/redis-py) and pypi.org/project/purgatory (mardiros / Guillaume Gauvrit, MIT)

The user reviewed this evidence and answered **"Approved"** to pinning both into the runtime tier. Threat **T-06-SC** (supply-chain tampering) and **T-06-01b** (typosquat/slopsquat) are mitigated by this gate; **T-06-01a** (vulnerable pin) is mitigated by the exact `==` pins under the fail-closed GATE-04.

## Task Commits

Each task was committed atomically:

1. **Task 1: Package-legitimacy checkpoint** — no commit (human gate; ran and approved by the orchestrator before this executor started; nothing was auto-installed or pinned until Task 2)
2. **Task 2: Pin redis==8.0.1 + purgatory==3.0.1 with justification blocks** — `53b1ecd` (chore)

**Plan metadata:** final docs commit (this SUMMARY + STATE.md + ROADMAP.md + deferred-items.md)

## Files Created/Modified

- `requirements.txt` — Added `redis==8.0.1` and `purgatory==3.0.1` to the runtime tier with two whodap-style provenance comment blocks (28 insertions, 0 deletions).

## Decisions Made

1. **Pinned only after the blocking checkpoint.** redis (D-01 Redis store) and purgatory (D-05 circuit breaker) landed in the runtime tier ONLY after Task 1's human-approved, never-auto-approvable package-legitimacy checkpoint — the Phase-5 whodap precedent applied verbatim.
2. **LLM-01/LLM-03 left PENDING (honesty gate).** This plan pins the dependency substrate only; nothing imports redis or purgatory at serve time yet. LLM-01 (Redis request cache) is realized by 06-03/06-04; LLM-03 (circuit breaker) by 06-04; request-path wiring by 06-05. Marking either complete now would be a false status (same lineage as 05-06 whodap/URL-04). REQUIREMENTS.md keeps both `Phase 6 | Pending`.
3. **Extras deliberately excluded.** redis's `hiredis`/PyJWT/OpenTelemetry and purgatory's redis shared-state backend are optional extras NOT requested — the breaker runs in-process this phase and no native code enters either wheel, keeping the audit surface exactly the two pure-Python packages.

## Deviations from Plan

None — plan executed exactly as written. Task 2 added exactly the two pins the plan specified, in the runtime tier, with the specified provenance comments (naming what each governs, the 06-01 checkpoint provenance, and GATE-04 coverage).

## Issues Encountered

**The full `py tests/audit_deps.py` gate exits 1 LOCALLY — pre-existing, out of scope, CI-green.**

- The gate audits BOTH dependency tiers. The RUNTIME tier (`requirements.txt`, where the two new pins live) audits **clean**: it contributes zero vulnerability records, and a direct `py -m pip_audit -r requirements.txt` returns "No known vulnerabilities found" (exit 0). This is the load-bearing check for the pins this plan added.
- The single blocking record is `pip-audit-no-output` for the **build/train tier** (`requirements-train.txt`): pip-audit cannot resolve `onnxruntime-extensions==0.15.2` on the local Python 3.14 (`No matching distribution found ... from versions: none` — no 3.14 wheel exists). That is a Phase-4 build-only pin, quarantined in `requirements-train.txt`, which this plan did not touch.
- This is the SAME pre-existing platform limitation documented at STATE 04-01 and 05-06 (the whodap plan hit it identically). Per the SCOPE BOUNDARY rule it is out of scope (unrelated file/tier); it is not fixable locally (the wheel does not exist for 3.14) and must NOT be "fixed" by editing the correctly-pinned train tier or the sacred fail-closed gate. CI runs on Linux Python 3.12, where the train tier resolves and the full GATE-04 passes green. Logged to `deferred-items.md`.

## Requirements Status

LLM-01 and LLM-03 appear in this plan's `requirements:` frontmatter but are **intentionally left PENDING** (honesty gate — the pervasive project convention; direct precedent: 05-06 pinned whodap yet left URL-04 PENDING):

- This plan pins the **dependency substrate only**; nothing consumes redis or purgatory at serve time yet.
- LLM-01 (Redis request cache) closes in 06-03 (fail-fast `get_redis()` + Render Key Value wiring) + 06-04 (governance wrapper). LLM-03 (async circuit breaker) closes in 06-04. Request-path wiring is 06-05.
- REQUIREMENTS.md traceability already shows both as `Phase 6 | Pending` — left unchanged.

## User Setup Required

None new for this plan. The phase-level `user_setup` (run slopcheck + pip-audit and approve the blocking checkpoint) was satisfied for 06-01 by the human approval recorded under Task 1 above.

## Next Phase Readiness

- The two runtime dependencies are pinned, legitimacy-checked, and runtime-audit-clean — ready for the Wave-1 plans: 06-02 (LLM call-seam hardening: 3s timeout + max_retries=0 + breaker hook), 06-03 (fail-fast `get_redis()` client + Render Key Value wiring), then 06-04 (governance wrapper: cache -> budget -> circuit-breaker -> metrics) and 06-05 (request-path wiring + admin `GET /api/metrics`).
- Cross-phase note (ROADMAP Blockers): Phase 9 extends this same Redis to the rate-limiter/adaptive-model singletons — reuse this client, do not add a second.

## Self-Check: PASSED

- `requirements.txt` contains `redis==8.0.1` (line 57) and `purgatory==3.0.1` (line 71), both above the build-tier divider (line 73) — verified.
- Task 2 commit `53b1ecd` exists in git history — verified.
- Runtime-tier audit clean (`py -m pip_audit -r requirements.txt` -> exit 0) — verified.

---
*Phase: 06-llm-tier-hardening*
*Completed: 2026-07-23*
