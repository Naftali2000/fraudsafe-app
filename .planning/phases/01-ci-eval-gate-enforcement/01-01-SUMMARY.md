---
phase: 01-ci-eval-gate-enforcement
plan: 01
subsystem: infra
tags: [ci, github-actions, pip-audit, osv, cvss, dependency-audit, branch-protection, testing]

# Dependency graph
requires:
  - phase: none
    provides: existing ci.yml running the three detection gates as steps; pinned requirements.txt
provides:
  - "Four independently-named CI jobs (detection-tests, eval-harness, verdict-quality, dependency-audit) — each a required-checkable GitHub status check"
  - "tests/audit_deps.py — HIGH/CRITICAL CVE severity gate that fails closed on undetermined severity (stdlib-only HTTP)"
  - "Offline severity fixtures (audit_high/low/unknown.json) exercising the pure gate decision"
  - "docs/branch-protection.md — maintainer guide naming the four required checks verbatim"
affects: [01-02, phase-03-calibration, any phase touching ci.yml or dependencies]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Fail-closed CI gating: undetermined severity blocks the build (never silently passes)"
    - "One gate = one named CI job so a deleted gate registers as a missing required check (Pitfall 14)"
    - "Pure, offline-testable decision function (gate_exit_code) separated from network I/O"

key-files:
  created:
    - tests/audit_deps.py
    - tests/fixtures/audit_high.json
    - tests/fixtures/audit_low.json
    - tests/fixtures/audit_unknown.json
    - docs/branch-protection.md
  modified:
    - .github/workflows/ci.yml

key-decisions:
  - "Severity allow-list (LOW/MODERATE), not a block-list, so any unrecognized/undetermined severity fails closed"
  - "stdlib-only HTTP (urllib) — audit gate adds no requirements.txt entry, stays auditable"
  - "Live severity derived from OSV database_specific.severity, else a stdlib CVSS v3 base-score calculator, else OSV API lookup, else UNKNOWN (blocking)"

patterns-established:
  - "Fail-closed dependency audit: CRITICAL/HIGH/UNKNOWN block; LOW/MODERATE report-only"
  - "Named-job-per-gate CI structure for independently-requireable status checks"

requirements-completed: [GATE-01, GATE-04]

# Metrics
duration: ~12min
completed: 2026-07-20
---

# Phase 1 Plan 01: CI Eval-Gate Enforcement Summary

**Split ci.yml into four independently-named, non-swallowed jobs and added a fail-closed pip-audit severity gate (`tests/audit_deps.py`) plus a maintainer branch-protection guide — turning the three detection gates and the dependency audit into merge blockers.**

## Performance

- **Duration:** ~12 min
- **Started:** 2026-07-20T06:20:00Z (approx)
- **Completed:** 2026-07-20T06:31:37Z
- **Tasks:** 3
- **Files modified:** 6 (5 created, 1 modified)

## Accomplishments
- `tests/audit_deps.py`: a stdlib-only severity gate over `pip-audit` output that **fails closed** — CRITICAL/HIGH/UNKNOWN block, LOW/MODERATE report-only. A pure `gate_exit_code()` makes the decision offline-testable; live mode resolves severity via OSV (`database_specific.severity` → stdlib CVSS v3 calculator → OSV API → UNKNOWN).
- `.github/workflows/ci.yml`: the single `test` job became four separately-named jobs (`detection-tests`, `eval-harness`, `verdict-quality`, `dependency-audit`) with zero `|| true` / `continue-on-error`; the audit job's verdict is now the exit code of `tests/audit_deps.py`.
- `docs/branch-protection.md`: names the four required-check strings verbatim and gives step-by-step enable instructions, making clear that enabling protection is a manual maintainer action Claude does not perform (D-01).
- Detection gates stay offline/deterministic and still pass unchanged; only the `dependency-audit` job touches the network.

## Task Commits

Each task was committed atomically:

1. **Task 1: audit_deps.py severity gate + fixtures** - `ebbb50f` (feat)
2. **Task 2: restructure ci.yml into four named jobs** - `7a1234f` (ci)
3. **Task 3: docs/branch-protection.md** - `9f1bf54` (docs)

**Plan metadata:** (this SUMMARY commit)

## Files Created/Modified
- `tests/audit_deps.py` - Fail-closed CVE severity gate; stdlib-only HTTP; pure `gate_exit_code()`; `--from-json` offline mode; CVSS v3 base-score calculator.
- `tests/fixtures/audit_high.json` - One HIGH entry → exit 1.
- `tests/fixtures/audit_low.json` - LOW + MODERATE entries → exit 0.
- `tests/fixtures/audit_unknown.json` - One UNKNOWN entry → exit 1 (proves fail-closed).
- `.github/workflows/ci.yml` - Four named, non-swallowed jobs; dependency-audit runs `python tests/audit_deps.py`.
- `docs/branch-protection.md` - Maintainer guide listing the four required check names verbatim + enable steps.

## Verification Results

Task 1 (`tests/audit_deps.py`):
- `py tests/audit_deps.py --from-json tests/fixtures/audit_high.json` → exit **1**
- `py tests/audit_deps.py --from-json tests/fixtures/audit_low.json` → exit **0**
- `py tests/audit_deps.py --from-json tests/fixtures/audit_unknown.json` → exit **1** (fail-closed)
- `grep -Ec "import (requests|httpx)"` → **0**; `requirements.txt` unchanged
- `grep -c "def gate_exit_code"` → **1**
- `py -c "import tests.audit_deps as a; assert a.gate_exit_code([{'severity':'UNKNOWN'}])==1 and a.gate_exit_code([{'severity':'LOW'}])==0"` → passes
- `--from-json` runs the offline branch only (no network)

Task 2 (`.github/workflows/ci.yml`):
- `grep -c "|| true"` → **0**; `grep -c "continue-on-error"` → **0**
- `grep -c "python tests/audit_deps.py"` → **1**
- Four job keys present exactly once → **4**
- PyYAML `safe_load` → 4 jobs, keys `['detection-tests','eval-harness','verdict-quality','dependency-audit']`
- All three detection gates still exit 0 unchanged (`py tests/test_detection.py`, `py tests/eval_harness.py`, `py tests/test_verdict_quality.py`)

Task 3 (`docs/branch-protection.md`):
- All four job names appear verbatim (no MISSING lines)
- "require branches to be up to date" present
- 63 lines (min_lines 20)

## Requirement Coverage
- **GATE-01:** The three detection gates now run on every `pull_request` as three separate, non-swallowed, stably-named checks; a failing gate fails its check. `docs/branch-protection.md` names the checks to require and documents enabling protection as a manual maintainer action.
- **GATE-04:** `pip-audit` now runs in CI via `tests/audit_deps.py` with a visible per-vuln table and pass/fail, no `|| true`; it fails the build on HIGH/CRITICAL CVEs (and fails closed on undetermined severity), reporting LOW/MODERATE without blocking.

## Decisions Made
- **Allow-list over block-list.** `gate_exit_code` treats only `LOW`/`MODERATE` as non-blocking; everything else (CRITICAL, HIGH, UNKNOWN, or any unrecognized label) blocks — the most fail-closed reading of D-06, matching the plan's UNKNOWN-blocks intent.
- **stdlib CVSS v3 calculator.** OSV publishes CVSS *vectors*, not base scores, so a compact stdlib base-score calculator derives the tier when no explicit `database_specific.severity` is present — keeping the gate correct without a third-party CVSS library.

## Deviations from Plan
None - plan executed exactly as written. (No architectural changes, no missing critical functionality, no package installs. `requirements.txt` unchanged as required.)

## Issues Encountered
- My first draft of the `ci.yml` header comment literally contained the strings `|| true` and `continue-on-error` (describing what was removed), which tripped the Task 2 acceptance greps (`grep -c` returned 1 instead of 0). Reworded the comment to "No failure-swallowing construct is used on any job"; both greps then returned 0. Self-caught during verification, same task, no separate commit.

## Known Stubs
None. The three `audit_*.json` files are intentional test fixtures (clearly named and located under `tests/fixtures/`), not user-facing placeholder data; the example `package`/`id` values exist only to drive the offline decision path.

## User Setup Required
**One manual maintainer step remains** (documented, not performed by Claude — D-01): enable GitHub branch protection on `master` and `main` and mark the four CI job names from `docs/branch-protection.md` as required status checks, with "Require branches to be up to date before merging" enabled. Until this is done the gates run but do not yet block merges.

## Next Phase Readiness
- CI enforcement scaffolding is in place; plan 01-02 can safely change `tests/eval_harness.py` internals (per-language budgets + evidence-grounding) — the CI invocation `python tests/eval_harness.py` is unchanged, so the two plans do not conflict.
- The only blocker to full merge-blocking is the maintainer branch-protection step above (external, out of code).

## Self-Check: PASSED

All six deliverable files exist on disk; all three task commits (`ebbb50f`, `7a1234f`, `9f1bf54`) are present in git history. STATE.md and ROADMAP.md were not modified (owned by the orchestrator).

---
*Phase: 01-ci-eval-gate-enforcement*
*Completed: 2026-07-20*
