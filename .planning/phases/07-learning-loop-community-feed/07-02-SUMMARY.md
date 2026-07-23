---
phase: 07-learning-loop-community-feed
plan: 02
subsystem: testing
tags: [cli, eval-harness, ssot, indicators-yaml, compile-detection, ruleset-version, promotion, rollback, argparse, subprocess]

# Dependency graph
requires:
  - phase: 07-learning-loop-community-feed (07-01)
    provides: device-keyed k=5 corroboration ledger that fills the confirmed-indicator pool a promotion draws from
  - phase: 02-detection-data-ssot
    provides: the drift-gated SSOT (detection-data/indicators.yaml) + compile_detection.py + RULESET_VERSION content-hash stamp
  - phase: 01-foundation
    provides: tests/eval_harness.py — the sacred FPR/recall budget gate the promotion obeys
provides:
  - "promote() + `promote` subcommand — append a schema-valid versioned delta into indicators.yaml, recompile, run the eval harness, SHIP on rc==0 / REFUSE+revert on rc!=0"
  - "rollback() + `rollback` subcommand — git-revert detection-data to a prior committed RULESET_VERSION and recompile"
  - "shared _snapshot_ssot/_restore_ssot revert primitive + injectable-but-real eval seam (_run_eval_harness / _eval_harness_cmd)"
  - "tests/test_promote_gate.py — refuse-on-regression + revert + commit + rollback + reality + harness byte-identity"
affects: [07-03-community-feed, future-detection-data-promotions, ci-drift-gate]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Eval-gated release: mutate SSOT -> recompile -> run sacred gate via subprocess -> ship-or-revert with a snapshot/restore finally"
    - "Injectable-but-real gate seam (eval_runner= defaults to the real sys.executable subprocess; tests inject a deterministic rc)"
    - "Version/rollback ride the existing content-hash RULESET_VERSION + git (no second runtime-loaded detection-data source)"

key-files:
  created:
    - tests/test_promote_gate.py
  modified:
    - tools/review_queue.py

key-decisions:
  - "promote mutates the REAL SSOT + real _generated (compile_detection uses fixed paths), so safety is a byte snapshot restored in a finally on any non-commit exit — never left dirty on refusal (proven WITHOUT the test's help)"
  - "Delta is appended as hand-rendered YAML in the file's single-quote idiom (preserves comments/order/line-endings), then re-parsed + schema-validated BEFORE the disk write — an invalid candidate is refused, never written"
  - "rollback = git checkout <ref> -- detection-data/*.yaml (default HEAD; HEAD~1 to undo a committed promotion) + recompile — the sanctioned specific-path checkout, not a blanket reset"
  - "The eval result is an injectable seam so the tests are deterministic + fast; the REALITY check proves the DEFAULT seam is a real sys.executable->eval_harness.py subprocess"

patterns-established:
  - "Ship-or-revert promotion pipeline with a snapshot/restore finally over indicators.yaml + both _generated trees"
  - "Read RULESET_VERSION from the _generated FILE (never import) so a fresh recompile is not shadowed by a stale in-process import"

requirements-completed: [LEARN-02]

# Metrics
duration: 30min
completed: 2026-07-23
---

# Phase 7 Plan 02: Eval-Gated Versioned promote/rollback CLI Summary

**`tools/review_queue.py` gains `promote` (append a versioned indicator delta -> recompile -> run the sacred `tests/eval_harness.py` via an injectable-but-real subprocess seam -> ship on rc==0, REFUSE + revert on any FPR/recall regression) and `rollback` (git-revert detection-data to the prior committed `RULESET_VERSION` + recompile) — the harness stayed byte-identical throughout.**

## Performance

- **Duration:** ~30 min
- **Started:** 2026-07-23T14:16:00Z (approx, after 07-01)
- **Completed:** 2026-07-23T14:40:00Z (approx)
- **Tasks:** 3 (TDD: RED -> promote -> rollback + full green)
- **Files modified:** 2 (1 created, 1 modified)

## Accomplishments
- **LEARN-02 closed.** A confirmed/corroborated indicator can be shipped as a versioned SSOT delta that MUST pass the full eval harness first; a regression is refused and the SSOT reverted, and a shipped promotion is one atomic, git-reversible, version-stamped change.
- **The eval gate is REAL and the harness is SACRED.** `promote` shells out to `tests/eval_harness.py` via `sys.executable` and obeys its 0/1 exit code; the harness is invoked, never edited (`git diff --exit-code tests/eval_harness.py` byte-identical throughout, asserted in the test AND at every commit).
- **Never leaves the SSOT dirty on refusal.** A byte snapshot of `indicators.yaml` + both `_generated` trees is restored in a `finally` on any non-commit exit — proven by the test WITHOUT relying on its own guard.
- **rollback rides the content-hash version + git** — `git checkout <ref> -- detection-data/*.yaml` + recompile returns `_generated/*` and `RULESET_VERSION` to the prior stamp (`rs_1237af52392f` -> `rs_6e844ed5c852` in-test).

## Task Commits

Each task was committed atomically:

1. **Task 1: Failing promotion-gate test (RED)** — `a0fdeed` (test)
2. **Task 2: promote subcommand — delta -> recompile -> eval-gate -> ship-or-revert** — `c107014` (feat)
3. **Task 3: rollback subcommand + subparser wiring + shared revert helper** — `2916600` (feat)

**Plan metadata:** this commit (docs: complete plan)

## Files Created/Modified
- `tests/test_promote_gate.py` (created) — refuse-on-regression + revert + commit-on-pass + rollback + default-runner reality + `git diff --exit-code tests/eval_harness.py` byte-identity, each wrapped in a snapshot/restore `_ssot_guard()`.
- `tools/review_queue.py` (modified) — `promote()`/`rollback()` + their subparsers beside `list`/`confirm`/`export`; shared `_snapshot_ssot`/`_restore_ssot`, `_run_eval_harness`/`_eval_harness_cmd`, `_read_ruleset_version`, and the delta builder/validator (`_build_indicators_with_delta`, `_prevalidate_spec`, `_validate_candidate` reusing `compile_detection._validate`).

## Decisions Made
- **Real-SSOT mutation, snapshot-guarded.** `compile_detection` writes fixed paths, so `promote` genuinely edits `detection-data/indicators.yaml` + `_generated/*`; a `_snapshot_ssot()` taken before the delta and restored in a `finally` (on any non-commit exit) is the revert primitive. `rollback` reuses the same helper as a failure guard.
- **Validate before writing.** The assembled file is `yaml.safe_load`-parsed, round-trip-checked, and run through the compiler's own `_validate(..., "indicators.schema.json", ...)` BEFORE it touches disk — a malformed/escaping-bug candidate aborts without corrupting the SSOT.
- **Injectable-but-real gate.** `eval_runner=` defaults to `_run_eval_harness` (`subprocess.run([sys.executable, .../eval_harness.py])`); the refuse/commit tests inject `lambda: 1`/`lambda: 0` for determinism/speed, and a separate reality check asserts the default argv is the real harness.

## Deviations from Plan

None - plan executed exactly as written. Each task's own `<verify>` block was followed at its declared scope (Task 2 narrow: `--help` + harness byte-identity; Task 3 full: suite + eval_harness + fit_calibration + both git-diffs).

## Issues Encountered
None. The compiler treats an unreferenced (orphan) rail indicator as valid and compiles it into `PAYMENT_RAILS` (verified via the compiler's referential-integrity logic), so the schema-valid test fixtures roll `RULESET_VERSION` cleanly; the eval result is injected so the refuse/commit paths never depend on the engine actually consuming the fixture.

## Verification (plan-level gate — all green)
- `py tools/review_queue.py --help` lists `promote` AND `rollback`.
- `py tests/test_promote_gate.py` — GREEN (5/5: refuse+revert / commit+version-roll / rollback / reality / byte-identity).
- `py tests/eval_harness.py` — PASS on the clean tree; `git diff --exit-code tests/eval_harness.py` — byte-identical.
- `py tools/fit_calibration.py --check` — fpr 0.000 (EN/HE), rc 0, drift clean.
- `git diff --exit-code detection-data/indicators.yaml` — the test run left the real SSOT clean.
- `py tests/test_detection.py` — 96/96 (no engine behavior change; promotion plane only).

## Self-Check: PASSED
- FOUND: `tests/test_promote_gate.py`
- FOUND: `tools/review_queue.py` (promote + rollback both defined)
- FOUND commits: `a0fdeed`, `c107014`, `2916600`

## User Setup Required
None - no external service configuration required. `promote`/`rollback` are offline, human-run CLI commands with no HTTP surface (D-03).

## Next Phase Readiness
- LEARN-02 delivered. Remaining Phase 7 plan: **07-03** — honest k-anonymous `/api/community` (salted family/tactic trends + freshness, or "not enough data yet") [LEARN-04, LEARN-05]. It shares NO files with this plan (parallel-safe).
- The promotion plane is ready for a real first promotion whenever the 07-01 corroboration ledger surfaces a confirmed indicator worth shipping.

---
*Phase: 07-learning-loop-community-feed*
*Completed: 2026-07-23*
