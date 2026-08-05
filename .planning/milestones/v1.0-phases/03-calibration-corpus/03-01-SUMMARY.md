---
phase: 03-calibration-corpus
plan: 01
subsystem: calibration
tags: [calibration, ssot, yaml, jsonschema, compiler, version-hashing, drift-gate, determinism]

# Dependency graph
requires:
  - phase: 02-comprehensive-single-source-fraud-knowledge-engine
    provides: the detection-data SSOT + deterministic compiler (tools/compile_detection.py), _generated/ artifacts, parity.json, and the CI drift-gate pattern this plan mirrors
provides:
  - detection-data/schema/calibration.schema.json — Draft 2020-12 contract for the fusion operating point (fitted+held bounds, additionalProperties:false)
  - detection-data/calibration.yaml — git-committed SSOT of the fusion params, bootstrapped byte-equal to the current orchestrator constants (0.62/0.30/0.40/1.0)
  - backend/detection/_generated/calibration.py — compiled, dependency-free CALIBRATION dict + RULESET_VERSION + MODEL_VERSION (CALIB-02 emitter)
  - compile_detection.py fold-in — one compile command, one drift gate, now covering calibration
affects: [03-04 orchestrator runtime swap + version stamping, 03-08 fit_calibration, 03-03 corpus provenance, schema.Verdict version fields]

# Tech tracking
tech-stack:
  added: []  # stdlib + already-pinned PyYAML/jsonschema (build-time only); no new dependency
  patterns:
    - "Calibration-as-SSOT: yaml source → schema-validated compile → dependency-free _generated/calibration.py → directory-level git-diff drift gate (mirrors Phase 2 detection-data)"
    - "Non-circular content-hash version stamps: ruleset hashes parity.json bytes; model hashes canonical fitted+held VALUES, never the generated file's own bytes"

key-files:
  created:
    - detection-data/schema/calibration.schema.json
    - detection-data/calibration.yaml
    - backend/detection/_generated/calibration.py
  modified:
    - tools/compile_detection.py
    - tests/test_compiler.py
    - tests/test_schema_contracts.py

key-decisions:
  - "critical_weight placed under `fitted` (not `held`) — it is a third load-bearing threshold, actively re-fit in 03-08; only fusion_scale is truly held"
  - "MODEL_VERSION hashes canonical fitted+held values (non-circular); RULESET_VERSION hashes parity.json bytes so it changes iff detection-data changes"
  - "Bootstrap values seeded byte-equal to current constants so the 03-04 runtime swap is provably behavior-preserving; the real fit is 03-08"
  - "CALIB-01/CALIB-02 left Pending — only the artifact half (CALIB-01) and emitter half (CALIB-02) shipped; runtime stamp is 03-04, fit is 03-08"

patterns-established:
  - "Calibration SSOT compile + drift gate folded into the single detection compiler (no separate compiler, no shadow constant)"
  - "A new required SSOT doc obliges lockstep updates to every temp-SSOT test harness and the schema-contract EXPECTED list"

requirements-completed: []  # CALIB-01/CALIB-02 only PARTIALLY delivered (artifact + emitter halves); left Pending in REQUIREMENTS.md — see "Requirements Progressed (not completed)"

# Metrics
duration: ~25min
completed: 2026-07-20
---

# Phase 3 Plan 01: Calibration SSOT Scaffold + Version Hashing Summary

**A schema-validated, git-committed `calibration.yaml` compiled by the existing deterministic compiler into a dependency-free `_generated/calibration.py` that exposes the fusion operating point (0.62/0.30/0.40/1.0, byte-equal to today's constants) plus non-circular RULESET_VERSION/MODEL_VERSION stamps — a behavior-preserving bootstrap for the 03-04 runtime swap and the 03-08 fit.**

## Performance

- **Duration:** ~25 min
- **Started:** 2026-07-20 (~18:05Z)
- **Completed:** 2026-07-20T18:29Z
- **Tasks:** 2
- **Files modified:** 6 (3 created, 3 modified)

## Accomplishments
- **CALIB-01 artifact half:** the three fusion thresholds (caution_t/danger_t/critical_weight) + a held fusion_scale now live in a versioned, JSON-Schema-validated `calibration.yaml`, not as code constants. Bootstrap values are byte-equal to `orchestrator.py`'s current constants so the later runtime swap changes no behavior.
- **CALIB-02 emitter half:** the compiler emits deterministic `RULESET_VERSION` (rs_ + sha256(parity.json bytes)[:12]) and `MODEL_VERSION` (cal_v1_ + sha256(canonical values)[:8]) as string constants ready for 03-04 to stamp onto verdicts.
- **One compile, one drift gate:** calibration was folded into `tools/compile_detection.py` (not a separate compiler); the CI drift gate already git-diffs `backend/detection/_generated`, so `calibration.py` is covered from this plan onward. Recompiling on unchanged input is byte-identical.
- **All gates green, zero behavior change:** eval_harness PASS, test_compiler 8/8, test_schema_contracts (now 5 schemas), test_detection 78/78, test_verdict_quality, test_landscape_coverage, node JS artifact check — all pass.

## Task Commits

Each task was committed atomically:

1. **Task 1: Author calibration.schema.json + bootstrap calibration.yaml** — `9cb3e16` (feat)
2. **Task 2: Fold calibration compile + version hashing into compile_detection.py → emit _generated/calibration.py** — `9e3d258` (feat)

**Plan metadata:** this SUMMARY + STATE.md + ROADMAP.md (docs commit)

## Files Created/Modified
- `detection-data/schema/calibration.schema.json` — Draft 2020-12 contract; `fitted{caution_t,danger_t,critical_weight}` + `held{fusion_scale}`, all thresholds `[0,1]`, `additionalProperties:false` on every sub-object so a typo'd key or out-of-range value is a hard compile failure (T-03-01c).
- `detection-data/calibration.yaml` — git-committed SSOT; bootstrap `0.62/0.30/0.40/1.0`, `version: 1`, constraints (max_fpr 0.04, min_critical_recall 0.95, per_language [en,he]), provenance (corpus_sha256 "bootstrap", corpus_n 265, seed 20260720). Header says "do NOT hand-edit values; re-fit to change them."
- `backend/detection/_generated/calibration.py` — GENERATED, do-not-edit banner, dependency-free; `CALIBRATION` (sorted keys, round-trip repr floats) + `RULESET_VERSION` + `MODEL_VERSION`.
- `tools/compile_detection.py` — added `hashlib` import, `CAL_OUT` path, `build_model` load+validate of calibration.yaml, `emit_calibration(cal, parity_bytes)`, and registration in `main()`'s `changed` list (emit_parity before emit_calibration).
- `tests/test_compiler.py` — stage `calibration.yaml` in the `_compile_with` temp-SSOT harness (build_model now requires it).
- `tests/test_schema_contracts.py` — add `calibration` to `EXPECTED` (docstring "four"→"five") so the 5th schema rides the Draft-2020-12 legality gate.

## Decisions Made
- **critical_weight under `fitted`, not `held`.** Measured: 9 of 64 critical-family detections reach DANGER only via the CRITICAL_WEIGHT floor, not by clearing DANGER_T — it is a third operating-point threshold that 03-08 actively fits (D-07, plan-checker C4 fix). RESEARCH Pattern 4's example YAML had it under `held`; the honest placement is `fitted`.
- **Non-circular version stamps.** RULESET_VERSION hashes the already-emitted parity.json bytes (changes iff detection-data changes, can't be forgotten). MODEL_VERSION hashes a canonical JSON of the fitted+held values + version integer — NOT the generated file's own bytes, which would be circular because the file contains MODEL_VERSION. emit_parity runs before emit_calibration so the same parity bytes are both written and hashed.
- **Bootstrap = current constants (behavior-preserving).** Values seeded byte-equal to 0.62/0.30/0.40/1.0 so the 03-04 orchestrator swap is a behavioral no-op; the real re-fit against the grown corpus is 03-08.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] Staged calibration.yaml in test_compiler's temp-SSOT harness**
- **Found during:** Task 2 (compiler fold-in)
- **Issue:** Making `calibration.yaml` a required SSOT doc (loaded+validated in `build_model`) broke `tests/test_compiler.py`: its `_compile_with` helper copies only taxonomy/tactics/indicators/normalize into a temp dir, so `build_model` hit a missing `calibration.yaml` and crashed (ValueError from `path.relative_to(ROOT)` on the temp path).
- **Fix:** Added `"calibration"` to the document tuple in `_compile_with` so the temp SSOT includes it; the existing mutation-rejection gates then run unchanged.
- **Files modified:** tests/test_compiler.py
- **Verification:** `py tests/test_compiler.py` → 8/8 checks OK.
- **Committed in:** `9e3d258`

**2. [Rule 3 - Lockstep] Added calibration to the schema-contract EXPECTED list**
- **Found during:** Task 2 (compiler fold-in)
- **Issue:** `tests/test_schema_contracts.py` iterates a fixed `EXPECTED` list of four schemas; the new `calibration.schema.json` would silently escape the "each SSOT schema is legal Draft 2020-12" gate (the test passed but no longer honestly covered the schema directory).
- **Fix:** Added `"calibration"` to `EXPECTED` and updated the docstring count four→five.
- **Files modified:** tests/test_schema_contracts.py
- **Verification:** `py tests/test_schema_contracts.py` → "5 Draft 2020-12 schemas valid".
- **Committed in:** `9e3d258`

---

**Total deviations:** 2 auto-fixed (2 blocking/lockstep — both direct consequences of adding a 5th required SSOT doc).
**Impact on plan:** Both are the necessary lockstep updates the SSOT-doc-set demands; no scope creep, no behavior change. No test file gained calibration-specific behavior coverage (that is the future `tests/test_calibration.py`, a later plan per 03-PATTERNS Group E).

## Requirements Progressed (not completed)
This plan is scaffold-only and deliberately does **not** complete its frontmatter requirements — it delivers half of each:
- **CALIB-01 (artifact half):** fusion params now live in a versioned, schema-validated, compiled, drift-ready artifact. The *fit* (values derived from the corpus) is 03-08 and the *runtime load* is 03-04. Left **Pending** in REQUIREMENTS.md.
- **CALIB-02 (emitter half):** deterministic RULESET_VERSION/MODEL_VERSION constants are emitted. *Stamping them onto every Verdict* (schema field + orchestrator wiring + honesty gate) is 03-04. Left **Pending** in REQUIREMENTS.md.

Marking either complete now would be a false status (project honesty rule), so REQUIREMENTS.md was intentionally not modified.

## Threat Flags
None. No new network endpoint, auth path, file-access pattern, or trust-boundary schema change beyond the plan's `<threat_model>` (T-03-01a/b/c are the mitigations this plan implements: deterministic compile + byte-stable write, non-circular version hashing, and schema validation with additionalProperties:false).

## Issues Encountered
- The `gsd-sdk query state.record-metric` / `state.add-decision` handlers rejected positional args ("phase, plan, and duration required"); `record-session` partially ran and recalculated the progress block (11 phases / 19 plans / 18%). STATE.md was completed by hand (sequential mode owns STATE.md + ROADMAP.md). Consistent with the known fragile-shim note.
- `tests/audit_deps.py` still fails LOCALLY only (pip-audit executable not on PATH) — known pre-existing false alarm, CI is clean; not touched, not a regression from this plan.

## Verification (verbatim)
- `py tests/eval_harness.py` → `  RESULT: PASS ✓`
- Drift: `py tools/compile_detection.py && git diff --exit-code --stat backend/detection/_generated frontend/detection/_generated` → clean (exit 0), "DRIFT CLEAN — generated artifacts match a fresh compile".
- Determinism: two compiles produce byte-identical `calibration.py` (sha256 730a69b0…9698d64).
- Behavior-preserving: `calibration.yaml` fitted/held = 0.62/0.30/0.40/1.0; compiled `CALIBRATION == {'caution_t':0.3,'critical_weight':0.4,'danger_t':0.62,'fusion_scale':1.0}`; RULESET_VERSION `rs_ed25742b3037`, MODEL_VERSION `cal_v1_eb519332`.
- `node tools/check_js_artifact.mjs` → JS artifact OK (unchanged).

## Next Phase Readiness
- **Ready for 03-04:** `from ._generated.calibration import CALIBRATION, RULESET_VERSION, MODEL_VERSION` is the runtime seam; the orchestrator swap can delete the three literals and read the compiled dict with zero behavior change (values are identical today).
- **Ready for 03-08:** `tools/fit_calibration.py` emits new values into `calibration.yaml`; bump `version`, and MODEL_VERSION auto-changes. `corpus_sha256`/`provenance` fields and optional `holdout_metrics` are already in the schema.
- **No blockers.** The CI drift gate covers `calibration.py` via the existing `backend/detection/_generated` diff path; no CI edit was required this plan.

## Self-Check: PASSED
- Files exist: detection-data/schema/calibration.schema.json ✓, detection-data/calibration.yaml ✓, backend/detection/_generated/calibration.py ✓, tools/compile_detection.py ✓
- Commits exist: 9cb3e16 ✓, 9e3d258 ✓

---
*Phase: 03-calibration-corpus*
*Completed: 2026-07-20*
