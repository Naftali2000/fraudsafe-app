---
phase: 03-calibration-corpus
plan: 04
subsystem: calibration
tags: [calibration, orchestrator, version-stamping, fit-serve-skew, score-seam, honesty-gate, verdict, D-09, D-12]

# Dependency graph
requires:
  - phase: 03-calibration-corpus
    provides: "03-01 compiled _generated/calibration.py (CALIBRATION dict + RULESET_VERSION + MODEL_VERSION), bootstrapped byte-equal to the old orchestrator constants"
provides:
  - "orchestrator.py reads danger_t/caution_t/critical_weight from the compiled CALIBRATION — the three module literals are deleted, no shadow constant remains (CALIB-01 runtime half)"
  - "threshold-free score(signals) -> (conf, critical) seam — the ONE fusion+floor function the 03-08 fitter imports so fit and serve cannot skew"
  - "ruleset_version + model_version stamped on ALL THREE Verdict sites (analyze, blocked_verdict, analyze_image), deterministic, rides into the audit log (CALIB-02 complete)"
  - "schema.Verdict += ruleset_version, model_version (additive, nullable, distinct from the model_versions dict)"
  - "test_verdict_quality honesty gate: version strings never reach user copy (D-09/D-12)"
affects: [03-08 fit_calibration (imports score() seam + re-fits values -> MODEL_VERSION auto-updates), 03.1 detection-context makeover (consumes version stamp)]

# Tech tracking
tech-stack:
  added: []  # no new packages — supply-chain checkpoint N/A (T-03-SC accept)
  patterns:
    - "Single fusion seam (score) shared by runtime verdict AND offline fitter — the structural fit/serve-skew defense (RESEARCH Pattern 1); _fuse_confidence stays private, score() is the public contract"
    - "Runtime reads the compiled calibration source at import (no shadow constant, Phase 2 D-03b) — mirrors how it will read fitted values after 03-08"
    - "Additive, audit-only version stamp on every Verdict, gated out of all user-facing copy by a verdict-quality honesty test (D-09/D-12)"

key-files:
  created: []
  modified:
    - backend/schema.py
    - backend/detection/orchestrator.py
    - tests/test_verdict_quality.py

key-decisions:
  - "analyze() and analyze_image() now route their main fusion through score() (not just the fitter) — behavior-identical (score wraps the exact _fuse_confidence/_critical_present they already called), and it makes the runtime genuinely share the ONE seam, the strongest form of the T-03-04b anti-skew mitigation"
  - "CALIB-02 marked COMPLETE (every verdict is now stamped — the full requirement); CALIB-01 kept PENDING (values are still the 03-01 bootstrap, the 'fitted against the eval corpus' clause is 03-08)"
  - "Honesty gate tolerates the intermediate no-stamp state (Task 1 commit, before the orchestrator stamps): no version string ⇒ nothing can leak ⇒ trivially clean; it bites for real once Task 2 stamps"

patterns-established:
  - "score() seam: fit and serve MUST both call one fusion function or a fitted threshold means different things at serve time"
  - "A partial-delivery plan marks ONLY the genuinely-complete requirement (CALIB-02) and documents the still-pending half (CALIB-01 fit) — the phase's standing honesty discipline"

requirements-completed: [CALIB-02]  # CALIB-01 PROGRESSED (runtime-load half) but stays Pending until the 03-08 fit — see "Requirements Progressed (not completed)"

# Metrics
duration: ~25min
completed: 2026-07-20
---

# Phase 3 Plan 04: Orchestrator Reads Calibration + score() Seam + Version Stamping Summary

**The orchestrator now reads danger_t/caution_t/critical_weight from the compiled calibration source (three code literals deleted, no shadow constant), exposes the threshold-free `score()` seam the 03-08 fitter will share, and stamps `ruleset_version`/`model_version` on all three Verdict construction sites — a provably behavior-preserving swap (eval-harness output byte-identical) with a honesty gate keeping the versions out of user copy.**

## Performance

- **Duration:** ~25 min
- **Started:** 2026-07-20
- **Completed:** 2026-07-20
- **Tasks:** 2
- **Files modified:** 3 (0 created, 3 modified)

## Accomplishments
- **CALIB-01 runtime half:** deleted `DANGER_T`/`CAUTION_T`/`CRITICAL_WEIGHT` from `orchestrator.py`; the three fusion values are now read from `CALIBRATION["danger_t"/"caution_t"/"critical_weight"]`, imported from the compiled `_generated/calibration.py`. No shadow constant remains — asserted by test (`not hasattr(o,'DANGER_T'/...)`).
- **Shared score() seam (fit/serve-skew defense):** added `score(signals) -> (conf, critical)` that returns the threshold-FREE `(_fuse_confidence(signals), _critical_present(signals))`. `analyze` and `analyze_image` now fuse through it too, so runtime and the 03-08 fitter share ONE noisy-OR implementation (T-03-04b). `_fuse_confidence` stays private; `score()` is the public contract the fitter imports.
- **CALIB-02 complete — every verdict stamped:** `ruleset_version=RULESET_VERSION` + `model_version=MODEL_VERSION` added to all THREE Verdict sites — `analyze` (text path), `blocked_verdict` (the blocklist instant-danger path live via `main.py:143`), and `analyze_image`. Deterministic for identical input; rides into `audit_log.json` for free via `store.add_log` -> `LogEntry.model_dump()` (T-03-04d attribution).
- **Additive Verdict fields:** `schema.Verdict` gained two nullable scalar version fields, styled after `fraud_variant`, distinct from the existing `model_versions: dict` (which still names engine/LLM builds).
- **Honesty gate (D-09/D-12):** `check_versions_absent()` runs a real scam + a real benign message through `orchestrator.analyze` and asserts neither stamp appears in `plain_explanation`, `recommended_action`, or any `evidence` line. Wired into `run()` + a `test_versions_absent()` pytest wrapper.
- **Behavior-preserving, proven not asserted:** `py tests/eval_harness.py` output is **byte-identical** before vs. after the swap (empty `diff`), because the 03-01 bootstrap seeded calibration byte-equal to the old constants. `test_detection.py` 78/78, `test_verdict_quality.py` green, drift clean.

## Task Commits

Each task was committed atomically:

1. **Task 1: Add the two additive Verdict fields + the honesty gate** — `e9422f9` (feat)
2. **Task 2: orchestrator reads calibration, exposes score() seam, stamps versions** — `71b7688` (feat)

**Plan metadata:** this SUMMARY + STATE.md + ROADMAP.md + REQUIREMENTS.md (docs commit)

## Files Created/Modified
- `backend/schema.py` — `Verdict` += `ruleset_version: Optional[str] = None` and `model_version: Optional[str] = None`, immediately after `fraud_variant`, with a comment marking them audit-only / never user-facing (D-09/D-12) and distinct from `model_versions`.
- `backend/detection/orchestrator.py` — deleted the three threshold literals; added `from ._generated.calibration import CALIBRATION, RULESET_VERSION, MODEL_VERSION`; `_risk_level`/`_critical_present` now read `CALIBRATION[...]`; added the `score()` seam; routed `analyze`/`analyze_image` fusion through `score()`; the two critical-floor blocks read `CALIBRATION["danger_t"]`; stamped both versions on all three `Verdict(...)` returns.
- `tests/test_verdict_quality.py` — isolate `FRAUDSAFE_DATA_DIR` to a temp dir + pop `ANTHROPIC_API_KEY` (hermetic); import `analyze`/`AnalyzeRequest`; add `check_versions_absent()` + `test_versions_absent()`; register in `run()`.

## Decisions Made
- **Runtime routes through `score()`, not only the fitter.** The plan's literal instruction was to replace the deleted literals with `CALIBRATION[...]` lookups at each call site. I went one step further and had `analyze`/`analyze_image` call `score(signals)` for their main fusion. This is provably behavior-identical (`score` wraps the exact same `_fuse_confidence`/`_critical_present`), removes the last inlined threshold reference from the verdict paths, and makes the runtime a genuine co-user of the ONE seam — the strongest form of the fit/serve-skew mitigation the objective calls "the sharpest calibration risk." Documented as a behavior-preserving enhancement, not a deviation (zero harness change).
- **CALIB-02 → Complete, CALIB-01 → Pending.** CALIB-02 ("every verdict is stamped with the ruleset_version and model_version that produced it") is fully satisfied by this plan — all three sites stamp, deterministically, audited, gated from users, with no remaining CALIB-02 work anywhere in the phase. CALIB-01 requires values "fitted against the eval corpus"; they are still the 03-01 bootstrap (byte-equal to the old constants), so the fit clause is unmet — that is 03-08. Marking CALIB-01 complete now would be a false status (phase honesty gate).
- **Honesty gate is vacuous-until-stamped by design.** At the Task-1 commit boundary the schema fields exist but the orchestrator does not yet stamp, so `analyze` returns null versions. The check treats "no stamp" as trivially clean (nothing can leak) rather than a failure, so Task 1's own acceptance (`test_verdict_quality.py` exits 0) holds; once Task 2 stamps, the check enforces real absence.

## Deviations from Plan

None — plan executed as written. The one enhancement (routing `analyze`/`analyze_image` fusion through `score()` rather than only replacing literals with `CALIBRATION[...]`) is behavior-preserving (eval-harness byte-identical) and strictly strengthens the plan's stated anti-skew goal; it required no user decision and is documented under Decisions Made.

## Issues Encountered
- `gsd-sdk query` state handlers reject positional args (known shim quirk, noted in 03-01/03-03) — STATE.md, ROADMAP.md, and REQUIREMENTS.md were updated by hand per the sequential-mode ownership rule.
- `tests/audit_deps.py` still fails LOCALLY only (pip-audit not on PATH) — known pre-existing false alarm, CI clean; not touched (per environment note).

## Requirements Progressed (not completed)
- **CALIB-01 (runtime-load half delivered):** the three fusion values are now read from the compiled, versioned calibration source at runtime with no hand-tuned code constant remaining. The requirement's "fitted against the eval corpus" clause is still unmet (values are the 03-01 bootstrap); the fit is **03-08**. Left **Pending** in REQUIREMENTS.md.

## Verification (verbatim)
- **Behavior-preserving (THE sacred check):** `diff eval_before.txt eval_after.txt` → **empty (byte-IDENTICAL)**. Both: `EN FPR 0.0% [0/106]`, `EN critical-recall 100.0% [49/49]`, `HE FPR 0.0% [0/35]`, `HE critical-recall 100.0% [15/15]`, `Flag recall 100.0% [60/60]`, `Red-team 96.4% [27/28]`, **`RESULT: PASS ✓`**.
- **No shadow constant + seam:** `assert not hasattr(o,'DANGER_T'/...'CAUTION_T'/...'CRITICAL_WEIGHT'); assert hasattr(o,'score'); score([]) == (0.0, False)` → `seam ok ... 0.62`.
- **All three Verdict sites stamped (non-null, deterministic):**
  - `analyze` → `risk=danger rs=rs_ed25742b3037 model=cal_v1_eb519332` (verified via `analyze(AnalyzeRequest(content='Send me the one-time code...'))`, ran twice — versions equal).
  - `blocked_verdict` → `risk=danger rs=rs_ed25742b3037 model=cal_v1_eb519332` (verified via `blocked_verdict(AnalyzeRequest(content='x'),'http://bad.tld')`, the blocklist path — asserts `risk_level=='danger'` and both versions truthy).
  - `analyze_image` → `risk=caution rs=rs_ed25742b3037 model=cal_v1_eb519332` (verified via `analyze_image(<1x1 png b64>,'image/png','en')`).
- **Audit-log ride:** `LogEntry(verdict=v).model_dump()['verdict']['ruleset_version'/'model_version']` == the stamped values; `model_versions` dict intact and distinct.
- **Honesty gate:** `py tests/test_verdict_quality.py` → green, "ruleset_version / model_version confirmed absent from all user copy (D-09/D-12)".
- **Full green:** `py tests/test_detection.py` → 78/78 passed.
- **Drift clean:** `py tools/compile_detection.py && git diff --exit-code --stat backend/detection/_generated frontend/detection/_generated` → all `unchanged`, exit 0.

## Threat Flags
None. No new network endpoint, auth path, or trust-boundary schema change. The plan's threat register is addressed: T-03-04a (shadow-constant drift — literals deleted, test asserts absence), T-03-04b (fit/serve skew — single `score()` seam), T-03-04c (version leak to user copy — `check_versions_absent()` gate), T-03-04d (repudiation — deterministic stamps ride into the audit log). No new packages (T-03-SC N/A).

## Next Phase Readiness
- **Ready for 03-08:** `from backend.detection.orchestrator import score` is the shared fusion seam the fitter calls (threshold-free `(conf, critical)`); re-fitting `calibration.yaml` changes the compiled `CALIBRATION` values + `MODEL_VERSION`, which the orchestrator and every stamp pick up at import with no code change. The 03-08 grep gate for `score()` reuse will find it.
- **CALIB-01 completes at 03-08** (the fit); CALIB-02 is done. No blockers.

## Self-Check: PASSED
- Files exist: backend/schema.py ✓, backend/detection/orchestrator.py ✓, tests/test_verdict_quality.py ✓
- Commits exist: e9422f9 ✓, 71b7688 ✓

---
*Phase: 03-calibration-corpus*
*Completed: 2026-07-20*
