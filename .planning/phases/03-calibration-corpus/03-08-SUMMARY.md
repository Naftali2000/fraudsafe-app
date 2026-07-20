---
phase: 03-calibration-corpus
plan: 08
subsystem: calibration
tags: [calibration, fit, operating-point, constrained-max-margin, stdlib, fit-serve-skew, drift-gate, behavioural-diff, non-identifiability, CALIB-01, CALIB-05, D-07, D-08]

# Dependency graph
requires:
  - phase: 03-calibration-corpus
    provides: "03-01 calibration SSOT + compiler (calibration.yaml -> _generated/calibration.py, RULESET/MODEL_VERSION); 03-03 tools/campaign_split (leakage-safe clustering + split) + 6-tuple corpus; 03-04 the threshold-free orchestrator.score() seam + version stamping; 03-07 the >=500 corpus (560: EN 496 / HE 64)"
provides:
  - "tools/fit_calibration.py — stdlib constrained max-margin operating-point fit that imports orchestrator.score(), clusters+splits leakage-safe, fails closed on infeasible, emits calibration.yaml + recompiles; --check drift mode"
  - "detection-data/calibration.yaml v2 — FITTED values (caution_t 0.29, danger_t 0.62 retained, critical_weight 0.37, fusion_scale held 1.0) + real provenance (corpus_sha256, n=560, method) + reported holdout metrics"
  - "backend/detection/_generated/calibration.py — recompiled from the fitted values (MODEL_VERSION cal_v2_22d3fa9b)"
  - "tests/eval_harness.py --split holdout REPORT mode (per-language budget on the reserved time+novelty slice, report-only)"
  - "tests/test_calibration.py — no-shadow, drift determinism, version stamping, fit-set budget, non-regressing behavioural diff"
  - ".github/workflows/ci.yml — fit_calibration --check + test_calibration folded into the detection-data-drift job"
affects: [03.1-app-ux-makeover, 04-compact-ml-signal]

# Tech tracking
tech-stack:
  added: []   # stdlib only — no numpy/sklearn/scipy/pandas/datasketch (RESEARCH Standard Stack)
  patterns:
    - "Constrained operating-point selection (NOT probability calibration): exhaustive stdlib grid over observed fused-score + signal-weight midpoints; hard per-language budget as a feasibility filter; max-margin then data-driven separation tie-breaks"
    - "Fit/serve-skew defense: the fitter shares the runtime orchestrator.score() seam and its offline level() reproduces analyze() case-for-case (0/560 mismatches) — proven, not asserted"
    - "Non-identifiability handled honestly: a parameter the corpus cannot move (danger_t, under the critical floor) is RETAINED at the incumbent and proven to sit in the feasible plateau, never pushed to a degenerate tie-break extreme"

key-files:
  created:
    - tools/fit_calibration.py
    - tests/test_calibration.py
  modified:
    - detection-data/calibration.yaml
    - backend/detection/_generated/calibration.py
    - tests/eval_harness.py
    - .github/workflows/ci.yml

key-decisions:
  - "danger_t is NON-IDENTIFIABLE from the 560-case corpus (the critical-weight floor carries 100% of critical recall; no danger/caution ground truth for non-critical scams) — RETAINED at 0.62, proven in the feasible plateau, not fit"
  - "caution_t 0.30->0.29 and critical_weight 0.40->0.37 ARE fitted from data (benign/scam and benign/critical separation midpoints); the whole feasible set sits at the theoretical-max budget margin 0.09 across a 239-point plateau"
  - "Replaced RESEARCH Pattern 2's literal 'highest danger_t' tie-break (degenerate here: would push danger_t->1.0 and collapse the danger tier) with retention + data-driven separation — a Rule 1 correctness fix, coordinator-sanctioned"
  - "Budget is a hard constraint, never a knob: infeasible -> FitError, non-zero exit (verified); eval_harness.py untouched"

requirements-completed: [CALIB-01, CALIB-05]

# Metrics
duration: ~1.5h
completed: 2026-07-21
---

# Phase 3 Plan 08: The Fit — Constrained Max-Margin Operating Point Summary

**The three fusion thresholds are now genuinely FITTED, versioned, drift-gated data (CALIB-01) derived from the ≥500 leakage-safe corpus (CALIB-05): a stdlib constrained max-margin operating-point search — sharing the runtime `orchestrator.score()` seam, never reimplementing fusion — re-selected `caution_t` 0.30→0.29 and `critical_weight` 0.40→0.37 from the corpus geometry and RETAINED `danger_t` at 0.62 (non-identifiable, because the critical floor carries 100% of critical recall), holding the per-language budget with a byte-identical re-fit and a non-regressing per-case behavioural diff.**

## Performance

- **Duration:** ~1.5 h (including deep score-distribution exploration before writing the fitter)
- **Completed:** 2026-07-21
- **Tasks:** 3
- **Files:** 6 (2 created, 4 modified)

## Accomplishments

- **CALIB-01 CLOSED — thresholds fitted, not hand-tuned.** `tools/fit_calibration.py` re-derives the operating point from the 560-case corpus by constrained operating-point selection (the correct tool: the fused score is a noisy-OR of hand-authored weights, NOT a probability, so Platt/isotonic is deferred to the Phase-4 ML head). The budget (EN & HE FPR ≤ 4% at critical recall ≥ 95%) is a HARD feasibility filter; margin is optimized only among feasible points; infeasible ⇒ `FitError`, non-zero exit (**verified** — the budget is never loosened).
- **CALIB-05 CLOSED — the fit consumes the corpus.** score → cluster (`campaign_split.campaigns`) → split (leakage-safe time+novelty holdout + fit set) → grid → select → emit. The fit-set budget is the ship gate; the time+novelty holdout is built and REPORTED (`eval_harness --split holdout`), not gated (too coarse per family at n=560 — D-05/Pitfall 3).
- **Fit/serve-skew structurally defeated.** The fitter imports and calls `orchestrator.score()` (grep-gated: imports score, zero `_fuse_confidence`), and its offline `level()` reproduces `orchestrator.analyze()`'s `risk_level` on **all 560 cases (0 mismatches)** — so a fitted threshold means at serve time exactly what it meant when fit.
- **A real Phase-4 signal surfaced and recorded.** At 560 cases every critical-family case carries a signal ≥ 0.45 and `_critical_present` uses `>=`, so the critical-weight floor alone carries 100% of critical recall — which makes **`danger_t` non-identifiable** (a 136-value plateau all score identically). Retained at 0.62 rather than pushed to a degenerate extreme.
- **Deterministic drift gate + tests + CI.** Re-fit is byte-identical (`--check`); `tests/test_calibration.py` proves no-shadow thresholds, drift determinism, version stamping, fit-set budget, and a non-regressing behavioural diff; the CI drift job now re-fits the corpus and runs the calibration tests (four required checks unchanged).

## Task Commits

1. **Task 1: fit the operating point → calibration.yaml → recompile** — `15e8f0d` (feat)
2. **Task 2: holdout report mode + test_calibration** — `97269d8` (test)
3. **Task 3: fold re-fit + test into the CI drift gate** — `37f805a` (chore)

**Plan metadata:** this SUMMARY + STATE.md + ROADMAP.md + REQUIREMENTS.md (docs commit)

## The Fitted Values (verbatim)

| Threshold | Bootstrap | Fitted | How it was derived |
|-----------|-----------|--------|--------------------|
| `caution_t` | 0.30 | **0.29** | Lowest feasible cutpoint = max-separation midpoint of the razor-thin benign/scam window (top benign fused score 0.28, lowest scam 0.30). Behaviourally identical to 0.30 (no case lies between). |
| `danger_t` | 0.62 | **0.62** (retained) | NON-IDENTIFIABLE: the critical floor carries 100% of critical recall, so danger_t gates nothing — a 136-value plateau in (0.3055, 1.0] scores identically. Retained (proven in the feasible plateau), not fit. |
| `critical_weight` | 0.40 | **0.37** | Max-separation midpoint between the strongest benign signal (0.28) and the weakest critical signal (0.45). Robustness margin 0.05 → **0.08**. |
| `fusion_scale` | 1.0 | **1.0** (held) | Per-signal weight fitting deferred (D-07). |

Budget margin at the fitted point = **0.09** (the theoretical ceiling: FPR 0, critical recall 100%, both languages), on a **239-point** feasible plateau — the budget alone does not uniquely determine the operating point, so the tie-breaks are data-driven separation, not a knife-edge.

## Decisions Made

- **`danger_t` retained (non-identifiable), not fit.** The single sharpest finding. Because `_critical_present` floors on `signal.weight >= critical_weight` and every critical-family case has a signal ≥ 0.45, any `critical_weight ≤ 0.45` floors all of them — the floor carries critical recall by itself and `danger_t` affects no budget. With no danger-vs-caution ground truth for non-critical scams, the corpus cannot identify `danger_t`. Retaining the incumbent 0.62 (verified in the plateau) is the honest choice and is coordinator-sanctioned; it is documented in the yaml header, the fitter, and here.
- **`caution_t` and `critical_weight` are genuinely fitted from data geometry.** `caution_t` to the benign/scam separation midpoint (0.29), `critical_weight` to the benign/critical signal-strength separation midpoint (0.37, more robust than the 0.40 bootstrap).
- **The budget is a constraint, never an objective knob.** Feasibility requires the per-language budget on both the fit set and the full corpus; `FitError` + non-zero exit on infeasible; `eval_harness.py` is never edited.
- **CI folds in, no new job.** `fit_calibration --check` (corpus→yaml) + `git diff` + `test_calibration` extend the existing detection-data-drift job, closing the chain corpus→yaml→`_generated/calibration.py`. The four required status checks are unchanged.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 — Bug] RESEARCH Pattern 2's "highest danger_t" tie-break is degenerate on the grown corpus — replaced with retention + data-driven separation**
- **Found during:** Task 1 (score-distribution exploration before writing the fitter).
- **Issue:** The plan/interfaces specify the deterministic tie-break "max margin → lowest caution_t → **highest danger_t**". That tie-break assumes `danger_t` binds critical recall (RESEARCH measured "9/64 reach danger only via the floor", implying 55/64 clear `danger_t`). But the corpus GREW to 560 and now **all** critical cases are floor-caught, so `danger_t` binds nothing — "highest danger_t" would push it to ~1.0, collapsing the danger tier for every non-critical scam (a broken operating point that technically passes FPR + critical-recall but is product-wrong, and that no automated gate catches because danger→caution is still "flagged").
- **Fix:** Select `caution_t` (lowest feasible) and `critical_weight` (max signal-separation) from the grid as data-driven values; **retain `danger_t` at the incumbent 0.62** and prove it lies in the feasible max-margin plateau (`_report_danger_plateau`: 136 candidate values all score identically). Documented in the fitter, the yaml, STATE decisions, and reported to the coordinator (who sanctioned retention).
- **Files:** tools/fit_calibration.py
- **Verification:** budget holds (eval_harness PASS), behavioural diff non-regressing, danger tier preserved.
- **Committed in:** `15e8f0d`

**2. [Rule 2 — Correctness] Feasibility also requires the full-corpus budget and flag recall, not only the fit-set FPR/critical-recall**
- **Found during:** Task 1.
- **Issue:** The must-have ship gate is the fit-set budget, but `eval_harness` (an acceptance gate) measures the FULL corpus and also enforces non-critical flag recall ≥ 85%. A point feasible only on the fit set could fail the harness.
- **Fix:** `feasible()` requires the per-language budget on BOTH the fit set and the full corpus, plus flag recall ≥ 0.85 — so a selected point cannot pass the fit set yet fail `eval_harness`. Fit-set metrics are still reported (the ship-gate half); holdout metrics reported separately (CALIB-05).
- **Files:** tools/fit_calibration.py
- **Committed in:** `15e8f0d`

**Total deviations:** 2 auto-fixed (1 Rule 1 bug in the specified tie-break, 1 Rule 2 correctness tightening). No architectural change; no user decision needed (Rule 1/2). The budget was never loosened.

## Verification (verbatim)

Fitted operating point + budget (from `py tools/fit_calibration.py`):
```
  fitted operating point (was bootstrap 0.30 / 0.62 / 0.40):
    caution_t       = 0.29   (was 0.30) — just above benign ceiling 0.28
    danger_t        = 0.62   (was 0.62) — RETAINED (non-identifiable; floor gates critical recall)
    critical_weight = 0.37   (was 0.40) — max-separation floor (robustness 0.08 vs 0.05 at 0.40)
  budget margin   = 0.09  (ceiling 0.09; plateau size 239)
  danger_t plateau: 136 candidate values in (0.3055, 1.0] all score identically -> danger_t is free; 0.62 retained
  FIT  budget: EN fpr 0.000 crit 1.000 [67] | HE fpr 0.000 crit 1.000 [15] | flag 1.000
  FULL budget: EN fpr 0.000 crit 1.000 [67] | HE fpr 0.000 crit 1.000 [15] | flag 1.000
```

`py tests/eval_harness.py` — **PASS** with the fitted values:
```
  EN FPR:               0.0%   (budget <= 4%)  [0/238]  (gated)
  EN critical-recall: 100.0%   (budget >= 95%)  [67/67]  (gated)
  HE FPR:               0.0%   (budget <= 4%)  [0/35]  (gated)
  HE critical-recall: 100.0%   (budget >= 95%)  [15/15]  (gated)
  Flag recall (other scams):    100.0%   (budget >= 85%)  [205/205]
  Red-team (evasions+arcs):      96.4%   (budget >= 90%)  [27/28]
  RESULT: PASS ✓
```

Behavioural diff (bootstrap 0.30/0.62/0.40 → fitted 0.29/0.62/0.37), from `py tests/test_calibration.py`:
```
    behavioural diff (bootstrap -> fitted): 2 case(s) changed risk_level
      caution -> danger [STRONGER]: 2        (both health_insurance scams; from the critical_weight 0.40->0.37 floor move)
  ok    behavioural diff non-regressing (equivalence proof)
```
0 scams unflagged, 0 benign flips — **non-regressing** (the 2 changes are STRONGER verdicts on scams).

Drift gate: `py tools/fit_calibration.py && py tools/fit_calibration.py --check && git diff --exit-code -- detection-data/calibration.yaml backend/detection/_generated/calibration.py` → **byte-identical re-fit, shipped == fitted (drift clean)**. `py tools/compile_detection.py` then `git diff --exit-code` on the generated dirs → **DRIFT CLEAN**.

Seam / stdlib grep gates: `grep -Ec "orchestrator.score|from backend.detection.orchestrator import .*score"` = **3** (≥1); `grep -c "_fuse_confidence"` = **0**; `grep -Eic "import (numpy|sklearn|scipy|pandas|datasketch)"` = **0**.

Fail-loud: an engineered infeasible corpus (a benign case scoring 1.0) raises `FitError` and exits non-zero — the budget is not loosened.

Provenance: `corpus_sha256` = `35b477b5…343935ff` (≠ "bootstrap"), `corpus_n` = 560, `method` contains "grouped-kfold", `holdout_metrics` present.

Full suite: test_detection 78/78, test_corpus (6), test_calibration (5), test_verdict_quality (versions absent from user copy), test_compiler, test_schema_contracts, `node check_js_artifact` — all green.

## Threat Flags

None. No new network endpoint, auth path, file-access pattern, or trust-boundary schema change. The plan's threat register is addressed: T-03-08a (fail-closed on infeasible — verified), T-03-08b (single `score()` seam, grep-gated + 0/560 offline-vs-runtime match), T-03-08c (deterministic byte-identical re-fit + CI enforcement), T-03-08d (non-regressing per-case behavioural diff), T-03-08e (holdout report-only). No packages (T-03-SC N/A — stdlib only).

## Known Stubs

None. `danger_t` retained at 0.62 is NOT a stub — it is a documented, proven non-identifiability finding (the corpus cannot move it; the Phase-4 ML head is what would make danger-tier separation data-driven). The holdout slice being EN-benign-heavy (77/0/0) is a real, reported property of a 560-case three-way split, not a stub.

## Next Phase Readiness

- **Phase 3 is COMPLETE (8/8).** CALIB-01 + CALIB-05 closed; CALIB-02 + LEARN-01 already done.
- **Phase 4 (Compact ML Signal) handoff:** the fit surfaced that `danger_t` is non-identifiable under the critical floor and that the whole budget-feasible region is a 239-point margin-0.09 plateau — the corpus lacks the danger/caution signal to separate non-critical scams. The calibrated ML head (CALIB-03/04) is exactly what makes that separation data-driven and is where probability calibration (Platt/isotonic) belongs.
- **Phase 3.1 (App UX makeover) handoff:** the calibrated `confidence` + `ruleset_version`/`model_version` stamp are in place for an alert-threshold policy; the 46-case recruiter/finance regression guards + the fitted floor are the FP baseline it must hold.
- **No blockers.** The maintainer item to mark the drift job a *required* check (STATE "Pending Human Step") is unchanged by this plan.

## Self-Check: PASSED
- Files exist: tools/fit_calibration.py ✓, tests/test_calibration.py ✓, detection-data/calibration.yaml ✓, backend/detection/_generated/calibration.py ✓, tests/eval_harness.py ✓, .github/workflows/ci.yml ✓
- Commits exist: 15e8f0d ✓, 97269d8 ✓, 37f805a ✓

---
*Phase: 03-calibration-corpus*
*Completed: 2026-07-21*
