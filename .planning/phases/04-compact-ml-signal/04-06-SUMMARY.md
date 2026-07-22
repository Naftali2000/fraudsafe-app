---
phase: 04-compact-ml-signal
plan: 06
subsystem: tests
tags: [ml, eval-harness, calib-04, gate-03, recall-delta, ml-alone-danger, import-isolation, phase-closer]

# Dependency graph
requires:
  - phase: 04-compact-ml-signal (plan 05)
    provides: live ml_signal.signal() fused into engine.analyze() + the bounded, empty-evidence ml:scam_prob
provides:
  - tests/eval_harness.py — run() extended with 3 merge-blocking ML gates (recall-delta >= 0 on the leakage-safe holdout subset, ML-alone-DANGER == 0 over the corpus, per-language FPR held with ML fused); run_holdout_report() untouched
  - tests/test_ml_signal.py — 5 non-vacuous tests: bounded, empty-evidence, graceful degradation, probability-validity, runtime import-isolation
affects: []   # phase closer

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "ML on/off toggle inside run() (monkeypatch ml_signal.signal -> []) mirroring the CONVO swap idiom; adaptive reset between the rules-only and rules+ML passes so they differ ONLY by the ML signal"
    - "ML-alone-DANGER = danger-with-ML AND not-danger-without-ML (a critical rule would floor DANGER regardless, so this exactly captures 'the model floored DANGER alone') — CALIB-04, count == 0"
    - "recall_delta measured on the leakage-safe time+novelty holdout SUBSET (campaigns()/split()), never the fit set; a lift of 0 passes, a regression fails"
    - "Import-isolation proven in a clean subprocess with the train stack import-BLOCKED (onnxruntime_extensions pulls it only optionally), so the lean-runtime guarantee holds independent of the dev env"

key-files:
  created:
    - tests/test_ml_signal.py
  modified:
    - tests/eval_harness.py

requirements-completed: [CALIB-03, CALIB-04]   # machine-enforced: bounded, calibrated, FPR-held, evidence-grounded

# Metrics
metrics:
  eval_harness: {en_fpr: 0.0, he_fpr: 0.0, recall_delta: 0.0, ml_alone_danger: 0, result: PASS}
  test_ml_signal: "5/5"
  non_vacuous: {ml_alone_danger_bite: "299 @ forced weight 0.9 -> FAIL", bound_bite: "import assert"}
---

# Plan 04-06 — Prove the phase (machine-enforced)

## What shipped
`tests/eval_harness.py`'s `run()` — the merge-blocking path bare `python tests/eval_harness.py`
executes — now enforces three ML assertions folded into its `ok`/`reasons`/return path:

1. **recall_delta(rules+ML, rules-only) ≥ 0** on the leakage-safe time+novelty holdout SUBSET
   (derived in-run via `campaigns()`/`split()`), toggling `ml_signal.signal` off/on with adaptive
   reset between passes. Measured **+0.0%** (all eval-corpus scams are already rule-caught; the
   production recall gap is the novel/external scams, out of this leakage-safe set) — a 0 passes.
2. **ML-alone-DANGER == 0** across the full corpus (CALIB-04): no case is DANGER with ML fused while
   not-DANGER rules-only. Proven non-vacuous — forcing the ml weight to 0.9 makes it report **299**
   and the build FAILs.
3. **Per-language FPR ≤ 4% with ML fused** (the existing budget gate, now exercising the live model):
   EN 0.0%, HE 0.0%.

`run_holdout_report()` is byte-unchanged (its report-only D-05 contract preserved). `tests/test_ml_signal.py`
adds five non-vacuous tests (bounded / empty-evidence / graceful degradation / probability-validity /
import-isolation), the last run in a clean subprocess with the train stack import-blocked so the
lean-runtime guarantee is proven regardless of the dev env.

## Phase 4 — closed
CALIB-03 (a compact, calibrated, probability-valid EN+HE embedding classifier as ONE fused signal)
and CALIB-04 (additive + bounded; no model-alone DANGER) are now machine-enforced on every PR. The
signal is live, bounded (`ml_cap 0.365 < critical_weight 0.37`), evidence-grounded (empty text →
GATE-03), gracefully degrading (guarded imports + `[]` on any failure), and offline/in-process.

## Verification
- bare `python tests/eval_harness.py` → PASS: EN/HE FPR ≤ 4% fused, critical recall 100%,
  recall_delta +0.0% (≥ 0), ML-alone-DANGER 0.
- `tests/test_ml_signal.py` 5/5; `tests/test_detection.py` 96/96; `test_verdict_quality` /
  `test_calibration` / `test_compiler` green.
- Both drift `--check` gates green; `orchestrator.py` diff clean (verify-only across the phase).

## Honest caveats carried from earlier plans
- The embedder does **not** beat the TF-IDF floor standalone on the current thin, EN-dominated
  holdout (recorded in `train_metrics.json`, gate = calibration only — 2026-07-22 decision).
- Measured **recall lift on the eval corpus is 0** (rules already catch every corpus scam); the ML
  ships bounded and safe, with its value on production/novel scams. Both are documented, not hidden.
- Artifact ships via **git-LFS** (118 MB > GitHub blob limit); CI jobs that exercise the model use
  `lfs: true`, and the runtime degrades to rules-only if the pointer is unresolved.
