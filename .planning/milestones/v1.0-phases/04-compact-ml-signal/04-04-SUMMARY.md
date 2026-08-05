---
phase: 04-compact-ml-signal
plan: 04
subsystem: ml
tags: [ml, calibration, ssot, ml-cap, fusion-bound, calib-04, drift-gate, hash-pin, onset-hinge, deviation]

# Dependency graph
requires:
  - phase: 04-compact-ml-signal (plan 01)
    provides: fit_calibration.py override seam (run_fit ml_cap/ml_weight overrides) + schema ml_cap/ml_weight/model_sha256 + calibration.yaml bootstrap
  - phase: 04-compact-ml-signal (plan 03)
    provides: backend/detection/_models/ml_signal.int8.onnx (committed via LFS) + P(scam) contract
provides:
  - detection-data/calibration.yaml — fitted ml_cap 0.365 / ml_weight 2.4333 (v5) + provenance.model_sha256 (hash-pin), via fit_calibration's single renderer
  - backend/detection/_generated/calibration.py — regenerated CALIBRATION with real ml_cap/ml_weight; MODEL_VERSION rolled cal_v4_8d6a5ef9 -> cal_v5_878c3511
  - tools/train_ml_signal.py — cap-fit stage (largest cap holding EN/HE holdout FPR<=4% AND zero model-alone-DANGER) + --check drift gate (re-fit + hash-verify, lean deps)
  - tools/fit_calibration.py — CAL_VERSION 4->5; emit_yaml renders optional provenance.model_sha256; override seam threads model_sha256
  - .github/workflows/ci.yml — ML drift gate folded into detection-data-drift; lfs:true on the 3 jobs that need the artifact
affects: [04-05-live-signal, 04-06-harness]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "ONSET HINGE representation (deviation, load-bearing): w = min(ml_cap, ml_weight*max(0, p-ML_ONSET)), ML_ONSET=0.85. A bare linear slope is INFEASIBLE (breaches FPR at every cap) because caution_t sits at the zero-headroom benign ceiling; the onset gates the signal to the high-P region where no benign hard-negative scores"
    - "Single-renderer SSOT: train_ml_signal injects ml_cap/ml_weight/model_sha256 via fit_calibration.run_fit override seam -> a fresh fit_calibration.py --check stays byte-identical (no two-writer drift)"
    - "In-process determinism fix: analyze() teaches+persists the adaptive layer, so _reset_engine_state() rebinds adaptive._MODEL_FILE to a fresh dir + reinstantiates the singletons between the cap-fit pass and the threshold re-fit (else caution_t drifts 0.29->0.445)"
    - "Binary hash-pinned (provenance.model_sha256); scalar cap drift-gated by deterministic re-fit; both folded into CI on LEAN deps (onnxruntime, not the train stack)"

key-files:
  modified:
    - tools/train_ml_signal.py
    - tools/fit_calibration.py
    - detection-data/calibration.yaml
    - backend/detection/_generated/calibration.py
    - .github/workflows/ci.yml

requirements-completed: []  # CALIB-04 bound fitted here; closes on the LIVE path in 04-05 + the harness proof in 04-06

# Metrics
metrics:
  ml_cap: 0.365          # < critical_weight 0.37 (bounded below the DANGER floor)
  ml_weight: 2.4333      # = ml_cap / (1 - ML_ONSET)
  ml_onset: 0.85
  feasible_caps: 16      # every cap in [0.29, 0.37) held both invariants (onset hinge)
  model_alone_danger: 0
  holdout_fpr: {en: 0.0, he: 0.0}
  model_version: cal_v5_878c3511
---

# Plan 04-04 — Fit the bounded ml_cap/ml_weight + drift-gate the artifact

## What shipped
`ml_cap = 0.365` (strictly `< critical_weight 0.37`) and `ml_weight = 2.4333` are FITTED as the
largest cap holding EN & HE holdout FPR ≤ 4% AND **zero model-alone-DANGER** across the corpus,
emitted into `calibration.yaml` (v5) + `provenance.model_sha256` (hash-pin) through
fit_calibration's **single renderer** — so a fresh `fit_calibration.py --check` stays byte-identical
(no two-writer drift). `MODEL_VERSION` auto-rolled `cal_v4_8d6a5ef9 → cal_v5_878c3511`. A new
`train_ml_signal.py --check` re-fits the deterministic cap against the committed `.onnx` +
hash-verifies the binary, folded into the `detection-data-drift` CI job on lean deps; both `--check`
gates and all four required checks are green (eval_harness / detection / verdict-quality unchanged —
the calibration is additive until the signal goes live in Plan 05).

## Three findings / deviations (documented)

1. **The onset hinge is load-bearing, not decoration.** The AI-SPEC representation `w =
   min(ml_cap, ml_weight·p)` is **infeasible**: the fitted `caution_t` (0.29) sits right at the
   benign fused-score ceiling (fit_calibration's zero-headroom finding), so a bare linear slope
   noisy-ORs ~6% of EN holdout benign over caution at **every** cap → no feasible cap → FitError.
   The fix (within CONTEXT D-03's discretion over the ML weight representation) is an onset hinge
   `w = min(ml_cap, ml_weight·max(0, p − ML_ONSET))`, `ML_ONSET = 0.85` — the model contributes
   nothing until it is highly confident, above the P where any benign hard-negative in the holdout
   scores. Result: FPR 0, model-alone-DANGER 0, every cap feasible. `ML_ONSET` is a shared code
   constant (like the `"query: "` prefix) that ml_signal.py (Plan 05) applies byte-identically.

2. **Zero measurable recall lift *on the eval corpus* (expected, honest).** Every corpus scam is
   already caught by the rules (`rules-missed scams = 0`; flag_recall is already 100%), so the ml
   signal has nothing to lift on the eval holdout — Plan 06's gate `recall_delta ≥ 0` passes at
   **delta 0** by design. The recall gap the ml exists to close lives in production/novel scams
   (the external Mendeley recall-gap data, training-only by leakage discipline), not in the
   leakage-safe eval corpus. The signal ships **bounded and safe** (largest feasible cap = most
   production headroom) without touching the eval FPR budget.

3. **In-process determinism fix (subtle, would have shipped a wrong caution_t).** `analyze()`
   teaches AND persists the adaptive layer, and `adaptive._MODEL_FILE` is captured at import time.
   The cap-fit's `analyze()` pass polluted the threshold re-fit (`caution_t` drifted 0.29 → 0.445).
   `_reset_engine_state()` rebinds `adaptive._MODEL_FILE`/`_DATA_DIR` to a fresh dir + reinstantiates
   the `orchestrator.ADAPTIVE`/`CONVO` singletons between the two analyze passes, restoring
   byte-stable determinism (verified: `fit_calibration.py --check` byte-identical).

## Verification
- `ml_cap 0.365 < critical_weight 0.37`, `> 0`; version 5; `provenance.model_sha256 ==
  sha256(ml_signal.int8.onnx)`; `MODEL_VERSION` rolled.
- `fit_calibration.py --check` AND `train_ml_signal.py --check` both exit 0 (single renderer,
  byte-consistent); scalar-mutate and binary-truncate each make `--check` exit non-zero (non-vacuous).
- `--check` proven lean: runs green with `onnx/skl2onnx/transformers/sklearn/torch` all import-blocked.
- eval_harness / test_detection / test_verdict_quality / test_calibration / test_compiler all green.
