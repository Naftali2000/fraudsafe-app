---
phase: 04-compact-ml-signal
plan: 05
subsystem: detection
tags: [ml, ml-signal, engine-fusion, calib-04, gate-03, graceful-degradation, guarded-import, live]

# Dependency graph
requires:
  - phase: 04-compact-ml-signal (plan 04)
    provides: fitted ml_cap 0.365 / ml_weight 2.4333 in _generated/calibration.py + the ML_ONSET hinge + the bundled .onnx
provides:
  - backend/detection/ml_signal.py — live singleton ORT session -> bounded, empty-evidence ml:scam_prob Signal; guarded onnxruntime imports; graceful [] on any failure; probability-validity gate
  - backend/detection/engine.py — one fusion insertion after the benign dampers, cost-skipped when a critical rule already floored DANGER
affects: [04-06-harness]

# Tech tracking
tech-stack:
  added: []   # runtime already ships onnxruntime + onnxruntime-extensions (Plan 01)
  patterns:
    - "Guarded optional import (backend/security.py analog): try/except ImportError + _ORT_OK sentinel -> engine's plain `from . import ml_signal` never crashes the app when onnxruntime is absent (D-04)"
    - "Empty-evidence Signal (GATE-03): ml:scam_prob carries text_en/text_he = '' -> the orchestrator evidence loop skips it; the shown reason stays a rule token"
    - "Import-time _ML_CAP < critical_weight assert (mirrors struct:prize_call_to_claim) -> model-alone DANGER structurally impossible (CALIB-04)"
    - "Onset hinge at serve = min(_ML_CAP, _ML_WEIGHT*max(0, p-_ML_ONSET)), byte-identical to the cap fit; _PREFIX + _MAX shared with train (fit/serve-skew guard; pooling+L2 folded in-graph)"
    - "ml_signal does NOT import engine (avoids the circular import: engine imports ml_signal before ENGINE_MAX_CONTENT is defined); _MAX/_ML_ONSET are shared constants asserted equal by tests (Plan 06)"

key-files:
  created:
    - backend/detection/ml_signal.py
  modified:
    - backend/detection/engine.py   # import + fusion insertion after _damp_false_positives (cost-skip)

requirements-completed: []  # CALIB-03/04 live here; the machine-enforced proof is Plan 06

# Metrics
metrics:
  fused-signal: ml:scam_prob
  example-weight: 0.283   # bounded < ml_cap 0.365 < critical_weight 0.37
  gates: {eval_harness: pass, verdict_quality: pass, test_detection: "96/96", orchestrator_diff: clean}
---

# Plan 04-05 — Go live: bounded ml:scam_prob fused into the engine

## What shipped
`backend/detection/ml_signal.py` loads the bundled int8 ONNX once (singleton ORT session, in-graph
tokenizer, single CPU thread, offline) behind GUARDED onnxruntime imports, and emits a bounded,
empty-evidence `ml:scam_prob` Signal — `min(_ML_CAP, _ML_WEIGHT·max(0, p−_ML_ONSET))`, the SAME
onset hinge the cap was fitted against. `engine.py` fuses it with one insertion right after the
benign dampers, on the same `ENGINE_MAX_CONTENT`-truncated text the rules scanned, cost-skipped when
a critical rule already floors DANGER. `orchestrator.py` is byte-unchanged (verify-only): the
critical floor caps the ML out of DANGER and the evidence loop skips its empty text.

## Verified behaviours
- **Bounded (CALIB-04):** import-time `assert _ML_CAP (0.365) < critical_weight (0.37)`; a prize-scam
  message produces `ml:scam_prob` weight 0.283 ≤ cap; `orchestrator` is unchanged so the ML can lift
  to CAUTION but never floor DANGER alone.
- **Empty evidence (GATE-03):** the Signal carries `text_en == "" and text_he == ""`;
  `test_verdict_quality.py` green (no ml score/jargon reaches the user).
- **Graceful degradation (D-04):** a bad `_MODEL_PATH` → `signal()` returns `[]` and `analyze()`
  still returns a full verdict; a NaN/inf/out-of-range head output is dropped to `[]` (validity gate,
  drop counter, never surfaced); with onnxruntime import-blocked, `ml_signal` still imports
  (`_ORT_OK=False`) and `engine`/`analyze()` run rules-only — no boot crash.
- **FPR held live:** `eval_harness.py` PASS with ML fused (EN & HE FPR ≤ 4%); `test_detection.py`
  96/96.

## Note for Plan 06 (import-isolation)
`ml_signal` itself imports only onnxruntime(+extensions) + numpy. `onnxruntime_extensions` imports
`transformers`/`torch` **optionally** (try/except) — so in production/CI (requirements.txt only, no
train stack) they are NOT installed and the request path stays lean (verified: `get_library_path()`
+ folded inference both work with the train stack import-blocked). The Plan-06 import-isolation test
therefore BLOCKS the train stack via `sys.meta_path` and asserts ml_signal still imports + runs and
that torch/sklearn/etc. stay out of `sys.modules` — the robust form, independent of the dev env
(where the train stack is installed and `onnxruntime_extensions` would otherwise pull it).
