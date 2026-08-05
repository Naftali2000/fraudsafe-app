# Phase 4: Compact ML Signal — Discussion Log

**Date:** 2026-07-21
*Human-reference record of the discuss-phase session. Not consumed by downstream agents — see 04-CONTEXT.md for the canonical decisions.*

## Framing

Phase 4 arrived heavily pre-specified by ROADMAP.md + CALIB-03/04: embedding + calibrated logistic head, ONNX-exported, additive/bounded, recall-lifting, explainability preserved. Discussion focused only on the genuinely open dials; architecture, bounds, and explainability were carried forward as locked.

## Areas discussed (user selected all 4)

### 1. Recall autonomy ceiling
- Options: Independent up to CAUTION (rec.) / Corroboration-only / Let the fit decide.
- **Selected: Independent up to CAUTION** — ML can raise a borderline message to caution alone (recall catch); DANGER always needs a rule; cap fitted to hold FPR. → D-01

### 2. Training data sourcing
- Options: Corpus + curated external (rec.) / Corpus-only / Corpus + synthetic.
- **Selected: Corpus + curated external** — 560 corpus + vetted Mendeley/public phishing, relabeled to human-confirmed standard, leakage-safe holdout preserved. → D-02

### 3. Embedding model priorities
- Options: License → footprint → accuracy (rec.) / Accuracy first / Footprint first.
- **Selected: License → footprint → accuracy** — permissive commercial license is a hard gate for shipping; footprint for on-device; accuracy tolerable given the bound. → D-03

### 4. Delivery & inference
- Options: Bundle offline, server-side ONNX now (rec.) / Fetch at runtime.
- **Selected: Bundle offline, server-side ONNX now** — ship with backend, in-process ONNX Runtime, portable for Phase 10, private, graceful fallback to rules. → D-04

## Deferred (out of scope)
- On-device model *execution* → Phase 10 (OFFLINE-01).
- Retraining from real user feedback → Phase 7 (training here is offline/curated only).
- Per-family/per-language ML harness gate → later, once the holdout is fine-grained enough.

## Claude's discretion
Specific embedding model, tokenization, training-pipeline structure, ONNX export mechanics, exact fitted ML weight/cap — left to research + planning under the locked decisions and gates.
