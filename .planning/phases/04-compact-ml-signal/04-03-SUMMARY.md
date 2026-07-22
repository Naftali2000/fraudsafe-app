---
phase: 04-compact-ml-signal
plan: 03
subsystem: ml
tags: [ml, onnx, embedder, calibration, e5, int8, ablation, calib-03, lfs, deviation]

# Dependency graph
requires:
  - phase: 04-compact-ml-signal (plan 01)
    provides: requirements-train.txt two-tier dep split + calibration SSOT with ml_cap/ml_weight bootstrap + optional provenance.model_sha256
  - phase: 04-compact-ml-signal (plan 02)
    provides: detection-data/ml/training_external.jsonl — 305 human-confirmed training-only records the trainer augments the FIT partition with
  - phase: 03-calibration
    provides: tests/corpus.py (589 cases) + tools/campaign_split.py leakage-safe time+novelty holdout
provides:
  - tools/train_ml_signal.py — build-time trainer: assemble int8 embedder graph (tokenizer+embedder+pool+L2) -> embed train==serve -> sigmoid-calibrated LogReg head -> fold -> ml_signal.int8.onnx; fail-closed ECE/Brier calibration gate; recorded TF-IDF ablation
  - backend/detection/_models/ml_signal.int8.onnx — bundled offline artifact (git-LFS, 123.5 MB), raw string -> P(scam) in [0,1]
  - detection-data/ml/train_metrics.json — committed honesty artifact (ECE/Brier + embedder-vs-tfidf recall/AUC @ equal FPR)
affects: [04-04-fit-ml-cap, 04-05-live-signal, 04-06-harness]

# Tech tracking
tech-stack:
  added: []   # runtime tier unchanged (onnxruntime + onnxruntime-extensions from Plan 01); train tier per requirements-train.txt
  removed:
    - "optimum[onnxruntime]==2.2.0 from requirements-train.txt — UN-INSTALLABLE alongside a CVE-clean transformers"
  patterns:
    - "Zero fit/serve skew by construction: pooling+L2 folded into the ONNX graph; TRAIN embeddings computed through the SAME int8 graph the runtime serves (also satisfies AI-SPEC Pitfall 4 — calibrate on int8)"
    - "Bundled artifact = model author's shipped MIT int8/avx512-vnni ONNX + gen_processing_models SentencePiece tokenizer (folded via slow XLMRobertaTokenizer, byte-identical ids) + onnx.compose stitch of pool/normalize/head"
    - "Fail-closed calibration gate (ECE<=0.10, Brier<=0.25); ablation RECORDED not gated (2026-07-22 decision)"
    - "118 MB int8 embedder > GitHub 100 MB blob limit -> git-LFS (backend/detection/_models/*.onnx); runtime degrades gracefully if the pointer is unresolved"

key-files:
  created:
    - tools/train_ml_signal.py
    - backend/detection/_models/ml_signal.int8.onnx   # git-LFS
    - detection-data/ml/train_metrics.json
    - .gitattributes (LFS track rule appended)
  modified:
    - requirements-train.txt   # drop optimum; correct export-mechanics comment
    - .gitignore               # tools/_artifacts/

requirements-completed: []  # CALIB-03 artifact produced; CALIB-03/04 close at 04-04/04-05 (fitted bound + live signal)

# Metrics
metrics:
  artifact-mb: 123.5
  ece: 0.0834      # <= tau_ece 0.10
  brier: 0.081     # <= tau_brier 0.25
  holdout: {benign: 81, scam: 11, he: 3}
  ablation-recorded: {embedder_recall@fpr04: 0.182, tfidf_recall@fpr04: 0.727, embedder_auc: 0.917, tfidf_auc: 0.948}
---

# Plan 04-03 — Compact-ML artifact + calibration honesty metrics

## What shipped
`tools/train_ml_signal.py` builds ONE offline `ml_signal.int8.onnx` folding a SentencePiece
tokenizer + the MIT int8/avx512-vnni `intfloat/multilingual-e5-small` embedder + mean-pool + L2
+ a sigmoid-calibrated logistic head. A raw string `{"text": np.array([s])}` returns a
probability-valid `P(scam)` in `[0,1]` (smoke: a prize scam scores 0.966). Train and serve embed
through the **same** int8 graph, so there is zero fit/serve skew and calibration is checked on the
int8 embeddings (Pitfall 4). `detection-data/ml/train_metrics.json` is the committed honesty
artifact. Baseline gates stay green (eval_harness PASS, test_detection 96/96) — the signal is not
wired into the engine until Plan 05.

## Two deliberate deviations (both forced/decided, documented)

1. **Dropped `optimum`; used the shipped int8 embedder + onnx.compose (export mechanics).**
   The AI-SPEC's `optimum[onnxruntime]` export path is UN-INSTALLABLE: optimum 2.x's ONNX export
   lives in `optimum-onnx`, whose every release caps `transformers < 4.58`, but the whole `<4.58`
   window carries 8–11 HIGH OSV advisories (verified) — fixed only in transformers ≥5.3/5.5. A
   CVE-clean transformers (pinned 5.5.4, 0 advisories) and optimum cannot co-resolve. CONTEXT D-03
   grants Claude discretion over ONNX export mechanics, so the embedder is the model author's own
   pre-exported `onnx/model_qint8_avx512_vnni.onnx` (the exact avx512-vnni int8 artifact optimum
   would have produced) and the tokenizer is folded via `gen_processing_models` (through the slow
   `XLMRobertaTokenizer`, since the transformers-5.x tokenizer wrapper is unsupported — its ids are
   byte-identical to the fast tokenizer's). Identical bundled-artifact contract, CVE-clean stack.
   `requirements-train.txt` updated (optimum removed; comment corrected).

2. **Ablation is RECORDED, not a fail-closed gate (user decision, 2026-07-22).**
   Plan 04-03 Task 2 specified fail-closed on `embedder_holdout_recall > tfidf_holdout_recall`.
   On the current leakage-safe holdout (81 benign, **11 scams, 3 Hebrew**) the strong short-text
   TF-IDF char-ngram baseline honestly out-scores the general multilingual embedder standalone
   (recall@FPR0.04 0.182 vs 0.727; AUC 0.917 vs 0.948) — robust across every head config swept.
   The holdout is too thin/EN-biased to showcase the embedder's actual value (Hebrew/paraphrase).
   Rather than game the gate, the user chose **"keep the embedder; gate calibration, record the
   ablation."** The build now fails closed on ECE/Brier only; the ablation numbers +
   `embedder_beats_tfidf: false` + an explanatory `ablation_note` are committed for honesty. The
   embedder's real justification — the FUSED recall lift over rules — is the Critical-priority ship
   gate in Plan 06 (`recall_delta(rules+ML, rules-only) >= 0`), which is where that proof lives.

## Infra note (carry into 04-04/04-06)
The 118 MB int8 embedder exceeds GitHub's 100 MB blob limit, so `backend/detection/_models/*.onnx`
is tracked via **git-LFS** (`.gitattributes`). CI jobs that exercise the fused model
(`eval-harness`, `detection-tests`) and the Plan-04-04 drift/hash job need `lfs: true` on checkout;
Render likewise needs LFS on clone. The runtime `ml_signal.py` (Plan 05) already degrades to
rules-only if the artifact fails to load (e.g. an unresolved LFS pointer), so a missing LFS pull is
a graceful rules-only fallback, never a crash.

## Verification
- Bundled artifact loads under onnxruntime(+extensions); raw string → finite P(scam)∈[0,1] (0.966).
- int8 (123.5 MB) ≪ fp32 (~470 MB); tokenizer+embedder+head folded (no transformers/torch at inference).
- `grep -c "query: " tools/train_ml_signal.py` = 4; holdout corpus-only (external-leak assertion in `assemble_data`).
- Calibration gate: ECE 0.0834 ≤ 0.10, Brier 0.081 ≤ 0.25 (fail-closed proven by the same code path).
