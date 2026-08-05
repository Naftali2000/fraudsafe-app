# Phase 4: Compact ML Signal - Context

**Gathered:** 2026-07-21
**Status:** Ready for planning

<domain>
## Phase Boundary

Add ONE compact, multilingual (EN+HE) embedding-based text classifier — an embedding model + a calibrated logistic head, ONNX-exported — that contributes a single calibrated, probability-valid, **bounded and rule-corroborated** signal to the existing fusion engine. Its job is to **lift recall** (catch scams the rule layer misses) **without touching the FPR budget or eroding explainability**.

**In scope:** the ML signal, its training pipeline, calibration/versioning of its head, ONNX export, server-side in-process inference, and its bounded fusion into `engine`/`orchestrator`.

**Out of scope (own phases):** on-device *execution* of the model (Phase 10 / OFFLINE-01 — Phase 4 only keeps it portable), any learning/retraining from real user feedback (Phase 7 — training here is offline + curated only), URL-feed or LLM-tier signals (Phases 5/6).

Requirements: **CALIB-03, CALIB-04** (feeds OFFLINE-01 in Phase 10).
</domain>

<decisions>
## Implementation Decisions

### Recall Autonomy (the CALIB-04 bound)
- **D-01:** The ML signal MAY **independently lift a message to CAUTION** — this is the recall lift (catching scams that fire no rule). It may **never reach DANGER on its own**: DANGER always requires a corroborating explainable rule (CALIB-04, Success Criterion 4). The independent-contribution **cap is FITTED** (constrained during calibration, not hand-tuned) to hold the EN and HE FPR budgets on the leakage-safe holdout. Matches the project's "fitted, not hand-tuned" philosophy (CALIB-01).

### Training Data Sourcing
- **D-02:** Train on the **560-case corpus PLUS curated external public datasets** — the Mendeley SMS-phishing set (already used in 03.1-07 to surface real recall gaps) and public phishing corpora. All external data is **relabeled to the human-confirmed standard** (CALIB-05: labels never engine-derived) and spot-checked before use. The existing leakage-safe **campaign/time/novelty holdout is preserved**, and external cases MUST NOT leak into the holdout slices. Rationale: 560 cases is thin for an embedding classifier; curated external data materially improves generalization, with label-vetting discipline as the guard.

### Embedding Model Selection Priority
- **D-03:** Rank selection criteria: **permissive COMMERCIAL license → smallest on-device footprint → accuracy.** The model MUST be multilingual (EN+HE) and ONNX-exportable. A "good-enough" embedder is acceptable — the bounded fusion + the rule layer carry the critical recall, so the ML need not be state-of-the-art. License is a **hard gate** (many strong multilingual models are research/non-commercial only and cannot ship). Footprint is second because the model must go on-device in Phase 10.

### Delivery & Inference
- **D-04:** **Bundle the ONNX model with the backend** and run inference **in-process via ONNX Runtime, server-side, now** — kept portable for on-device execution in Phase 10. Fully offline: **no per-message network call, no runtime model download** (preserves the privacy + latency model). **Graceful fallback to rules-only** if the model fails to load or inference errors/timeouts (matches the project's degradation pattern — the engine must never block).

### Claude's Discretion
Downstream research + planning decide, subject to the decisions above and the gates: the specific embedding model, tokenization/feature details, the training-pipeline structure, ONNX export mechanics, the exact fitted ML weight/cap value, and where model artifacts + `model_version` live. The verdict must remain stamped with `model_version` (CALIB-02).
</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Requirements & phase contract
- `.planning/REQUIREMENTS.md` — CALIB-03 (compact EN+HE classifier → one calibrated signal), CALIB-04 (additive+bounded, no model-alone DANGER), CALIB-05 (the 560-case corpus + leakage-safe holdouts to train/eval against), GATE-02/GATE-03 (per-language FPR budget + evidence-grounding gate that MUST stay green)
- `.planning/ROADMAP.md` §"Phase 4: Compact ML Signal" — Goal + the four Success Criteria (recall lift, bounded, FPR held, evidence from rules never model score)

### Constraints & conventions
- `CLAUDE.md` — load-bearing constraints: defended FPR budget (never regress), explainability (`tests/test_verdict_quality.py`), latency (engine never blocks), privacy (content stays local; cloud-AI off by default), SSOT drift discipline

### Calibration pattern the ML head plugs into
- `tools/fit_calibration.py` — how thresholds/weights are fitted, versioned, drift-gated; the ML head's calibration + bound should follow this shape
- `detection-data/calibration.yaml` + `backend/detection/_generated/calibration.py` — the fitted-output SSOT (CAL_VERSION); the ML weight/cap likely lands here

### Fusion integration points
- `backend/detection/engine.py` — multi-layer rule scorer + `_damp_false_positives`; where a new `ml:*` signal is produced/fused
- `backend/detection/orchestrator.py` — verdict fusion (noisy-OR + critical floor), score→level mapping, `should_alert`; where the bounded ML contribution is capped below the critical floor
- `backend/detection/normalize.py` — anti-evasion normalization the classifier should also see

### Eval + training data
- `tests/eval_harness.py` — the FPR/recall gate that must show a recall lift with FPR held (Success Criterion 3)
- `tests/corpus.py` — the 560-case corpus (training + eval); leakage-safe campaign/time/novelty holdouts
- `.claude/skills/fraudsafe-dev/SKILL.md` — detection-improvement loop, the external-dataset (Mendeley) testing note, and the known-issue "no on-device ML yet — needs a bigger corpus + train/holdout split to avoid overfit"

*(External dataset locations, e.g. the Mendeley SMS set used in 03.1-07, are to be confirmed by the researcher.)*
</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- **Colon-namespaced signal convention** (`payment:crypto`, `struct:prize_advance_fee`) — the ML output becomes a new signal (e.g. `ml:scam_prob`) fused like any other, so it inherits fusion + explainability plumbing.
- **`fit_calibration.py` + `calibration.yaml`** — the fitted/versioned/drift-gated pipeline; the logistic head's calibration and the fitted ML weight/cap follow this exact pattern rather than hand-tuned constants.
- **`model_version` stamping** (CALIB-02, already shipped) — reuse for the ML model version.
- **Corpus + holdout machinery** (`corpus.py`, the 03-03 leakage-safe splits) — the training/eval substrate already exists.

### Established Patterns
- **Evidence-grounding**: DANGER/CAUTION reasons MUST come from a rule evidence token, never a score — so the ML signal moves the *score* but contributes **no user-facing evidence** (it rides silently behind rule evidence). Enforced by `tests/test_verdict_quality.py` + the eval harness.
- **Graceful degradation**: optional deps wrapped in try/except; missing capability → reduced mode, app still runs. The ML must fall back to rules-only on load/inference failure.
- **SSOT drift gate**: generated artifacts must match a fresh compile — any model artifact/version must be reproducible and drift-checked.

### Integration Points
- A new detection module (e.g. `backend/detection/ml_signal.py`) produces the `ml:*` signal; `engine.py`/`orchestrator.py` fuse it with a fitted, bounded weight (cap below the critical floor).
- A new training tool (e.g. `tools/train_ml_signal.py`) trains the head on embeddings of corpus + curated external data, exports ONNX, emits the calibrated head + version.
- New runtime deps (ONNX Runtime, tokenizer/embedding assets) must be pinned in `requirements.txt` and pass the `dependency-audit` CI gate (fail on HIGH/CRITICAL CVEs) — factor into D-03's license/footprint priorities.
</code_context>

<specifics>
## Specific Ideas

- New signal namespace `ml:*` (e.g. `ml:scam_prob`) consistent with the existing colon-namespaced IDs.
- The Mendeley SMS-phishing set (from 03.1-07) is the anchor external training source; its "call-to-claim / prize" structure is exactly the recall gap the ML should help close.
- Model + head artifacts version-stamped and drift-gated like the rest of the SSOT.
</specifics>

<deferred>
## Deferred Ideas

- **On-device *execution*** of the ONNX model — Phase 10 (OFFLINE-01). Phase 4 only keeps the model portable (compact + ONNX + commercial-licensed).
- **Retraining from real user feedback** — Phase 7 (human-gated learning loop). Phase 4's training is strictly offline + curated; the model must NOT auto-learn from live user data.
- A per-family / per-language ML gate in the harness if the holdout ever becomes fine-grained enough (D-05 in Phase 3 noted the holdout is currently too coarse to gate per-family).

None of these are in Phase 4 scope — discussion stayed within the phase boundary.
</deferred>

---

*Phase: 4-Compact ML Signal*
*Context gathered: 2026-07-21*
