---
phase: 3
slug: calibration-corpus
status: approved
nyquist_compliant: true
wave_0_complete: false
created: 2026-07-20
---

# Phase 3 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.
> Test infrastructure is filled now; the per-task map is completed after the planner writes PLAN.md files.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Plain-assert Python (no pytest); scripts run standalone via the `py` launcher (CI uses `python`). Node for the JS artifact check. |
| **Config file** | none |
| **Quick run command** | `py tests/eval_harness.py` (the per-language FPR/recall budget gate — the load-bearing check for this phase) |
| **Full suite command** | `py tests/test_detection.py && py tests/eval_harness.py && py tests/test_compiler.py && py tests/test_schema_contracts.py && py tests/test_verdict_quality.py && py tests/test_landscape_coverage.py && node tools/check_js_artifact.mjs` |
| **Estimated runtime** | ~10–30 seconds |

---

## Sampling Rate

- **After every task commit:** Run `py tests/eval_harness.py` (+ the new `tests/test_calibration.py` / `tests/test_capture_queue.py` once they exist)
- **After every plan wave:** Run the full suite command above
- **Before `/gsd:verify-work`:** Full suite green, EN & HE FPR ≤ 4%, critical recall ≥ 95%, drift clean
- **Max feedback latency:** ~30 seconds

---

## Per-Task Verification Map

*Filled after planning — one row per task once PLAN.md files exist. Requirement→test skeleton (from 03-RESEARCH.md §Validation Architecture):*

| Requirement | Validated by (test) | Test Type |
|-------------|---------------------|-----------|
| CALIB-01 (fitted thresholds in calibration.yaml) | `tests/test_calibration.py` — fitted DANGER_T/CAUTION_T/CRITICAL_WEIGHT load from the compiled calibration source; a drift gate proves shipped == fitted | unit + drift |
| CALIB-01 (still holds the budget after re-fit) | `tests/eval_harness.py` — EN & HE FPR ≤ 4%, critical recall ≥ 95% with the fitted values | integration |
| CALIB-02 (version stamping) | `tests/test_calibration.py` — every Verdict carries `ruleset_version` + `model_version`; not shown in user-facing strings (verdict-quality) | unit |
| CALIB-05 (≥500 human-confirmed, leakage-safe split) | `tests/test_corpus.py` — count ≥ 500, EN+HE present, every case has a human-confirmed label + provenance, campaign/template families never straddle train/holdout, time + novelty slices exist | unit |
| LEARN-01 (capture substrate) | `tests/test_capture_queue.py` — a report lands in the encrypted review queue, NOT the corpus; export requires per-case human confirmation; engine verdict is suggestion-only; no report auto-moves an adaptive weight; queue rate-limited | unit |

---

## Wave 0 Requirements

- [ ] `tests/test_calibration.py` — new (thresholds load from compiled source, drift, version stamping)
- [ ] `tests/test_capture_queue.py` — new (review-queue human-gate, no auto-weight-move, rate-limit)
- [ ] `tests/test_corpus.py` — new or extended (≥500, leakage-safe split assertions)
- [ ] Existing `tests/eval_harness.py`, `tests/test_detection.py`, `tests/test_verdict_quality.py` cover the budget + verdict gates — no framework install needed.

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| Human family-label confirmation of ingested/captured cases | CALIB-05 | The "human confirms the label" step is by definition a human judgment (that is the point — labels are never engine-derived) | Reviewer confirms/corrects family + benign/scam + lang for each candidate before export; export is a deliberate git-committed step |

*The automated tests verify the mechanism (queue, gate, counts, budget); the label-correctness itself is the human's job by design.*

---

## Validation Sign-Off

- [x] All tasks have `<automated>` verify or Wave 0 dependencies *(plan-checker confirmed, Dimension 8)*
- [x] Sampling continuity: no 3 consecutive tasks without automated verify *(confirmed)*
- [x] Wave 0 covers all MISSING references *(the 3 new test files are created by the plans)*
- [x] No watch-mode flags
- [x] Feedback latency < 30s
- [x] `nyquist_compliant: true` set in frontmatter

**Approval:** approved 2026-07-20 (strategy); `wave_0_complete` flips true once the Wave 0 test files land during execution.
