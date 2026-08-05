---
phase: 04-compact-ml-signal
plan: 02
subsystem: data
tags: [ml, training-data, mendeley, leakage, holdout, pii-scrub, calib-05, attribution]

# Dependency graph
requires:
  - phase: 03-calibration
    provides: tests/corpus.py eval corpus + tools/ingest_dataset.py suggest->confirm->export + review_capture.scrub_recipient_pii + campaign_split holdout
  - phase: 04-compact-ml-signal (plan 01)
    provides: detection-data/ SSOT tree + the two-tier dep split (this plan adds no deps)
provides:
  - tools/ingest_ml_training.py — training-only ingest CLI (ingest->confirm->export), corpus-leakage guard at the git boundary
  - detection-data/ml/training_external.jsonl — 305 human-confirmed, attributed, TRAINING-ONLY records the Plan-03 trainer augments the fit partition with
  - NOTICE + LANDSCAPE §7 attribution for the CC BY 4.0 Mendeley ML-training augmentation (training-only, never in eval/holdout)
affects: [04-03-train-ml-signal]

# Tech tracking
tech-stack:
  added: []   # stdlib-only tool (argparse, csv, json, random, re) + existing repo seams; no new deps
  patterns:
    - "Training vs eval disjointness enforced at the git boundary: export() de-dups every candidate against tests/corpus.py (EXACT + >=40-char substring near-dup)"
    - "Non-interactive human-confirm = dataset researcher LABEL as ground truth (never the engine suggestion, CALIB-05); the blocking spot-check checkpoint validates it"
    - "PII re-scrub at the export boundary; idempotency de-dup keyed on the STORED (scrubbed) text so post-scrub twins collapse"

key-files:
  created:
    - tools/ingest_ml_training.py
    - detection-data/ml/training_external.jsonl
  modified:
    - NOTICE
    - detection-data/LANDSCAPE.md

requirements-completed: []  # CALIB-03 intentionally NOT closed — data foundation only; CALIB-03/04 close at 04-04/04-05 (honesty gate, mirrors 04-01)

# Metrics
metrics:
  records: 305
  by-group: {recall_gap: 84, public_corpus: 221}
  by-label: {scam: 154, benign: 151}
  corpus-leaks: 0
  intra-dups: 0
  eval-harness: byte-identical (corpus untouched)
---

# Phase 4 Plan 02: External ML Training Substrate Summary

## Performance

Completed across a session-limit interruption: the executor built Task 1 and was cut off mid-verification before committing; the orchestrator recovered the uncommitted work, hardened it, and closed the plan (see Deviations).

## Accomplishments

- **`tools/ingest_ml_training.py`** — a stdlib-only, offline `ingest → confirm → export` CLI, re-skinned from `tools/ingest_dataset.py`, that builds the TRAINING-ONLY external set and **never writes `tests/corpus.py`**. The engine only SUGGESTS (recorded as `engine_suggestion`, context only — it proves the recall gap); the exported label is the Mendeley researcher LABEL ground truth (CALIB-05). Export is confirmed-only, PII-scrubs recipient names, and de-dups against the eval corpus.
- **`detection-data/ml/training_external.jsonl`** — 305 human-confirmed, attributed, `training_only:true` records: 84 recall-gap smishing rows 03-07 deliberately held back + 221 fresh public-corpus sample. Balanced 154 scam / 151 benign. All Mendeley SMS Phishing Dataset, CC BY 4.0.
- **Attribution** recorded in `NOTICE` (new section 3) and `LANDSCAPE.md §7` — training-only, ground-truth-labeled, PII-scrubbed, de-duped, and plainly stated to never enter the eval corpus or a holdout slice.

## Task Commits

- `dd8f880` — feat(04-02): curate training-only external ML set + ingest CLI (Task 1)
- *(Task 2 — blocking human spot-check checkpoint: APPROVED by user; no commit)*
- `44aed1b` — docs(04-02): attribute the training-only external ML set (NOTICE + LANDSCAPE §7) (Task 3)

## Files Created/Modified

- **created:** `tools/ingest_ml_training.py`, `detection-data/ml/training_external.jsonl`
- **modified:** `NOTICE`, `detection-data/LANDSCAPE.md`
- **untouched (verified):** `tests/corpus.py` (git-clean), `tests/eval_harness.py` budgets (byte-identical PASS)

## Decisions Made

- **Non-interactive "human-confirm" = dataset ground truth.** A subagent cannot do interactive per-row confirmation, so the sanctioned confirm is stamping the Mendeley researcher LABEL (not the engine's guess) as the confirmed label — validated by the blocking spot-check checkpoint (Task 2). Label independence proven: 179/305 records have the engine's risk disagreeing with the ground-truth label.
- **Public corpus = the Mendeley CSV used a second way.** No separate public phishing corpus was on disk; the CC BY 4.0 Mendeley SMS dataset satisfies the "public phishing corpus" requirement (its own `LABEL` is the ground truth). All raw datasets stay gitignored under `data/datasets/`.

## Deviations from Plan

### Session-limit recovery + leakage hardening (orchestrator)

The Task-1 executor hit a provider session limit mid-verification (its last action was checking the PII scrub) and returned before committing. The orchestrator recovered the uncommitted work on the main tree, verified it, and found two gaps the interrupted run had not closed:

1. **Leakage guard strengthened exact → near-dup.** The tool originally de-duped training against `tests/corpus.py` by EXACT normalized key only. 8 records were **≥40-char substring near-duplicates** of eval cases (a truncated/extended capture of the same smishing template) — exact-only de-dup missed them, and they would memorise a holdout case (AI-SPEC §5). Added `_is_corpus_leak()` (exact + bidirectional ≥40-char substring) to `export()`; regenerated deterministically from the committed batches. 8 near-dups now correctly skipped.
2. **Post-scrub dedup bug fixed.** `_existing_keys()` keyed the idempotency set on the STORED (scrubbed) text, but the per-candidate check used the RAW key — so two raw messages differing only in a scrubbed recipient name slipped through as duplicates (2 found). Aligned the idempotency de-dup onto the scrubbed key (corpus-leak check stays RAW-vs-RAW, since the corpus is unscrubbed).

Net: 315 → **305** records, **0 corpus leaks, 0 intra-dups**. The tool now enforces both systematically (not a hand-edit); the data is reproducible via `export --batch data/datasets/ml_batch_{recall_gap,public}.json`.

## Issues Encountered

- Live `py tests/audit_deps.py` on the local Windows/Python-3.14 box remains platform-blocked (04-01 caveat: no cp314/Windows wheels for the train stack) — not exercised here (this plan adds no deps). CI runs it for real.
- All 305 records are English (Mendeley is EN-only). Hebrew coverage still comes from the eval corpus, not this augmentation — a known gap for the trainer to weigh (Plan 03).

## User Setup Required

None.

## Next Phase Readiness

Plan 03 (train the ML model) can now concatenate `detection-data/ml/training_external.jsonl` (tagged `training_only:true`, no `campaign_id`) onto the FIT partition exclusively, with the leakage-safe holdout sourced only from `tests/corpus.py`.

## Self-Check: PASSED

- [x] 305 ≥ 100 training-only records, every line valid JSON with text/label/lang/source/license/training_only
- [x] 0 corpus leaks (exact + ≥40-char near-dup); 0 intra-file dups
- [x] Labels are dataset ground truth, never engine-derived (179/305 engine-disagreement)
- [x] PII scrub runs at export boundary
- [x] `tests/corpus.py` git-clean; `tests/eval_harness.py` PASS with byte-identical budgets
- [x] Attribution in NOTICE + LANDSCAPE §7 (CC BY 4.0, training-only, never in eval/holdout)
- [x] Spot-check checkpoint approved by user
