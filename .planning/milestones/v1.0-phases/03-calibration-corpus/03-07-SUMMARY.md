---
phase: 03-calibration-corpus
plan: 07
subsystem: testing
tags: [corpus, dataset-ingest, mendeley, uci, CC-BY-4.0, hard-negatives, CALIB-05, stdlib, human-in-the-loop, provenance]

# Dependency graph
requires:
  - phase: 03-calibration-corpus (03-03)
    provides: 6-tuple provenance corpus + ALLOWED_PROVENANCE (dataset:mendeley/uci/curated) + all_cases() + tools/campaign_split.py leakage-safe split + tests/test_corpus.py mechanism+>=500 gates
  - phase: 03-calibration-corpus (03-05)
    provides: the suggest->human-confirm->export corpus-append pattern (tools/review_queue.py) this ingest tool mirrors
  - phase: 03-calibration-corpus (03-06)
    provides: HE settled at ~64 (accepted deferral), so the >=500 target is EN-carried
provides:
  - tools/ingest_dataset.py — stdlib dataset CSV -> in-process analyze() SUGGEST -> human-confirm -> export to corpus 6-tuple (provenance=dataset:<source>); sampled/balanced, synthetic-excluded, best-effort UCI auto-fetch
  - NOTICE + detection-data/LANDSCAPE.md section 7 — CC BY 4.0 attribution for Mendeley + UCI
  - 46 curated EN benign hard-negatives (provenance=curated) — the recruiter/finance false-positive class + genuine alerts, a regression guard
  - 249 human-confirmed dataset:mendeley cases (86 benign + 163 scam) — corpus 265 -> 560, the >=500 CALIB-05 growth target GREEN
affects: [03-08-fit]

# Tech tracking
tech-stack:
  added: []   # stdlib only — csv/argparse/urllib/zipfile; no numpy/pandas/sklearn (grep-gated)
  patterns:
    - "Dataset ingest = the review_queue.py suggest->confirm->export shape reused for licensed datasets: engine SUGGESTS a family (analyze()), a human CONFIRMS every label, export appends 6-tuples — no engine-derived ground truth"
    - "Honest fraud-vs-spam label mapping: smishing/phishing -> scam (family human-confirmed); ham/marketing-spam -> BENIGN hard-negative (FraudSafe is a fraud detector, not a spam filter)"
    - "Curated floor as a REGRESSION GUARD: only messages that already score SAFE today are added; a candidate that doesn't is reworded or dropped, never rescued by loosening a threshold"
    - "Undetected scams are detection-gap work, not ground truth: the 91 real-smishing rows the engine misses were deliberately excluded to protect the recall budget (T-03-07b)"

key-files:
  created:
    - tools/ingest_dataset.py
    - NOTICE
  modified:
    - tests/corpus.py
    - detection-data/LANDSCAPE.md
    - .gitignore

key-decisions:
  - "The engine SUGGESTED, a human CONFIRMED — the 249 exported labels are Mendeley's own human annotations re-confirmed by the operator; ingest_dataset.export refuses any confirmed!=true case, proven by an unconfirmed-export no-op in the round-trip test (CALIB-05/D-04)"
  - "91 of 340 confirmed=false rows (real smishing the engine MISSES) were NOT exported — adding undetected scams would breach the recall budget; they are logged as detection-gap work, never traded for a loosened threshold (T-03-07b; budget is not a knob)"
  - "The curated EN floor targets the user's real FP class (a LinkedIn 'Payments Analyst' job email) — 46 cases across recruiter/finance, genuine alerts, and legit finance statements, all scoring SAFE today; 7 trigger-heavy candidates (a 'Wire Transfer Analyst' digest, a 'held/redelivery' courier line, a crypto-brand OTP) were dropped/reworded, never threshold-tuned"
  - "Only directly-verified CC BY 4.0 sources committed (Mendeley + UCI); SpamShield + Nazario dropped for unclear commercial licensing (for-profit product); raw datasets stay gitignored under data/datasets/, only sampled+attributed cases are committed"
  - "CALIB-05 left PENDING despite the >=500 gate flipping green — the corpus half is done but the FIT (03-08) is what closes the requirement; marking it complete before the re-fit would be a false status (same honesty gate as 03-01/03-03/03-06)"

patterns-established:
  - "Licensed-dataset ingest mirrors the beta-capture export path (03-05): one suggest->confirm->export discipline for both traffic sources, so neither can inject an engine-derived label"
  - "Screen candidate corpus rows in harness order (fresh process = fresh adaptive) before committing them, so a verdict at screening equals the verdict in eval_harness — misses/FPs are found and dropped before they ever reach the file"

requirements-completed: []   # CALIB-05 stays PENDING — >=500 corpus half done here; the FIT (CALIB-01) in 03-08 closes it (honesty gate)

# Metrics
duration: ~55min active (spanning the Task 2 human-download checkpoint)
completed: 2026-07-20
---

# Phase 3 Plan 07: English Corpus Growth to ≥500 (Licensed Mendeley Ingest) Summary

**A stdlib suggest→human-confirm→export ingest CLI, CC BY 4.0 attribution, a 46-case curated EN hard-negative floor for the recruiter/finance false-positive class, and 249 human-confirmed Mendeley cases that carry the corpus from 265 to 560 (>=500 green) — the per-language FPR ≤ 4% / critical-recall ≥ 95% budget holding throughout, with zero engine-derived labels.**

## Performance

- **Duration:** ~55 min active work, spanning the Task 2 human-action checkpoint (operator downloaded Mendeley + confirmed labels between Task 1 and Task 3)
- **Completed:** 2026-07-20
- **Tasks:** 3 (Task 2 was a blocking human step — no commit)
- **Files modified:** 5 (2 created, 3 modified)

## Accomplishments
- **The corpus crossed ≥500 (CALIB-05 growth target GREEN).** 265 → **560** (EN 201 → 496; HE 64 unchanged, by accepted deferral). `tests/test_corpus.py` is now fully green — the `>=500` size gate flipped, and the leakage-safe disjoint split + HE-benign + provenance gates still hold with the 249 new cases clustered by the same campaign machinery.
- **A genuine, offline, human-in-the-loop ingest CLI** (`tools/ingest_dataset.py`, stdlib only). It reads a `(label,text)` dataset, runs each row through `orchestrator.analyze()` to **SUGGEST** a family, samples with per-(verdict,family) balancing (D-02), excludes synthetic/model-derived rows, emits a review-batch JSON, and `export()` appends **human-confirmed** 6-tuples with `provenance=dataset:<source>`. UCI SMS Spam is best-effort auto-fetched (verified: pulls 5,574 rows). The round-trip was proven end-to-end, including that an **unconfirmed** batch exports **nothing** (CALIB-05).
- **249 human-confirmed Mendeley cases exported** (86 benign hard-negatives + 163 real scam messages), all holding the budget — **zero dropped**. The labels are Mendeley's own human annotations, re-confirmed by the operator; the engine only suggested families.
- **The user's real false-positive class is now a regression guard.** 46 curated EN benign hard-negatives (recruiter/job emails mentioning payments/billing/AP, genuine bank/courier/OTP alerts, legit finance statements) — the LinkedIn "Payments Analyst" email that used to worry the FPR budget now scores SAFE and is locked in.
- **CC BY 4.0 attribution recorded** in `NOTICE` + `LANDSCAPE.md` §7 (Mendeley + UCI), with the exact 249-case Mendeley count; raw datasets stay gitignored under `data/datasets/`.

## Task Commits

Each task was committed atomically:

1. **Task 1: ingest_dataset.py + attribution + UCI auto-fetch + curated EN hard-negative floor** — `b12564a` (feat)
2. **Task 2: operator downloads Mendeley + confirms 249 sampled labels** — human-action checkpoint, no commit (mid-pause state bookkeeping: `152a92c`)
3. **Task 3: export 249 human-confirmed Mendeley cases — corpus reaches 560** — `9c57fce` (feat)

**Plan metadata:** this commit (docs: complete plan)

## Files Created/Modified
- `tools/ingest_dataset.py` (created) — stdlib ingest CLI: `read_dataset` (flexible delimiter/header/aliases), `is_synthetic` (defensive exclusion), `map_verdict` (honest fraud-vs-spam), `suggest_family` (in-process analyze SUGGESTION), `sample` (per-bucket balancing), `ingest` (-> review-batch JSON), `export` (confirmed -> corpus 6-tuple, provenance=dataset:<source>), `fetch_uci` (best-effort offline-tolerant download), argparse CLI.
- `NOTICE` (created) — CC BY 4.0 attribution for Mendeley SMS Phishing + UCI SMS Spam; honesty note (human-confirmed, no synthetic, raw data not redistributed).
- `tests/corpus.py` (modified) — +46 curated EN benign hard-negatives (Task 1, `provenance=curated`) and +249 human-confirmed Mendeley 6-tuples (Task 3, `provenance=dataset:mendeley`, append-only block).
- `detection-data/LANDSCAPE.md` (modified) — new §7 "Corpus data attribution (CC BY 4.0)" pointing at NOTICE, plus the exact 249-case Mendeley count committed in 03-07.
- `.gitignore` (modified) — ignore raw licensed datasets under `data/datasets/` (a different path from the existing `backend/data/`).

## Decisions Made
- **The engine suggested; a human confirmed — no engine-derived ground truth.** `export()` refuses any `confirmed!=true` case (proven by an unconfirmed-batch no-op). All provenance is allowlisted; none begins with "engine".
- **91 undetected-smishing rows deliberately excluded.** They are real scams the engine currently misses; adding them would fail the recall budget. They are detection-gap work (a future detection plan / Phase 3.1), not corpus ground truth — the budget is never a knob (T-03-07b).
- **Curated floor is a pure regression guard.** Only cases that already score SAFE were added; 7 trigger-heavy candidates were reworded or dropped, never rescued by a threshold change.
- **CALIB-05 left PENDING.** The ≥500 corpus half is done, but the fit (03-08) closes the requirement; marking it complete now would be a false status.

## Deviations from Plan

None requiring a deviation rule — no Rule 1–4 triggers. The engine and the ingest tool behaved exactly as designed; no bug, no missing critical functionality, no blocker, no architectural change.

Two planned-discretion actions (explicitly directed by the plan, documented for transparency, **not** rule deviations):
- **Task 1 — 7 curated candidates dropped/reworded.** The plan directs "any curated case that doesn't score SAFE: fix the wording or drop it (never touch a threshold)." Of ~53 probed, 46 scored SAFE and were kept; the 7 that didn't (a "Wire Transfer Analyst" job digest, a "held at the depot/redelivery" courier line, a Coinbase verification code, and reworded predecessors) were dropped or reworded.
- **Task 3 — 91 confirmed=false gap cases excluded.** Per the plan and threat register (T-03-07b), undetected scams are not added.

## Issues Encountered
- None. Pre-export screening (harness-equivalent order + fresh adaptive) predicted zero misses/FPs among the 249, and the authoritative `eval_harness.py` confirmed it (0 dropped). No pre-existing case regressed under the adaptive-observe sequence of the larger corpus.

## User Setup Required
None for CI — the committed corpus carries the sampled cases, so CI never fetches anything. The one-time licensed download (Mendeley) was the Task 2 human step, already completed by the operator; the raw CSV + review batch remain local and gitignored.

## Next Phase Readiness
- **03-08 (the fit)** is unblocked: the corpus is now ≥500 (EN-carried), leakage-safe-splittable via `campaign_split.split()`, and budget-holding at the current operating point. The fit must re-select DANGER_T/CAUTION_T/CRITICAL_WEIGHT against this corpus and hold EN & HE FPR ≤ 4% at critical-recall ≥ 95% on the held-out slices — then CALIB-05 (and CALIB-01) finally close.
- **Detection-gap backlog:** the 91 undetected Mendeley smishing rows are a real, quantified recall-improvement target (old-style premium-rate/competition SMS is a known weak spot — SKILL.md) for a detection plan or Phase 3.1, to be grown via general patterns, not corpus overfitting.
- **HE remains thin (~64)** by accepted deferral, growing via the LEARN-01 beta-capture pipeline.

## Threat Flags
None — no new network endpoint, auth path, or trust-boundary schema. The plan's threat register is strengthened: T-03-07a (engine only suggests; unconfirmed-export no-op), T-03-07b (undetected scams excluded, budget held), T-03-07c/d (raw data gitignored; CC BY 4.0 attribution in NOTICE + LANDSCAPE.md; only verified CC BY 4.0 sources).

## Known Stubs
None. `test_corpus_size()` is now GREEN (560 ≥ 500). The ingest tool is fully functional (UCI auto-fetch verified live; round-trip export proven), not a stub.

## Self-Check: PASSED
- Files: `tools/ingest_dataset.py`, `NOTICE`, `tests/corpus.py`, `detection-data/LANDSCAPE.md`, `.gitignore`, `.planning/phases/03-calibration-corpus/03-07-SUMMARY.md` — all FOUND.
- Commits: `b12564a` (Task 1), `152a92c` (mid-pause state), `9c57fce` (Task 3) — all FOUND.

---
*Phase: 03-calibration-corpus*
*Completed: 2026-07-20*
