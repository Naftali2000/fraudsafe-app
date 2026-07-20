---
phase: 03-calibration-corpus
plan: 06
subsystem: testing
tags: [corpus, hebrew, provenance, capture-driven-growth, fpr-budget, knife-edge, CALIB-05]

# Dependency graph
requires:
  - phase: 03-calibration-corpus (03-03)
    provides: 6-tuple provenance corpus (text,channel,sender,family_hint,lang,provenance) + all_cases() + ALLOWED_PROVENANCE
  - phase: 03-calibration-corpus (03-02, 03-05)
    provides: LEARN-01 beta-capture substrate (consent + encrypted review queue + human-gated export) — the pipeline HE grows through
provides:
  - Hebrew slice KEPT AS-IS (~64: 35 benign / 29 scam) — the planned ~80/~80 hand-curation is DROPPED per user decision (2026-07-20)
  - capture-driven HE growth decision ("train as we go") documented + greppable in tests/corpus.py header
  - HE FPR budget verified holding at n=35 with a MEASURED margin (not just the aggregate 0.0%): top HE benign 0.180, a 0.120 margin below caution (0.30)
  - no fit-insurance buffer added (n=35 comfortably clear of the FPR knife-edge; EN binds caution_t, not HE)
affects: [03-07-en-growth, 03-08-fit]

# Tech tracking
tech-stack:
  added: []   # documentation + verification only — no code, no new deps
  patterns:
    - "Assess an FPR knife-edge by MEASURING benign fused confidences against the live score() seam, not by reading the aggregate FPR percentage (0.0% can hide a case balancing on the caution line — here it does not)"
    - "HE corpus growth = capture (LEARN-01 beta pipeline), not up-front hand-curation; the EN:HE imbalance is a documented, user-accepted deferral"

key-files:
  created:
    - .planning/phases/03-calibration-corpus/03-06-SUMMARY.md
  modified:
    - tests/corpus.py   # header docstring only — no case text/label changed

key-decisions:
  - "Hebrew kept as-is (~64); the ~80/~80 hand-curation is DROPPED (user: 'keep what we have for the Hebrew, train as we go', 2026-07-20). HE grows via the LEARN-01 beta-capture pipeline; the >=500 target is EN-carried (03-07)."
  - "No fit-insurance buffer added. Measured the HE-benign slice against the live score() seam: 34 of 35 fuse to 0.000; the one non-zero (a love-bombing hard-negative) sits at 0.180 — 0.120 below caution (0.30). EN (top benign ~0.28) is the language that binds caution_t, not HE, so HE is not at a knife-edge."
  - "CALIB-05 stays PENDING (honesty gate, as in 03-03/03-05): this plan is the HE half; the >=500 growth is 03-07 and the fit is 03-08. Marking it complete now would be a false status."

patterns-established:
  - "Knife-edge assessment measures scores, not aggregate rates — a 0/n FPR is only 'safe' if the underlying benign scores clear the line with margin"
  - "Documentation-only corpus changes are proven safe by a byte-identical eval_harness run (same discipline as the 03-03 6-tuple refactor)"

requirements-completed: []   # CALIB-05 PENDING — HE half done here; >=500 growth (03-07) + fit (03-08) complete it (honesty gate)

# Metrics
duration: ~20min
completed: 2026-07-20
---

# Phase 3 Plan 06: Hebrew Kept As-Is (Capture-Driven Growth) Summary

**Hebrew corpus kept as-is (~64: 35 benign / 29 scam); the dropped ~80/~80 hand-curation replaced by a documented "train as we go" beta-capture growth path; HE FPR budget verified holding at n=35 with a measured 0.12 margin below caution — no fit-insurance buffer needed.**

## Performance

- **Duration:** ~20 min
- **Started:** 2026-07-20T20:45:00Z (approx)
- **Completed:** 2026-07-20T21:05:00Z (approx)
- **Tasks:** 2
- **Files modified:** 1 (tests/corpus.py — header docstring only)

## Accomplishments
- **Hebrew slice kept as-is and the growth path made explicit.** The current ~64 HE cases (35 benign / 29 scam) are unchanged; the corpus.py header now records that the planned ~80/~80 hand-curation is DROPPED and the Hebrew slice grows through the LEARN-01 beta-capture pipeline (03-02 ingress + 03-05 export) as real Hebrew beta traffic arrives — the exact phrase "train as we go" is greppable, and the EN:HE imbalance is documented as a deliberate, user-accepted deferral (the >=500 target is EN-carried, 03-07).
- **The HE FPR knife-edge was assessed by measurement, not by the aggregate number.** At n=35 the 4% budget tolerates exactly one HE false positive, so a bare "0.0%" could hide a case balancing on the caution line. It does not: scoring every HE benign through the live `score()` seam, 34 of 35 fuse to **0.000** and the single non-zero one (a love-bombing hard-negative) sits at **0.180** — a **0.120 margin below caution (0.30)** and 0.44 below danger. EN, whose top benign sits ~0.28 just under caution, is the language that actually binds `caution_t`; HE is comfortably clear.
- **No fit-insurance buffer added (the plan default).** Because the fitted operating point is comfortably clear of the HE knife-edge, adding reconstructed HE benigns would be gratuitous rather than fit-insurance. The decision and its evidence are recorded in the corpus.py header for the 03-08 fitter; if a future re-fit ever pushed HE to a zero-margin knife-edge, the header states the remedy (a minimal reconstructed buffer, HE benign <= ~50, never a loosened gate).
- **The budget holds and no threshold was touched.** eval_harness is green and byte-identical to the pre-change baseline (HE FPR 0/35, HE critical-recall 15/15, EN 0/106 & 49/49, red-team 96.4%, RESULT PASS). HE is now a gated (merge-blocking) slice at 64 >= HE_GATE_MIN_CASES (50).

## Task Commits

Each task was committed atomically:

1. **Task 1: Keep HE as-is; document the capture-driven growth decision; verify the budget holds** - `fcd0b93` (docs)
2. **Task 2: Minimal HE-benign fit-insurance buffer — decision recorded, NONE added** - `fdbc05e` (docs)

**Plan metadata:** this commit (docs: complete plan)

## Files Created/Modified
- `tests/corpus.py` - Header docstring only. Added the Hebrew capture-driven-growth paragraph (KEPT AS-IS; ~80/~80 curation dropped; grows via LEARN-01; "train as we go"; EN-carried >=500; accepted imbalance) and the Task-2 fit-insurance-buffer note (measured margin; none added). Fixed the now-stale provenance clause so "reconstructed" is described as reserved for an optional minimal HE buffer (03-06 added none). No case text or label changed.
- `.planning/phases/03-calibration-corpus/03-06-SUMMARY.md` - This summary.

## Decisions Made
- **Kept Hebrew as-is; growth is capture-driven.** Per the user decision (2026-07-20), the large hand-curation is dropped; HE grows via the beta-capture pipeline. Documented in corpus.py with the greppable "train as we go".
- **Added no fit-insurance buffer.** The knife-edge was assessed by measuring benign fused confidences against the live scoring seam; the 0.12 margin below caution on the single non-zero HE benign (34 of 35 at 0.000) is the plan's explicit "comfortably clear" default. EN is the caution_t-binding language, not HE.
- **CALIB-05 left PENDING** (honesty gate, consistent with 03-03/03-05): the >=500 growth (03-07) and the fit (03-08) complete it. This plan delivers the HE half only.

## Deviations from Plan

None - plan executed exactly as written. The plan's DEFAULT branch for Task 2 (add nothing; document that n=35 holds) was taken on measured evidence; no buffer was needed, no threshold was touched, and no case text/label changed.

## Issues Encountered
None. The corpus.py change is documentation-only; eval_harness output is byte-identical to the baseline, `test_detection.py` is 78/78, `test_corpus.py` mechanism checks are green (the >=500 size gate stays RED — EN-carried, lands in 03-07, expected), and the SSOT drift check is clean.

## Known Stubs
None. No cases were added or removed; the Hebrew slice is intact at 64 (35 benign / 29 scam). `test_corpus_size()` remains honestly RED (265 cases) until the EN-carried >=500 growth in 03-07 — a real gate, not a stub.

## Threat Flags
None. This plan adds no network endpoint, auth path, file-access pattern, or schema change — it edits only the corpus.py module docstring. It strengthens the plan's threat register: T-03-06b (the HE knife-edge) is mitigated by verifying the current slice holds with a measured margin and by recording that the gate is never to be loosened; T-03-06c (HE under-coverage) is documented, not hidden, as a user-accepted deferral corrected by capture-driven growth.

## Next Phase Readiness
- **03-07** (EN corpus growth via licensed-dataset ingestion) is unblocked: HE is settled at 64, so the >=500 target is now purely EN-carried, and the corpus/provenance schema is unchanged.
- **03-08** (the fit) has, in the corpus.py header, the measured HE-benign margin and the explicit rule that the per-language FPR budget is not a knob — the fit must hold HE FPR <= 4% at n=35 (or grow HE via capture / add a minimal buffer), never loosen the gate.
- HE is a gated (merge-blocking) slice (64 >= HE_GATE_MIN_CASES=50); any future HE regression fails CI, not just report-only.

## Self-Check: PASSED
- File: `.planning/phases/03-calibration-corpus/03-06-SUMMARY.md` — FOUND.
- Commits: `fcd0b93` (Task 1), `fdbc05e` (Task 2) — both FOUND.
- corpus.py header: "train as we go" greppable (1 match); Task-2 fit-insurance-buffer note present. No case text/label changed (eval_harness byte-identical).

---
*Phase: 03-calibration-corpus*
*Completed: 2026-07-20*
