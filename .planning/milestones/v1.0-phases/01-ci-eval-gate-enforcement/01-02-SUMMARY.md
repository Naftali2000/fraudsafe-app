---
phase: 01-ci-eval-gate-enforcement
plan: 02
subsystem: testing
tags: [eval-harness, corpus, i18n, fpr, recall, evidence-grounding, ci-gate]

# Dependency graph
requires:
  - phase: 01-ci-eval-gate-enforcement (plan 01)
    provides: CI wiring that runs eval_harness.py as a merge-blocking step; pip-audit severity gate
provides:
  - Explicit per-case en/he lang label on every corpus case (deliberate, not Unicode-guessed)
  - Independent EN and HE FPR + critical-family recall accounting in the eval harness
  - EN hard-gated now; HE report-only until HE_GATE_MIN_CASES, then auto-blocking
  - evidence_ok() gate — DANGER/CAUTION verdict with empty evidence fails the harness
affects: [phase-03-calibration-corpus, phase-02-detection-ml, corpus-growth, verdict-explainability]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Per-language metric accounting keyed by an explicit corpus lang label"
    - "Named threshold constant that auto-activates a gate as the corpus grows (no code change)"
    - "Module-scope pure predicate (evidence_ok) so a CI assertion is unit-testable against a fabricated Verdict"

key-files:
  created: []
  modified:
    - tests/corpus.py
    - tests/eval_harness.py

key-decisions:
  - "lang is a literal per-case label chosen by the language the message is written in — never derived from Unicode range (D-03)"
  - "HE_GATE_MIN_CASES = 50: HE is report-only below it, merge-blocking at/above it, so Phase 3 corpus growth flips the gate automatically (D-04)"
  - "FPR + danger-recall + critical-family recall split per language; flag-recall and red-team stay aggregate (budgets unchanged, none weakened)"
  - "evidence_ok evaluated over the whole corpus in the single existing all_cases() pass by reusing the full Verdict (D-05)"

patterns-established:
  - "Per-language budget accounting: a quietly-monolingual regression can no longer hide inside an EN-dominated total"
  - "Threshold-gated report-only metrics that self-activate as sample size becomes meaningful"

requirements-completed: [GATE-02, GATE-03]

# Metrics
duration: 16min
completed: 2026-07-20
---

# Phase 1 Plan 02: Per-language EN/HE budgets + evidence-grounding gate Summary

**The eval harness now measures FPR and critical-family recall for EN and HE independently (EN hard-gated, HE report-only until a named 50-case threshold auto-flips it to blocking) and fails any DANGER/CAUTION verdict that carries no human-readable evidence — driven by an explicit per-case lang label rather than Unicode guessing.**

## Performance

- **Duration:** ~16 min
- **Started:** 2026-07-20T06:28:00Z
- **Completed:** 2026-07-20T06:44:00Z
- **Tasks:** 3
- **Files modified:** 2

## Accomplishments
- Every SCAMS/BENIGN corpus case now carries a deliberate `en`/`he` label (29 he, 167 en, 196 total); `all_cases()` yields `lang`; `RED_TEAM` left as a 4-tuple.
- The harness prints four per-language lines — EN FPR, EN critical-recall, HE FPR, HE critical-recall — with counts and budgets, HE suffixed report-only under threshold and `(gated)` at/above it.
- English is hard-gated on FPR, danger-recall, and each critical family; Hebrew contributes to PASS/FAIL only once its case count reaches `HE_GATE_MIN_CASES` (50). Proven: temporarily lowering the constant flips HE lines to `(gated)` with no other change.
- Added `evidence_ok(verdict)` (module scope, pure): a DANGER/CAUTION verdict with an empty or whitespace-only evidence list fails the harness. Proven: stripping evidence off live verdicts produces 96 violations and RESULT FAIL; the real corpus passes because every live high-risk verdict carries evidence.
- Corpus is still evaluated in a single `all_cases()` pass (the loop now analyzes each case once and reuses the full `Verdict` for both risk accounting and the evidence check); offline/deterministic contract preserved (API key popped, temp data dir, no budget weakened).

## Task Commits

Each task was committed atomically:

1. **Task 1: Add explicit lang label to every corpus case (GATE-02 / D-03)** — `1339fd1` (feat)
2. **Task 2: Per-language FPR/recall accounting + HE gate threshold (GATE-02 / D-04)** — `c416218` (feat)
3. **Task 3: Evidence-grounding assertion over the corpus (GATE-03 / D-05)** — `d287eef` (feat)

_Task 2 is `tdd="true"`: the harness's own grep/exit-code acceptance checks are its executable behavioral gate — confirmed RED (no HE_GATE_MIN_CASES constant, zero per-language lines) before implementation and GREEN after. No separate test file was warranted since the harness is itself the test instrument; committed as a single `feat`._

## Files Created/Modified
- `tests/corpus.py` — Extended every SCAMS/BENIGN tuple to `(text, channel, sender, family, lang)`; updated the module docstring and `all_cases()`; `RED_TEAM` untouched. Pure labeling change, no case text altered.
- `tests/eval_harness.py` — Added `HE_GATE_MIN_CASES` (with rationale comment) and `evidence_ok()`; rewrote `run()` to track FPR/danger-recall/critical-family recall per language, print EN/HE lines, hard-gate EN, threshold-gate HE, and fail on any evidence-grounding violation. Budgets, red-team logic, and the offline/deterministic setup unchanged.

## Verification

All three CI gates green after the change:

```
py tests/test_detection.py        -> 35/35 passed (exit 0)
py tests/eval_harness.py          -> RESULT: PASS ✓ (exit 0)
py tests/test_verdict_quality.py  -> Verdict quality OK — 62 strings pass (exit 0)
```

Harness per-language output on the current corpus:

```
  EN FPR:               0.0%   (budget <= 4%)  [0/86]  (gated)
  EN critical-recall: 100.0%   (budget >= 95%)  [43/43]  (gated)
  HE FPR:               0.0%   (budget <= 4%)  [0/14]  (report-only — 29/50 HE cases; needs 50 to gate)
  HE critical-recall: 100.0%   (budget >= 95%)  [7/7]  (report-only — 29/50 HE cases; needs 50 to gate)
```

Behavioral proofs:
- `evidence_ok(Verdict(risk_level='danger', evidence=[]))` is `False`; whitespace-only evidence also rejected; `safe`/evidenced verdicts are `True`.
- Stripping evidence from live verdicts → 96 violations → `RESULT: FAIL ✗ (evidence-grounding (96))`, exit 1.
- Lowering `HE_GATE_MIN_CASES` in-process flips both HE lines to `(gated)` with no other code change (auto-activation confirmed).
- `all_cases()` case count: 196 (29 he / 167 en); `RED_TEAM` arity still 4.

Requirement coverage:
- **GATE-02** — FPR ≤ 4% and critical-family recall ≥ 95% enforced for EN and HE independently, EN hard-gated now / HE report-only until `HE_GATE_MIN_CASES` then blocking, driven by the explicit per-case `lang` label.
- **GATE-03** — the harness fails any DANGER/CAUTION verdict with no non-empty human-readable evidence token, evaluated over the whole corpus in one pass.

## Decisions Made
None beyond the locked context decisions (D-03/D-04/D-05) — followed the plan as specified. Within Claude's-discretion latitude: kept flag-recall and red-team as aggregate budgets (only FPR/danger/critical-family split per language), and set the HE report-only note to show live-count progress toward the threshold (`29/50 HE cases`).

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered
None. (Git emits a harmless `LF will be replaced by CRLF` notice on commit because the repo's autocrlf normalizes line endings; both files remain valid LF-terminated Python and parse/run cleanly.)

## Known Stubs
None. This plan adds measurement/enforcement only; no placeholder data, empty-return values, or unwired UI were introduced.

## User Setup Required
None - no external service configuration required. Harness stays offline/deterministic (no network, no new packages).

## Next Phase Readiness
- The per-language machinery is in place; Phase 3's corpus growth to ≥500 cases will (a) sharpen EN budgets and (b) automatically activate HE gating once the Hebrew slice reaches 50 cases — no harness code change needed.
- The evidence-grounding gate structurally forbids a scoreless high-risk verdict before the ML layer (Phase 2) lands, so the ML signal must contribute human-readable evidence to reach DANGER/CAUTION.
- No blockers. STATE.md / ROADMAP.md intentionally NOT modified here (owned by the orchestrator).

## Self-Check: PASSED

- Files exist: `tests/corpus.py`, `tests/eval_harness.py`, `01-02-SUMMARY.md`
- Commits exist: `1339fd1` (Task 1), `c416218` (Task 2), `d287eef` (Task 3)

---
*Phase: 01-ci-eval-gate-enforcement*
*Completed: 2026-07-20*
