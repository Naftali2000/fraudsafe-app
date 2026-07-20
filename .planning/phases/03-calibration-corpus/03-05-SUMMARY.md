---
phase: 03-calibration-corpus
plan: 05
subsystem: testing
tags: [learn-01, calib-05, operator-cli, review-queue, corpus-export, pii-scrub, provenance, beta-confirmed, human-gate, stdlib]

# Dependency graph
requires:
  - phase: 03-calibration-corpus (03-02)
    provides: review_capture.scrub_recipient_pii + store.read_review_queue/enqueue_review/REVIEW_QUEUE_FILE (the encrypted, consent-gated pending queue) + the suggestion-only pending record shape
  - phase: 03-calibration-corpus (03-03)
    provides: corpus 6-tuple (text,channel,sender,family_hint,lang,provenance) + ALLOWED_PROVENANCE (incl. beta-confirmed) + CRITICAL_FAMILIES
provides:
  - tools/review_queue.py — LOCAL operator CLI (list / confirm / export); no HTTP surface; engine-suggests/human-confirms; export re-scrubs recipient PII and appends beta-confirmed 6-tuples; append-only + idempotent (confirmed->exported)
  - tests/test_review_export.py — the export-gate invariants (no-auto-export, suggestion-only, family-validation, export-boundary PII scrub, beta-confirmed provenance)
  - LEARN-01 COMPLETE — ingress (03-02) + export (03-05) = the full human-gated capture->review->corpus substrate; no report auto-updates the shipping model
affects: [03-06 HE budget verify, 03-07 EN dataset ingest (feeds the same corpus), 03-08 fit (consumes beta-confirmed cases + campaign_split), Phase 7 LEARN-02..05 automation extends this human gate]

# Tech tracking
tech-stack:
  added: []   # stdlib only — argparse + reuse of store Fernet-at-rest, review_capture scrub, taxonomy/corpus
  patterns:
    - "Privileged ground-truth writes go through a LOCAL operator CLI (argparse subcommands over the compile_detection main() skeleton), never a new HTTP authz surface on a consumer app (RESEARCH Open-Q 4 / V4)"
    - "Defense-in-depth PII scrub: ONE scrub_recipient_pii applied at TWO boundaries — capture-time (03-02) and export-time (03-05, the git boundary)"
    - "Append-only corpus export: SCAMS/BENIGN += blocks of repr()-serialized 6-tuples at EOF (all_cases reads the lists at call time); idempotent via a confirmed->exported queue flip so a re-run never double-appends"
    - "Human-confirmed label is a distinct `label` key on the queue record, kept separate from engine_suggestion and validated against the taxonomy — the engine never assigns the ground truth (CALIB-05)"

key-files:
  created:
    - tools/review_queue.py
    - tests/test_review_export.py
  modified: []   # code untouched; docs only (STATE.md, ROADMAP.md, REQUIREMENTS.md)

key-decisions:
  - "Review + export is a LOCAL operator CLI, not an HTTP endpoint — export writes ground truth (privileged); a CLI avoids an admin-authz surface on a consumer app and export is a git/CI-reviewed change anyway. backend/main.py untouched (no /api route)."
  - "Engine SUGGESTS, human CONFIRMS: confirm writes a distinct `label` key (validated against taxonomy-union-corpus families), never auto-accepting engine_suggestion; export refuses non-confirmed records, re-scrubs PII at the git boundary, writes provenance=beta-confirmed, and flips confirmed->exported (idempotent)."
  - "LEARN-01 marked COMPLETE (ingress 03-02 + export 03-05); CALIB-05 stays PENDING (>=500 growth is 03-06/03-07, fit is 03-08) — honesty gate."

patterns-established:
  - "Operator-CLI-over-endpoint for any privileged corpus/ground-truth mutation in a consumer app"
  - "Every capture crossing the encrypted-queue -> git-committed-corpus boundary is human-confirmed AND PII-re-scrubbed"

requirements-completed: [LEARN-01]   # CALIB-05 progressed (export path) but NOT complete — growth 03-06/03-07 + fit 03-08 remain (honesty gate)

# Metrics
duration: ~30min
completed: 2026-07-20
---

# Phase 3 Plan 05: Operator Review + Export CLI Summary

**A local, offline operator CLI (`tools/review_queue.py`, no HTTP surface) that lists pending encrypted-queue captures with the engine verdict as a SUGGESTION, records a human-confirmed family/channel/lang label validated against the taxonomy, and on a deliberate `export` re-runs the shared `scrub_recipient_pii` at the git boundary and appends `beta-confirmed` 6-tuples to the corpus — proven by an export-gate test (no-auto-export, suggestion-only, boundary-scrub, provenance) that never touches the real corpus. Completes LEARN-01; `adaptive.py` and `backend/main.py` untouched; eval-harness byte-identical.**

## Performance

- **Duration:** ~30 min
- **Started:** 2026-07-20 (~20:10Z)
- **Completed:** 2026-07-20 (~20:40Z)
- **Tasks:** 2
- **Files created:** 2 (code); 3 docs updated + this SUMMARY

## Accomplishments
- **`tools/review_queue.py` — the human gate OUT of the queue.** A stdlib argparse CLI with three subcommands: `list` (pending captures with the engine SUGGESTION clearly labeled + a stable index), `confirm <index>` (records a distinct human `label` — family+channel+lang, validated against the taxonomy∪corpus families; a critical family is in `CRITICAL_FAMILIES` — never auto-accepting `engine_suggestion`), and `export` (a deliberate, separate step that refuses any non-`confirmed` record).
- **PII re-scrubbed at the git boundary (defense-in-depth).** `export` re-runs the SAME `backend.detection.review_capture.scrub_recipient_pii` (03-02) on each captured message before it is written to the git-committed corpus: the scammer's URL/phone/wallet survives (the detection signal), the recipient's greeting-name/email/long-ID is stripped. One scrub implementation, applied at two boundaries.
- **Append-only, idempotent corpus export.** Confirmed cases are appended as `SCAMS/BENIGN += [ (text, channel, sender, family_hint, lang, "beta-confirmed") ]` blocks (repr-serialized, valid Python, Hebrew stays readable) — never rewriting an existing case; `all_cases()` reads the lists at call time. Records flip `confirmed -> exported` so a re-run never double-appends. `beta-confirmed` is in `ALLOWED_PROVENANCE` and, being human-confirmed, never starts with "engine".
- **`tests/test_review_export.py` — the export-gate invariants (5/5, DATA_DIR-isolated, dual-entry).** no-auto-export (export refuses un-confirmed), suggestion-only (pending record carries `engine_suggestion` but no `label`; the engine's suggested family is never the exported family — a family DIFFERENT from the suggestion is confirmed and export carries the human's), family-validation (garbage family rejected), export-boundary PII scrub (a RAW-seeded capture comes out with the URL kept but the recipient name removed), and provenance (`beta-confirmed`, valid family). Every export runs against a TEMP corpus target — the real `tests/corpus.py` is never mutated.
- **No detection/backend change.** `backend/main.py` untouched (no `/api` review/export route), `adaptive.py` byte-for-byte unchanged, SSOT drift gate clean, eval-harness byte-identical to the pre-plan baseline.

## Task Commits

Each task was committed atomically:

1. **Task 1: tools/review_queue.py — list/confirm/export (re-scrub at boundary)** — `91df0c0` (feat)
2. **Task 2: test_review_export.py — the export-gate invariants** — `a154eda` (test)

**Plan metadata:** this SUMMARY + STATE.md + ROADMAP.md + REQUIREMENTS.md (docs commit)

## Files Created/Modified
- `tools/review_queue.py` (NEW) — module docstring stating the human-gate/poisoning-defense/PII model + the local-CLI-not-HTTP rationale; `PROVENANCE="beta-confirmed"`; `_valid_families()` (taxonomy∪corpus) + `is_critical()`; `_load_queue`/`_save_queue` (fail-closed reuse of store's Fernet-at-rest `_write`); `list_pending`/`_print_list`; `confirm` (distinct `label`, taxonomy validation, no export); `export` (refuse non-confirmed, re-scrub, append-only, idempotent flip) + `_append_corpus`/`_row_literal`; argparse `main(argv)`.
- `tests/test_review_export.py` (NEW) — `_pending`/`_fresh_corpus`/`_load_corpus` helpers; 5 checks in the `CHECKS`+`run()`+`def test_*` dual-entry idiom; isolation seam (temp `FRAUDSAFE_DATA_DIR` + pop `ANTHROPIC_API_KEY`) before importing `backend.store`.
- `.planning/STATE.md`, `.planning/ROADMAP.md`, `.planning/REQUIREMENTS.md` — position advanced to 5/8; LEARN-01 marked Complete.

## Decisions Made
- **Local operator CLI, not an HTTP endpoint** (RESEARCH Open-Q 4 / V4). Review + export write ground truth and are privileged; a local CLI avoids adding an admin-authz surface to a consumer app, and export is a git-committed change reviewed in CI anyway. No `/api` route; `backend/main.py` untouched.
- **Engine suggests, human confirms.** `confirm` records a distinct `label` key (kept separate from `engine_suggestion`) and validates the family; `export` never uses the engine's suggested family. The test proves this by confirming a family DIFFERENT from the suggestion and asserting export carried the human's (CALIB-05).
- **PII re-scrub at export is defense-in-depth,** not a second implementation — the exact `scrub_recipient_pii` from 03-02, re-run at the git boundary.
- **LEARN-01 completed; CALIB-05 left pending.** The full human-gated ingress+export substrate now exists, so LEARN-01 is honestly complete. CALIB-05 (>=500 human-confirmed corpus + leakage-safe fit) still needs the 03-06/03-07 growth and the 03-08 fit, so it stays Pending (honesty gate, same discipline as 03-02/03-03).

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Family validation is against the taxonomy UNION the existing corpus families, not the taxonomy alone**
- **Found during:** Task 1 (family validation in `confirm`)
- **Issue:** The plan says "validate the family against the taxonomy". Measured: two family_hints the corpus already uses (`loan_grant`, `quishing`) are NOT in the compiled `FAMILY_BY_ID` (they are corpus labels caught by other signals). Validating against the compiled taxonomy ALONE would reject a legitimate, already-established corpus family on export.
- **Fix:** `_valid_families()` resolves against `set(FAMILY_BY_ID) | {corpus families used in all_cases()}`. This still rejects a typo/garbage label (the actual anti-poisoning intent) without rejecting a real corpus family. `CRITICAL_FAMILIES` is a verified subset of the taxonomy, so the critical tagging is unaffected.
- **Files modified:** tools/review_queue.py (part of the Task 1 commit)
- **Verification:** `check_family_validation` asserts a garbage family is rejected; `check_provenance` asserts a resolved family is accepted; probe confirmed `loan_grant`/`quishing` are the only corpus-not-taxonomy families.
- **Committed in:** `91df0c0`

**2. [Rule 2 - Missing Critical] export flips confirmed -> exported so a re-run never double-appends**
- **Found during:** Task 1 (export idempotency)
- **Issue:** The plan requires append-only export that "never rewrites existing corpus cases", but running `export` twice on the same confirmed queue would append the same case twice (silent corpus duplication).
- **Fix:** After a successful append, `export` marks each exported record `review_status="exported"` and persists the queue through store's encrypted writer; `export` only ever considers `confirmed` records, so exported ones are skipped on a re-run.
- **Files modified:** tools/review_queue.py (part of the Task 1 commit)
- **Verification:** End-to-end smoke + `check_no_auto_export` (only-pending exports nothing); a second `export()` in the smoke test returned 0 rows.
- **Committed in:** `91df0c0`

---

**Total deviations:** 2 auto-fixed (1 Rule 1 bug-avoidance, 1 Rule 2 idempotency). **Impact:** both are correctness requirements for a trustworthy export path (don't reject a valid family; don't silently duplicate a corpus case). No scope creep; no detection/backend change; `adaptive.py` and `backend/main.py` untouched.

## Requirements Progressed (not completed)
- **CALIB-05 (export path):** confirmed captures now reach `tests/corpus.py` as leakage-cluster-able `beta-confirmed` 6-tuples via a human gate. The `>=500` growth (03-06/03-07) and the calibration FIT (03-08) still complete CALIB-05, so REQUIREMENTS.md leaves it **Pending** (marking it complete now would be a false status — honesty gate).

## Known Stubs
None. The CLI is fully wired to the real store queue, the real scrub, and the real taxonomy/corpus; its default export target is the real `tests/corpus.py`. `tests/corpus.py` is deliberately NOT edited this plan because there is no live beta traffic yet (the plan ships the substrate) — that is a documented design decision, not a stub.

## Threat Flags
None beyond the plan's `<threat_model>`. This plan IMPLEMENTS its mitigations: T-03-05a (export refuses non-confirmed — `check_no_auto_export`), T-03-05b (operator-supplied label validated against the taxonomy; engine value stays in `engine_suggestion` — `check_suggestion_only` + `check_family_validation`), T-03-05c (shared scrub re-run at the export boundary — `check_export_boundary_scrub`), T-03-05d (review+export is a LOCAL CLI, no new authenticated endpoint — `backend/main.py` untouched). No new network endpoint, auth path, or trust-boundary schema was added.

## Issues Encountered
- `pytest` is not installed locally, so the `def test_*` dual-entry wrappers were verified via the standalone `run()` path (5/5 ok); CI runs them under pytest. This matches the repo's other plain-Python tests (`test_capture_queue.py`, `test_corpus.py`).
- `tests/audit_deps.py` still fails LOCALLY only (pip-audit not on PATH) — known pre-existing false alarm, CI clean; not touched (per environment note).

## Verification (verbatim)
- `py tests/eval_harness.py` -> `  RESULT: PASS ✓` (EN FPR 0.0% [0/106], EN critical-recall 100% [49/49], HE FPR 0.0% [0/35], HE critical-recall 100% [15/15], Flag recall 100% [60/60], Red-team 96.4% [27/28]) — byte-identical to the pre-plan baseline.
- `py tests/test_review_export.py` -> 5/5 ok, exit 0 (no-auto-export, suggestion-only, family-validation, export-boundary PII scrub, beta-confirmed provenance).
- `git diff --exit-code -- tests/corpus.py` -> clean (test uses a temp target; real corpus untouched).
- `py tests/test_detection.py` -> 78/78 passed; `py tests/test_capture_queue.py` -> 7 checks OK.
- `git diff --exit-code -- backend/detection/adaptive.py` -> empty (adaptive.py byte-for-byte unchanged).
- `git diff --exit-code -- backend/main.py` -> empty (no HTTP surface added — review/export is CLI-only).
- `py tools/compile_detection.py && git diff --exit-code --stat backend/detection/_generated frontend/detection/_generated` -> DRIFT CLEAN.
- CLI: `py tools/review_queue.py list --help` prints usage (exit 0); no-args exits non-zero (argparse required subcommand); `import tools.review_queue` exposes `export`+`main` and reuses `scrub_recipient_pii`.

## Next Phase Readiness
- **Ready for 03-06/03-07:** the export path lands `beta-confirmed` 6-tuples that `campaign_split` clusters and the fit consumes; HE growth (03-06) and EN dataset ingest (03-07) grow the corpus toward >=500.
- **Ready for 03-08:** exported cases carry a human-confirmed family/channel/lang + `beta-confirmed` provenance, fit for the leakage-safe grouped-CV fit.
- **Ready for Phase 7:** LEARN-02..05 automation extends THIS human gate (the pending-record schema + the review/export surface) rather than replacing it.
- **No blockers.** LEARN-01 complete; CALIB-05 pending the growth (03-06/03-07) + fit (03-08).

## Self-Check: PASSED
- Files exist: tools/review_queue.py ✓, tests/test_review_export.py ✓
- Commits exist: 91df0c0 ✓, a154eda ✓

---
*Phase: 03-calibration-corpus*
*Completed: 2026-07-20*
