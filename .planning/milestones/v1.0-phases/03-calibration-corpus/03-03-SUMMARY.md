---
phase: 03-calibration-corpus
plan: 03
subsystem: testing
tags: [corpus, provenance, campaign-clustering, union-find, shingle-jaccard, leakage-safe-split, CALIB-05, stdlib]

# Dependency graph
requires:
  - phase: 02-comprehensive-single-source-fraud-knowledge-engine
    provides: adaptive._indicators + adaptive._URL_RE, normalize.for_matching, tests/corpus.py (5-tuple + lang), eval_harness per-language budgets
  - phase: 03-calibration-corpus (03-01, 03-02)
    provides: calibration SSOT scaffold; encrypted capture substrate feeding future corpus growth
provides:
  - 6-tuple provenance corpus (text,channel,sender,family_hint,lang,provenance) + ALLOWED_PROVENANCE allowlist + provenance-carrying all_cases()
  - tools/campaign_split.py — deterministic stdlib campaign clusterer (campaigns) + leakage-safe group split (split) with time + novelty holdouts + grouped K-fold
  - tests/test_corpus.py — CALIB-05 mechanism gates (provenance allowlist, no-engine-derived, disjoint split, holdout slices) + the honest >=500 growth gate
affects: [03-04-orchestrator-score-seam, 03-05-review-export, 03-06-hebrew, 03-07-en-growth, 03-08-fit]

# Tech tracking
tech-stack:
  added: []   # stdlib only — no numpy/sklearn/scipy/pandas/datasketch (RESEARCH Standard Stack)
  patterns:
    - "Campaign clustering by union-find over two edges: shared strong indicator (u:/w:/h:/p:) + shingle-Jaccard near-dup 4-grams"
    - "Group-aware leakage-safe split: whole campaigns never straddle fit/holdout; time (recency proxy = append order) + novelty (unseen-family scam singletons) holdouts + campaign-grouped K-fold"
    - "Dual-entry plain-assert test file (CHECKS + run() + individually-invokable test_*), mirroring test_compiler.py"

key-files:
  created:
    - tools/campaign_split.py
    - tests/test_corpus.py
  modified:
    - tests/corpus.py

key-decisions:
  - "6-tuple refactor is a pure re-serialization: all 265 founding cases tagged \"curated\"; eval_harness output byte-identical before/after (proven, not asserted in aggregate)"
  - "adaptive._indicators collapses scheme-prefixed URLs to the useless token u:http: (its split(\"/\")[0] grabs the scheme); adaptive.py is read-only, so campaign_split re-derives the real URL host from adaptive's own _URL_RE — a Rule 1 bug fix without touching the engine"
  - "campaign_id = smallest member index of the union-find component, so cluster labels are independent of union order (determinism the drift gate depends on)"
  - "test_corpus_size (>=500) is honestly RED and NOT wired into CI by this plan; EN-carried (no HE floor — HE grows via LEARN-01 capture), turns green in 03-06/03-07"

patterns-established:
  - "Reuse the engine's own extractor/normalizer for clustering (adaptive._indicators + normalize.for_matching) so clusters match detection reality — but repair the u:http: quirk in the reuser, not in the read-only source"
  - "The leakage guarantee is an in-function post-condition assertion (no campaign_id on both sides), re-asserted by test_split_leakage — the assertion IS the CALIB-05 test"

requirements-completed: []   # CALIB-05 PARTIAL — mechanism half only; growth (03-06/03-07) + fit (03-08) complete it (honesty gate, same as 03-01/03-02)

# Metrics
duration: ~40min
completed: 2026-07-20
---

# Phase 3 Plan 03: Corpus Provenance Schema + Leakage-Safe Campaign Split Summary

**Behavior-preserving 6-tuple provenance corpus + a stdlib campaign clusterer and group-aware split that provably keeps a scam-kit template on one side of the train/holdout boundary (CALIB-05 mechanism), all mechanism gates green and the >=500 growth gate honestly RED.**

## Performance

- **Duration:** ~40 min
- **Started:** 2026-07-20T19:00:00Z (approx)
- **Completed:** 2026-07-20T19:40:00Z (approx)
- **Tasks:** 3
- **Files modified:** 3 (1 modified, 2 created)

## Accomplishments
- **6-tuple provenance corpus, proven behavior-preserving.** Every one of the 265 cases carries an allowlisted `provenance` (`curated`); `ALLOWED_PROVENANCE` gate + `all_cases()` yield it. The eval harness is **byte-identical before and after** the refactor — no verdict, score, FPR, or recall moved.
- **Deterministic, stdlib campaign clusterer + leakage-safe split** (`tools/campaign_split.py`). `campaigns()` union-finds over shared strong indicators (u:/w:/h:/p:) and shingle-Jaccard near-duplicate text; `split()` reserves a time holdout (recency proxy = append order) and a novelty holdout, runs campaign-grouped K-fold on the rest, and **asserts no campaign_id straddles fit/holdout** — the machine-checkable CALIB-05 leakage rule.
- **CALIB-05 mechanism test suite** (`tests/test_corpus.py`): provenance allowlist, no-engine-derived labels, bilingual+HE-benign presence, disjoint split, holdout slices — all green now — plus the `>=500` growth gate that 03-07 turns green.
- **Found and fixed a real clustering bug** (Rule 1): `_indicators` collapses every http/https URL to `u:http:`, which falsely merged 29 unrelated cases into one campaign. Re-deriving the host from adaptive's own `_URL_RE` (adaptive.py untouched) restored honest clustering — 261 campaigns, and the one genuine 2-case campaign is the EN+HE parcel-customs pair sharing the exact `bit.ly` scam URL.

## Task Commits

Each task was committed atomically:

1. **Task 1: Refactor corpus.py to 6-tuple provenance (behavior-preserving)** - `e216dd6` (refactor)
2. **Task 2: tools/campaign_split.py — clustering + leakage-safe group split (stdlib)** - `475b27c` (feat)
3. **Task 3: tests/test_corpus.py — provenance, no-engine-derived, leakage-safe, holdout slices, >=500** - `3ab6e05` (test)

**Plan metadata:** this commit (docs: complete plan)

## Files Created/Modified
- `tests/corpus.py` - grew every case tuple to 6 elements (`+provenance`); added `ALLOWED_PROVENANCE` frozenset + the no-engine-derived rule; `all_cases()` yields `provenance`; header documents the field + that campaign_id/holdout slices are fit-time-derived (recency proxy = append order).
- `tools/campaign_split.py` - `campaigns(cases, jaccard_tau=0.6)` (union-find clusterer) + `split(cases, campaign_ids, seed=20260720)` (time + novelty holdout + grouped K-fold), stdlib-only, deterministic, reusing `_indicators`/`_URL_RE`/`for_matching`.
- `tests/test_corpus.py` - dual-entry plain-assert mechanism gates + the honest `>=500` growth gate.

## Decisions Made
- **All 265 founding cases tagged `curated`** (not per-source provenance) — they are developer-authored realistic scam-mimics and hard-negatives, which is honestly what they are. `reconstructed`/`dataset:*` are reserved for 03-06/03-07.
- **URL-host quirk repaired in the reuser, not the read-only source.** adaptive.py stays byte-unchanged (D-06 discipline); campaign_split derives the host from adaptive's own regex.
- **`critical_weight` / thresholds untouched here** — this plan is corpus + split machinery only; the fit is 03-08.
- **CALIB-05 left PENDING** (mechanism half shipped) — marking it complete would be a false status; the growth (03-06/03-07) and the fit (03-08) finish it. Same honesty gate 03-01/03-02 applied.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] URL-host clustering collapsed all http URLs into one campaign**
- **Found during:** Task 2 (campaign_split clustering)
- **Issue:** The plan/RESEARCH specify reusing `adaptive._indicators` strong `u:` indicators for the shared-artifact edge. But `_indicators` computes the host as `re.sub(r"^https?://","", url.split("/")[0])` — `split("/")[0]` returns the scheme (`http:`) before the substitution can strip it, so every scheme-prefixed URL yields the useless token `u:http:`. All 29 http-URL cases (spanning many families, scams + benigns) unioned into one false "campaign", distorting the time holdout.
- **Fix:** In `campaign_split._strong`, keep the correct `w:/h:/p:` artifacts from `_indicators` and re-derive the real URL host from adaptive's **own** `_URL_RE` (reuse of the engine's URL matcher, not a new hand-rolled regex). adaptive.py is read-only (constraint 6) and was not modified.
- **Files modified:** tools/campaign_split.py (part of the Task 2 commit)
- **Verification:** Largest campaign dropped from 29 to 2; 261 campaigns; the surviving 2-case campaign is the EN+HE parcel pair sharing `http://bit.ly/3xYzQ` (correct). Determinism + disjoint-split assertions still pass.
- **Committed in:** `475b27c` (Task 2 commit)

---

**Total deviations:** 1 auto-fixed (1 Rule 1 bug)
**Impact on plan:** The fix was necessary for the split to mean anything — an over-merged campaign silently weakens the leakage defense and skews the time holdout. No scope creep; adaptive.py untouched.

## Issues Encountered
- None beyond the Rule 1 URL-host bug above.

## Threat Flags
None — this plan adds no network endpoint, auth path, or trust-boundary schema change. It strengthens two mitigations in the plan's threat register: T-03-03a (ALLOWED_PROVENANCE + `test_no_engine_derived_labels`) and T-03-03b/c/d (disjoint-split assertion, seeded determinism, stdlib-only grep gate).

## Known Stubs
None. `test_corpus_size()` is intentionally RED (documented, EN-carried, resolved by 03-07) — a real, honest gate, not a stub. `novelty_holdout` machinery is fully implemented and produces a 10-case slice on the current corpus.

## Verification (verbatim)
- `py tests/eval_harness.py` — **byte-identical** to the pre-refactor baseline:
  `EN FPR 0.0% [0/106]`, `EN critical-recall 100.0% [49/49]`, `HE FPR 0.0% [0/35]`, `HE critical-recall 100.0% [15/15]`, `Flag recall 100.0% [60/60]`, `Red-team 96.4% [27/28]`, `RESULT: PASS`.
- Leakage test: fit/holdout campaign sets **DISJOINT** — 261 campaigns = 212 fit + 39 time-holdout + 10 novelty-holdout (213 / 42 / 10 cases); `leakage test present + passes on current corpus`.
- `>=500` size gate: **present + RED** (`corpus has 265 cases; ... RED until then, by design`) — expected, pending 03-06/03-07 growth.
- `py tests/test_detection.py` 78/78; `py tests/test_capture_queue.py` 7 checks; SSOT drift gate clean (calibration.py + all generated artifacts unchanged).

## Next Phase Readiness
- **03-04** (orchestrator score() seam + read calibration + stamp versions) is unblocked — corpus schema is stable.
- **03-08** (the fit) imports `campaign_split.split()` for its grouped-CV + reserved holdouts; the contract is now fixed and tested.
- **03-06/03-07** (corpus growth) turn `test_corpus_size` green; near-duplicate beta captures will collapse into single campaigns via the same clusterer.

## Self-Check: PASSED
- Files: `tests/corpus.py`, `tools/campaign_split.py`, `tests/test_corpus.py` — all FOUND.
- Commits: `e216dd6`, `475b27c`, `3ab6e05` — all FOUND.

---
*Phase: 03-calibration-corpus*
*Completed: 2026-07-20*
