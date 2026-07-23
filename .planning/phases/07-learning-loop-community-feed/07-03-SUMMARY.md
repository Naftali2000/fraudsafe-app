---
phase: 07-learning-loop-community-feed
plan: 03
subsystem: detection
tags: [k-anonymity, community-feed, salted-hash, privacy, honest-unknown, tactic-axis, spam-suppression, fastapi, pwa, service-worker, canary-test, aggregate-only]

# Dependency graph
requires:
  - phase: 07-learning-loop-community-feed (07-01)
    provides: the salted device-pseudonym primitive (review_capture.salted("dev:"+id)) + the reconciled server-secret salt basis the reporter ledger keys on
  - phase: 02-detection-data-ssot
    provides: FAMILY_BY_ID (public family ids + class for spam suppression + name label) and TACTIC_SIGNALS (the social-engineering levers) via the leaf _generated.taxonomy re-export
  - phase: 05-url-threat-intel
    provides: the /api/coverage per-IP-rate-limited + /api/metrics honest-or-nothing endpoint idioms this feed mirrors
provides:
  - "adaptive.community_trends(k=5, window_days=30) — aggregate-only, distinct-device, k>=5-gated read-out across BOTH the family and tactic axes (D-07)"
  - "salted per-family (self.community) + per-tactic (self.community_tactics) reporter ledgers persisted additively through the same Fernet _save/_load payload"
  - "honest, public, per-IP rate-limited /api/community returning {trends, status}; empty -> not_enough_data (D-08), never a fabricated number"
  - "tests/test_community_kanon.py — k-threshold surfacing (family+tactic) + distinct-device dedup + canary no-raw-text + spam suppression + coarse freshness"
affects: [phase-08-postgres-swap (store the ledger), future-community-feed-consumers, on-device-engine-feed]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Two-plane separation: a FEED-plane aggregate ledger (salted pseudonyms + SSOT ids + counts + coarse ages) kept wholly separate from the DETECTION-plane weights/pending (message-derived, never served)"
    - "Honest-unknown surfacing: below k=5 distinct reporters the endpoint returns status not_enough_data (mirrors /api/metrics available:false) — never a fabricated number"
    - "k-anonymity by distinct-device SET count (not report volume) + coarse as_of bucket, so a small bucket can't be de-anonymized and one noisy device can't inflate a trend"
    - "Canary no-raw-text proof: a unique phrase per report, asserted absent from the served response AND the decrypted on-disk ledger, on both axes"

key-files:
  created:
    - tests/test_community_kanon.py
  modified:
    - backend/detection/adaptive.py
    - backend/main.py
    - frontend/app.html
    - frontend/sw.js

key-decisions:
  - "D-07 both axes ship together: family AND tactic trends via the identical salted / k=5-gated / aggregate-only mechanism; tactic extraction is INDEPENDENT of the client-supplied family field (a separate _TACTIC_RX match on the raw text — gating on family, usually None in live traffic, would silently under-populate the tactic axis)"
  - "Spam suppression at READ time (count-every-owned-report at write): all SSOT families are recorded, but community_trends skips FAMILY_BY_ID[fam]['class']=='spam' — mirrors the should_alert spam mute (T-07-17); tactics have no spam class"
  - "Coarse freshness only: as_of is a today/this_week/this_month/older bucket, never a per-reporter epoch (T-07-14); COMMUNITY_WINDOW_DAYS=30 is a FRESH main.py constant, deliberately NOT a Phase-5 feed_* calibration key (Pitfall 7)"
  - "Feed writes never touch a detection weight/threshold and eval_harness never calls ingest_report, so the SACRED harness stayed byte-identical + PASS (FPR 2.0%/2.9%, all budgets held)"
  - "Endpoint is public + unauthenticated + per-IP rate-limited (mirrors /api/coverage); honest-or-nothing (mirrors /api/metrics)"

patterns-established:
  - "FEED plane vs DETECTION plane: an aggregate, salted, servable ledger co-persisted with — but never mixed into — the message-derived learning state"
  - "Client-supplied keys constrained to SSOT at ingest (family in FAMILY_BY_ID) + per-record reporter set bounded (COMMUNITY_MAX_REPORTERS) so a public write path can't grow the persisted ledger without bound"

requirements-completed: [LEARN-04, LEARN-05]

# Metrics
duration: 25min
completed: 2026-07-23
---

# Phase 7 Plan 03: Honest k-Anonymous Community Feed Summary

**The fabricated `/api/community` demo feed (hardcoded "+38% today", `demo:True`) is DELETED and replaced with an honest, k-anonymous, privacy-preserving real aggregate: a new salted per-family AND per-tactic reporter ledger in `adaptive.py` counts DISTINCT salted device pseudonyms and surfaces a trend only at ≥ k = 5 distinct reporters as `{axis, key, label, count, as_of}` with coarse freshness — below k the endpoint returns `status: not_enough_data`, never a fabricated number. The served and persisted aggregate hold zero raw message text (a canary test proves it on both axes and against the decrypted on-disk ledger). LEARN-04 + LEARN-05 closed; the sacred eval harness stayed byte-identical.**

## Performance

- **Duration:** ~25 min
- **Tasks:** 3 (TDD RED -> GREEN x2)
- **Commits:** f381e38 (RED test), fddfddb (ledger + community_trends), 86c7700 (endpoint + PWA + sw bump)

## What was built

### Task 1 — RED test (`tests/test_community_kanon.py`, f381e38)
Dual-entry (`run()` + `test_*`), DATA_DIR-isolated. Encodes the five invariants: below-k → nothing / `not_enough_data`; the 5th distinct device surfaces the family; one device x5 reports stays below k (distinct-device, not report volume); a `class:spam` family with ≥5 devices is suppressed; the tactic axis surfaces at k with `family=None` (independence); and a canary no-raw-text proof over the served response, the in-memory ledger, and the decrypted on-disk ledger. Failed RED against the pre-existing feed (no `community_trends`, no honest endpoint shape).

### Task 2 — the salted ledger + `community_trends()` (`backend/detection/adaptive.py`, fddfddb)
- `self.community` (family id -> `{reporters:[salted pseudonyms], last_seen}`) and a parallel `self.community_tactics` (tactic name -> same shape). Both are FEED-plane only, kept separate from the never-served detection-plane `weights`/`pending`.
- In `ingest_report`, after the corroboration loop: the already-computed `pseudo` is added (as a SET, D-05 dedup) to `self.community[family]` when `family` is a known SSOT id, and — INDEPENDENTLY — to `self.community_tactics[name]` for every tactic whose `_TACTIC_RX[name]` (compiled from the leaf `TACTIC_SIGNALS`, mirroring engine.py) matches the raw text.
- `community_trends(k=5, window_days=30)` mirrors `active_campaigns`' aggregate-only discipline: within the window, distinct-device count `n = len(set(reporters))`, skip `class:spam` families, emit `{axis, key, label, count, as_of}` at `n >= k` for family THEN tactic axes as one combined list. `as_of` is a coarse bucket via `_coarse_age`.
- Both ledgers persist additively through the SAME Fernet `_save`/`_load` payload.

### Task 3 — honest endpoint + PWA + sw bump (`backend/main.py` + `frontend/app.html` + `frontend/sw.js`, 86c7700)
- `main.py`: fabricated body deleted; new module constant `COMMUNITY_WINDOW_DAYS = 30`; `community(request: Request)` is unauthenticated, rate-limited per IP (`security.LIMITER.allow("community:"+ip)` -> 429), reads `ADAPTIVE.community_trends(...)` and returns `{trends, status}` — `not_enough_data` when empty.
- `app.html`: `engineSection` consumes `{trends:[{axis,key,label,count,as_of}], status}` for BOTH axes (family dot = danger, tactic dot = caution; axis + coarse-age tag in the subtitle), or an honest empty state via a new `notEnoughData` i18n key (EN + HE), plus `axisFamily`/`axisTactic` and `asToday`/`asWeek`/`asMonth`/`asOlder` labels.
- `sw.js`: `CACHE` bumped `fraudsafe-v18` -> `fraudsafe-v19` so PWA clients pick up the new UI.

## Verification

- `py tests/test_community_kanon.py` — GREEN (5/5 invariants), end-to-end through the real route function AND via FastAPI TestClient (`200 {'trends':[],'status':'not_enough_data'}` on a fresh model).
- `py tests/eval_harness.py` — PASS (EN FPR 2.0% / HE 2.9%, critical recall 100%); `git diff --exit-code tests/eval_harness.py` — byte-identical.
- `py tests/test_detection.py` — 96/96; `py tests/test_verdict_quality.py` — green; `py tools/fit_calibration.py --check` — EN/HE fpr 0.000.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] No-raw-text walk asserted over dict keys, not just values**
- **Found during:** Task 3 (running the full test end-to-end)
- **Issue:** the test's `_walk_strings` yielded dict KEYS as well as VALUES, so the structural "every string is SSOT/enum/coarse" assertion rejected the legitimate response schema field names (`trends`, `status`, `axis`, ...). The plan's invariant is about every string VALUE.
- **Fix:** `_walk_strings` now yields values only; the separate canary sweep over the whole JSON still guards against raw text hiding in a key.
- **Files modified:** tests/test_community_kanon.py
- **Commit:** 86c7700

**2. [Rule 2 - Missing critical functionality] SSOT guard on the family ledger write path**
- **Found during:** Task 2 (designing the ingest write)
- **Issue:** `family` reaching `ingest_report` is client-supplied (POST /api/report); recording arbitrary junk family strings would grow the persisted ledger without bound (storage abuse on a public write path).
- **Fix:** the family ledger records only `family in FAMILY_BY_ID` (public SSOT ids), bounding `self.community` to the SSOT family set; `community_trends` also skips unknown ids defensively at read. Faithful to the plan's "public SSOT family ids" framing. Per-record reporter sets are additionally bounded at `COMMUNITY_MAX_REPORTERS = 512`.
- **Files modified:** backend/detection/adaptive.py
- **Commit:** fddfddb

No authentication gates occurred (the endpoint is unauthenticated by design).

## Known Stubs

None — the empty state is an honest "not enough data yet" (D-08), not a placeholder. No TODO/FIXME/mock-data paths introduced.

## Self-Check: PASSED

- Files: FOUND tests/test_community_kanon.py, backend/detection/adaptive.py, backend/main.py, frontend/app.html, frontend/sw.js
- Commits: FOUND f381e38, fddfddb, 86c7700
