---
phase: 07-learning-loop-community-feed
plan: 01
subsystem: detection
tags: [corroboration, adaptive, k-anonymity, salted-hash, poisoning-resistance, device-id, rlock, tdd]

# Dependency graph
requires:
  - phase: 03-calibration-corpus
    provides: "LEARN-01 review-queue substrate — review_capture.salted()/_salt(), reporter_pseudonym = salted('dev:'+device_id)"
  - phase: 06-llm-tier-hardening
    provides: "security.secret_salt() env->key-file->generate salt basis (D-10 names it)"
provides:
  - "Device-keyed k=5 corroboration gate in adaptive.ingest_report — ALL indicator types gated, per-(device,indicator) dedup, single-report fast-path deleted"
  - "device_id threaded through /api/report AND the confirmed-scam /api/feedback path; ingest_feedback forwards it; _lock -> RLock reentrancy"
  - "s: template/structure indicator (D-09 4th type) from normalize.for_matching"
  - "review_capture._salt() basis reconciled to security.secret_salt() (D-10) — the salted substrate the 07-03 feed consumes"
affects: [07-02-promote-cli, 07-03-community-feed]

# Tech tracking
tech-stack:
  added: []  # zero new packages — stdlib + in-repo modules only
  patterns:
    - "Device-keyed corroboration: pending[ind] is a SET of salted device pseudonyms; promote at CORROBORATION_K distinct"
    - "RLock for a method that re-enters a lock it already holds (ingest_feedback -> ingest_report)"
    - "Call-time import (from . import review_capture) to break the review_capture<->adaptive cycle"
    - "Campaign-stable template hash: for_matching -> collapse variable spans to fixed placeholders -> sha256"

key-files:
  created:
    - tests/test_corroboration.py
  modified:
    - backend/detection/adaptive.py
    - backend/detection/review_capture.py
    - backend/main.py
    - tests/test_detection.py

key-decisions:
  - "Corroboration re-keyed 2 distinct MESSAGE hashes -> 5 distinct salted DEVICE pseudonyms (D-04), deduped per (device,indicator) (D-05)"
  - "u:/w:/h:/p: single-report fast-path DELETED — all indicator types flow through the same k=5 gate (closes 07-RESEARCH Pitfall 2 / security.py:210-218)"
  - "device_id threaded through BOTH /api/report and /api/feedback so a feedback call cannot donate a free 5th pseudonym (T-07-18); _lock -> RLock to avoid the ingest_feedback->ingest_report self-deadlock"
  - "salt basis review_capture._salt() -> security.secret_salt() (D-10); no-op on Render, legacy-value caveat on key-file-only boxes"
  - "caps (MAX_WEIGHT 0.6 / LEARN_RATE 0.18) and eval_harness UNWEAKENED/byte-identical; observe() left un-gated (D-06)"

patterns-established:
  - "Device-keyed distinct-reporter corroboration set (shared primitive for the 07-03 feed plane)"
  - "s: campaign-template fingerprint via normalize.for_matching skeleton"

requirements-completed: [LEARN-03]   # LEARN-05: substrate only (salt basis + s: type); the served k-anon feed is 07-03

# Metrics
duration: ~25min
completed: 2026-07-23
---

# Phase 7 Plan 01: Device-Keyed k=5 Corroboration Summary

**Re-keyed adaptive corroboration from 2 distinct message-hashes to 5 distinct salted DEVICE pseudonyms across ALL indicator types (per-device dedup, single-report fast-path deleted), threaded device_id through /api/report and /api/feedback with an RLock to kill the feedback self-deadlock, reconciled the salt basis to security.secret_salt() (D-10), and added the s: template indicator (D-09) — the detection-plane substrate the 07-03 feed will consume.**

## Performance

- **Duration:** ~25 min
- **Started:** 2026-07-23T10:47:37Z (phase-07 execution start)
- **Completed:** 2026-07-23T11:12:00Z
- **Tasks:** 3 (TDD: RED test → salt+s: → re-key)
- **Files modified:** 4 code files + 1 created (test_corroboration.py)

## Accomplishments
- **k=5 distinct-DEVICE gate on every indicator type.** `ingest_report` now dedups by a salted device pseudonym set and promotes only at `CORROBORATION_K = 5` distinct devices; the `u:/w:/h:/p:` single-report fast-path is gone. Two crafted messages from one device — or 50 repeats — move nothing (Pitfall 1); a real bank domain can no longer be pushed toward `MAX_WEIGHT` by one report (Pitfall 2).
- **Feedback Sybil bypass closed (T-07-18).** `ingest_feedback` gains `device_id` and forwards it on the confirmed-scam branch; `/api/feedback` passes `device_id=dev["id"]`. One device's repeated confirmed-scam feedback contributes exactly ONE pseudonym — it can no longer fabricate the 5th distinct reporter. Proven by `test_feedback_path_one_pseudonym`.
- **Latent deadlock removed.** The module `_lock` is now a `threading.RLock`, so the `ingest_feedback` → `ingest_report` re-entry (the confirmed-scam path, previously never exercised) cannot self-deadlock.
- **Salt basis reconciled (D-10)** and the **s: template indicator added (D-09)** — the salted, never-raw substrate the 07-03 community feed consumes.
- **Safety budget intact:** `MAX_WEIGHT`/`LEARN_RATE` unweakened, `observe()` un-gated (D-06), `eval_harness` byte-identical and still PASS, calibration FPR 0.000.

## Task Commits

1. **Task 1 (Wave 0): failing k=5 distinct-device spec** — `618a4b5` (test) — RED: current engine rejects `device_id=` and emits no `s:`.
2. **Task 2: salt basis reconcile (D-10) + s: template indicator (D-09)** — `da7b18e` (feat)
3. **Task 3: re-key to 5 distinct devices + device_id threading + RLock + test migration** — `60fca45` (feat)

**Plan metadata:** this docs commit (SUMMARY + STATE + ROADMAP + REQUIREMENTS + deferred-items).

## Files Created/Modified
- `tests/test_corroboration.py` (new) — the k=5 spec: 4-vs-5 device move, one-device dedup, specific-indicator gating, s: template gating, feedback single-pseudonym. Dual-entry, DATA_DIR-isolated, pristine-per-test.
- `backend/detection/adaptive.py` — `CORROBORATION_K=5`; `_lock` Lock→RLock; `ingest_report(device_id=None)` re-key (set of salted device pseudonyms, all types gated, fast-path deleted); `ingest_feedback(device_id=None)` forwards it; `_indicators` emits `s:`; imports `hashlib`, `normalize`.
- `backend/detection/review_capture.py` — `_salt()` basis → `security.secret_salt()`; removed now-unused `import os`.
- `backend/main.py` — `/api/report` and `/api/feedback` pass `device_id=dev["id"]`.
- `tests/test_detection.py` — migrated the two device-contract tests to k=5; survivor `test_adaptive_many_devices_same_text_no_poison` left untouched.

## Decisions Made
- **Legacy pendings tolerated, no migration:** old 12-hex message-hash pendings sit harmlessly in the new device-pseudonym sets — they never reach 5 distinct pseudonyms and age out via the existing `_save` trim (documented in-code).
- **`s:` is a plain sha256 of the normalized skeleton** (URL/wallet/handle/phone spans → `§`, digit runs → `#`), so the campaign template is stable when the scammer swaps the specific URL/number; the raw message is never stored.
- **LEARN-05 marked partial (substrate only).** ROADMAP lists LEARN-05 on both 07-01 (substrate) and 07-03 (feed); the served k-anon aggregate + no-raw-text feed test are 07-03, so only LEARN-03 is closed here.

## Deviations from Plan

Plan behavior executed as written. Two mechanical notes:

**1. [Rule 3 - cleanup] Removed the now-unused `import os` in review_capture.py**
- **Found during:** Task 2 (salt-basis swap)
- **Issue:** swapping `os.environ.get("FRAUDSAFE_SECRET","")` → `security.secret_salt()` left `os` unused (its only use).
- **Fix:** dropped `import os`; `security` was already imported. Import verified.
- **Committed in:** `da7b18e`

**2. Migrated specific-indicator test derives the real `u:` id instead of hardcoding a host**
- **Found during:** Task 3 (migrating `test_adaptive_promotes_specific_indicators_immediately`)
- **Issue:** a pre-existing quirk — `_indicators` collapses scheme URLs (`http://…`) to `u:http:` (`u.split("/")[0]` yields `"http:"`); the old test masked it by asserting only `startswith("u:")`. My first draft hardcoded `u:evil-flimscam-xyz.top`, which never appears.
- **Fix:** the migrated test derives the real `u:` id via `_indicators()` and uses a collision-free `www.` host (extracts correctly, and no other test's `observe()` could pre-promote it in the shared model file). Validates the k=5 gate without depending on the quirk.
- **Out of scope:** the extraction quirk itself is pre-existing (untouched by this plan) — logged as **D7-DEFER-1** in `deferred-items.md`, not fixed here.
- **Committed in:** `60fca45`

**Total deviations:** 1 auto-cleanup + 1 test-authoring correction. No production-behavior scope creep; caps and harness untouched.

## Known Stubs
None — no placeholder/empty-data paths introduced. This is detection-plane only; nothing is served.

## Threat Flags
None new. This plan *mitigates* T-07-01 (generic-path tampering), T-07-02 (specific-indicator fast-path), and T-07-18 (feedback Sybil bypass) from the plan's threat register; it introduces no new endpoint, auth path, or trust-boundary surface.

## Issues Encountered
- The `_lock` → `RLock` change was verified against a real re-entry: `test_feedback_path_one_pseudonym` drives `ingest_feedback(was_fine=False)` → `ingest_report` and completes (no hang) under a 60s guard.
- Shared `_MODEL_FILE` across `test_detection.py`'s adaptive tests (they persist to one temp dir): the migrated tests use distinctive made-up tokens/hosts so they are robust to execution order and prior `observe()` state.

## Self-Check: PASSED
- Files: `tests/test_corroboration.py`, `backend/detection/adaptive.py`, `backend/detection/review_capture.py`, `backend/main.py`, `tests/test_detection.py`, `deferred-items.md` — all FOUND.
- Commits: `618a4b5`, `da7b18e`, `60fca45` — all FOUND.
- Gates: `test_corroboration` 5/5, `test_detection` 96/96, `test_alert_feedback` green, `eval_harness` PASS + `git diff --exit-code tests/eval_harness.py` clean, `test_verdict_quality` OK, `fit_calibration --check` FPR 0.000.

## Next Phase Readiness
- **07-02 (promote/rollback CLI):** independent of this plan; the corroborated `adaptive.pending`/`weights` are available as the "≥k corroborated" source.
- **07-03 (community feed):** consumes THIS plan's salted substrate — the reconciled `secret_salt()` basis, `review_capture.salted()`, and the 4 indicator types incl. `s:`. LEARN-05 completes there (served k-anon aggregate + no-raw-text test).
- Open follow-up: **D7-DEFER-1** (scheme-URL host extraction) — cosmetic/precision, not a gate; suggested fix noted in `deferred-items.md`.

---
*Phase: 07-learning-loop-community-feed*
*Completed: 2026-07-23*
