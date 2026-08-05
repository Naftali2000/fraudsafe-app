---
phase: 03-calibration-corpus
plan: 02
subsystem: api
tags: [learn-01, capture, review-queue, consent, fernet, rate-limit, pii-scrub, salted-hash, anti-poisoning]

# Dependency graph
requires:
  - phase: 02-comprehensive-single-source-fraud-knowledge-engine
    provides: store.py Fernet-at-rest (_read/_write, _update_device), security.RateLimiter + LIMITER/JOIN_LIMITER precedent, adaptive._indicators + its u:/w:/h:/p: regexes, the /api/report + /api/feedback consented hooks
provides:
  - store.REVIEW_QUEUE_FILE + enqueue_review (capped at REVIEW_QUEUE_MAX, fail-closed on encryption) / read_review_queue / purge_pending_for
  - store.set_training_consent (opt-in, revocation purges pending, upserts) / has_training_consent (default False)
  - security.CAPTURE_LIMITER (6/min per device) — the capture DoS defense, distinct from the human review gate
  - backend/detection/review_capture.py — enqueue() (consent gate + rate-limit + capture-time scrub_recipient_pii + salted strong-indicator hashes + Phase-7-ready record) and scrub_recipient_pii/salted (03-05 re-uses both)
  - schema.ConsentRequest + ContributeRequest; POST /api/consent + POST /api/contribute; consent-gated enqueue BESIDE the untouched adaptive hooks
  - tests/test_capture_queue.py — the LEARN-01 anti-poisoning invariants
affects: [03-05 operator review + export CLI (imports scrub_recipient_pii + read_review_queue), Phase 7 LEARN-02..05 automation (reporter_pseudonym/cluster_id/indicator_hashes schema)]

# Tech tracking
tech-stack:
  added: []  # stdlib only — reuses cryptography (Fernet) + the existing RateLimiter; no new dependency
  patterns:
    - "Two-control anti-poisoning: the human review gate defends the corpus (nothing auto-crosses), the CAPTURE_LIMITER defends against DoS — different controls, both required"
    - "Capture-time PII scrub with an artifact-overlap guard: recipient PII removed while every strong scam artifact (adaptive u:/w:/h:/p: span) is structurally guaranteed to survive; ambiguous -> remove (fail safe toward privacy)"
    - "Phase-7-ready record shape (salted reporter_pseudonym, cluster_id=None, salted indicator_hashes, capture_ts) persisted now so LEARN-02..05 attach without a rewrite"
    - "Fail-closed encrypted store: the review queue refuses to write when Fernet is unavailable (never degrades to plaintext) because it holds message content"

key-files:
  created:
    - backend/detection/review_capture.py
    - tests/test_capture_queue.py
  modified:
    - backend/store.py
    - backend/security.py
    - backend/schema.py
    - backend/main.py

key-decisions:
  - "review_capture record retains the raw device_id INSIDE the encrypted, human-review-only queue solely so consent revocation can purge that device's pending captures; the salted reporter_pseudonym (not device_id) is the Phase-7 aggregate identity"
  - "set_training_consent upserts an inert record for an unknown device id (live flow always has one behind _auth) so consent is never silently lost"
  - "CAPTURE_LIMITER = 6/min per device — a deliberate add-to-training action, far tighter than the 120/min general limiter"
  - "enqueue_review fails CLOSED on encryption and refuses (does not evict) at REVIEW_QUEUE_MAX — a full queue is a flood signal a human should see"
  - "report/feedback hooks re-analyze the content to store the ENGINE's suggestion (honest engine verdict), never the user's claimed family; capture sits BESIDE ingest_report/ingest_feedback, never through them (D-06)"
  - "LEARN-01 left Pending — this plan is the ingress half; the human review + export CLI (03-05) completes it"

patterns-established:
  - "One enqueue path, three entry points (/api/contribute, /api/report, /api/feedback) — all consent-gated and all funneled through CAPTURE_LIMITER inside enqueue"
  - "Plain-assert dual-entry (run() + def test_*) capture test with a canary proving captured-text is absent from corpus.all_cases() and a model-state snapshot proving no adaptive weight moves"

requirements-completed: []  # LEARN-01 only PARTIALLY delivered (ingress half); left Pending in REQUIREMENTS.md — see "Requirements Progressed (not completed)"

# Metrics
duration: ~30min
completed: 2026-07-20
---

# Phase 3 Plan 02: LEARN-01 Capture Substrate Summary

**A consent-gated, rate-limited capture path that writes beta messages into an encrypted `review_queue.json` as `review_status="pending"` — PII-scrubbed at capture (recipient name/email/ID out, scammer URL/phone/wallet kept), engine verdict stored as a suggestion only, shaped for Phase 7 (salted pseudonym + indicator hashes) — with a test proving a captured report never reaches the corpus and never moves an adaptive weight, and `adaptive.py` left byte-for-byte unchanged.**

## Performance

- **Duration:** ~30 min
- **Started:** 2026-07-20 (~21:20Z)
- **Completed:** 2026-07-20 (~21:52Z)
- **Tasks:** 3
- **Files modified:** 6 (2 created, 4 modified)

## Accomplishments
- **Encrypted, capped, fail-closed review queue** (`store.enqueue_review` / `read_review_queue` / `purge_pending_for`) plus a **revocable, opt-in training-consent flag** — all by reusing the existing Fernet-at-rest `_read`/`_write` and `_update_device` substrate; and a dedicated `security.CAPTURE_LIMITER` reusing the existing `RateLimiter`.
- **`review_capture.enqueue`**: consent gate -> flood gate -> **capture-time `scrub_recipient_pii`** (strips a leading greeting name, emails, and long ID/card digit runs while an overlap guard against the adaptive `u:/w:/h:/p:` regexes guarantees every scam artifact survives) -> a **Phase-7-ready record** (`reporter_pseudonym` = salted device id, `cluster_id=None`, salted `indicator_hashes`, `capture_ts`) with the engine verdict kept DISTINCT as `engine_suggestion` (CALIB-05).
- **Endpoints + hooks**: `POST /api/consent` and `POST /api/contribute`, plus a consent-gated `review_capture.enqueue(...)` BESIDE the existing `ADAPTIVE.ingest_report`/`ingest_feedback` calls in `/api/report` and `/api/feedback` — the new capture writes ONLY to the encrypted queue; the adaptive runtime-learning path is untouched (D-06).
- **Anti-poisoning test** (`tests/test_capture_queue.py`, 7/7): pending-lands-in-queue, captured-text-NOT-in-corpus, no-adaptive-weight-moves, consent gate, rate-limit throttle, suggestion-only (no `label` on a pending record), capture-time PII scrub — all offline and deterministic.
- **Zero detection change:** eval_harness still `PASS` (EN/HE FPR 0.0%, EN/HE critical-recall 100%), test_detection 78/78, `git diff` on `adaptive.py` empty, SSOT drift clean.

## Task Commits

Each task was committed atomically:

1. **Task 1: Review-queue + consent store functions and the CAPTURE_LIMITER** — `f71ff23` (feat)
2. **Task 2: review_capture.enqueue + consent/contribute endpoints + consent-gated hook** — `1590de4` (feat), with prerequisite fix `d407af0` (fix — consent upsert)
3. **Task 3: test_capture_queue.py — the anti-poisoning invariants** — `dac83b3` (test)

**Plan metadata:** this SUMMARY + STATE.md + ROADMAP.md (docs commit)

## Files Created/Modified
- `backend/store.py` — `REVIEW_QUEUE_FILE` + `REVIEW_QUEUE_MAX`; `enqueue_review` (append-under-`_lock`, fail-closed if `encryption_status() != "encrypted_at_rest"`, refuse at cap), `read_review_queue`, `purge_pending_for` (drops a device's `pending` records); `set_training_consent` (upsert; revocation purges pending) + `has_training_consent` (default False).
- `backend/security.py` — `CAPTURE_LIMITER = RateLimiter(limit=6, window=60)` beside `JOIN_LIMITER`, with a comment framing it as the DoS defense distinct from the human review gate.
- `backend/detection/review_capture.py` (NEW) — module docstring stating the privacy/anti-poisoning model; `scrub_recipient_pii` + `_protected_spans`/`_redact`; `_salt`/`salted` (k-anon salt from the SAME `FRAUDSAFE_SECRET`, distinct `kanon:` prefix); `enqueue`.
- `backend/schema.py` — `ConsentRequest` (bool `training_capture`) and `ContributeRequest` (`content` via the `_clean`+`MAX_CONTENT` truncate-not-reject validator, + `channel`/`lang`). Nothing else changed.
- `backend/main.py` — import `review_capture` + the two new request models; `POST /api/consent` and `POST /api/contribute` (dedicated `CAPTURE_LIMITER` 429 guard like `/api/family/join`); consent-gated enqueue added inside `/api/report` and `/api/feedback` beside the unchanged adaptive calls.
- `tests/test_capture_queue.py` (NEW) — `CHECKS` list + `run()` + `def test_*` wrappers; isolation seam (`FRAUDSAFE_DATA_DIR` temp + pop `ANTHROPIC_API_KEY`) before importing `backend.store`.

## Decisions Made
- **Raw `device_id` retained in the encrypted queue for revocation.** The RESEARCH record shape (03-RESEARCH Code Examples) omitted a raw device id and carried only the salted `reporter_pseudonym`. But the must-have "revoking consent purges that device's un-reviewed captures" (D-05.1) requires knowing whose pending records to drop, and `purge_pending_for` matches on `device_id`. So the record keeps `device_id` INSIDE the Fernet-encrypted, human-review-only queue purely for revocation/ownership; the salted `reporter_pseudonym` remains the Phase-7 aggregate identity (what LEARN-03 corroboration / LEARN-05 k-anon use). Documented as a Rule 2 addition below.
- **`set_training_consent` upserts.** The plan text said "call `_update_device(...)`", which only mutates an existing device — so consent on a bare id was silently lost and the documented Task 2 acceptance could never fire. In the live flow the device is always pre-registered behind `_auth`; upsert an inert (`token_hash=None`) record otherwise. Rule 1/3 fix below.
- **`CAPTURE_LIMITER = 6/min/device.** Add-to-training is a deliberate action, not hot-path traffic; 6/min is ample for a genuine tester and throttles a flood long before it can swamp the human queue. `/api/contribute` also guards the limiter at the endpoint for an explicit 429, and `enqueue` re-checks it — so every capture entry point (contribute/report/feedback) is throttled inside `enqueue` regardless of route.
- **Engine SUGGESTION is honestly the engine's.** The report/feedback hooks re-run `orchestrator.analyze(content)` to populate `engine_suggestion`, rather than trusting the user's reported `fraud_family` — the engine pre-fills a suggestion to speed human review, the human still confirms the label (CALIB-05).

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 2 - Missing Critical] review_capture record retains device_id so revocation actually works**
- **Found during:** Task 2 (record shaping) / cross-checked against Task 1's `purge_pending_for`
- **Issue:** The RESEARCH example record had only a salted `reporter_pseudonym`; with no raw `device_id` on the record, `purge_pending_for(device_id)` (Task 1) would match nothing, so consent revocation would silently fail to purge review_capture records — violating the D-05.1 must-have.
- **Fix:** Added `device_id` to the record, scoped in comments to the encrypted, human-review-only queue for revocation/ownership only; kept the salted pseudonym as the Phase-7 aggregate identity.
- **Files modified:** backend/detection/review_capture.py
- **Verification:** capture test check "consent gate" + the store-level purge (Task 1 AC) both green; revocation path is exercised by `set_training_consent(_, False)`.
- **Committed in:** `1590de4`

**2. [Rule 1 - Bug / Rule 3 - Blocking] set_training_consent upsert**
- **Found during:** Task 2 (running the plan's own Task 2 acceptance one-liners)
- **Issue:** `set_training_consent` used `_update_device`, which no-ops when the device id is not already in `devices.json`; consent set on a bare id was lost, so `has_training_consent` stayed False and the consented capture path returned False — the documented acceptance failed (`ok` False / empty queue).
- **Fix:** Rewrote `set_training_consent` to upsert (update the existing device, else append an inert `token_hash=None` record); live flow is unchanged (device always exists behind `_auth`).
- **Files modified:** backend/store.py
- **Verification:** Task 2 AC1/AC2 now pass; test_detection 78/78 (verify_device untouched, phantom record is un-authenticatable).
- **Committed in:** `d407af0`

---

**Total deviations:** 2 auto-fixed (1 missing-critical, 1 bug/blocking). Both are correctness requirements for the must-haves (revocation actually purges; consent actually persists). No scope creep; `adaptive.py` untouched; no detection behavior change.

## Requirements Progressed (not completed)
- **LEARN-01 (ingress half):** reports/captures now land in an encrypted, consent-gated, rate-limited, PII-scrubbed review queue as suggestions only; no report auto-updates the shipping model or the corpus. The **human review + export CLI (03-05)** — the sanctioned path OUT of the queue into the corpus — is the other half, and the ROADMAP tags 03-05 with LEARN-01 too. Marking LEARN-01 complete now would be a false status (project honesty rule), so REQUIREMENTS.md was left **Pending**.

## Threat Flags
None beyond the plan's `<threat_model>`. This plan IMPLEMENTS the mitigations for T-03-02a..f: capture writes only to the pending review queue (a poisoning test asserts captured-text ∉ corpus), no auto-weight-move (adaptive.py git-diff asserted empty + model-state snapshot), CAPTURE_LIMITER + REVIEW_QUEUE_MAX, capture-time PII scrub + Fernet fail-closed + salted-hash-only indicators, consent-checked-before-every-enqueue with revocation purge, and every route behind `_auth`. The new `/api/consent` + `/api/contribute` endpoints are within the plan's declared surface (both go through `_auth`).

## Issues Encountered
- `tests/audit_deps.py` still fails LOCALLY only (pip-audit executable not on PATH) — known pre-existing false alarm, CI clean; not touched, not a regression from this plan.
- Console mojibake: an em-dash in the capture test's final print rendered as a replacement glyph on the Windows cp1252 console; switched that one printed line to ASCII (checks/exit-code unaffected; CI is utf-8).

## Verification (verbatim)
- `py tests/eval_harness.py` -> `  RESULT: PASS ✓` (EN FPR 0.0% [0/106], EN critical-recall 100% [49/49], HE FPR 0.0% [0/35], HE critical-recall 100% [15/15], Flag recall 100% [60/60], Red-team 96.4% [27/28]) — identical to the pre-plan baseline.
- `git diff --exit-code -- backend/detection/adaptive.py` -> empty (exit 0); adaptive.py byte-for-byte unchanged (D-06).
- `py tests/test_capture_queue.py` -> 7/7 ok, exit 0.
- `py tests/test_detection.py` -> 78/78 passed.
- `py tools/compile_detection.py && git diff --exit-code --stat backend/detection/_generated frontend/detection/_generated` -> clean (drift gate green).
- End-to-end: a consented capture of "Hi Sarah Cohen, your DHL parcel needs a fee: http://dhl-fees.top/pay" stored as `review_status=pending` with content `Hi [name], your DHL parcel needs a fee: http://dhl-fees.top/pay` (name scrubbed, `dhl-fees.top` kept), absent from `corpus.all_cases()`, the raw `review_queue.json` bytes contain no `dhl-fees.top` (Fernet-encrypted at rest), and `engine_suggestion={family:smishing_delivery,risk:danger}` with no `label` key.

## Next Phase Readiness
- **Ready for 03-05:** `store.read_review_queue()` yields the pending records; `review_capture.scrub_recipient_pii` is importable for the export CLI's defense-in-depth re-scrub; each record already carries `channel`/`lang`/`engine_suggestion`/`capture_ts` for the human-confirm -> `corpus.py` 6-tuple export.
- **Ready for Phase 7:** the record's `reporter_pseudonym`, `cluster_id`, and salted `indicator_hashes` are the attach points for LEARN-03 corroboration / burst-dedup and LEARN-05 k-anon aggregates — no rewrite needed.
- **No blockers.** LEARN-01 remains Pending pending 03-05; no CI edit required this plan.

## Self-Check: PASSED
- Files exist: backend/detection/review_capture.py ✓, tests/test_capture_queue.py ✓, backend/store.py ✓, backend/security.py ✓, backend/schema.py ✓, backend/main.py ✓
- Commits exist: f71ff23 ✓, d407af0 ✓, 1590de4 ✓, dac83b3 ✓

---
*Phase: 03-calibration-corpus*
*Completed: 2026-07-20*
