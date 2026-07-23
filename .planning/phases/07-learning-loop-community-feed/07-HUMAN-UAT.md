---
status: partial
phase: 07-learning-loop-community-feed
source: [07-VERIFICATION.md]
started: 2026-07-23T14:20:33Z
updated: 2026-07-23T14:20:33Z
---

## Current Test

[awaiting the live Render deployment + PWA/APK rebuild]

## Tests

### 1. Deploy Phase 7 to Render
expected: Push to GitHub auto-redeploys `fraudsafe-app.onrender.com`. All Phase-7 backend goes live (k=5 corroboration, promote/rollback CLI, honest `/api/community`, registration PoW). `/api/health` stays healthy.
result: [pending]

### 2. Rebuild the PWA / Android APK for sw.js v20
expected: The frontend changed (`sw.js` `fraudsafe-v20`, PoW-solving + `?lang=` `app.html`). Installed PWAs pick it up via the cache bump; the Android APK/AAB must be rebuilt (`npm run apk` / bundleRelease per fraudsafe-dev SKILL) so devices get the PoW-capable registration + i18n feed.
result: [pending]

### 3. Confirm FRAUDSAFE_SECRET is set + stable on Render
expected: `security.secret_salt()` must be non-empty and stable on the live disk — it is now load-bearing for BOTH community k-anonymity (salted indicator hashes) AND the registration proof-of-work HMAC. If empty, community_trends fails closed (honest empty) and PoW fail-opens (loud warning) by design — but it should be configured.
result: [pending]

### 4. Live community feed at ≥5 distinct real devices (LEARN-04/05)
expected: With cloud traffic, `/api/community` honestly shows `status: not_enough_data` until ≥5 distinct devices corroborate a family/tactic, then real salted family AND tactic trends with coarse freshness — never a fabricated number. Verify EN + HE labels via `?lang=`.
result: [pending]

### 5. Operator runs `promote` against a real confirmed indicator (LEARN-02, D-03 human gate)
expected: A human runs `py tools/review_queue.py promote …` on a genuine corroborated indicator; it appends a versioned SSOT delta, recompiles, runs the full eval_harness, and SHIPS only if FPR ≤4%/critical ≥95% still hold — otherwise REFUSES + reverts (SSOT left clean). `rollback` restores the prior version. Never auto-ships.
result: [pending]

## Summary

total: 5
passed: 0
issues: 0
pending: 5
skipped: 0
blocked: 0

## Gaps

- **CI-wiring follow-up (informational, from 07-VERIFICATION.md):** the 4 new Phase-7 test files (`test_corroboration.py`, `test_promote_gate.py`, `test_community_kanon.py`, `test_register_pow.py`) are NOT yet referenced in `.github/workflows/ci.yml` — only `test_detection.py` (which covers the corroboration rewrite) is CI-wired. Wire them into the `detection-tests` job so future PRs can't silently regress the poisoning-resistance / k-anon / PoW guarantees. (Small config edit; not a phase-goal gap.)
- **D7-DEFER-1 / D7-DEFER-2** (in `deferred-items.md`): a pre-existing `_indicators` URL-scheme quirk and the pre-existing uncorroborated feedback-dampening path — both out of Phase-7 scope, tracked.
