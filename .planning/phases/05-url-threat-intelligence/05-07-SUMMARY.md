---
phase: 05-url-threat-intelligence
plan: 07
subsystem: api
tags: [ed25519, rdap, feed-intel, fastapi, engine-fusion, signed-bundle]

requires:
  - phase: 05-02
    provides: FEEDS singleton, sign_bundle/verify_and_load, is_pin_configured, PINNED_PUBKEY_B64 placeholder
  - phase: 05-04
    provides: feed_intel.signal (sub-critical feed-hit Signal, cache-only)
  - phase: 05-05
    provides: refresh.start_refresh_daemon (URLhaus + Web Risk, off-path)
  - phase: 05-06
    provides: rdap_intel.cached_signal / maybe_warm (default-on, FRAUDSAFE_RDAP_DISABLED suppresses)
provides:
  - Live engine fusion of feed_intel + rdap cached-read beside ml_signal (cache-only, non-blocking)
  - Refresh daemon started at server boot (graceful when keys absent)
  - Signed bundle served same-origin (/api/feed-bundle + /api/feed-bundle.sig)
  - /api/health feed staleness + loud feeds:"unconfigured" placeholder-pin flag
affects: [phase-10-on-device-engine, deploy, verify-phase]

tech-stack:
  added: []
  patterns:
    - "Feed layer additive + deploy-gated: empty cache + FRAUDSAFE_RDAP_DISABLED in the offline harness → eval_harness byte-identical; prod warms by default"
    - "Loud-degraded status: /api/health reports feeds:unconfigured while the pin is the placeholder (never a silent no-op)"

key-files:
  created:
    - docs/DEPLOY-FEEDS.md
  modified:
    - backend/detection/engine.py
    - backend/main.py
    - tests/eval_harness.py
    - tests/test_detection.py
    - tests/test_verdict_quality.py

key-decisions:
  - "Task 3 (Ed25519 pubkey re-pin) DEFERRED to deploy-config by the user — the code ships safe with a placeholder pin; /api/health flags it feeds:unconfigured; the re-pin batches with the three Render secrets at deploy (docs/DEPLOY-FEEDS.md)"
  - "URL-03 + URL-04 delivered live (RDAP needs no key); URL-01 + URL-02 are wired but deploy-activation-gated (need URLHAUS_AUTH_KEY / WEBRISK_API_KEY / FEED_SIGNING_KEY + the re-pin)"

patterns-established:
  - "Deploy-gated opt-in feature: integration wired + tested, activated by env secrets, honest health status until configured"

requirements-completed: [URL-03, URL-04]

duration: ~18min
completed: 2026-07-22
---

# Phase 5 / Plan 07: Live Feed-Layer Integration Summary

**Feed-hit + RDAP domain-age signals fused into the live verdict (cache-only, non-blocking), refresh daemon started at boot, signed bundle served same-origin, and an honest `feeds:"unconfigured"` health flag — with the FPR budget byte-identical.**

## Performance
- **Duration:** ~18 min (Tasks 1–2; Task 3 deferred to deploy)
- **Completed:** 2026-07-22
- **Tasks:** 2 of 3 executed; Task 3 (pubkey re-pin) deferred to deploy-config (user-approved)
- **Files modified:** 5 (+1 doc created)

## Accomplishments
- `engine.analyze` now fuses `feed_intel.signal(text)` beside `ml_signal` and reads `rdap_intel.cached_signal(host)` + calls `rdap_intel.maybe_warm(host)` per URL host — all cache-only, no network/file I/O on the request path. URL-03 holds by construction (no orchestrator floor change).
- Offline harnesses (`eval_harness`, `test_detection`, `test_verdict_quality`) set `FRAUDSAFE_RDAP_DISABLED` so CI stays deterministic/network-free while production warms RDAP by default.
- `backend/main.py`: refresh daemon starts at boot (graceful — boots with no keys); `/api/feed-bundle` + `/api/feed-bundle.sig` served same-origin (rate-limited, 404 when absent); `/api/health` gains a `feeds` sub-status (version/built_at/age + a `status` that reports `"unconfigured"` while the pin is the placeholder).

## Task Commits
1. **Task 1: engine fusion + offline-harness RDAP disable** — `1d4d41e` (feat)
2. **Task 2: main.py startup + serve + health staleness + placeholder-pin flag** — `df17ff6` (feat)
3. **STATE checkpoint note (Tasks 1–2 done; Task 3 pending)** — `a4c707e` (docs)
- **Task 3: Ed25519 pubkey re-pin** — **DEFERRED to deploy** (user-approved). Not executed; `bundle.py` untouched (pin still placeholder). See `docs/DEPLOY-FEEDS.md`.

## Files Created/Modified
- `backend/detection/engine.py` — feed_intel + rdap cache-read fusion beside ml_signal
- `backend/main.py` — daemon startup + bundle serve endpoints + health staleness + `feeds:unconfigured` flag
- `tests/eval_harness.py`, `tests/test_detection.py`, `tests/test_verdict_quality.py` — `FRAUDSAFE_RDAP_DISABLED` bootstrap
- `docs/DEPLOY-FEEDS.md` — the deploy checklist (3 free Render secrets + the re-pin)

## Decisions Made
- **Task 3 deferred (user-approved).** The pubkey re-pin needs a `FEED_SIGNING_KEY` Render secret only the operator can set, and the whole feed layer is deploy-gated (also needs `URLHAUS_AUTH_KEY` + `WEBRISK_API_KEY`). Doing the re-pin in isolation activates nothing, so it batches with those secrets at deploy. The code ships safe: `/api/health` reports `feeds:"unconfigured"` (loud, not silent) until re-pinned.
- **Requirement status is honest, not aspirational.** URL-03 (sub-critical feed signal) and URL-04 (RDAP domain-age — needs no key) are delivered live and marked complete. URL-01 (feed integration/refresh) and URL-02 (signed-bundle verify-before-swap) are **wired and tested but deploy-activation-gated** — left PENDING until the Render secrets + re-pin land.

## Deviations from Plan
Task 3 was intentionally NOT executed this run — deferred to deploy-config per the user's decision at the blocking-human checkpoint. Tasks 1–2 executed exactly as written.

## Issues Encountered
None. `eval_harness` stayed byte-identical after wiring (empty cache → feed_intel `[]`; `FRAUDSAFE_RDAP_DISABLED` → rdap `[]`).

## User Setup Required
**The feed layer requires deploy-time configuration.** See [docs/DEPLOY-FEEDS.md](../../../docs/DEPLOY-FEEDS.md) for:
- The three free Render secrets: `FEED_SIGNING_KEY`, `URLHAUS_AUTH_KEY`, `WEBRISK_API_KEY`
- The one-line `PINNED_PUBKEY_B64` re-pin (pairs with `FEED_SIGNING_KEY`)
- Verification commands (`is_pin_configured`, `/api/health` feeds status)

## Next Phase Readiness
- Phase 5 code is complete and additive — the FPR budget is byte-identical with the feed layer dormant.
- **Remaining before the feed layer is live:** the deploy-config in `docs/DEPLOY-FEEDS.md` (3 secrets + re-pin). URL-01/URL-02 close when that lands.
- Phase 10 (on-device engine) consumes the same signed-bundle format + pinned public key.

---
*Phase: 05-url-threat-intelligence*
*Completed: 2026-07-22 (Tasks 1–2; Task 3 re-pin deferred to deploy)*
