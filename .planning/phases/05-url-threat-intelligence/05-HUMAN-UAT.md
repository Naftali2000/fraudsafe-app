---
status: partial
phase: 05-url-threat-intelligence
source: [05-VERIFICATION.md]
started: 2026-07-22
updated: 2026-07-22
---

## Current Test

[awaiting human deploy-activation — see docs/DEPLOY-FEEDS.md]

## Tests

### 1. Feed layer deploy activation (closes URL-01 + URL-02)
expected: After setting the three free Render secrets (`FEED_SIGNING_KEY`, `URLHAUS_AUTH_KEY`,
`WEBRISK_API_KEY`) and re-pinning `bundle.PINNED_PUBKEY_B64` to the public half of the `FEED_SIGNING_KEY`
keypair (`py tools/feed_keys.py gen`), then deploying: `/api/health` `feeds.status` is `"ok"` (no longer
`"unconfigured"`) after the first refresh; `GET /api/feed-bundle` returns 200 with the signed bundle;
and a message containing a URL present in the bundle yields a `feed:urlhaus` signal (weight 0.33,
sub-critical). Runbook: `docs/DEPLOY-FEEDS.md`; full steps: `05-07-PLAN.md` Task 3.
result: [pending]

### 2. Ed25519 sign→verify round-trip with the real key
expected: A bundle signed with the deployed `FEED_SIGNING_KEY` verifies against the re-pinned
`PINNED_PUBKEY_B64` (`sign_bundle` → `verify_and_load` returns the bundle), and
`py -c "from backend.feeds import bundle; assert bundle.is_pin_configured()"` exits 0.
result: [pending]

## Summary

total: 2
passed: 0
issues: 0
pending: 2
skipped: 0
blocked: 0

## Gaps

None — no code gaps. Both items are deploy-activation steps (Render secrets + a one-line source re-pin),
a user-approved deferral of the 05-07 blocking-human checkpoint. All code is complete and green; the FPR
budget is byte-identical with the feed layer dormant.
