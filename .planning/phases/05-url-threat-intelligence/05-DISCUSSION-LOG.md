# Phase 5 Discussion Log — URL Threat Intelligence

**Date:** 2026-07-22 · **Mode:** discuss (default)

Human reference only — not consumed by downstream agents (they read `05-CONTEXT.md`).

## Areas selected
All four: Feed rollout scope · Signed-bundle model · Freshness + weight policy · Licensing bar.

## Decisions

| Area | Options presented | Chosen |
|------|-------------------|--------|
| Feed rollout | (a) URLhaus+OpenPhish bundled, SB live-query · (b) all three bundled · (c) URLhaus only | **(a)** — SB integrated as cached live-query (not redistributed) since its terms restrict bundling → reconciles URL-01 with URL-05 |
| Bundle model | (a) Render server, same-origin, key in secret · (b) build+sign in CI, publish as release · (c) separate static host/CDN | **(a)** — server builds/signs/serves; Ed25519 via `cryptography` (no new dep); key in a Render secret |
| Freshness+weight | (a) exp decay, weight < critical, shared-host capped · (b) binary fixed weight · (c) fresh-only cutoff | **(a)** — fitted like calibration; a feed hit alone never DANGERs a shortener/CDN/shared host |
| Licensing bar | (a) hard gate, document each feed · (b) integrate all, document as-is | **(a)** — mirrors dropping SpamShield/Nazario in 03-07; per-feed license summary required (URL-05) |

## Notes for research
- Confirm the **OpenPhish community feed** license permits redistribution + attribution (bundle-ability).
- Confirm **Safe Browsing v5** terms: is cache-query even allowed? (governs whether SB ships at all.)
- **URLhaus** = CC0 → clears the bundle bar.

## Deferred
None — stayed within phase scope.
