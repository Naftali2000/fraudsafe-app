---
phase: 05-url-threat-intelligence
plan: 03
subsystem: licensing
tags: [licensing, cc0, notice, doc-coverage, urlhaus, web-risk, openphish, safe-browsing, url-05, honesty-gate]

# Dependency graph
requires:
  - phase: 05-url-threat-intelligence (05-01/CONTEXT/RESEARCH)
    provides: the D-01/D-08 revised feed set (URLhaus bundled + Web Risk live-query; OpenPhish dropped, Safe Browsing swapped) and the §Licensing Analysis term citations
provides:
  - "NOTICE per-feed FEED-LICENSE summary blocks for every INTEGRATED feed (URLhaus CC0/bundled; Google Web Risk not-redistributed live-query) — URL-05"
  - "NOTICE drop/swap note recording OpenPhish DROPPED (commercial + redistribution forbidden) and Safe Browsing swapped to Web Risk (non-commercial-only) — the D-08 discipline"
  - "tests/test_feed_licenses.py — a machine-check that fails the build if an integrated feed lacks its cache/redistribution/attribution terms (mirrors test_landscape_coverage.py)"
affects: [05-05 (refresh daemon — URLHAUS_AUTH_KEY + Web Risk GCP key), 05-07 (integration/health), verify-work]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Doc-coverage gate: HTML-comment FEED-LICENSE:<name>:START/END markers + co-edited ground-truth constants (INTEGRATED_FEEDS / DROPPED_OR_SWAPPED), mirroring the COVERAGE:* pattern in test_landscape_coverage.py"
    - "Set-equality honesty check: declared FEED-LICENSE blocks == INTEGRATED_FEEDS catches BOTH a missing integrated feed AND a dropped feed masquerading as integrated"

key-files:
  created:
    - tests/test_feed_licenses.py
  modified:
    - NOTICE

key-decisions:
  - "URL-05 is fully CLOSED by this plan (pure documentation requirement, sole closer) — unlike URL-02/03/04 which are foundation/machinery kept PENDING until consumed downstream"
  - "The gate is data-driven and co-edited: integrating or dropping a feed later must edit BOTH NOTICE and the ground-truth constants — that forced update IS the honesty mechanism, not brittleness"
  - "License terms cited verbatim from 05-RESEARCH §Licensing Analysis (CC0 / 'may require a paid subscription' / 'non-commercial use only' / OpenPhish Terms of Use quotes) — no fabricated license text (honesty gate)"
  - "OpenPhish and Safe Browsing appear ONLY in the drop/swap note, never as integrated FEED-LICENSE blocks (D-01/D-08); enforced by check_dropped_feeds_not_integrated"

patterns-established:
  - "Pattern: a public licensing claim in NOTICE is made a red build via a plain-Python doc-coverage test, keeping the doc and the shipped feed set from silently diverging (URL-05 / T-05-09 Repudiation mitigation)"

requirements-completed: [URL-05]

# Metrics
duration: 15min
completed: 2026-07-22
---

# Phase 5 Plan 03: Per-Feed License Discipline (URL-05) Summary

**Machine-checked per-feed license summaries in NOTICE — URLhaus (CC0, bundled) and Google Web Risk (Google data, not redistributed / live-query) documented with cache/redistribution/attribution terms, OpenPhish DROPPED and Safe Browsing swapped to Web Risk recorded, all enforced by a new tests/test_feed_licenses.py doc-coverage gate.**

## Performance

- **Duration:** ~15 min
- **Started:** 2026-07-22
- **Completed:** 2026-07-22
- **Tasks:** 2 (TDD: RED test → GREEN doc)
- **Files modified:** 2 (1 created, 1 modified)

## Accomplishments
- New `tests/test_feed_licenses.py` license-coverage gate mirroring `test_landscape_coverage.py`: parses `FEED-LICENSE:<name>:START/END` markers, asserts each integrated feed names a license + a redistribution statement + an attribution/use line, and asserts the D-08 drop/swap decisions are recorded — aggregated fails, pytest wrappers, `__main__` runner with `sys.exit(run())`.
- NOTICE now carries a `URL Threat-Intelligence Feed Licenses (Phase 5, URL-05)` section: a `FEED-LICENSE` block for **URLhaus** (CC0 public-domain data → redistributable → BUNDLED in the Ed25519-signed cache; free `URLHAUS_AUTH_KEY` for fetch; commercial fair-use is an ops follow-up; abuse.ch/URLhaus attribution) and for **Google Web Risk** (Google-owned data, **NOT redistributed** → local hash-prefix live-query only; Update API free + commercial-OK; opt-in GCP key with graceful degrade; attribution per Google terms).
- A `Dropped / swapped on for-profit licensing grounds (D-08)` note records **OpenPhish DROPPED** (Terms of Use forbid commercial use AND redistribution, quoted) and **Google Safe Browsing swapped to Web Risk** (SB is "for non-commercial use only") — mirroring the existing SpamShield/Nazario drop precedent.
- Gate is GREEN (`py tests/test_feed_licenses.py` exits 0, 4 FEED-LICENSE markers); `eval_harness.py` and `test_landscape_coverage.py` remain green (doc-only change, no detection surface touched).

## Task Commits

Each task was committed atomically:

1. **Task 1: Write test_feed_licenses.py (failing)** - `325f46e` (test — TDD RED, 7 issues, exit 1)
2. **Task 2: Add per-feed license blocks to NOTICE (URL-05)** - `a13e857` (docs — TDD GREEN, gate exits 0)

**Plan metadata:** (final docs commit — this SUMMARY + STATE.md + ROADMAP.md + REQUIREMENTS.md)

_TDD: the RED test commit precedes the GREEN doc commit; the implementation here is a documentation file, so the GREEN commit is typed `docs` (not `feat`)._

## Files Created/Modified
- `tests/test_feed_licenses.py` - Doc-coverage gate: FEED-LICENSE marker parser, INTEGRATED_FEEDS/DROPPED_OR_SWAPPED ground truth, per-feed term checks, drop/swap honesty checks, set-equality of declared blocks vs the integrated set.
- `NOTICE` - Added the URL-05 feed-license section: URLhaus + Google Web Risk FEED-LICENSE blocks and the D-08 OpenPhish-dropped / Safe-Browsing-swapped note, with source citations.

## Decisions Made
- **URL-05 marked COMPLETE.** It is a pure documentation requirement whose entire deliverable is the NOTICE summaries + the machine-check — there is no downstream consumption, so 05-03 is its sole closer (contrast URL-02/03/04, deliberately kept PENDING at 05-01/05-02 until their signals are wired at 05-04..07). Marking it complete is honest, not premature.
- **Set-equality over presence-only.** The gate asserts the *declared* FEED-LICENSE block set equals `INTEGRATED_FEEDS` exactly (the built==taxonomy idiom from the landscape gate), so it fails both on a missing integrated block and on a dropped/swapped feed accidentally documented as integrated.
- **Cited, not invented.** All license text is drawn from `05-RESEARCH.md §Licensing Analysis` (CC0, the "may require a paid subscription" caveat, the "non-commercial use only" SB clause, and the two quoted OpenPhish Terms-of-Use clauses). The honesty constraint forbids fabricated license terms.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered
None. RED was confirmed before writing NOTICE (7 failing checks, exit 1); GREEN confirmed after (exit 0, 4 markers). The LF→CRLF Git warning on Windows is benign (autocrlf normalization).

## User Setup Required
Non-blocking ops follow-up (tracked as the plan's `user_setup`, consumed at 05-05):
- `URLHAUS_AUTH_KEY` — free registration at `auth.abuse.ch`; confirm the free fair-use tier covers FraudSafe's server-side fetch volume. The CC0 **redistribution** right the bundle relies on is unaffected either way, so this does not block the phase.
- Google Web Risk needs an opt-in GCP API key (like the cloud-AI tier); absent/over-quota it degrades gracefully. No key is required for this documentation plan.

## Next Phase Readiness
- The URL-05 licensing gate is green and merge-blocking-ready; the feed set that 05-04 (feed_intel), 05-05 (refresh daemon), and 05-07 (integration) build against is now licensed-and-documented (URLhaus bundled, Web Risk live-query, OpenPhish/SB out).
- No blockers. The only open items are the standing ops secrets (URLHAUS_AUTH_KEY, Web Risk key), which are opt-in and degrade gracefully.

## Self-Check: PASSED

- FOUND: `tests/test_feed_licenses.py`, `NOTICE`, `.planning/phases/05-url-threat-intelligence/05-03-SUMMARY.md`
- FOUND commits: `325f46e` (test/RED), `a13e857` (docs/GREEN)
- No tracked-file deletions in the plan's commits.

---
*Phase: 05-url-threat-intelligence*
*Completed: 2026-07-22*
