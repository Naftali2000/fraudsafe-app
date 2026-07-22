---
phase: 05-url-threat-intelligence
plan: 05
subsystem: feeds
tags: [feed-refresh, urlhaus, web-risk, computeDiff, ed25519-bundle, ssrf, dos-bound, daemon-thread, opt-in, graceful-degrade, url-01, honesty-gate, tdd]

# Dependency graph
requires:
  - phase: 05-url-threat-intelligence (05-01)
    provides: the fitted feed calibration params — feed_max_age_days (pruning bound) read from _generated/calibration.py
  - phase: 05-url-threat-intelligence (05-02)
    provides: bundle.py (canonical/sign_bundle/write_bundle/load_and_swap, verify-before-swap, version-monotonic downgrade refusal, placeholder pin) + the FEEDS swap-by-reference singleton
  - phase: 05-url-threat-intelligence (05-04)
    provides: feed_intel._url_hash — the canonical exact-URL hasher this refresh MUST build with so build-key == verdict-path lookup-key
provides:
  - "backend/feeds/refresh.py — the background refresh job: refresh_once() fetches URLhaus (Auth-Key CSV) + maintains the Google Web Risk local 4-byte prefix DB via computeDiff, builds an Ed25519-signed versioned bundle, verifies it, and atomically swaps it into FEEDS"
  - "_get: the SSRF/DoS trust boundary for every outbound fetch — HTTPS-only, ALLOWED_FETCH_HOSTS allowlist, redirects off, hard timeout, MAX_DOWNLOAD_BYTES stream cap"
  - "_fetch_urlhaus + _parse_urlhaus_csv: defensive CSV parse (skip comment/blank/malformed/junk-URL rows) -> {feed_intel._url_hash: dateadded_ts}, MAX_ENTRIES cap, prune > feed_max_age_days; empty/absent -> skip (keep last-good, never wipe)"
  - "_update_webrisk + _apply_webrisk_diff + _decode_raw_hashes: the Web Risk computeDiff DIFF/RESET maintenance (opt-in, off every hot path, no hashes.search) with versionToken/prefix persistence under DATA_DIR"
  - "start_refresh_daemon: a daemon thread whose loop never crashes — NOT started at import (05-07 wires startup)"
  - "tests/test_feed_refresh.py — 11 tests (all network mocked): parse, entry-cap, host-allowlist/HTTPS-only, missing-key graceful, build/sign/verify/swap, Web Risk DIFF/RESET/persist, end-to-end FEEDS population, no-daemon-at-import"
affects: [05-07 (server startup MUST call start_refresh_daemon + re-pin PINNED_PUBKEY_B64 so load_and_swap actually swaps; serve bundle.json same-origin; surface staleness), verify-work]

# Tech tracking
tech-stack:
  added: []   # httpx (already present via anthropic) + stdlib only; no new dependency
  patterns:
    - "Never-fetch-on-verdict-path refresh (RESEARCH Pattern 3): a daemon thread fetch -> normalize -> hash -> sign -> verify-before-swap into the in-memory FEEDS singleton; the verdict path only ever reads FEEDS, so a slow/absent/tampered/rate-limited feed can never slow or corrupt a verdict"
    - "SSRF/DoS-bounded outbound GET: one _get chokepoint enforces HTTPS-only + a fixed host allowlist (refused before any I/O) + redirects-off + hard timeout + a streamed byte cap; a user-supplied URL is never fetched server-side"
    - "Opt-in-key graceful degradation (the llm_intent._client()->None twin): every external dependency (URLHAUS_AUTH_KEY / WEBRISK_API_KEY / FEED_SIGNING_KEY) is read at call time; absent/rate-limited/malformed -> keep the last-good bundle, never raise, never wipe the cache; the whole daemon loop is try/except: pass"
    - "Faithful Web Risk computeDiff local DB: RESET replaces the set; DIFF removes by index into the SORTED prefix list (Web Risk's on-the-wire ordering) then adds additions — applying removals faithfully IS the freshness mechanism (justifies feed_intel's D-06 age-0 scoring); a local 4-byte prefix match is sub-critical, so hashes.search is never on any hot path (Pitfall 6)"

key-files:
  created:
    - backend/feeds/refresh.py
    - tests/test_feed_refresh.py
  modified: []

key-decisions:
  - "URL-01 left PENDING (honesty gate) — this plan ships the refresh MECHANISM, but the daemon is NOT started at server startup (that wiring is 05-07) and PINNED_PUBKEY_B64 is still the 05-02 placeholder, so load_and_swap returns False in production and the cache stays empty/unswapped until 05-07 re-pins the real key. The URL-01 'refreshed by a background job into a local hashed cache' clause is not yet OBSERVABLE at serve time, so marking it complete would be a false status — mirroring 05-01 (URL-03/04 foundation), 05-02 (URL-02 machinery), 05-04 (URL-02/03 signal module). ROADMAP records URL-01 as consumed/live at 05-07."
  - "The URLhaus cache is built by reusing feed_intel._url_hash directly (NOT a re-implemented url_intel+hashlib canonicalization as the plan's Task-2 prose loosely worded it) — the 05-04 contract + this plan's objective require build-key == lookup-key, and re-deriving the canonicalization would risk silent drift that breaks every cache hit. The single canonical hasher is the source of truth."
  - "refresh_once() treats an empty/failed URLhaus fetch as SKIP (return without swapping), never building an empty bundle — a signed empty bundle would swap in and WIPE the last-good URLhaus cache. Keep-last-good beats wipe-on-degrade (Pitfall 5)."
  - "The Web Risk state file (webrisk_state.json: versionToken + recommendedNextDiff + prefixes) is plain JSON, NOT Fernet-encrypted like store.py — these are public threat-list prefixes and a version token, not user data or secrets, so at-rest encryption would add a needless coupling to security.py on this off-path module."
  - "_update_webrisk keeps the plan's 2-tuple return (prefixes, new_token) and persists newVersionToken + recommendedNextDiff + prefixes itself; the daemon uses a fixed REFRESH_SECONDS cadence (the store.py time.sleep idiom, no scheduler) rather than scheduling off recommendedNextDiff, which is persisted as an available hint."

patterns-established:
  - "Pattern: a guarded-optional background ingestion job becomes safe by construction via one SSRF/DoS chokepoint (_get) + opt-in-key-at-call-time graceful degradation + a total try/except loop + keep-last-good-never-wipe, reusing the verdict-path canonical hasher so the built cache key == the lookup key"

requirements-completed: []  # URL-01 in the plan frontmatter is DELIBERATELY left PENDING — see key-decisions (honesty gate; the refresh mechanism is consumed/live at 05-07 startup wiring + re-pin)

# Metrics
duration: 25min
completed: 2026-07-22
---

# Phase 5 Plan 05: Background Feed-Refresh Daemon (URL-01) Summary

**`refresh.py` is the OFF-the-verdict-path background job that fetches URLhaus (Auth-Key CSV) and maintains the Google Web Risk local 4-byte hash-prefix DB via the free `computeDiff` Update API, normalizes URLhaus URLs to their `feed_intel._url_hash` (so the built cache key equals the verdict-path lookup key), builds an Ed25519-signed versioned bundle, verifies it, and atomically swaps it into `FEEDS` — every external key is opt-in and a missing/rate-limited/malformed key keeps the last-good bundle and never crashes the loop, and every outbound fetch is HTTPS-only, host-allowlisted (SSRF), redirect-disabled, hard-timed, and byte-capped (DoS).**

## Performance

- **Duration:** ~25 min
- **Started:** 2026-07-22
- **Completed:** 2026-07-22
- **Tasks:** 3 (TDD: RED test -> URLhaus GREEN -> Web Risk GREEN)
- **Files modified:** 2 (2 created, 0 modified)

## Accomplishments
- New `backend/feeds/refresh.py` (345 lines; min_lines 90 well exceeded): the complete refresh loop — `refresh_once()` fetch/normalize/hash URLhaus + Web Risk `computeDiff` + build/sign/verify/swap, plus `start_refresh_daemon()`. It reuses `bundle.py` (05-02) for sign + verify-before-swap and `feed_intel._url_hash` (05-04) for build==lookup parity; net-new pieces are the daemon loop, the SSRF/DoS `_get`, the defensive URLhaus CSV parser, and the Web Risk local prefix DB — all stdlib + the already-present `httpx`, no new dependency, no scheduler.
- **SSRF + DoS bounds are structural (T-05-04 / T-05-06):** `_get` refuses any host outside `ALLOWED_FETCH_HOSTS` (`urlhaus-api.abuse.ch`, `datalake.abuse.ch`, `webrisk.googleapis.com`) and any non-HTTPS scheme BEFORE issuing a request, disables redirects (a response cannot bounce off-allowlist), hard-times out, and streams with a 64 MiB cap; URLhaus is bounded by `MAX_ENTRIES`, Web Risk by `maxDatabaseEntries`/`maxDiffEntries`. A user-supplied URL is never fetched server-side.
- **Graceful degradation everywhere (D-02, Pitfall 5):** `URLHAUS_AUTH_KEY` / `WEBRISK_API_KEY` / `FEED_SIGNING_KEY` are read at call time; absent/rate-limited/malformed each degrades to "keep last-good", never raises. `refresh_once()` with no keys leaves `FEEDS` untouched; the daemon loop is wrapped `try/except: pass`; an empty URLhaus parse is treated as skip (never wipes the cache).
- **Web Risk local prefix DB, off every hot path (Pitfall 6):** `_update_webrisk` maintains the 4-byte prefix set via `computeDiff` (SOCIAL_ENGINEERING) — RESET replaces the set, DIFF removes by sorted-index then adds additions (faithful removals = the freshness mechanism that justifies feed_intel's D-06 age-0 scoring), persisting the `newVersionToken` + prefixes so the next diff resumes. `hashes.search` is never called anywhere (grep-verified: the only two `_get` targets are the URLhaus export and `computeDiff`).
- New `tests/test_feed_refresh.py` (11 tests, ALL network mocked — no real HTTP): CSV parse -> `feed_intel._url_hash` map, entry-cap truncation, host-allowlist + HTTPS-only (proven to never touch the transport via a recording bomb), missing-key graceful (FEEDS untouched), full build/sign/verify/swap (in-test Ed25519 key with the verifier re-pinned), Web Risk DIFF/RESET semantics + caps + token persistence, an end-to-end FEEDS.webrisk_prefixes swap, and no-daemon-at-import. Green: `py tests/test_feed_refresh.py` -> 11/11, exit 0.
- **All regression gates green and additive** (refresh is off-path, not imported by the harness): `eval_harness.py` **RESULT PASS** (byte-identical), `test_detection.py` 96/96, `test_feed_bundle.py` 6/6, `test_feed_intel.py` 5/5.

## Task Commits

Each task was committed atomically (explicit `git add <path>`, hooks on, no `--no-verify`):

1. **Task 1: Write test_feed_refresh.py (failing)** — `f725412` (test — TDD RED: `backend/feeds/refresh.py` absent -> ImportError, exit 1)
2. **Task 2: refresh.py — URLhaus fetch/normalize/hash + build/sign/verify-swap + daemon** — `9668cb1` (feat — 7/10 green: URLhaus parse, entry-cap, host-allowlist, missing-key graceful, success, no-import-daemon; Web Risk left an opt-in graceful placeholder)
3. **Task 3: refresh.py — Web Risk local prefix DB via computeDiff** — `f7894ce` (feat — 11/11 green: DIFF/RESET, caps + versionToken, state persistence, end-to-end FEEDS population; grep-clean of hashes.search)

**Plan metadata:** (final docs commit — this SUMMARY + STATE.md + ROADMAP.md)

_TDD: the `test(...)` RED commit precedes the two `feat(...)` GREEN commits; Task 2's commit intentionally left the 3 Web Risk tests RED (incremental TDD across the two implementation tasks — no local hook gates commits; the final state is fully green)._

## Files Created/Modified
- `backend/feeds/refresh.py` — the refresh job: rich product docstring (the never-fetch-on-verdict-path model, the two feeds, opt-in keys, SSRF/DoS bounds, not-started-at-import); `_get` (SSRF/DoS chokepoint); `_parse_dateadded`/`_parse_urlhaus_csv`/`_prune_stale`/`_fetch_urlhaus` (defensive URLhaus ingest via `feed_intel._url_hash`); `_read/_write_webrisk_state` (atomic plain-JSON persistence); `_decode_raw_hashes`/`_apply_webrisk_diff`/`_update_webrisk` (Web Risk computeDiff); `_build_bundle`/`refresh_once` (build->sign->write->verify-swap); `_loop`/`start_refresh_daemon` (daemon, NOT started at import).
- `tests/test_feed_refresh.py` — plain-Python standalone-runnable test scaffold (`__main__` runner + pytest-visible `test_*`), the `test_feed_bundle`/`test_ml_signal` isolation seams: in-test Ed25519 keypair, FEEDS snapshot/restore, env-key save/restore, per-test `DATA_DIR` tempdir, and canned URLhaus CSV + Web Risk computeDiff fixtures.

## Decisions Made
- **URL-01 left PENDING (honesty gate).** This plan ships the refresh mechanism but does not START it at server startup (05-07) and the verifier pin is still the 05-02 placeholder (so `load_and_swap` returns False in production until the 05-07 re-pin) — the requirement is not yet observable/live at serve time. Marking it complete would be a false status, mirroring 05-01/05-02/05-04. `REQUIREMENTS.md` URL-01 stays Pending; the ROADMAP row records "(refresh mechanism only — consumed/live at 05-07)".
- **Reuse `feed_intel._url_hash` for the build key** (not a re-implemented canonicalization), so build-key == verdict-path lookup-key by construction — the load-bearing 05-04 contract and this plan's stated objective.
- **Keep-last-good beats wipe-on-degrade:** an empty/failed URLhaus fetch skips the whole build rather than swapping in an empty bundle that would erase the cache.
- **Web Risk state is plain JSON** (public prefixes + a version token, not user data) — no Fernet-at-rest coupling on this off-path module.
- **Fixed-cadence daemon** (`REFRESH_SECONDS`, the store.py `time.sleep` idiom) — `recommendedNextDiff` is persisted as a hint but not used to schedule (no scheduler dep, per RESEARCH).

## Deviations from Plan

### Auto-fixed / clarified

**1. [Rule 2 - Missing coverage] Added an end-to-end FEEDS.webrisk_prefixes test**
- **Found during:** Task 3 (Web Risk)
- **Issue:** Task 3's acceptance says a RESET "replaces FEEDS.webrisk_prefixes", but the unit tests for `_update_webrisk` only assert the RETURNED set. The literal FEEDS wording was not directly verified end-to-end (build -> sign -> verify -> swap -> FEEDS).
- **Fix:** Added `test_refresh_once_populates_webrisk_into_feeds` — a full mocked `refresh_once` (URLhaus + Web Risk RESET + re-pinned in-test key) asserting the Web Risk prefixes swap all the way into `FEEDS.webrisk_prefixes` beside the URLhaus cache in one signed bundle.
- **Files modified:** tests/test_feed_refresh.py
- **Verification:** 11/11 green; the new test fails if `_build_bundle` drops prefixes or the base64 round-trip breaks.
- **Committed in:** `f7894ce` (Task 3 commit)

**2. [Clarification, not a functional change] `feed_intel._url_hash` over url_intel+hashlib; `refresh_once() -> bool`**
- The plan's Task-2 prose said "canonicalize each url via url_intel and hashlib.sha256"; I used `feed_intel._url_hash` directly (the 05-04 contract / objective mandate) to guarantee build==lookup parity. `refresh_once` returns a bool (swapped-or-not) for testability; the plan left the return type unspecified. Neither changes the plan's intent.

---

**Total deviations:** 1 test-coverage add (Rule 2) + 1 clarification; **0 functional deviations from plan intent.**
**Impact on plan:** The added test literally verifies a stated acceptance criterion; the clarification honors the load-bearing cross-plan contract. No new files, no scope creep. All acceptance criteria met.

## Issues Encountered
None blocking. The LF->CRLF Git warning on Windows is benign (autocrlf). The URLhaus export URL/path + CSV columns are a best-effort per RESEARCH A5 (`urlhaus-api.abuse.ch/v2/files/exports/recent.csv`, Auth-Key header) — all network is mocked in tests, so the exact path is not test-load-bearing and MUST be confirmed against a live sample when the Auth-Key is first configured (tracked as the `URLHAUS_AUTH_KEY` user-setup). The Web Risk canonicalization-parity caveat (Google's URL canonicalization vs `feed_intel._canonical`) is the documented, deliberate divergence already accepted in 05-04 — a Web Risk prefix match is a sub-critical signal, so a rare miss/collision costs at most a corroboration-needing CAUTION.

## Known Stubs
None. `refresh.py` is fully implemented. Its production no-op-until-05-07 behavior (daemon not started at import; `load_and_swap` returning False under the placeholder pin) is BY DESIGN per 05-02/05-04 — the daemon is started and the key re-pinned by the 05-07 integration plan (both out of this plan's scope by contract), not an unfinished stub.

## User Setup Required
**External services are opt-in for this background job** (the job degrades gracefully when each is absent, so nothing here blocks the app or the eval harness):
- `URLHAUS_AUTH_KEY` — free Auth-Key at auth.abuse.ch, to fetch the URLhaus export (also confirm the free fair-use tier covers the server-side fetch volume — an ops follow-up; the CC0 redistribution right is unaffected).
- `WEBRISK_API_KEY` — a Google Cloud API key with the Web Risk API enabled, to maintain the local prefix DB (opt-in; absent -> no Web Risk update, graceful).
- `FEED_SIGNING_KEY` — the Ed25519 private key (base64 raw-32-byte, from tools/feed_keys.py) in a Render secret, to sign the bundle. The matching PUBLIC key is re-pinned into `bundle.PINNED_PUBKEY_B64` at the 05-07 blocking checkpoint.

## Next Phase Readiness
- **05-07 (integration)** — MUST: (1) call `refresh.start_refresh_daemon()` at server startup (NOT on any request path); (2) re-pin `bundle.PINNED_PUBKEY_B64` to the real public key (the placeholder makes `load_and_swap` refuse every bundle today — a loud `feeds:"unconfigured"` health status by design); (3) serve `bundle.json` same-origin; (4) surface bundle staleness (`FEEDS.built_at`) in `/api/health`. Only then do URL-01/02/03 become observable and get marked complete.
- **05-06 (RDAP)** is independent (off-path domain-age via whodap, behind a package-legitimacy checkpoint) and does not depend on this plan.
- No blockers.

## Self-Check: PASSED

- FOUND: `backend/feeds/refresh.py`, `tests/test_feed_refresh.py`, `.planning/phases/05-url-threat-intelligence/05-05-SUMMARY.md`
- FOUND commits: `f725412` (test/RED), `9668cb1` (feat/URLhaus), `f7894ce` (feat/Web Risk)
- No tracked-file deletions in the plan's commits; the intentionally-untracked `03.1-SECURITY.md` was never staged (explicit `git add <path>` throughout).

---
*Phase: 05-url-threat-intelligence*
*Completed: 2026-07-22*
