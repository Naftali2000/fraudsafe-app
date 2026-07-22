---
phase: 05-url-threat-intelligence
plan: 04
subsystem: detection
tags: [feed-intel, urlhaus, web-risk, sub-critical, freshness-decay, shared-host-cap, allowlist, never-block, tdd, url-02, url-03, honesty-gate]

# Dependency graph
requires:
  - phase: 05-url-threat-intelligence (05-01)
    provides: the fitted feed calibration params (feed_weight/feed_half_life_days/feed_max_age_days/feed_sharedhost_cap) + the SHARED_HOSTS / HIGH_TRUST_ALLOWLIST DATA lists compiled into _generated/taxonomy.py
  - phase: 05-url-threat-intelligence (05-02)
    provides: the FEEDS singleton (FEEDS.cache: dict[sha256hex->dateadded_ts]; FEEDS.webrisk_prefixes: frozenset[bytes]) that this module reads on the verdict path
provides:
  - "backend/detection/feed_intel.py — signal(text)->[Signal]: a single bounded, sub-critical, freshness-decayed feed-hit Signal (feed:urlhaus / feed:webrisk) read purely from the in-memory FEEDS cache"
  - "_url_hash(url) / _webrisk_prefix(url): the canonical exact-URL hashers — the CONTRACT the 05-05 bundle builder MUST hash with so build-key == lookup-key"
  - "_decay(age_days) exponential half-life (D-06) + _effective_weight(age, host) (shared-host cap + allowlist) + the import-time assert feed_weight < critical_weight (URL-03 spine)"
  - "tests/test_feed_intel.py — sub_critical, decay, sharedhost_and_allowlist, corroborated_escalates, never_block (all fusion asserted through orchestrator.score)"
affects: [05-05 (refresh daemon MUST reuse _url_hash to build the cache), 05-07 (engine/orchestrator wiring + /api/health staleness), verify-work]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Sub-critical-asserted-at-import feed Signal — the ml_signal.py twin: read CALIBRATION params, `assert _FEED_WEIGHT < critical_weight` at import so a lone feed hit can never DANGER by construction (no orchestrator change)"
    - "Label-boundary suffix domain membership (`host == d or host.endswith('.'+d)`) for the shared-host cap + allowlist — correctly matches multi-label list entries (s3.amazonaws.com, sites.google.com) and gov.il ccSLD subdomains that bare registrable membership would miss; 'evil-google.com' does NOT match 'google.com'"
    - "Exact-URL canonical hashing reusing url_intel._host/_normalize (parity with the offline layer + the ccSLD/host-validation already solved); registrable-host cache hashing deferred (RESEARCH Q4)"
    - "Documented D-06 divergence: URLhaus hits decay off dateadded, Web Risk prefixes scored at age 0 BY DESIGN (computeDiff removals maintain freshness, no per-entry timestamp exists)"

key-files:
  created:
    - backend/detection/feed_intel.py
    - tests/test_feed_intel.py
  modified: []

key-decisions:
  - "URL-02/URL-03 kept PENDING (honesty gate) — this plan is the SIGNAL MODULE only; nothing calls feed_intel.signal() yet (engine wiring is 05-07, deliberately untouched), and the cache is empty until 05-05. Marking them complete now would be a false status, mirroring 05-01 (URL-03/04 foundation) and 05-02 (URL-02 machinery). ROADMAP notes URL-02/03 as consumed at 05-07."
  - "Membership is a label-boundary SUFFIX match on the HOST, not the plan's literal 'registrable-domain membership' — the shipped SHARED_HOSTS list carries multi-label entries (s3.amazonaws.com, sites.google.com, storage.googleapis.com) whose registrable form (amazonaws.com/google.com/googleapis.com) is absent from the list, and HIGH_TRUST_ALLOWLIST's gov.il is a ccSLD whose subdomains registrable-compute to 'www.gov.il' — so registrable membership would silently fail to cap/suppress exactly those hosts (Rule 2)."
  - "Web Risk prefix hits scored at age 0 / full weight BY DESIGN (D-06 divergence, documented in the module docstring + an inline comment) — the computeDiff protocol maintains freshness via removals, so a PRESENT prefix is fresh by construction; not an oversight."
  - "Cache lookup is EXACT-URL-only (hash the canonical URL); registrable-host cache hashing (RESEARCH Q4 'hash both' campaign-catch) is a deliberate DEFERRED simplification — host/reg drive ONLY the D-07 cap + allowlist, never a second cache key. _url_hash is the build-key contract 05-05 must reuse."
  - "engine.py / orchestrator.py / eval_harness.py untouched — proven additive: empty FEEDS.cache -> signal()==[] -> eval_harness byte-identical (RESULT PASS, unchanged 6 benign false-alarms within budget)."

patterns-established:
  - "Pattern: a guarded-optional threat-intel source becomes a bounded sub-critical Signal via an import-time `< critical_weight` assert + a single max-weight aggregator + a total try/except -> [] wrapper (URL-02 never-block, URL-03 never-DANGER-alone), proven THROUGH orchestrator.score without engine wiring"

requirements-completed: []  # URL-02/URL-03 in the plan frontmatter are DELIBERATELY left PENDING — see key-decisions (honesty gate; consumed/closed at 05-07 wiring)

# Metrics
duration: 20min
completed: 2026-07-22
---

# Phase 5 Plan 04: feed_intel — Sub-Critical Feed-Hit Signal (URL-02/03) Summary

**`feed_intel.signal()` turns a URL that hits the in-memory FEEDS cache into ONE bounded, sub-critical, freshness-decayed Signal (`feed:urlhaus` / `feed:webrisk`) — a lone hit fuses to at most CAUTION (`feed_weight 0.33 < critical_weight 0.37`, asserted at import), a shortener/CDN/shared-host hit is SAFE alone (`feed_sharedhost_cap 0.5`), a high-trust-allowlisted host is suppressed entirely, a corroborating critical rule still floors DANGER — read purely in-memory (no file, no network) so it can never block the verdict.**

## Performance

- **Duration:** ~20 min
- **Started:** 2026-07-22
- **Completed:** 2026-07-22
- **Tasks:** 2 (TDD: RED test → GREEN implementation)
- **Files modified:** 2 (2 created, 0 modified)

## Accomplishments
- New `backend/detection/feed_intel.py`: `signal(text) -> list[Signal]` reads the in-memory `FEEDS.cache` (URLhaus SHA-256 hashes) + `FEEDS.webrisk_prefixes` (4-byte prefixes) ONLY, and emits the single highest-weight hit as one bounded Signal. No `open(`, no `httpx`, no network anywhere in the file (grep-clean); the whole body is wrapped so ANY failure returns `[]` (D-04 never-block).
- The URL-03 spine: `assert _FEED_WEIGHT < CALIBRATION["critical_weight"]` at import (mirrors `ml_signal.py`'s `_ML_CAP < critical_weight`) makes "a feed hit alone can never DANGER" true by construction — no orchestrator change needed. Proven through the shared `orchestrator.score()` seam, not a re-implemented noisy-OR.
- Freshness + bounds: `_decay(age_days)` = exponential half-life off the URLhaus `dateadded` timestamp (1.0 fresh / 0.5 at half-life / 0.0 past max-age, D-06); `_effective_weight` applies the `feed_sharedhost_cap` on a shared host and 0.0 on an allowlisted host (D-07). Web Risk prefixes are scored at age 0 / full weight BY DESIGN (documented divergence).
- New `tests/test_feed_intel.py` (twin of `test_ml_signal.py`): five behaviors — `test_sub_critical`, `test_decay`, `test_sharedhost_and_allowlist`, `test_corroborated_escalates`, `test_never_block` — all fusion assertions routed through `orchestrator.score`, test state injected via `FEEDS.cache` + `feed_intel._url_hash(url)` and restored in a `finally`. Green: `py tests/test_feed_intel.py` exits 0 (5/5).
- All regression gates green and additive: `eval_harness.py` **RESULT PASS** (byte-identical — feed_intel not yet wired; empty cache → `signal()==[]`), `test_detection.py` 96/96, `test_verdict_quality.py` OK.

## Task Commits

Each task was committed atomically (explicit `git add <path>`, hooks on, no `--no-verify`):

1. **Task 1: Write test_feed_intel.py (failing)** — `727dad4` (test — TDD RED: module absent, ImportError, exit 1)
2. **Task 2: feed_intel.py — sub-critical decayed feed Signal** — `63bb9a6` (feat — TDD GREEN: 5/5 tests + all gates green)

**Plan metadata:** (final docs commit — this SUMMARY + STATE.md + ROADMAP.md)

_TDD: the `test(...)` RED commit precedes the `feat(...)` GREEN commit; no REFACTOR commit was needed (the GREEN implementation was already clean)._

## Files Created/Modified
- `backend/detection/feed_intel.py` — the feed-hit signal: rich product docstring (never-block model, sub-critical bound, D-06/D-07 semantics, the two deliberate decisions); import-time `< critical_weight` assert; `_canonical`/`_url_hash`/`_webrisk_prefix` (reuse `url_intel._host`/`_normalize`); `_decay`; `_under`/`_is_shared_host`/`_is_allowlisted` (label-boundary suffix match); `_effective_weight`; `signal(text)` reading FEEDS only, colon-namespaced `feed:urlhaus` / `feed:webrisk` detector ids.
- `tests/test_feed_intel.py` — plain-Python standalone-runnable test scaffold (`__main__` runner + pytest-visible `test_*`), the `test_ml_signal.py` isolation seam + `FEEDS.cache` snapshot/restore idiom.

## Decisions Made
- **URL-02 & URL-03 left PENDING (honesty gate).** This plan ships the feed-hit signal MODULE, but nothing on the verdict path calls it yet — `engine.py`/`orchestrator.py` are deliberately untouched (wiring is 05-07) and the FEEDS cache is empty until the 05-05 refresh runs. So the requirements are not yet OBSERVABLE at serve time; marking them complete would be a false status, mirroring 05-01 (URL-03/04 foundation) and 05-02 (URL-02 machinery). `REQUIREMENTS.md` URL-02/03 stay Pending; the ROADMAP row records "(signal module only — consumed at 05-07)".
- **Suffix-match membership over registrable-only (Rule 2 correctness — see Deviations).**
- **Web Risk age-0 divergence (D-06) documented, not silent** — both in the module docstring and an inline comment at the scoring site, citing the computeDiff-removals-maintain-freshness rationale.
- **Exact-URL cache key only; `_url_hash` is the 05-05 build contract** — registrable-host hashing is the deferred RESEARCH Q4 simplification; host/registrable are computed only to drive the D-07 cap + allowlist.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 2 - Missing Critical] Domain membership is a label-boundary SUFFIX match on the host, not the plan's literal registrable-domain membership**
- **Found during:** Task 2 (feed_intel.py — the `_is_shared_host` / `_is_allowlisted` helpers)
- **Issue:** The plan specified "registrable-domain membership in the compiled lists". But the shipped `SHARED_HOSTS` list (from 05-01) carries multi-label entries — `s3.amazonaws.com`, `sites.google.com`, `storage.googleapis.com` — whose registrable form (`amazonaws.com`, `google.com`, `googleapis.com`) is NOT in the list, so registrable-membership would silently fail to CAP a hit on those very shared hosts. Symmetrically, `HIGH_TRUST_ALLOWLIST` contains `gov.il`, a ccSLD whose subdomains (`www.gov.il`, `services.gov.il`) `url_intel._registrable`-compute to `www.gov.il` — never bare `gov.il` — so a real IL-gov host would not be suppressed.
- **Fix:** `_under(host, domains) = any(host == d or host.endswith("." + d) for d in domains)` — matches a host that IS a listed domain or a sub-host of one, at a label boundary (the leading `.` keeps `evil-google.com` from matching `google.com`). Applied to both the cap and the allowlist; `_effective_weight` reduced from `(age, host, reg)` to `(age, host)` accordingly. Allowlist is still checked before the cache lookup (suppress-first), so a shared subdomain of an allowlisted registrable resolves to the SAFE suppression outcome.
- **Files modified:** backend/detection/feed_intel.py
- **Verification:** `test_sharedhost_and_allowlist` green (bit.ly capped below caution → SAFE alone; google.com suppressed to `[]`); the module-doc `_under` rationale documents the boundary-safety. eval_harness byte-identical.
- **Committed in:** `63bb9a6` (Task 2 commit)

---

**Total deviations:** 1 auto-fixed (1 missing-critical correctness fix)
**Impact on plan:** The fix is required for the D-07 cap/allowlist to actually function on the shipped host lists; it strengthens the shared-host cap and allowlist rather than expanding scope. No new files, no scope creep. All acceptance criteria met.

## Issues Encountered
None blocking. The LF→CRLF Git warning on Windows is benign (autocrlf normalization). RED was confirmed before writing the module (ImportError, exit 1); GREEN + all four gates confirmed after.

## Known Stubs
None. `feed_intel.signal()` is fully implemented and correct for a populated cache; its returning `[]` today is not a stub but the designed empty-cache behavior — the cache is populated by the 05-05 refresh daemon and consumed by the 05-07 engine wiring (both out of this plan's scope by contract).

## User Setup Required
None - no external service configuration required for this plan. (The feed-fetch ops secrets `URLHAUS_AUTH_KEY` / Web Risk GCP key are consumed by the 05-05 refresh daemon, not here; this module reads only the in-memory cache.)

## Next Phase Readiness
- **05-05 (refresh daemon)** — MUST build the URLhaus cache by hashing each canonical URL with `feed_intel._url_hash` (and prefixes with `_webrisk_prefix`) so the build key equals the lookup key; this is the load-bearing contract this plan establishes.
- **05-07 (integration)** — wires `signals += feed_intel.signal(text)` into `engine.py` beside the `ml_signal` fusion (with the same "skip if a rule already floors DANGER" cost-guard) and surfaces bundle staleness in `/api/health`; that is where URL-02 (never-block, live) and URL-03 (feed hit as a weighted decayed signal) become observable and get marked complete.
- No blockers.

## Self-Check: PASSED

- FOUND: `backend/detection/feed_intel.py`, `tests/test_feed_intel.py`, `.planning/phases/05-url-threat-intelligence/05-04-SUMMARY.md`
- FOUND commits: `727dad4` (test/RED), `63bb9a6` (feat/GREEN)
- No tracked-file deletions in the plan's commits; the intentionally-untracked `03.1-SECURITY.md` was never staged (explicit `git add <path>` throughout).

---
*Phase: 05-url-threat-intelligence*
*Completed: 2026-07-22*
