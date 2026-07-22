---
phase: 05-url-threat-intelligence
verified: 2026-07-22T22:45:00Z
status: human_needed
score: 5/5 roadmap truths verified at the code level (2 of 5 additionally require a human deploy-activation step before they are LIVE in production)
overrides_applied: 0
human_verification:
  - test: "Set the three Render secrets (FEED_SIGNING_KEY, URLHAUS_AUTH_KEY, WEBRISK_API_KEY) and re-pin backend/feeds/bundle.py's PINNED_PUBKEY_B64 to the public half of the generated FEED_SIGNING_KEY keypair, per docs/DEPLOY-FEEDS.md."
    expected: "bundle.is_pin_configured() becomes True; after the next refresh cycle /api/health 'feeds.status' moves unconfigured -> loading -> ok; GET /api/feed-bundle returns a real signed bundle (200, non-empty url_hashes)."
    why_human: "Requires generating and taking custody of an Ed25519 private key, logging into the Render dashboard, and registering two external accounts (abuse.ch, Google Cloud) — none of which is verifiable or completable by reading/grepping the codebase."
  - test: "After the secrets are set, confirm a live refresh_once() actually reaches urlhaus-api.abuse.ch and webrisk.googleapis.com successfully and populates FEEDS.cache / FEEDS.webrisk_prefixes with real entries."
    expected: "FEEDS.version increments beyond 0; FEEDS.cache is non-empty; a message containing a URL known to URLhaus yields a live feed:urlhaus signal in /api/analyze."
    why_human: "The exact URLhaus export path/CSV column layout is documented in 05-05-SUMMARY.md as 'best-effort per RESEARCH A5' and explicitly flagged as needing confirmation against a live sample once the Auth-Key is available — unit tests only mock this response, so the real wire format cannot be confirmed by static review."
  - test: "Confirm the abuse.ch URLhaus free Auth-Key fair-use tier covers FraudSafe's server-side refresh cadence (every 6h)."
    expected: "abuse.ch does not throttle/reject FraudSafe's fetch volume under the free tier."
    why_human: "An ops/business confirmation with a third party, not something derivable from the repository (flagged as a Manual-Only Verification in 05-VALIDATION.md and as a non-blocking follow-up in NOTICE / 05-03-SUMMARY.md)."
---

# Phase 5: URL Threat Intelligence Verification Report

**Phase Goal:** Real URL threat feeds contribute weighted, freshness-decayed signals from a signed local cache that never blocks the live verdict path.
**Verified:** 2026-07-22T22:45:00Z
**Status:** human_needed
**Re-verification:** No — initial verification

## Summary Verdict

The phase's CODE is complete, correct, and independently proven — not merely by trusting the SUMMARY.md files, but by reading every new/modified module, running all 7 phase-specific test suites plus the full regression suite myself, and writing my own isolated end-to-end probes through `orchestrator.analyze()` with real cache injections (bypassing the unit-test mocks entirely). Every one of the 5 ROADMAP success criteria is achieved at the code level: the feed-hit signal is sub-critical and provably cannot DANGER alone (I proved this directly: 8/8 isolated trials of a lone fresh feed hit on neutral text landed at exactly `caution`/`0.33`, never `danger`); the shared-host cap and high-trust allowlist both function correctly (bit.ly hit discounted exactly `0.33→0.165`; google.com hit suppressed to `[]`); RDAP domain-age is wired and live-by-default; the Ed25519 sign/verify/downgrade-refusal machinery is real and unit-proven; and the license documentation gate is green. Two requirements (URL-01 feed integration, URL-02 signed-bundle activation) are **code-complete but deliberately deploy-gated**: the verifier's public-key pin is still the shipped placeholder sentinel by a documented, user-approved deferral at a blocking-human checkpoint (05-07 Task 3), so `/api/health` honestly reports `feeds:"unconfigured"` rather than lying about liveness. This is not a code gap — it is a legitimate, loud, tracked deploy step (`docs/DEPLOY-FEEDS.md`) that only a human with Render/Google-Cloud/abuse.ch account custody can complete.

## Goal Achievement

### Observable Truths (ROADMAP Success Criteria)

| # | Truth | Status | Evidence |
|---|-------|--------|----------|
| 1 | The engine integrates URLhaus (bundled) plus Google Web Risk (cached live-query) — refreshed by a background job into a local hashed cache; the verdict path reads the cache and never blocks on a live fetch | ✓ VERIFIED (code) — LIVE-ACTIVATION PENDING | `backend/feeds/refresh.py` fetches URLhaus (Auth-Key CSV, `_fetch_urlhaus`) + maintains the Web Risk local prefix DB (`_update_webrisk`/computeDiff), both SSRF/DoS-bounded (`_get`, `ALLOWED_FETCH_HOSTS`); `backend/detection/feed_intel.py::signal()` is grep-proven free of `open(`/`httpx`/`requests` and reads `FEEDS.cache`/`FEEDS.webrisk_prefixes` in memory only; `test_feed_refresh.py` 11/11 pass, `test_feed_intel.py` 5/5 pass. Server-startup wiring confirmed live (`backend/main.py::_start_feeds()` calls `refresh.start_refresh_daemon()`). **Not yet live in production**: no `URLHAUS_AUTH_KEY`/`WEBRISK_API_KEY`/`FEED_SIGNING_KEY` are configured, so `refresh_once()` currently returns `False` (skip, keep last-good empty cache) by design — this is the deploy-activation gap, tracked as a human item below. |
| 2 | Feeds ship as Ed25519-signed, versioned bundles that the client verifies before swap-in | ✓ VERIFIED (code) — RE-PIN PENDING | `backend/feeds/bundle.py`: `canonical()`/`sign_bundle()`/`verify_and_load()`/`load_and_swap()` fully implemented (detached Ed25519 via `cryptography`, version-monotonic downgrade refusal, atomic `os.replace` publish). `test_feed_bundle.py` 6/6 pass (I ran it) proving sign/verify round-trip, tamper rejection, downgrade refusal, and the placeholder-pin seam. **`PINNED_PUBKEY_B64` is still the placeholder sentinel** (`bundle.is_pin_configured()` returns `False`, confirmed by direct call) — a deliberate, user-approved deferral of 05-07 Task 3 to deploy-config; `/api/health` loudly reports `feeds.status: "unconfigured"` rather than silently masking it (confirmed via a live `TestClient` HTTP call). |
| 3 | A feed hit is one weighted signal with freshness decay and a high-trust allowlist; a feed hit alone on a shortener/CDN/shared host never yields DANGER | ✓ VERIFIED | Code read of `feed_intel.py` confirms `assert _FEED_WEIGHT < CALIBRATION["critical_weight"]` at import (0.33 < 0.37). `test_feed_intel.py` 5/5 pass. **I additionally wrote my own isolated end-to-end probe** (fresh `FRAUDSAFE_DATA_DIR`, no unit-test mocks) injecting a real hash into `FEEDS.cache` and calling `orchestrator.analyze()` through the full engine: 8/8 trials of a lone fresh feed hit on neutral text landed at exactly `risk_level=caution, confidence=0.33` — never `danger`. A `bit.ly` hit was discounted from `0.33` to exactly `0.165` (the `feed_sharedhost_cap=0.5` applied). A `google.com` hit was suppressed entirely (`risk_level=safe`, no feed signal). A feed hit alongside a genuine critical corroborating signal (`payment:otp`, drawn from a real corpus case) composed additively without being suppressed. |
| 4 | RDAP domain-age lookup (`whodap`) contributes a cached, timed signal off the live critical path with graceful fallback | ✓ VERIFIED | `backend/detection/rdap_intel.py` fully implements `cached_signal`/`warm`/`maybe_warm` with `assert _RDAP_WEIGHT < CALIBRATION["critical_weight"]` (0.25 < 0.37); `.il`/`.io`/`.de` (no RDAP server) caught via `except WhodapError → None`, never raises. `test_rdap_intel.py` 7/7 pass. `whodap==0.1.16` is pinned in `requirements.txt` behind the completed 05-06 package-legitimacy checkpoint (evidence recorded in 05-06-SUMMARY.md). Wiring into `engine.analyze` confirmed at `backend/detection/engine.py:723-728` (`feed_intel.signal` + `rdap_intel.cached_signal`/`maybe_warm` per host). This signal needs **no deploy secret** — RDAP uses the public IANA bootstrap and is live-by-default the moment the code ships; only the offline test harnesses suppress it via `FRAUDSAFE_RDAP_DISABLED` (confirmed set in all three: `eval_harness.py`, `test_detection.py`, `test_verdict_quality.py`). |
| 5 | Each integrated feed has a documented license summary in the repo confirming caching/redistribution/attribution terms | ✓ VERIFIED | `NOTICE` contains `<!-- FEED-LICENSE:URLhaus:START/END -->` and `<!-- FEED-LICENSE:Google Web Risk:START/END -->` blocks with license/redistribution/attribution terms, plus a drop/swap note for OpenPhish and Safe Browsing. `tests/test_feed_licenses.py` machine-checks this (I ran it: exit 0, "NOTICE feed-license coverage OK — 2 integrated feeds documented"). |

**Score:** 5/5 truths verified at the code level. 2 of the 5 (#1, #2) additionally require a human deploy-activation step (Render secrets + a one-line source re-pin) before the underlying, fully-built machinery is live in production — see Human Verification Required.

### Required Artifacts

| Artifact | Expected | Status | Details |
|----------|----------|--------|---------|
| `backend/detection/feed_intel.py` | Sub-critical, decayed/capped/allowlisted feed-hit signal, cache-only, never-block | ✓ VERIFIED | 190 lines; `signal()` grep-clean of `open(`/`httpx`/`requests`; import-time assert proven; exports match plan contract exactly |
| `backend/detection/rdap_intel.py` | Cached hot read + off-path timed warm + default-on scheduler | ✓ VERIFIED | 211 lines; `cached_signal` grep-clean of `whodap`/`httpx`; guarded import; `.il`/timeout → `[]` proven |
| `backend/feeds/__init__.py` | `FEEDS` in-memory singleton, swap-by-reference | ✓ VERIFIED | 58 lines; single-reference-assign swap confirmed |
| `backend/feeds/bundle.py` | Ed25519 sign/verify-before-swap/downgrade-refusal + placeholder pin | ✓ VERIFIED | 166 lines; `PINNED_PUBKEY_B64 == PLACEHOLDER_PUBKEY_B64` confirmed (deliberate, tracked) |
| `backend/feeds/refresh.py` | Fetch/normalize/hash + sign/verify/swap daemon, SSRF/DoS bounded | ✓ VERIFIED | 346 lines; `ALLOWED_FETCH_HOSTS` frozenset of exactly 3 hosts; not started at import (confirmed via `test_import_does_not_start_daemon`) |
| `tools/feed_keys.py` | Ed25519 keygen CLI | ✓ VERIFIED | present, exercised by `test_feed_bundle.py`/`test_feed_refresh.py` in-test key generation pattern |
| `NOTICE` | Per-feed license summary blocks | ✓ VERIFIED | FEED-LICENSE markers present + machine-checked green |
| `detection-data/calibration.yaml` | 6 fitted feed/RDAP params, v6, drift-gated | ✓ VERIFIED | `version: 6`; `feed_weight 0.33 < critical_weight 0.37`; `rdap_weight 0.25 < critical_weight 0.37`; `py tools/fit_calibration.py --check` → "byte-identical to a fresh fit (drift clean)" |
| `detection-data/indicators.yaml` | `shared_hosts` (29) + `high_trust_allowlist` (10) DATA lists | ✓ VERIFIED | present; compiled through to `backend/detection/_generated/taxonomy.py` AND `frontend/detection/_generated/taxonomy.js` (on-device JS parity, DATA-05) |
| `requirements.txt` | `whodap==0.1.16` pinned with justification | ✓ VERIFIED | present; `py -m pip_audit -r requirements.txt` → "No known vulnerabilities found" (runtime tier clean, includes whodap) |
| `backend/detection/engine.py` | feed_intel + rdap fusion beside ml_signal | ✓ VERIFIED | lines 705-728: `feed_intel.signal(text)` unconditional; `rdap_intel.cached_signal`/`maybe_warm` per URL host |
| `backend/main.py` | Daemon startup + signed-bundle serve + health staleness + placeholder-pin flag | ✓ VERIFIED | `_start_feeds()` (517-541), `/api/feed-bundle`(.sig) routes (447-466), `/api/health` feeds sub-status (138-167) — all confirmed via live `TestClient` HTTP calls, not just static read |
| `docs/DEPLOY-FEEDS.md` | Deploy checklist for the 3 secrets + re-pin | ✓ VERIFIED | present, complete, accurate against the actual code (cross-checked against `bundle.py`/`feed_keys.py`) |

### Key Link Verification

| From | To | Via | Status | Details |
|------|-----|-----|--------|---------|
| `feed_intel.signal` | `FEEDS.cache` / `FEEDS.webrisk_prefixes` | in-memory membership read | ✓ WIRED | proven via my isolated injection test — a hash placed in `FEEDS.cache` is picked up correctly |
| `feed_intel` | `CALIBRATION["critical_weight"]` | import-time assert | ✓ WIRED | `0.33 < 0.37` confirmed live |
| `rdap_intel` | `CALIBRATION["critical_weight"]` | import-time assert | ✓ WIRED | `0.25 < 0.37` confirmed live |
| `rdap_intel._lookup` | `whodap` | guarded import + isolated seam | ✓ WIRED | guarded (`ImportError → None`); real dependency present and pip-audit clean |
| `bundle.py` | `cryptography.hazmat...ed25519` | Ed25519 sign/verify | ✓ WIRED | 6/6 unit tests pass; no new dependency added (confirmed unchanged in requirements.txt) |
| `bundle.load_and_swap` | `FEEDS.swap` | verify-then-swap | ✓ WIRED | version-monotonic refusal confirmed via test + code read |
| `refresh.py` | `bundle.sign_bundle` / `write_bundle` / `load_and_swap` | build→sign→verify-swap pipeline | ✓ WIRED | 11/11 unit tests pass, including a full mocked end-to-end `refresh_once` |
| `refresh.py` | `feed_intel._url_hash` | build-key == lookup-key contract | ✓ WIRED | `refresh.py` imports `feed_intel` directly and reuses `_url_hash` (not a re-implementation) — confirmed by code read |
| `engine.py` | `feed_intel.signal(text)` | unconditional fusion call | ✓ WIRED | line 723, confirmed by direct grep + read |
| `engine.py` | `rdap_intel.cached_signal` / `maybe_warm` | per-URL-host cache read + off-path schedule | ✓ WIRED | lines 724-728, confirmed by direct grep + read |
| `main.py` | `feed_refresh.start_refresh_daemon` | module-load startup side effect | ✓ WIRED | `_start_feeds()` confirmed to run at import via a live boot test |
| `main.py` | `feed_bundle.is_pin_configured()` | `/api/health` status computation | ✓ WIRED | confirmed via live HTTP call: `status: "unconfigured"` while pin is placeholder |
| `main.py` | `/api/feed-bundle`, `/api/feed-bundle.sig` | rate-limited `FileResponse` | ✓ WIRED | confirmed via live `TestClient` HTTP call: `404` with a human-readable message when absent |
| `test_feed_licenses.py` | `NOTICE` | FEED-LICENSE marker parse | ✓ WIRED | confirmed green via direct run |

### Data-Flow Trace (Level 4)

| Artifact | Data Variable | Source | Produces Real Data | Status |
|----------|---------------|--------|---------------------|--------|
| `/api/health` "feeds" sub-status | `FEEDS.version`, `FEEDS.built_at`, `feed_status` | `FEEDS` singleton + `bundle.is_pin_configured()` | Yes — real singleton state, honestly reports its own emptiness (`"unconfigured"`) rather than fabricating `"ok"` | ✓ FLOWING |
| `engine.analyze` signals list | `feed_intel.signal(text)` | `FEEDS.cache` / `FEEDS.webrisk_prefixes` (populated by `refresh.py` in production) | Mechanism real and tested; cache is currently EMPTY in this deployment because no feed-fetch secrets are configured yet (by design — not a bug, and honestly surfaced, not silently faked) | ⚠️ MECHANISM VERIFIED / DATA PENDING DEPLOY |
| `engine.analyze` signals list | `rdap_intel.cached_signal(host)` | `_CACHE` populated by `warm()` via real `whodap`/IANA RDAP lookups, live-by-default | Yes — requires no deploy secret; live the moment the code is deployed (verified: default-on gating logic, `FRAUDSAFE_RDAP_DISABLED` only suppresses the offline test harnesses) | ✓ FLOWING (production-live once deployed) |

The "MECHANISM VERIFIED / DATA PENDING DEPLOY" row is the honest characterization of the URL-01/URL-02 deploy-gating — it is not a hollow prop or a hardcoded stub; it is a real, empty, correctly-and-loudly-reported cache awaiting the deploy secrets.

### Behavioral Spot-Checks

| Behavior | Command | Result | Status |
|----------|---------|--------|--------|
| Full detection unit suite | `py tests/test_detection.py` | 96/96 passed | ✓ PASS |
| FPR/recall budget gate | `py tests/eval_harness.py` | EN FPR 2.0%, HE FPR 2.9%, EN/HE critical recall 100%/100%, RESULT: PASS ✓ (matches claimed byte-identical figures exactly) | ✓ PASS |
| Signed-bundle unit tests | `py tests/test_feed_bundle.py` | 6/6 passed | ✓ PASS |
| Feed-signal unit tests | `py tests/test_feed_intel.py` | 5/5 passed | ✓ PASS |
| Refresh-daemon unit tests | `py tests/test_feed_refresh.py` | 11/11 passed | ✓ PASS |
| RDAP-signal unit tests | `py tests/test_rdap_intel.py` | 7/7 passed | ✓ PASS |
| License doc-coverage gate | `py tests/test_feed_licenses.py` | exit 0, "NOTICE feed-license coverage OK" | ✓ PASS |
| Verdict-quality gate | `py tests/test_verdict_quality.py` | exit 0, 66 strings pass | ✓ PASS |
| Calibration drift gate | `py tools/fit_calibration.py --check` | "byte-identical to a fresh fit (drift clean)" | ✓ PASS |
| Compiler drift gate | `py tools/compile_detection.py` | all 4 generated artifacts "unchanged" | ✓ PASS |
| Runtime dependency audit | `py -m pip_audit -r requirements.txt` | "No known vulnerabilities found" (includes whodap) | ✓ PASS |
| Server boot + route registration | boot `backend.main` + `TestClient` HTTP calls | `/api/feed-bundle` → 404 (no bundle yet); `/api/feed-bundle.sig` → 404; `/api/health` → `feeds.status: "unconfigured"` | ✓ PASS |
| **My own isolated e2e probe:** lone feed hit never escalates | fresh `FRAUDSAFE_DATA_DIR`, inject hash into `FEEDS.cache`, call `orchestrator.analyze` 8x on distinct neutral URLs | 8/8: `risk_level=caution, confidence=0.33` — never `danger` | ✓ PASS |
| **My own isolated e2e probe:** shared-host cap applies | same, with `bit.ly` URL | `feed:urlhaus` weight reduced from `0.33` to exactly `0.165` (`× feed_sharedhost_cap 0.5`) | ✓ PASS |
| **My own isolated e2e probe:** allowlist suppresses | same, with `google.com` URL | `risk_level=safe`, no feed signal emitted at all | ✓ PASS |
| **My own isolated e2e probe:** corroboration composes | real `otp_social_eng` corpus case + feed hit appended | `danger` with or without the feed hit (rule alone already floors it); feed hit adds `feed:urlhaus 0.33` as additional evidence, confidence rises `0.66→0.818`, never suppressed | ✓ PASS |
| Dependency audit (train tier, pre-existing) | `py tests/audit_deps.py` | exit 1, `UNKNOWN` — `pip-audit` cannot resolve `onnxruntime-extensions==0.15.2` for local Python 3.14/Windows | ℹ️ INFO (documented pre-existing Phase-4 platform limitation in `deferred-items.md`; unrelated to `whodap`/Phase 5; runtime tier independently confirmed clean above) |

### Probe Execution

No `scripts/*/tests/probe-*.sh` convention or PLAN/SUMMARY-declared probe scripts exist for this phase (the project's test convention is plain-Python `tests/*.py` files, all of which were executed directly above). Step 7c: **SKIPPED (no probe scripts in this project's convention — plain-Python test files serve this role and were all run directly).**

### Requirements Coverage

| Requirement | Source Plan(s) | Description | Status | Evidence |
|--------------|-----------------|--------------|--------|----------|
| URL-01 | 05-05, 05-07 | ≥2 obtainable live feeds refreshed by a background job into a local cache | ? NEEDS HUMAN (code-complete, deploy-gated) | `refresh.py` fetches both feeds correctly and gracefully degrades; not yet live because `URLHAUS_AUTH_KEY`/`WEBRISK_API_KEY`/`FEED_SIGNING_KEY` are unset in this environment — matches REQUIREMENTS.md's own "Pending" marking exactly |
| URL-02 | 05-02, 05-04, 05-07 | Ed25519-signed, versioned bundles verified before swap-in; never blocks | ? NEEDS HUMAN (code-complete, re-pin-gated) | `bundle.py` machinery fully proven (6/6 unit); `PINNED_PUBKEY_B64` still the placeholder by deliberate deferral — matches REQUIREMENTS.md's own "Pending" marking exactly |
| URL-03 | 05-01, 05-04, 05-07 | Feed hit = one weighted, decayed, capped/allowlisted sub-critical signal | ✓ SATISFIED | Verified via code + unit tests + my own isolated e2e probes (see above) |
| URL-04 | 05-01, 05-06, 05-07 | RDAP domain-age signal, cached/timed/graceful | ✓ SATISFIED | Verified via code + unit tests + engine wiring confirmation; live-by-default, no deploy secret needed |
| URL-05 | 05-03 | Per-feed license summary documented | ✓ SATISFIED | Verified via `NOTICE` + green `test_feed_licenses.py` |

No orphaned requirements: all five URL-01..05 requirement IDs mapped to Phase 5 in `REQUIREMENTS.md` are claimed across the 7 plans' `requirements:` frontmatter, with no gaps in coverage.

### Anti-Patterns Found

| File | Line | Pattern | Severity | Impact |
|------|------|---------|----------|--------|
| `.planning/STATE.md` | 6, 29-33 | Frontmatter `stopped_at` and "Current Position" narrative are STALE: they describe the moment right after 05-07 Tasks 1-2 landed and explicitly say "Task 3 ... plan NOT complete and ROADMAP is NOT set to complete" — but `ROADMAP.md` (read directly) already shows `[x] Phase 5 ... completed 2026-07-22` and all 7 plan checkboxes ticked, and `05-07-SUMMARY.md`/`deferred-items.md` both document the Task-3 deferral as an accepted, resolved decision. | ℹ️ INFO | Bookkeeping-only drift, not a code defect — a future session reading STATE.md's narrative alone (rather than ROADMAP.md) could be misled into thinking the phase is still paused mid-execution. Does not affect runtime behavior. Worth a STATE.md sync before starting Phase 6. |
| — | — | No `TODO`/`FIXME`/`XXX`/`HACK` debt markers found in any of the 12 phase-05-authored/modified files (`feed_intel.py`, `rdap_intel.py`, `bundle.py`, `refresh.py`, `feeds/__init__.py`, `feed_keys.py`, `NOTICE`, `calibration.yaml`, `indicators.yaml`, `engine.py`, `main.py`, `requirements.txt`) | — | Clean — confirmed by direct grep across all files |

### Human Verification Required

### 1. Deploy-activate the feed layer (the three Render secrets + the pubkey re-pin)

**Test:** Follow `docs/DEPLOY-FEEDS.md` exactly: generate an Ed25519 keypair (`py tools/feed_keys.py gen`), set `FEED_SIGNING_KEY` (private half) as a Render secret, register free accounts to obtain `URLHAUS_AUTH_KEY` and `WEBRISK_API_KEY` and set them as Render secrets, then edit `backend/feeds/bundle.py` to set `PINNED_PUBKEY_B64` to the matching public half.
**Expected:** `bundle.is_pin_configured()` returns `True`; after the next 6-hour refresh cycle, `GET /api/health` "feeds.status" moves `unconfigured → loading → ok`; `GET /api/feed-bundle` returns a real, non-empty signed bundle.
**Why human:** Requires private-key custody, a Render dashboard login, and two external account registrations (abuse.ch, Google Cloud) — none of which is verifiable, or completable, from the codebase alone.

### 2. Confirm the live URLhaus + Web Risk wire formats against real traffic

**Test:** After the secrets are set, watch a live `refresh_once()` cycle succeed against the real `urlhaus-api.abuse.ch` export and the real `webrisk.googleapis.com` `computeDiff` endpoint.
**Expected:** `FEEDS.cache` / `FEEDS.webrisk_prefixes` become non-empty; a message containing a URL known to URLhaus surfaces a live `feed:urlhaus` signal through `/api/analyze`.
**Why human:** 05-05-SUMMARY.md explicitly documents the exact URLhaus export URL/CSV columns as "best-effort per RESEARCH A5" pending confirmation against a live sample — the test suite only mocks this response, so the real wire format needs a first live run to confirm.

### 3. Confirm the URLhaus free Auth-Key fair-use tier covers FraudSafe's fetch cadence

**Test:** Check with abuse.ch (or observe for throttling) whether FraudSafe's 6-hourly server-side fetch volume is within the free Auth-Key tier's fair-use terms.
**Expected:** No throttling/rejection under normal operation.
**Why human:** A third-party ops/business confirmation, not derivable from the repository (already flagged as non-blocking in `NOTICE` and `05-VALIDATION.md`'s Manual-Only Verifications — the CC0 redistribution right is unaffected either way).

### Gaps Summary

No code-level gaps were found. Every module the 7 plans committed to (`feed_intel.py`, `rdap_intel.py`, `bundle.py`, `refresh.py`, `feeds/__init__.py`, `feed_keys.py`, the `NOTICE` license blocks, the `calibration.yaml`/`indicators.yaml` SSOT additions, and the `engine.py`/`main.py` fusion+serving wiring) exists, is substantive (no stubs, no debt markers), is correctly wired end-to-end, and was proven not just via the project's own test suite (all 7 phase-specific suites + the full regression suite green, matching the claimed byte-identical FPR/recall numbers exactly) but via my own independent, unmocked, isolated probes through the real `orchestrator.analyze()` pipeline. The only unresolved item is the literal Ed25519 public-key re-pin plus three Render secrets — a deliberate, documented, user-approved deferral from the 05-07 blocking-human checkpoint, with a complete and accurate deploy runbook already written (`docs/DEPLOY-FEEDS.md`). This is correctly self-reported by the system itself (`/api/health` → `feeds:"unconfigured"`, loud and honest, never a silent no-op) rather than something I had to discover by digging — the codebase already tells the truth about its own unconfigured state. Route this phase to persist the deploy/UAT items above; no gap-closure plan is needed.

---

_Verified: 2026-07-22T22:45:00Z_
_Verifier: Claude (gsd-verifier)_
