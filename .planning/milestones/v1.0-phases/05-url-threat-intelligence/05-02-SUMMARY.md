---
phase: 05-url-threat-intelligence
plan: 02
subsystem: infra
tags: [ed25519, cryptography, signed-bundle, feeds, singleton, url-intel]

# Dependency graph
requires:
  - phase: 05-01
    provides: feed/RDAP calibration params + shared_hosts/high_trust_allowlist DATA lists (the SSOT foundation the feed layer reads)
provides:
  - "backend/feeds/bundle.py — Ed25519 detached-signature-over-canonical-bytes sign/verify-before-swap + version-monotonic downgrade refusal + atomic os.replace publish (URL-02 machinery)"
  - "backend/feeds/__init__.py — the FEEDS in-memory singleton (cache / webrisk_prefixes / version / built_at) the verdict path reads; swap-by-reference"
  - "PINNED_PUBKEY_B64 placeholder sentinel + is_pin_configured() — the 05-07 re-pin / feeds:'unconfigured' health seam"
  - "tools/feed_keys.py — Ed25519 keygen CLI (private -> FEED_SIGNING_KEY secret, public -> the pin)"
  - "tests/test_feed_bundle.py — sign/verify, tamper, downgrade-refusal, swap-shape, pin-unconfigured, write round-trip (6/6)"
affects: [05-04 feed_intel (reads FEEDS), 05-05 refresh (signs+publishes via write_bundle/sign_bundle), 05-07 integration (verify-before-swap in the live host + re-pin + health staleness)]

# Tech tracking
tech-stack:
  added: []   # NO new dependency — Ed25519 comes from the existing `cryptography` dep (D-04)
  patterns:
    - "Ed25519 detached signature over canonical (sorted-keys, tight-separator) JSON bytes — one canonical() defines the bytes both signer and verifier agree on"
    - "verify-before-swap: an untrusted on-disk bundle enters in-memory state only after signature + version pass; failure keeps last-good"
    - "version-monotonic downgrade/replay refusal (strictly-greater version to swap)"
    - "swap-by-reference singleton (per-field atomic assign in CPython) — never-block read path, no lock"
    - "placeholder-pin sentinel + is_pin_configured() so a forgotten re-pin is a LOUD degraded status, never a silent no-op"
    - "guarded crypto import (mirrors security.py) — verify_and_load returns None crypto-absent, never raises"

key-files:
  created:
    - backend/feeds/bundle.py
    - backend/feeds/__init__.py
    - tools/feed_keys.py
    - tests/test_feed_bundle.py
  modified: []

key-decisions:
  - "URL-02 stays PENDING: this plan is the MACHINERY half (sign/verify/swap/downgrade-refusal/FEEDS/keygen, unit-proven). Nothing signs a real bundle (05-05), verifies-before-swap in the live app or re-pins (05-07), or reads FEEDS on the verdict path (05-04) yet, and the pin is the placeholder — so marking URL-02 complete now would be a false status (honesty gate, mirroring 05-01's URL-03/04). URL-02 is also owned by 05-07 in the ROADMAP."
  - "PINNED_PUBKEY_B64 ships as a marked NON-FUNCTIONAL placeholder (32 zero bytes, base64) == PLACEHOLDER_PUBKEY_B64; no real key is baked in (the real re-pin is the 05-07 blocking checkpoint). While placeholder, verify_and_load rejects every real bundle — surfaced as feeds:'unconfigured' by is_pin_configured() (05-07 health), never a silent empty-cache-forever."
  - "No new crypto dependency (D-04): Ed25519 via cryptography.hazmat.primitives.asymmetric.ed25519, raw-32-byte keys base64'd; the guarded import mirrors security.py so a crypto-absent env still imports and verify_and_load returns None."
  - "verify_and_load is total (never raises out): length-bounds the untrusted JSON (64 MiB, T-05-07 DoS), verifies the raw bytes, then defensively parses; InvalidSignature/parse/oversize -> None -> keep last-good."
  - "FEEDS.swap builds the new cache/frozenset as locals first, then assigns each field by reference (atomic in CPython) — all-or-nothing, no lock on the read path."

patterns-established:
  - "Signed-bundle trust boundary: canonical() bytes + detached Ed25519 sig + verify-before-swap + version-monotonic refusal + atomic os.replace"
  - "Placeholder-pin sentinel with an is_pin_configured() detection seam for a loud degraded /api/health status"

requirements-completed: []   # URL-02 remains PENDING — machinery only; consumed/wired in 05-04 (read), 05-05 (sign/publish), 05-07 (verify-before-swap + re-pin + health)

# Metrics
duration: 20min
completed: 2026-07-22
---

# Phase 5 Plan 02: Ed25519 Signed-Bundle Machinery + FEEDS Singleton Summary

**The URL-02 integrity spine: a detached Ed25519 signature over canonical-JSON bytes, verified against a pinned public key before an atomic swap into the in-memory FEEDS singleton, with version-monotonic downgrade refusal — plus a placeholder-pin sentinel and the ops keygen CLI. No new crypto dependency (D-04); tamper and rollback are unit-proven rejected.**

## Performance

- **Duration:** ~20 min
- **Started:** 2026-07-22T15:40:00Z
- **Completed:** 2026-07-22T16:00:00Z
- **Tasks:** 3
- **Files modified:** 4 created

## Accomplishments
- `backend/feeds/bundle.py` — the trust boundary: `canonical()` / `sign_bundle` / `verify_and_load` / `load_and_swap` / `write_bundle`, with a guarded `cryptography` import, PINNED/PLACEHOLDER pin constants, and `is_pin_configured()`. Tamper (flipped byte OR wrong-key sig) and rollback (version <= loaded) are refused; the last-good bundle is kept.
- `backend/feeds/__init__.py` — the `FEEDS` in-memory singleton (`cache`, `webrisk_prefixes`, `version`, `built_at`) with a swap-by-reference that the verdict path will read and never block on.
- `tools/feed_keys.py` — an Ed25519 keygen CLI (`gen`) that prints the base64 private key (-> `FEED_SIGNING_KEY` Render secret) and public key (-> `bundle.PINNED_PUBKEY_B64`), never writing key material to disk.
- `tests/test_feed_bundle.py` — 6 plain-Python tests (sign/verify round-trip, tamper rejected, downgrade refused, swap shape, pin-unconfigured-by-default, write round-trip); no committed key material.

## Task Commits

Each task was committed atomically (TDD RED → GREEN for Tasks 1–2):

1. **Task 1: failing bundle test (RED)** - `29efb7d` (test)
2. **Task 2: bundle.py + FEEDS singleton (GREEN)** - `30ef173` (feat)
3. **Task 3: feed_keys.py keygen CLI** - `b1344a3` (feat)

**Plan metadata:** (this commit) (docs: complete plan)

## Files Created/Modified
- `backend/feeds/bundle.py` - Ed25519 sign/verify-before-swap, version-monotonic downgrade refusal, atomic publish, placeholder-pin sentinel + `is_pin_configured()`
- `backend/feeds/__init__.py` - `FEEDS` in-memory singleton (swap-by-reference read model)
- `tools/feed_keys.py` - Ed25519 keygen CLI for the signing keypair (D-04)
- `tests/test_feed_bundle.py` - the URL-02 contract, unit-proven (6/6)

## Decisions Made
- **URL-02 stays PENDING (honesty gate).** This plan delivers the machinery, unit-proven, but nothing signs a real bundle (05-05), verifies-before-swap in the live app or re-pins the real key (05-07), or reads FEEDS on the verdict path (05-04) yet — and the pin is the placeholder. Marking URL-02 complete now would be a false status. The ROADMAP already assigns URL-02 to both 05-02 and 05-07; the requirement closes at 05-07. Mirrors 05-01 leaving URL-03/04 PENDING.
- **Placeholder pin, not a real key.** `PINNED_PUBKEY_B64 = PLACEHOLDER_PUBKEY_B64` (32 zero bytes, base64) — a clearly-marked non-functional sentinel; the real re-pin is the 05-07 blocking checkpoint. `is_pin_configured()` gives 05-07 health the seam to report `feeds:"unconfigured"` so a forgotten re-pin is loud, not a silent empty-cache-forever no-op (T-05-10).
- **No new crypto dependency (D-04).** Ed25519 from the existing `cryptography` dep; raw-32-byte keys base64'd; guarded import mirrors `security.py`.
- **`verify_and_load` is total.** Length-bounds the untrusted JSON (64 MiB, T-05-07), verifies the raw signed bytes, then defensively parses; any InvalidSignature/parse/oversize returns `None` (keep last-good), never raises out.

## Deviations from Plan

None - plan executed exactly as written.

One additive test beyond the five the plan names — `test_write_bundle_roundtrip` — proves `write_bundle` (a required export) publishes canonical JSON + the detached sig atomically and that the on-disk bytes verify + swap in. In scope (bundle.py contract); no behavior change.

## Issues Encountered
None. The RED phase failed as expected on the absent `backend.feeds` module; GREEN passed 6/6. `py tests/test_detection.py` (96/96) and `py tests/eval_harness.py` (RESULT: PASS ✓) stayed green — the package is purely additive and nothing is wired into the engine/orchestrator/verdict path yet, so the eval is unchanged.

## Known Stubs

**`PINNED_PUBKEY_B64` placeholder sentinel (INTENTIONAL, tracked, resolved in 05-07).** Ships equal to `PLACEHOLDER_PUBKEY_B64` (32 zero bytes, base64). This is deliberate: the real public key is re-pinned in the 05-07 blocking human checkpoint (its private half generated by `tools/feed_keys.py` into the `FEED_SIGNING_KEY` Render secret). It is NOT a silent no-op — `is_pin_configured()` returns False while it is the placeholder, and 05-07 surfaces that as `feeds:"unconfigured"` in `/api/health`, so a forgotten re-pin is a loud degraded status. No user-facing surface consumes FEEDS yet (verdict-path wiring is 05-04/05-07), so the empty starting cache renders nowhere.

## User Setup Required
None yet in this plan. The 05-07 integration will require the operator to (a) run `py tools/feed_keys.py gen`, (b) paste the private key into the `FEED_SIGNING_KEY` Render secret, and (c) re-pin `bundle.PINNED_PUBKEY_B64` to the printed public key (the 05-07 blocking checkpoint). Documented here so the setup is not a surprise later.

## Next Phase Readiness
- The URL-02 contracts are defined and unit-proven, so downstream plans can build against stable seams: 05-04 (`feed_intel`) reads `FEEDS.cache`/`FEEDS.webrisk_prefixes`; 05-05 (refresh daemon) builds a bundle then `sign_bundle` + `write_bundle` + `load_and_swap`; 05-07 wires `load_and_swap` verify-before-swap into the live host, re-pins the real key, and reports staleness/`is_pin_configured()` in `/api/health`.
- Open: the real key re-pin is a 05-07 human checkpoint (do NOT bake a key in before then). Nothing consumes FEEDS on the verdict path yet — that is 05-04/05-07.

## Self-Check: PASSED

- Files verified on disk: `backend/feeds/__init__.py`, `backend/feeds/bundle.py`, `tools/feed_keys.py`, `tests/test_feed_bundle.py`, `05-02-SUMMARY.md`.
- Commits verified in git log: `29efb7d` (test/RED), `30ef173` (feat/GREEN), `b1344a3` (feat).
- Gates: `py tests/test_feed_bundle.py` 6/6 (exit 0); `py tests/test_detection.py` 96/96; `py tests/eval_harness.py` RESULT: PASS ✓.

---
*Phase: 05-url-threat-intelligence*
*Completed: 2026-07-22*
