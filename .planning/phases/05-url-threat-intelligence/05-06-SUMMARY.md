---
phase: 05-url-threat-intelligence
plan: 06
subsystem: detection
tags: [rdap, whodap, domain-age, url-04, off-critical-path, cached, graceful-degrade, sub-critical, package-legitimacy-checkpoint, honesty-gate, il-no-rdap]

# Dependency graph
requires:
  - phase: 05-url-threat-intelligence (05-01)
    provides: the fitted-as-principled-bound CALIBRATION params rdap_weight (0.25) + rdap_young_days (30.0), read from _generated/calibration.py; the import-time sub-critical assert anchors on critical_weight (0.37)
  - phase: 04-compact-ml-signal (04-01/03)
    provides: the ml_signal.py idiom this mirrors — guarded-optional runtime import, CALIBRATION weight asserted < critical at import, the FRAUDSAFE_*_DISABLED default-ON/explicit-disable env gate (ml_signal.py:121)
provides:
  - "backend/detection/rdap_intel.py — the RDAP domain-age signal module (URL-04): a bounded, SUB-CRITICAL rdap:young_domain corroborator OFF the live critical path"
  - "cached_signal(host) -> list[Signal]: the CACHE-ONLY hot read (no network, no thread, no side effect) the verdict path calls; fires iff a host is cached fresh with a registration date within rdap_young_days"
  - "warm(host) -> None: the off-path, hard-timed lookup via the isolated _lookup seam; TOTAL (a .il/no-RDAP/rate-limit/timeout/any raise degrades to a cached-negative or a silent no-op, never a raise)"
  - "maybe_warm(host) -> None: the DEFAULT-ON, deduped, fire-and-forget scheduler via the isolated _spawn seam; a no-op ONLY when FRAUDSAFE_RDAP_DISABLED=='1' (read at call time, mirroring ml_signal.py:121)"
  - "whodap==0.1.16 pinned in requirements.txt (runtime tier) with a justification block — human-verified via the Task-1 package-legitimacy checkpoint; httpx already satisfied via anthropic"
  - "tests/test_rdap_intel.py — 7 behaviors, all mocking the _lookup/_spawn seams (no real network, no real threads)"
affects: [05-07 (engine fusion MUST call cached_signal on the hot path + schedule maybe_warm off-path so URL-04 goes LIVE; the offline harness sets FRAUDSAFE_RDAP_DISABLED to stay deterministic), verify-work]

# Tech tracking
tech-stack:
  added: [whodap==0.1.16]   # the ONLY new runtime dep this phase; its one requirement httpx>=0.28.1 already present via anthropic
  patterns:
    - "Off-critical-path cached corroborator (the llm_intent off-path twin + ml_signal weight discipline): the hot path reads an in-process TTL cache ONLY (cached_signal); the network lookup is isolated off-path (warm via _lookup) and scheduled fire-and-forget (maybe_warm via _spawn), so a verdict never waits on RDAP and the signal contributes on the SECOND sighting of a host"
    - "Default-ON / explicit-disable env gate (mirrors ml_signal.py:121 FRAUDSAFE_ML_DISABLED): maybe_warm warms LIVE in production by default so URL-04 actually fires, suppressed ONLY by FRAUDSAFE_RDAP_DISABLED=1 read at call time — the offline harness sets the flag to stay byte-identical without killing the feature in prod"
    - "Isolated mock seams (_lookup for the whodap network call, _spawn for the daemon-thread scheduler) — the sanctioned _raw_call idiom, so tests assert scheduling + graceful fallback without real threads or network"
    - "'.il/.io/.de have no RDAP' is the COMMON case, not an edge case (Pitfall 2): except whodap.errors.WhodapError -> None inside _lookup, plus a TOTAL warm wrapper on top, so no-signal-no-raise holds for the Israeli audience"

key-files:
  created:
    - backend/detection/rdap_intel.py
    - tests/test_rdap_intel.py
  modified:
    - requirements.txt

key-decisions:
  - "URL-04 left PENDING (honesty gate) — this plan ships the rdap_intel MODULE, but NOTHING calls it yet: engine.py/orchestrator.py are untouched, so cached_signal/maybe_warm are not on any verdict path and eval_harness is byte-identical. The 'contributes a signal' clause is not OBSERVABLE at serve time until 05-07 wires the engine fusion. ROADMAP assigns URL-04 to BOTH 05-06 and 05-07; STATE 05-01 explicitly records URL-04's signal as '05-06 (rdap_intel) + 05-07'. Marking it complete now would be a false status (mirrors 05-01 URL-03/04 foundation, 05-02 URL-02 machinery, 05-04 URL-02/03 module, 05-05 URL-01 mechanism)."
  - "The Task-1 package-legitimacy checkpoint was HUMAN-APPROVED before this session (never auto-approved — gate=blocking-human). Evidence recorded: slopcheck `scan --pkg pypi whodap` -> [OK] (no SLOP/SUS); pip-audit (whodap 0.1.16) -> no known vulnerabilities; wheel whodap-0.1.16-py3-none-any.whl is pure-Python (~16 KB, only .py files, no native binaries, no build/postinstall scripts); MIT, author Joseph Obarzanek (github.com/pogzyb/whodap); only runtime dep httpx>=0.28.1 already satisfied via anthropic. The whodap pin lands ONLY after this approval (must_have truth #1)."
  - "whodap is a runtime dep (rdap_intel imports it), so the pin lives in requirements.txt (runtime tier), NOT requirements-train.txt — proven clean by the fail-closed pip-audit runtime-tier audit (EXIT 0, whodap 0.1.16 -> vulns []). It is the ONLY new runtime dep this phase adds."
  - "cached_signal is CACHE-ONLY by construction and grep-proven: the tokens 'whodap' and 'httpx' appear ONLY inside _lookup (and httpx is a lazy import there), never inside cached_signal — the hot read has no network/thread/side effect. warm (via _lookup) is the only path that touches whodap; _lookup is the single seam tests mock so no real RDAP call ever runs in CI."
  - "The sub-critical guarantee is doubly enforced: (a) `assert _RDAP_WEIGHT < CALIBRATION['critical_weight']` AT IMPORT (0.25 < 0.37 — mirrors ml_signal.py:87-90), and (b) orchestrator._critical_present only floors DANGER on weight >= critical_weight. Proven THROUGH the shared orchestrator.score seam (never a re-implemented noisy-OR): a lone rdap:young_domain fuses to 0.25 < danger_t (0.62) and is not critical."
  - "RDAP_TIMEOUT (4.0s hard cap) and _CACHE_TTL (24h) are OPERATIONAL module constants, not fusion weights, so they correctly live as UPPER_CASE tunables with justification comments rather than in the calibration SSOT (only rdap_weight/rdap_young_days are CALIBRATION keys). The 4s cap matches the CallScreener off-path budget; a warm is hard-timed so a slow RDAP server cannot tie up a daemon thread (T-05-06)."

patterns-established:
  - "Pattern: an off-critical-path cached corroborator is safe + live-by-default by construction via three isolated seams — a CACHE-ONLY hot read (cached_signal), a TOTAL hard-timed off-path lookup (warm/_lookup), and a deduped default-ON fire-and-forget scheduler (maybe_warm/_spawn) gated by a call-time FRAUDSAFE_*_DISABLED env — so the verdict never blocks, the feature fires in prod, and the offline harness stays deterministic by SETTING the disable flag"

requirements-completed: []  # URL-04 in the plan frontmatter is DELIBERATELY left PENDING — honesty gate: the signal module exists + is unit-proven, but nothing consumes it at serve time until 05-07 engine wiring (see key-decisions).

# Metrics
duration: ~35min
completed: 2026-07-22
---

# Phase 5 Plan 06: RDAP Domain-Age Signal Summary

**A bounded, sub-critical `rdap:young_domain` corroborator (URL-04) built off the live critical path: a CACHE-ONLY hot read, a hard-timed off-path `whodap` warm, and a default-ON fire-and-forget scheduler suppressed only by `FRAUDSAFE_RDAP_DISABLED` — graceful on the RDAP-less Israeli TLDs (`.il`/`.io`/`.de`), with `whodap==0.1.16` pinned only after the human-approved package-legitimacy checkpoint.**

## Performance

- **Duration:** ~35 min
- **Started:** 2026-07-22T19:36Z (after 05-05 completion)
- **Completed:** 2026-07-22T20:12Z
- **Tasks:** 2 executed (Task 1 was the pre-approved blocking checkpoint)
- **Files modified:** 3 (1 modified, 2 created)

## Accomplishments
- `backend/detection/rdap_intel.py` — the URL-04 signal module: guarded `import whodap` (absent → `[]`/`None`), `assert rdap_weight (0.25) < critical_weight (0.37)` at import, a TTL cache + in-flight dedup set, and the three-seam contract `cached_signal` / `warm` / `maybe_warm` consumed by 05-07.
- `whodap==0.1.16` pinned in the requirements.txt runtime tier with a full justification block, landing ONLY after the human-approved Task-1 legitimacy checkpoint (slopcheck `[OK]`, pip-audit clean, pure-Python wheel, MIT).
- `tests/test_rdap_intel.py` — 7 behaviors, all green, all mocking the isolated `_lookup`/`_spawn` seams (no real network, no real threads): young gTLD fires, old → `[]`, `.il` no-signal-**and**-no-raise, timeout → `[]`, sub-critical via `orchestrator.score`, `maybe_warm` default-ON, and inert under `FRAUDSAFE_RDAP_DISABLED=1`.
- No regression: `eval_harness.py` byte-identical PASS (rdap is off-path; engine untouched).

## Task Commits

Each task was committed atomically (explicit `git add <path>`, hooks on, no `--no-verify`):

1. **Task 1: Package-legitimacy checkpoint for whodap** — *no commit* (blocking `checkpoint:human-verify`, HUMAN-APPROVED before this session; evidence recorded in key-decisions).
2. **Task 2: Pin whodap + write rdap_intel.py** — `6376ca1` (feat)
3. **Task 3: Write test_rdap_intel.py (7 behaviors)** — `78e954e` (test)

**Plan metadata:** `<final-docs-commit>` (docs: complete plan)

## Files Created/Modified
- `backend/detection/rdap_intel.py` (created) — the off-critical-path RDAP domain-age signal: `cached_signal` (cache-only hot read), `warm` (off-path hard-timed lookup via `_lookup`), `maybe_warm` (default-on deduped scheduler via `_spawn`), `except WhodapError → []`, sub-critical assert at import.
- `tests/test_rdap_intel.py` (created) — the 7 URL-04 behaviors, `_lookup`/`_spawn` mocked; plain-Python runner + pytest-visible functions (no pytest dep).
- `requirements.txt` (modified) — added the `whodap==0.1.16` runtime-tier pin with a justification block.

## Decisions Made
See `key-decisions` in the frontmatter. The load-bearing ones:
- **URL-04 stays PENDING** (honesty gate) — the module is built and unit-proven, but nothing calls it at serve time until 05-07 wires the engine fusion; `eval_harness` is byte-identical, so the signal is not yet observable in a verdict.
- **whodap pinned only post-checkpoint**, in the runtime tier, proven clean by the fail-closed runtime-tier pip-audit (whodap → `vulns []`).
- **cached_signal is cache-only by construction** (grep-proven: `whodap`/`httpx` appear only inside `_lookup`), so the hot path never blocks.
- **Sub-critical doubly enforced** (import assert + `orchestrator._critical_present`), proven through the shared `orchestrator.score` seam.

## Deviations from Plan

None — plan executed exactly as written. Task 2 and Task 3 were implemented per the plan's `<action>`/`<behavior>` specs; no Rule 1–4 deviations were required. (The `whodap.errors.WhodapError` catch, the isolated `_lookup`/`_spawn` seams, the default-ON `FRAUDSAFE_RDAP_DISABLED` gate, and the sub-critical import assert are all exactly as the plan and 05-PATTERNS specify.)

## Issues Encountered

**`py tests/audit_deps.py` exits non-zero LOCALLY on a PRE-EXISTING, out-of-scope, Phase-4 build-tier limitation — NOT on whodap.**
- **What:** The gate audits two tiers. The **runtime tier** (`requirements.txt`, now including whodap) is **CLEAN**: `pip-audit -r requirements.txt` → `EXIT 0`, `whodap 0.1.16 → vulns []`, 0 blocking advisories across the whole runtime tier — so the plan's real acceptance ("whodap in requirements.txt, no HIGH/CRITICAL/UNKNOWN") is met. The **build/train tier** (`requirements-train.txt`, audited `--no-deps`) produces no JSON because pip-audit's resolver cannot find `onnxruntime-extensions==0.15.2` for **local Python 3.14** on Windows ("No matching distribution found"), so `audit_deps.py` fails closed with an UNKNOWN.
- **Why it is out of scope:** `whodap` is ABSENT from `requirements-train.txt` (line 59 is `onnxruntime-extensions`); the failure is entirely unrelated to this plan's change and pre-dates it. This is the SAME documented platform limitation recorded at STATE 04-01: "LIVE local audit can't build onnxruntime-extensions/torch wheels on this Win/3.14 box (platform limit) — CI Linux 3.12 runs it for real." Per the executor scope boundary, a pre-existing failure in an unrelated file is logged, not fixed.
- **Resolution:** Not fixed (correctly out of scope). Logged to `deferred-items.md`. whodap's CVE-cleanliness proven directly via the runtime-tier audit; the gate runs for real, green, on CI Python 3.12.

## User Setup Required
None — no external service configuration required. (RDAP uses the public IANA bootstrap; no key, no account. `FRAUDSAFE_RDAP_DISABLED` is a test/harness-only opt-out, default unset = live.)

## Next Phase Readiness
- **05-07 (integration wiring)** is unblocked: it MUST (a) call `rdap_intel.cached_signal(host)` on the hot path and schedule `rdap_intel.maybe_warm(host)` off-path so URL-04 goes LIVE, and (b) SET `FRAUDSAFE_RDAP_DISABLED=1` in the offline eval harness so it stays deterministic (cache-only `[]`, no warm). Only at 05-07 does URL-04 become observable at serve time and eligible to be marked complete.
- No blockers introduced. `whodap` is present in the environment and pinned; the runtime-tier audit is clean.

## Self-Check: PASSED
(see appended verification below)

---
*Phase: 05-url-threat-intelligence*
*Completed: 2026-07-22*
