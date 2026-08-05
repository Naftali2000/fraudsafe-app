---
phase: 05-url-threat-intelligence
plan: 01
subsystem: infra
tags: [calibration, ssot, drift-gate, detection-data, url-intelligence, feed, rdap, compiler]

# Dependency graph
requires:
  - phase: 03-calibration-corpus
    provides: calibration.yaml fitted-block SSOT + fit_calibration.py renderer + drift gate
  - phase: 04-compact-ml-signal
    provides: ml_cap/ml_weight fitted-key precedent (schema + emit + read-through pattern)
provides:
  - "Six fitted feed/RDAP calibration params under calibration.yaml fitted: (feed_weight, feed_half_life_days, feed_max_age_days, feed_sharedhost_cap, rdap_weight, rdap_young_days) — principled bounds, feed/rdap weights < critical_weight, drift-gated byte-identical"
  - "shared_hosts (29) + high_trust_allowlist (10) DATA lists in indicators.yaml, compiled to SHARED_HOSTS/HIGH_TRUST_ALLOWLIST in Python + JS + parity.json (reach the on-device engine, D-07/DATA-05)"
  - "_generated/calibration.py CALIBRATION now exposes the six params; _generated/taxonomy.py exposes the two host lists"
affects: [05-04-feed_intel, 05-06-rdap_intel, 05-07-integration, phase-10-offline]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Principled-bound fitted params: authored module constants injected into the fitter's sel[] and rendered through the ONE emit_yaml renderer (deterministic → drift-clean), for values non-identifiable from the static corpus (the danger_t/alert_floor precedent)"
    - "Host DATA lists via _build_host_lists mirroring _build_brands: dup-reject, lowercase, order-preserved, emitted to Python + JS + parity"

key-files:
  created:
    - .planning/phases/05-url-threat-intelligence/05-01-SUMMARY.md
  modified:
    - detection-data/schema/calibration.schema.json
    - tools/fit_calibration.py
    - detection-data/calibration.yaml
    - detection-data/indicators.yaml
    - detection-data/schema/indicators.schema.json
    - tools/compile_detection.py
    - backend/detection/_generated/calibration.py
    - backend/detection/_generated/taxonomy.py
    - frontend/detection/_generated/taxonomy.js
    - backend/detection/_generated/parity.json

key-decisions:
  - "The six feed/rdap params are AUTHORED principled bounds (feed_weight 0.33 / rdap_weight 0.25 < critical_weight 0.37), not corpus-fit — non-identifiable from a corpus with no live-cache membership; additivity-verified only, NOT corpus-budget-verified (honesty)"
  - "shared_hosts + high_trust_allowlist ship as DATA (not Python literals) so they reach the JS engine (D-07/DATA-05); parity gaining the two lists correctly rolled RULESET_VERSION"
  - "emit_calibration extended to pass the six keys through (Rule 3 — required for the acceptance-criteria import; compile_detection.py is in the plan frontmatter's files_modified)"
  - "URL-03/URL-04 left PENDING — foundation half only; nothing consumes the params/lists yet (eval byte-identical). Consumed in 05-04/05-06/05-07 (honesty gate)"

patterns-established:
  - "Principled-bound calibration param: authored constant, rendered through the single fitter → byte-identical drift, distinct from corpus-fit thresholds and read-through ml keys"
  - "Host membership DATA list: _build_host_lists mirrors _build_brands, compiled to both engines + parity"

requirements-completed: []  # URL-03, URL-04 intentionally left PENDING — this plan is the SSOT foundation only (nothing consumes the data yet; eval byte-identical). See Decisions.

# Metrics
duration: ~14min
completed: 2026-07-22
---

# Phase 5 Plan 01: URL Threat-Intelligence SSOT Foundation Summary

**Six drift-gated feed/RDAP calibration params (feed/rdap weights provably < critical_weight) + shared_hosts/high_trust_allowlist DATA lists compiled to Python, JS and parity — the SSOT every downstream feed plan imports, with verdicts byte-identical because nothing consumes them yet.**

## Performance

- **Duration:** ~14 min
- **Started:** 2026-07-22T15:02:35Z
- **Completed:** 2026-07-22T15:16:45Z
- **Tasks:** 2
- **Files modified:** 10 (+ this SUMMARY)

## Accomplishments
- Added six fitted feed/RDAP params to `calibration.yaml` (v5→6) as **principled bounds**: `feed_weight` 0.33 and `rdap_weight` 0.25 both **< `critical_weight` 0.37** (so a lone feed hit or young-domain age can never DANGER — URL-03/04), plus the D-06 freshness curve (`feed_half_life_days` 10, `feed_max_age_days` 60) and D-07 `feed_sharedhost_cap` 0.5, `rdap_young_days` 30.
- Kept the drift gate green: because the params are deterministic authored constants rendered through the one `emit_yaml`, `py tools/fit_calibration.py --check` stays **byte-identical**. `caution_t`/`danger_t`/`critical_weight`/`corpus_sha256` unchanged; only the six keys, `version`, `method`, and `MODEL_VERSION` (`cal_v5_a94a629b`→`cal_v6_bf49c431`) moved.
- Shipped `shared_hosts` (29 shortener/CDN/shared-host domains, seeded verbatim from `url_intel.SHORTENERS`) + `high_trust_allowlist` (10 major trusted domains) as **DATA** in `indicators.yaml`, compiled by a new `_build_host_lists` (mirroring `_build_brands`) to `SHARED_HOSTS`/`HIGH_TRUST_ALLOWLIST` in Python **and** the on-device JS engine **and** `parity.json` (D-07/DATA-05).
- Held every gate: `eval_harness` **PASS** and byte-identical budgets (EN/HE FPR 0%, critical recall 100%), `test_detection` 96/96, `test_compiler`, `test_calibration` (model `cal_v6_bf49c431`), `test_schema_contracts`, `test_verdict_quality`, `node tools/check_js_artifact.mjs`, and the fit `--check` drift gate.

## Task Commits

Each task was committed atomically:

1. **Task 1: Add 6 fitted feed/RDAP calibration params (principled bound, drift-gated)** — `a0b0dff` (feat)
2. **Task 2: Add shared_hosts + high_trust_allowlist DATA lists (reach the JS engine)** — `c758f0b` (feat)

**Plan metadata:** _(this docs commit)_

## Files Created/Modified
- `detection-data/schema/calibration.schema.json` — six params added to `fitted.required` + `fitted.properties` (weights `[0,1]` < critical_weight; `*_days` durations `[0,3650]`), with per-param invariant descriptions
- `tools/fit_calibration.py` — six authored principled-bound constants, `CAL_VERSION` 5→6, rendered under `fitted:` after `ml_weight`; `METHOD` + header/inline comments state non-identifiable + additivity-only (never an unqualified "budget-verified")
- `detection-data/calibration.yaml` — regenerated v6 (machine-emitted, not hand-edited)
- `backend/detection/_generated/calibration.py` — regenerated; `CALIBRATION` exposes the six params; `MODEL_VERSION` `cal_v6_bf49c431`, `RULESET_VERSION` `rs_6e844ed5c852`
- `detection-data/indicators.yaml` — two top-level DATA lists (`shared_hosts`, `high_trust_allowlist`) with D-07 cap/suppress semantics documented above each
- `detection-data/schema/indicators.schema.json` — `shared_hosts` + `high_trust_allowlist` top-level (`$defs/hostList`, pattern `^[a-z0-9.-]+$`), OPTIONAL like brands
- `tools/compile_detection.py` — `_build_host_lists` (dup-reject/lowercase/order-preserved); emits the two lists to Python + JS + parity; `emit_calibration` passes the six fitted keys through
- `backend/detection/_generated/taxonomy.py` — `SHARED_HOSTS` / `HIGH_TRUST_ALLOWLIST`
- `frontend/detection/_generated/taxonomy.js` — `SHARED_HOSTS` / `HIGH_TRUST_ALLOWLIST` (in the frozen export object)
- `backend/detection/_generated/parity.json` — `host_lists` cross-runtime contract

## Decisions Made
- **Principled bounds, not a fit.** The static corpus has no live feed-cache membership, so fitting `feed_weight` against `all_cases()` is vacuous (RESEARCH Pitfall 4). The six params are set by the design bound (feed/rdap weights < `critical_weight`) + the freshness half-life and RETAINED exactly as `danger_t`/`alert_floor` were. They are authored module constants (not read-through like `ml_cap`/`ml_weight`), so a fresh fit is byte-identical.
- **Honesty on the claim.** `METHOD` and the yaml comments say "additivity-verified only (the empty-cache eval is byte-identical), NOT corpus-budget-verified under live feed hits (no labeled feed-hit corpus)". An unqualified "budget-verified" would overclaim.
- **DATA, not literals.** Host lists live in the SSOT so the on-device JS engine caps/suppresses identically (D-07/DATA-05). Order is preserved but is *not* behavior here (a membership test, unlike the first-match-wins brand loops).
- **URL-03/URL-04 stay PENDING.** This is the foundation half; nothing consumes the params/lists yet (proven by the byte-identical eval). The feed-hit signal is 05-04, the young-domain signal is 05-06, integration is 05-07. Marking them complete now would be a false status.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] Extended `emit_calibration` to pass the six new fitted keys through to `_generated/calibration.py`**
- **Found during:** Task 1 (feed/RDAP calibration params)
- **Issue:** Task 1's file list named `backend/detection/_generated/calibration.py` as an output but omitted `tools/compile_detection.py`, whose `emit_calibration` hardcodes the emitted `CALIBRATION` keys. Without the passthrough, the acceptance-criteria import `from ..._generated.calibration import CALIBRATION as C; C['feed_weight']` would `KeyError`.
- **Fix:** Added the six keys to the `calibration` dict in `emit_calibration` (hard-access `fitted["feed_weight"]`, mirroring `ml_cap`/`ml_weight`; the schema `required` — validated before emit — guarantees presence, so a missing key is a fail-loud schema error, not a `KeyError`). `MODEL_VERSION` already rolls automatically because it hashes the full sorted `fitted` block + version int.
- **Files modified:** tools/compile_detection.py
- **Verification:** `py -c "... assert C['feed_weight']<C['critical_weight'] ..."` prints `ok`; `py tools/fit_calibration.py --check` byte-identical.
- **Committed in:** `a0b0dff` (Task 1 commit)

**Note (not a deviation):** Task 2 legitimately regenerated `taxonomy.js`, `parity.json`, and `calibration.py` (the last only for its `RULESET_VERSION` roll, since `parity.json` gained `host_lists`). These generated artifacts are downstream of the compile and are not listed individually in the plan's source-file list; the plan explicitly expected the `RULESET_VERSION` change ("parity gained two lists — correct").

---

**Total deviations:** 1 auto-fixed (1 blocking)
**Impact on plan:** The fix is necessary to satisfy the plan's own Task-1 acceptance criteria and stays inside the plan frontmatter's `files_modified` set. No scope creep; no behavior change (verdicts byte-identical).

## Issues Encountered
None. Both tasks landed on the first regeneration with every gate green.

## Known Stubs
None. The params and lists are real, complete SSOT data. They are intentionally **not yet consumed** by any runtime code path — that is the plan's design (this is the foundation; 05-04/05-06/05-07 wire them in), documented above under Decisions (URL-03/URL-04 PENDING), and proven safe by the byte-identical eval. No hardcoded/placeholder values flow to any UI.

## User Setup Required
None — no external service configuration required for this plan. (The URLhaus Auth-Key / Web Risk API key / Ed25519 signing key user-setup arrives with 05-03/05-05.)

## Next Phase Readiness
- **05-02** (Ed25519 signed-bundle machinery) is unblocked — the calibration + host-list SSOT it and 05-04 build on is in place.
- **05-04** (`feed_intel`) will import `CALIBRATION["feed_weight"/"feed_half_life_days"/"feed_max_age_days"/"feed_sharedhost_cap"]` and `SHARED_HOSTS`/`HIGH_TRUST_ALLOWLIST`, asserting `feed_weight < critical_weight` at import (URL-03).
- **05-06** (`rdap_intel`) will import `CALIBRATION["rdap_weight"/"rdap_young_days"]`.
- No blockers. The FPR ≤ 4%/lang budget remains byte-identical and sacred.

## Self-Check: PASSED

- **Created file:** `FOUND: .planning/phases/05-url-threat-intelligence/05-01-SUMMARY.md`
- **Task 1 commit:** `FOUND: a0b0dff`
- **Task 2 commit:** `FOUND: c758f0b`
- **Gates re-confirmed:** `fit_calibration.py --check` byte-identical; `CALIBRATION['feed_weight']<critical_weight` and `['rdap_weight']<critical_weight`; `SHARED_HOSTS`/`HIGH_TRUST_ALLOWLIST` import (29/10, `bit.ly` + `google.com` present); `eval_harness` PASS; `node check_js_artifact.mjs` OK.

---
*Phase: 05-url-threat-intelligence*
*Completed: 2026-07-22*
