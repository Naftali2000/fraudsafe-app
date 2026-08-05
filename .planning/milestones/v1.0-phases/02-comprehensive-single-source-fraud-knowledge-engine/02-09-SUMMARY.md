---
phase: 02-comprehensive-single-source-fraud-knowledge-engine
plan: 09
subsystem: detection
tags: [data-06, landscape, coverage-map, comprehensiveness, honesty, taxonomy, machine-checkable, phase-complete]
requires:
  - phase: 02-03
    provides: "the 47-family migration into the SSOT and the compiled FAMILY_BY_ID this map is verified against"
  - phase: 02-05..02-06
    provides: "the §2-C cross-cutting additions (5 Cialdini levers + pay_to_withdraw, il_official_domain, sms_sender_id_untrust, il_tracking_format, bank_transfer_il, _BRANDS extension, Hebrew final-form normalize) that the map records as new-P2"
  - phase: 02-07
    provides: "il_toll_kvish6 (P0 Israel) — now mapped new-P2"
  - phase: 02-08
    provides: "financial_sextortion_minor + phantom_hacker (P0) — now mapped new-P2; DATA-06 was deliberately left PENDING for this plan to close"
provides:
  - "detection-data/LANDSCAPE.md — the DATA-06 coverage map: every researched fraud category mapped to a family or a reasoned status, zero unmapped categories"
  - "tests/test_landscape_coverage.py — a machine gate that cross-checks the map against the compiled taxonomy (existing/new-P2 present, planned-P3 absent, built set == FAMILY_BY_ID, no unmapped rows)"
  - "the honesty proof (D-12): the map is accurate to what is actually compiled, and states that all researched figures are AI-summarized / internal-only and never shown to users"
  - "Phase 2 complete: SSOT engine + 47 migrated + 3 P0 new families + 9 cross-cutting additions, all under a held per-language FPR budget, demonstrably comprehensive"
affects:
  - "Phase 3 (Calibration & Corpus): inherits the 15 planned-P3 families to build with the >=500-case corpus, plus D-ITEM-1..9; when it promotes a family it must edit BOTH LANDSCAPE.md and the two ground-truth constants in test_landscape_coverage.py"
tech-stack:
  added: []
  patterns:
    - "A public comprehensiveness claim is made machine-checkable: the doc carries HTML-comment COVERAGE:* block markers so a test parses it by fixed column position and cross-checks every id + status against the compiled artifact — the claim cannot silently drift or lie"
    - "The four-value status vocabulary (existing / new-P2 / planned-P3 / deliberate-exclusion) makes 'documented but deliberately not built' a first-class, testable state, so comprehensiveness has zero gaps without over-building the phase"
    - "The strongest honesty assertion is a set-equality: built(existing ∪ new-P2) == set(FAMILY_BY_ID) catches both a claimed-but-unbuilt family AND a built-but-unmapped one in a single check"
key-files:
  created:
    - "detection-data/LANDSCAPE.md"
    - "tests/test_landscape_coverage.py"
    - ".planning/phases/02-comprehensive-single-source-fraud-knowledge-engine/02-09-SUMMARY.md"
  modified: []
key-decisions:
  - "The FAMILIES coverage block lists all 65 researched unified families (47 existing + 3 new-P2 + 15 planned-P3) in catalog-cluster order so it diffs cleanly against catalog §1; variants, cross-cutting additions and channel-forms live in three separate blocks the family-membership test does not treat as families"
  - "N9 non_standard_hebrew is mapped as `planned` (LLM phase, Phase 6), NOT `planned-P3`: the 15 planned-P3 slots are reserved strictly for the families D-01 defers to Phase 3, so the vocabulary stays honest about which phase owns which deferral"
  - "The test hardcodes the 3 new-P2 and 15 planned-P3 ground-truth sets (from D-01) on purpose: when a future phase promotes a family it must consciously edit both the doc and the constants — a coverage gate that must be updated when coverage changes IS the honesty mechanism, not brittleness"
  - "Did NOT modify tests/audit_deps.py — it is a fail-closed security gate deliberately parked; the local PATH false alarm was worked around by verifying the REAL CVE result via `py -m pip_audit -r requirements.txt` (clean), which is what CI runs for real"
patterns-established:
  - "COVERAGE:* HTML-comment block markers + fixed-column markdown parsing for a doc that must stay in lockstep with a compiled artifact"
  - "Mutation-test the coverage gate itself (6/6 killed) so it cannot pass vacuously — the 02-07/02-08 lesson applied to a documentation gate"
requirements-completed: [DATA-06]
duration: ~45m
completed: 2026-07-20
---

# Phase 2 Plan 09: LANDSCAPE.md coverage map + final gates (DATA-06) Summary

**DATA-06 closed and Phase 2 complete: `detection-data/LANDSCAPE.md` maps all 65 researched 2026 scam families to a family or a reasoned status with zero unmapped categories, and `tests/test_landscape_coverage.py` proves — against the 50-family compiled taxonomy — that every `existing`/`new-P2` family was built and every `planned-P3` family was deliberately not, with the whole five-gate suite green (EN & HE FPR 0.0%).**

## Performance

- **Duration:** ~45 min
- **Completed:** 2026-07-20
- **Tasks:** 2 (both committed atomically)
- **Files created:** 2 (+ this SUMMARY)

## Accomplishments

- **The comprehensiveness claim is now documented AND machine-verified.** `LANDSCAPE.md` maps every researched fraud category from the reconciliation catalog (§1 unified families, §2-A gaps, §2-B variants, §2-C additions, and the §2 channel-forms note) to one of four statuses. There are **zero unmapped categories**, and that is enforced by a test, not a promise.
- **The map is accurate to what is actually compiled (D-12).** All 47 `existing` and 3 `new-P2` families exist in `backend/detection/_generated/taxonomy.py` `FAMILY_BY_ID`; all 15 `planned-P3` families are absent from it. The test's set-equality check proves the built set is *exactly* the compiled taxonomy — nothing claimed that was not built, nothing built that was not mapped.
- **The 15 deferred families are documented-but-not-built.** Each `planned-P3` row carries a one-line reason (needs the ≥500-case corpus; built in Phase 3, per D-01), so DATA-06 has no gaps without shipping an untested family that could manufacture a false alarm (D-02).
- **Honesty note is explicit (D-12).** The map states that every dollar/percentage figure in the source research is AI-summarized / internal-planning-only and is never shown to users, and that reconstructed Hebrew examples are never presented as captures.
- **The gate cannot pass vacuously.** 6 mutations (a deferred family mislabelled built, a built family mislabelled deferred, an empty status, a dropped family, a bogus variant parent, a 4th family mislabelled new-P2) were all killed by the test.
- **Phase 2 finishes green end-to-end** with no threshold touched and no detection data changed by this plan.

## Task Commits

1. **Task 1: Author `detection-data/LANDSCAPE.md` coverage map** — `9b43400` (docs)
2. **Task 2: Coverage-assertion test + final all-gates run** — `9fa2254` (test)

**Plan metadata:** _(this SUMMARY + STATE/ROADMAP/REQUIREMENTS)_ — final `docs` commit.

## Files Created/Modified

- `detection-data/LANDSCAPE.md` — the DATA-06 coverage catalog. Four machine-readable `COVERAGE:*` blocks: FAMILIES (65 rows), VARIANTS (10 §2-B rows folded into existing parents), ADDITIONS (§2-C N1–N9), CHANNELS (6 channel-forms). Plus a status-vocabulary legend, reconciliation table, a "no unmapped categories" statement, and the D-12 honesty note.
- `tests/test_landscape_coverage.py` — parses the four blocks by fixed column and cross-checks against `FAMILY_BY_ID`: existing/new-P2 present, planned-P3 absent, built set == taxonomy, existing count == `len(FAMILY_BY_ID)` − 3, no unmapped rows, variants fold into real existing families. Plain-assert, `py tests/test_landscape_coverage.py`, plus six pytest entry points.

## The compiled family count and its split (report constraint #1)

`len(FAMILY_BY_ID) == 50`, enumerated directly from `backend/detection/_generated/taxonomy.py`:

- **47 `existing`** — the families migrated into the SSOT in plan 02-03.
- **3 `new-P2`** — `il_toll_kvish6` (02-07), `financial_sextortion_minor` (02-08), `phantom_hacker` (02-08).

`47 existing + 3 new-P2 = 50`, which equals the compiled count exactly — verified before it was asserted in the map or the test. The 65 researched unified families = these 50 built + 15 `planned-P3` (documented, not built).

## What `test_landscape_coverage.py` checks (report constraint #4)

Against `backend.detection._generated.taxonomy.FAMILY_BY_ID`:

1. Every family the map marks `existing` or `new-P2` **exists** in `FAMILY_BY_ID`.
2. Every family the map marks `planned-P3` is **absent** from `FAMILY_BY_ID` (documented-not-built, D-01).
3. **No** coverage row (in any of the four blocks) has an empty or `unmapped` status.
4. `built = existing ∪ new-P2` **equals `set(FAMILY_BY_ID)` exactly**; `existing` count (47) `== len(FAMILY_BY_ID)` (50) − `new-P2` (3); the `new-P2` set is exactly the 3 P0 families; the `planned-P3` set is exactly the 15 deferred (D-01).
5. Every §2-B variant folds into a parent that is a real, `existing` family.

Final result: `LANDSCAPE coverage OK — 65 researched families mapped: 47 existing + 3 new-P2 + 15 planned-P3.  built (existing + new-P2) == FAMILY_BY_ID (50 families), all 15 planned-P3 absent from it, zero unmapped rows.`

## Category-mapping notes (report constraint #5)

Every category mapped cleanly; three nuances worth stating honestly (none is an unmapped category):

- **N9 `non_standard_hebrew`** is P3-priority in the catalog but its target is the **LLM phase (Phase 6)**, not Phase 3. To keep the family vocabulary honest (`planned-P3` = the 15 families D-01 defers to Phase 3), N9 is mapped in the ADDITIONS block with status **`planned`** and a note naming the LLM phase — mapped, not omitted, and not conflated with the Phase-3 families.
- **N5 `_BRANDS` extension** shipped a **FPR-safe subset**: `israelpost`, `bituachleumi`, `isracard` were added to the sender/URL brand lists, but `mizrahi`/`discount`/`max`/`cal` were held for Phase 3 (D-ITEM-5/6 — a common Israeli surname at the 0.40 critical floor is an unaided-danger risk). The map records this honestly rather than claiming the full catalog list was added.
- **N6 Hebrew final-form / translit normalize**: the `HEBREW_FINAL_FORM` canonicalization is built (mid-word only, per 02-06); the transliteration table is **scaffolded empty** (`TRANSLIT == {}`) pending Phase 3. Noted in the map.

## Verification — the finished phase, all gates green (report constraints #2, #3)

Final `py tests/eval_harness.py`:

```
============================================================
  FraudSafe evaluation
============================================================
  EN FPR:               0.0%   (budget <= 4%)  [0/106]  (gated)
  EN critical-recall: 100.0%   (budget >= 95%)  [49/49]  (gated)
  HE FPR:               0.0%   (budget <= 4%)  [0/35]  (gated)
  HE critical-recall: 100.0%   (budget >= 95%)  [15/15]  (gated)
  Flag recall (other scams):    100.0%   (budget >= 85%)  [60/60]
  Red-team (evasions+arcs):      96.4%   (budget >= 90%)  [27/28]
------------------------------------------------------------
  Critical-family danger recall  (EN gated; HE gated):
    [EN] family_emergency       5/5   100%
    [EN] financial_sextortion_minor 2/2   100%
    [EN] gov_impersonation_tax  6/6   100%
    [EN] il_toll_kvish6         1/1   100%
    [EN] otp_social_eng         6/6   100%
    [EN] phantom_hacker         2/2   100%
    [EN] phishing_bank          8/8   100%
    [EN] safe_account           4/4   100%
    [EN] sextortion             4/4   100%
    [EN] tech_support           5/5   100%
    [EN] virtual_kidnapping     2/2   100%
    [EN] wallet_drainer         4/4   100%
    [HE] family_emergency       2/2   100%
    [HE] financial_sextortion_minor 2/2   100%
    [HE] gov_impersonation_tax  1/1   100%
    [HE] il_toll_kvish6         3/3   100%
    [HE] otp_social_eng         1/1   100%
    [HE] phantom_hacker         1/1   100%
    [HE] phishing_bank          3/3   100%
    [HE] safe_account           1/1   100%
    [HE] tech_support           1/1   100%

  EVIDENCE-GROUNDING VIOLATIONS (0)  — DANGER/CAUTION with empty evidence:
============================================================
  RESULT: PASS ✓
```

Other gates at final HEAD (`9fa2254`):

| Gate | Result |
|---|---|
| `tests/test_landscape_coverage.py` | **OK** — 65 mapped (47/3/15), built == FAMILY_BY_ID (50), 15 planned-P3 absent, 0 unmapped |
| `tests/test_detection.py` | **78/78 passed** |
| `tests/test_compiler.py` | **OK** — 8 checks, 14 regex-portability cases |
| `tests/test_schema_contracts.py` | **OK** — 4 Draft 2020-12 schemas; channels ≥ Channel; category == CATEGORIES |
| `tests/test_verdict_quality.py` | **OK** — 66 user-facing strings (grade ≤ 8, no jargon, imperative) |
| compile + drift + JS | `50 families` compiled deterministic, `check_js_artifact.mjs` OK (50 families, 158 regexes), `git diff --exit-code` **clean** |

### Dependency audit — the local-vs-CI truth (report constraint #3)

- **Real CVE check:** `py -m pip_audit -r requirements.txt` → **`No known vulnerabilities found`** (exit 0). No real CVEs.
- **`py tests/audit_deps.py` FAILS LOCALLY on this machine** (exit 1) — **not** because of a real CVE, but because the script shells out to the `pip-audit` **executable**, which is not on this machine's PATH (only the `pip_audit` module is installed). It fails **closed** with `pip-audit-missing / UNKNOWN [BLOCK]` — the documented, pre-existing, local-only false alarm (deferred-items.md D-ITEM-1 local note). **CI installs `pip-audit` and runs this gate for real**, where it passes (the real CVE check above is clean). `tests/audit_deps.py` was **not modified** — it is a deliberately fail-closed security gate parked pending the user's OK.

So: the dependency-audit gate is **honestly green in CI and by real check**; it is red **locally only** on a PATH false alarm, and that is reported here rather than papered over.

## Decisions Made

See frontmatter `key-decisions`. In brief: 65-family FAMILIES block in cluster order (diffs against catalog §1); N9 mapped `planned` (LLM phase) not `planned-P3`; the 3/15 ground-truth sets hardcoded in the test on purpose (co-evolve with coverage); `audit_deps.py` left untouched and worked around via the real module check.

## Deviations from Plan

**None — plan executed exactly as written.** Both tasks and their acceptance criteria were met as specified. The only judgement call the plan left open — how to map N9, whose catalog priority (P3) and actual target phase (LLM/Phase 6) differ — was resolved by giving it status `planned` with an explicit LLM-phase note (the plan itself directs "N9 → planned (LLM phase per CONTEXT)"), keeping `planned-P3` reserved for the 15 Phase-3 families. This is a mapping choice within the plan's stated intent, not a deviation from it.

The `audit_deps.py` local PATH false alarm was handled per the environment note (verify the real result via `py -m pip_audit`, do not modify the gate) — a documented pre-existing condition (D-ITEM-1), not a deviation introduced by this plan.

## Issues Encountered

None. My changes are a documentation artifact and a test; neither touches `detection-data/*.yaml` or the engine, so the drift gate stayed clean and the harness numbers are unchanged from the 02-08 baseline.

## Known Stubs

None. `LANDSCAPE.md` is fully populated (65 families + 10 variants + 9 additions + 6 channel-forms, no placeholder rows), and `test_landscape_coverage.py` is wired to the compiled taxonomy and mutation-tested. The 15 `planned-P3` entries are **not** stubs — they are deliberately-deferred, documented-not-built families (D-01), and the test proves they are absent from the taxonomy rather than half-implemented.

## Threat Flags

None beyond the register the plan carried. No new network endpoint, auth path, file access, or schema change at a trust boundary. The two register threats are mitigated and pinned:

| Threat | Mitigation | Pinned by |
|---|---|---|
| T-02-09a coverage claim drifts from / over-claims the taxonomy | test cross-checks the map against `FAMILY_BY_ID`; planned-P3 asserted absent; built set == taxonomy exactly | `test_landscape_coverage.py` (mutation-tested 6/6) |
| T-02-09b research statistics leak into user-facing text (D-12) | LANDSCAPE.md states figures are AI-summarized / internal-only and quotes no dollar/percentage as fact | doc §6; grep review in acceptance |
| T-02-09c final regression (FPR) | full five-gate suite required green | eval_harness PASS, all gates green |

## Requirements

**DATA-06 — COMPLETE.** The taxonomy demonstrably covers the researched 2026 global scam landscape: `LANDSCAPE.md` maps every researched category to a family or a reasoned status with no unmapped categories; every newly added family shipped with corpus cases (02-05..02-08); and the per-language FPR budget held throughout (EN & HE 0.0%). This is the requirement 02-06/02-07/02-08 deliberately left PENDING for this plan to close — ticking it earlier would have been a lie.

## Next Phase Readiness

- **Phase 2 is complete: 9/9 plans.** The SSOT engine, the 47-family migration, the 3 P0 new families, the 9 cross-cutting additions, the deterministic compiler + drift gate, and the DATA-06 comprehensiveness proof all ship green under a held per-language FPR budget.
- **Phase 3 (Calibration & Corpus)** inherits: the 15 `planned-P3` families to build with the ≥500-case corpus; `calibration.yaml` to activate (thresholds move from `orchestrator.py` to data); and deferred items **D-ITEM-1..9** (all reserve scoring/threshold work per D-02). When Phase 3 promotes a `planned-P3` family it must edit **both** `LANDSCAPE.md` and the two ground-truth constants in `test_landscape_coverage.py` — the coverage gate is designed to force that update.

---
*Phase: 02-comprehensive-single-source-fraud-knowledge-engine*
*Completed: 2026-07-20*

## Self-Check: PASSED

All claimed files exist on disk (`detection-data/LANDSCAPE.md`, `tests/test_landscape_coverage.py`, `02-09-SUMMARY.md`); both task commits (`9b43400`, `9fa2254`) resolve in `git log`. The compiled taxonomy confirms `len(FAMILY_BY_ID) == 50`, the 3 `new-P2` families present, and all 15 `planned-P3` families absent. Full gate suite re-run green at `9fa2254`: `test_landscape_coverage` OK, `eval_harness` PASS (EN/HE FPR 0.0%, all critical families 100%, red-team 96.4%, 0 evidence violations), `test_detection` 78/78, `test_compiler` 8 checks, `test_schema_contracts` OK, `test_verdict_quality` 66 strings, compile deterministic + `check_js_artifact` OK + drift clean, and the real CVE check (`py -m pip_audit -r requirements.txt`) clean. `audit_deps.py` fails locally only on the documented PATH false alarm (runs for real in CI).
