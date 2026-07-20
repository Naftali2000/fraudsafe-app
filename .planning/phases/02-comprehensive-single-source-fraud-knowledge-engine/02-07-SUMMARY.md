---
phase: 02-comprehensive-single-source-fraud-knowledge-engine
plan: 07
subsystem: detection
tags: [israel, hebrew, toll, kvish6, variants, ssot, fpr-budget, critical-family]
requires:
  - "detection-data/ SSOT + compiler (02-01..02-03)"
  - "il_official_domain anchor + public-suffix fix in url_intel._registrable (02-06)"
  - "Verdict.fraud_variant field (02-01, D-05)"
provides:
  - "il_toll_kvish6 — the Israeli toll family the foreign-brand toll_fine cannot fire on"
  - "kvish6_enforcement_pressure / carmel_tunnels / pango sub-campaign variants"
  - "the fraud_variant mechanism end to end: compiler fold + engine._top_variant + Verdict.fraud_variant"
  - "variant_patterns / variantPatterns emitted to both runtimes, compared in parity.json"
  - "HE corpus at 53 cases — the Hebrew slice is now MERGE-BLOCKING"
affects:
  - "tools/compile_detection.py (variant folding, variant_patterns emit, parity manifest)"
  - "backend/detection/engine.py (_VARIANT_PATTERNS, _top_variant, result['variant'])"
  - "backend/detection/orchestrator.py (Verdict.fraud_variant, gated on the engine's own family)"
  - "tools/check_js_artifact.mjs (variant parity assertions)"
  - "tests/corpus.py (CRITICAL_FAMILIES gains il_toll_kvish6; 4 scams + 7 hard negatives)"
tech-stack:
  added: []
  patterns:
    - "A variant's patterns are FOLDED into its parent family, so each one must be self-sufficient evidence for the family — a folded pattern that matched alone would carry the family at full weight"
    - "A family whose base_weight exceeds CRITICAL_WEIGHT must have patterns that are conjunctions, because every single pattern is then a potential unaided DANGER verdict"
    - "Toll/utility fraud is separated from a genuine overdue notice by PRESSURE (a deadline or an enforcement threat), not by the debt claim — an operator states a balance, a scammer starts a clock"
key-files:
  created:
    - ".planning/phases/02-comprehensive-single-source-fraud-knowledge-engine/02-07-SUMMARY.md"
  modified:
    - "detection-data/taxonomy.yaml"
    - "tools/compile_detection.py"
    - "tools/check_js_artifact.mjs"
    - "backend/detection/engine.py"
    - "backend/detection/orchestrator.py"
    - "tests/corpus.py"
    - "tests/test_detection.py"
    - "backend/detection/_generated/taxonomy.py"
    - "backend/detection/_generated/parity.json"
    - "frontend/detection/_generated/taxonomy.js"
decisions:
  - "il_toll_kvish6 patterns require a THIRD component (deadline or enforcement threat) beyond the plan's toll+debt shape — measured: toll+debt alone scored DANGER/0.620 on a genuine Derech Eretz overdue notice"
  - "base_weight kept at the specified 0.46 because the pattern narrowing held the budget; D-02's lower-the-weight escape hatch was not needed"
  - "variant_patterns omitted (not emitted empty) for variant-less families, so introducing the mechanism is byte-identical for all 47"
  - "kvish6_enforcement_pressure scoped to Kvish 6 / Derech Eretz only, so a Pango message reports as `pango` — the more informative label"
  - "פנגו deliberately NOT added to the il_official_domain brand set: Pango is a private parking app, not an Israeli official body"
metrics:
  duration: "~2h"
  completed: 2026-07-20
  tasks: 2
  commits: 2
---

# Phase 2 Plan 07: Israeli Toll Wave (Kvish 6) + fraud_variant Summary

The most-impersonated brand in Israel now has a family that can actually fire on it, and the engine can name which sub-campaign matched — with the family's patterns narrowed by one component that was not in the plan, because without it the family called a genuine toll bill a scam.

## What shipped

| Piece | Detail |
|---|---|
| `il_toll_kvish6` | weight 0.46, `impersonation:government`, regions `[IL]`, channels `[text, email]` |
| `kvish6_enforcement_pressure` | bailiff/attachment wording — a strict NARROWING of the family pattern, so it raises the hit count (0.46 → 0.529) rather than merely relabelling |
| `carmel_tunnels` | מנהרות הכרמל — same script, different toll brand |
| `pango` | פנגו / סלופארק — parking rather than road toll |
| `fraud_variant` mechanism | compiler folds variant rules into the family; `engine._top_variant` picks the best match; orchestrator surfaces it, gated on the engine's own family |

## Verification

Every gate green, drift clean, at `ae7c777`.

| Metric | Before (`b8b078e`) | After | Budget |
|--------|--------------------|-------|--------|
| EN FPR | 0.0% [0/99] | **0.0% [0/100]** | ≤ 4% |
| HE FPR | 0.0% [0/21] *(report-only)* | **0.0% [0/27]** *(gated)* | ≤ 4% |
| EN critical-recall | 100.0% [43/43] | **100.0% [44/44]** | ≥ 95% |
| HE critical-recall | 100.0% [9/9] *(report-only)* | **100.0% [12/12]** *(gated)* | ≥ 95% |
| `il_toll_kvish6` recall | *(family did not exist)* | **EN 1/1, HE 3/3 — 100%** | ≥ 95% |
| Flag recall (other scams) | 100.0% [58/58] | **100.0% [60/60]** | ≥ 85% |
| Red-team | 96.3% [26/27] | **96.3% [26/27]** | ≥ 90% |
| Evidence violations | 0 | **0** | 0 |
| Per-critical-family | all 100% (15 rows) | **all 100% (17 rows)** | ≥ 95% |
| `test_detection.py` | 59/59 | **68/68** | — |

`test_compiler.py` 8 checks, `test_schema_contracts.py`, `test_verdict_quality.py` (63 strings), `check_js_artifact.mjs` (48 families, 149 regexes) all green. `py tools/compile_detection.py && git diff --exit-code` clean.

**The Hebrew slice is now merge-blocking.** HE reached 53 cases, over `HE_GATE_MIN_CASES = 50`, so it flipped from report-only to gated automatically as designed. Checked deliberately per the STATE handoff: HE FPR 0.0% [0/27] and every HE critical family at 100%. Every future change is now held to the Hebrew budget as well as the English one.

### Per-case behavioural profile — the check the harness cannot do

A profile of verdict + confidence + family + variant + every signal with its weight, plus the raw engine result dict, captured for all corpus, evasion and arc cases and keyed by message hash so the two runs could be compared on the cases they SHARE rather than by position.

**Task 1 (the engine change), 523 rows:** every VERDICT row byte-identical. The only diff was `engvar=<absent>` → `engvar=None`, i.e. the new key appearing in the engine's result dict. Both generated artifacts were byte-identical for all 47 variant-less families; the entire generated diff was four comment lines in `taxonomy.js`. This is the plan's own acceptance criterion for Task 1, proven per-case rather than in aggregate.

**Task 2, 514 shared rows:** **exactly one verdict changed** — the pre-existing Kvish 6 corpus case, `caution / 0.577 / no family` → `danger / 0.801 / il_toll_kvish6 / kvish6_enforcement_pressure`. Four benign rows moved in `novelty` only (0.5→0.25, 0.556→0.444, ×2): their level, confidence, family and full signal sets are identical, and the cause is the adaptive layer's benign vocabulary growing with the corpus, not the engine. No other row moved at all.

### Mutation testing

Six mutations, all killed:

| Mutation | Killed by |
|---|---|
| `_top_variant` tie-break `>` → `>=` | `test_top_variant_picks_the_best_match_and_breaks_ties_by_order` |
| `_top_variant` reports a variant with 0 hits | same |
| variant iteration reversed (ties → last-listed) | same |
| pango variant pattern neutered | `test_toll_brand_variants...` + harness |
| family matches a bare brand name | `test_a_toll_brand_alone_is_never_the_family` + harness |
| **PRESSURE requirement removed** | **unit test only — the harness stays GREEN** |

The last one is the one worth recording. Delete the deadline/threat requirement and the genuine Derech Eretz notice false-alarms at DANGER, but HE FPR reads 3.7% — inside the 4% budget — so `eval_harness.py` still prints `PASS ✓`. The aggregate cannot see a single high-consequence false alarm hiding in a 27-case denominator. Only `test_a_toll_debt_with_no_deadline_or_threat_does_not_match` kills it.

## Deviations from Plan

### 1. [Rule 2 — Missing critical functionality] The patterns require a third component the plan did not specify

- **Plan / doc-04 §4.3 said:** match on toll identity (`כביש 6|כביש שש|דרך ארץ|כביש אגרה`) and, separately, on debt wording (`חוב.{0,15}(אגרה|נסיע)`).
- **What I built:** every pattern is a three-part conjunction — toll identity **AND** an unpaid-debt claim **AND** pressure (a same-day deadline or an enforcement threat).
- **Why:** `base_weight` 0.46 is above `CRITICAL_WEIGHT` (0.40), so a single hit floors the verdict to DANGER with no corroboration (D-ITEM-6). Every pattern is therefore a potential full-strength false alarm. Measured, not assumed: with only the plan's two components, the genuine notice `"דרך ארץ – כביש 6: קיים חוב פתוח בחשבונך בסך 84 ₪. לתשלום ולפירוט הנסיעות היכנסו לאזור האישי: https://www.kvish6.co.il"` scored **DANGER / 0.620** — a real bill, from the real operator, linking to the real site. The plan's literal `match[0]` would have been worse still: it matches the bare road name, so `"ניפגש ליד כביש 6"` would have been DANGER too.
- **Why this is a narrowing toward the campaign, not away from it:** "if it is not paid today the debt goes to enforcement" is the documented signature of the 2025 wave (doc-04 §2.3a). An operator states a balance; a scammer starts a clock. The three-part form is more faithful to the researched campaign than the two-part one.
- **Result:** the genuine notice scores 0.000 with zero signals; all four scam cases stay DANGER with the correct variant; `base_weight` stayed at the specified 0.46 rather than being cut. D-02's "lower the weight or defer" escape hatch was measured, not needed.
- **Commit:** `ae7c777`

### 2. [Rule 1 — Bug] `test_observe_self_learning` passed by accident of alphabetical ordering

- **Found during:** Task 2, when adding tests whose names sort before `observe`.
- **Issue:** `AdaptiveModel.__init__` calls `_load()`, so `AdaptiveModel()` is only "fresh" while nothing has yet written the persisted model. Every `analyze()` in the suite teaches the module singleton and saves. The assertion `"fresh model should know nothing"` therefore held only because no earlier-sorting test happened to call `analyze()` enough times — adding any such test turned it red.
- **Not caused by this plan's production code:** confirmed by running `HEAD`'s `test_detection.py` against this plan's corpus — 61/61 green. It is the new *tests* that surface it.
- **Fix:** point `adaptive._MODEL_FILE` at a non-existent path for the duration of the construction, so "fresh" is a fact rather than a coincidence. Test-only change; no production behaviour touched.
- **Commit:** `ae7c777`

### 3. [Scope] The pre-existing Kvish 6 corpus case was relabelled, not duplicated

It was labelled `toll_fine` with a comment saying the real family lands in 02-07. `toll_fine`'s patterns are foreign-brand only, so it could never have matched — the label named a family that structurally could not fire. It now carries `il_toll_kvish6`, which moves it from the non-critical flag-recall pool into the critical danger-recall pool.

### 4. [Deliberate non-implementation] `פנגו` not added to the `il_official_domain` brand set

`kvish6` (which already includes `מנהרות הכרמל`) was in the anchor's lexicon from 02-06, so the Carmel Tunnels case gets the pairing. Pango was left out: the anchor's premise is "claims to be an Israeli **official body**", and Pango is a private parking app. Adding it would widen an indicator's meaning to win one corpus case. The Pango case reaches DANGER without it.

### 5. [Scope, plan-directed] Variant parity checked in the JS artifact

The plan asked for `variant_patterns` "into both generated targets". I also added the manifest entry and the assertions in `check_js_artifact.mjs` (ids, id order — which breaks ties, and every pattern source), and made `patterns_py`/`patterns_js` the **folded** lists. Comparing only the unfolded halves would have left variant rules free to differ between Python and JS, which is a scam the server catches and the phone does not — the exact failure the manifest exists to prevent.

### 6. [Not done] TDD commit sequence, again

Task 2 was not marked `tdd="true"`, so no RED commit was required, and none was made. The RED/GREEN *cycle* was followed in the working tree — the corpus cases and five new assertions were written first and observed failing (`caution @ 0.467`, `family None`, `no family carries variant_patterns — the mechanism is dead data`, plus a `KeyError: 'il_toll_kvish6'`) before any YAML was authored — but the git history shows one `feat` commit, not `test` → `feat`. Recording this rather than manufacturing a retroactive RED commit. That the RED step was real is evidenced by what it caught: two of my own test fixtures had truncated the pressure clause, and the family correctly refused to match them, which is how `test_a_toll_debt_with_no_deadline_or_threat_does_not_match` came to exist.

## Known Stubs

None. Both variants and the family are wired, read at runtime from the compiled SSOT by both emitted artifacts, and each is exercised by a corpus case, a benign twin and a unit assertion.

## Threat Flags

None. No new network endpoint, auth path, file access or schema change at a trust boundary. The register's three dispositions are mitigated and pinned:

| Threat | Mitigation | Pinned by |
|---|---|---|
| T-02-07a `il_toll_kvish6` over-fires | Three-part conjunction; 7 hard negatives incl. the idiom, a real receipt and a real overdue notice | `test_a_toll_brand_alone_is_never_the_family`, `test_a_toll_debt_with_no_deadline_or_threat_does_not_match`, corpus |
| T-02-07b variant folding changes scoring | Variant patterns counted exactly as family patterns; key omitted for variant-less families | Per-case profile: 0 verdict changes over 523 rows; `test_variant_less_families_carry_no_variant_key` |
| T-02-07c reconstructed examples (D-12) | `examples[].provenance = reconstructed` with sources; corpus strings are test data only | compiler provenance gate, `test_compiler.py` |

## Deferred (logged, not fixed)

Added to `deferred-items.md` as **D-ITEM-7**: a genuine *final-demand* toll notice — one that legitimately mentions `הוצאה לפועל` or `גבייה` — still matches the family and would reach DANGER on a real `.il` link, because the anchor is suppressed by that very link. Narrower than the routine-bill case now fixed, and the correct fix (letting a trusted `.il` link damp a family the way it damps the anchor) is a scoring change that belongs with Phase 3 calibration.

## Requirements

**DATA-06 deliberately left PENDING**, same reasoning as 02-06. This plan closes the Israel P0 gap the requirement names, but DATA-06 asks for a documented catalog mapping every researched category to a family or a reasoned exclusion — that is `LANDSCAPE.md` in 02-09. Ticking it here would be a lie.

## Commits

| Hash | Message |
|------|---------|
| `b560241` | `feat(02-07): report the matched sub-campaign as Verdict.fraud_variant` |
| `ae7c777` | `feat(02-07): il_toll_kvish6 — the Israeli toll wave, with Carmel Tunnels and Pango` |

## Self-Check: PASSED

All 11 claimed files exist on disk; all 3 claimed commits resolve in `git log`.
Compiled artifact confirms `il_toll_kvish6` at base_weight 0.46,
`impersonation:government`, regions `[IL]`, 3 variants
(`carmel_tunnels`, `kvish6_enforcement_pressure`, `pango`) folded into 4 family
patterns, and `examples[].provenance = reconstructed`. Gates re-run at `d97f1fe`:
`eval_harness` PASS, `test_detection` 68/68, `test_compiler` 8 checks,
`test_schema_contracts` PASS, `test_verdict_quality` PASS (63 strings),
`check_js_artifact` PASS (48 families, 149 regexes), drift gate clean.
