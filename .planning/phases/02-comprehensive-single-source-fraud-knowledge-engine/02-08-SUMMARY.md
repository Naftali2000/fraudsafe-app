---
phase: 02-comprehensive-single-source-fraud-knowledge-engine
plan: 08
subsystem: detection
tags: [child-safety, sextortion, phantom-hacker, crisis-routing, conversation-arc, fpr-budget, critical-family, hebrew, mutation-testing]
requires:
  - phase: 02-01..02-03
    provides: "detection-data/ SSOT + deterministic compiler + _known_actions() referential-integrity gate against i18n.ACTIONS"
  - phase: 02-07
    provides: "the lesson that a >=0.40 family needs conjunction patterns; HE slice now merge-blocking; the per-case behavioural-profile technique"
provides:
  - "financial_sextortion_minor — a child-safety EMERGENCY family that routes to crisis help (D-09), not the adult money/bluff verdict"
  - "crisis:sextortion_minor action string (en+he) naming NCMEC CyberTipline (report.cybertip.org) and מוקד 105"
  - "phantom_hacker — the tech-support -> bank -> government cross-institution hand-off family (D-10)"
  - "conversation:phantom_hacker arc signal (signals-only, corroborating, below the critical floor)"
  - "the adult/minor sextortion split, proven per-case (adult sextortion byte-identical)"
  - "8 new Hebrew benign cases — HE benign corpus 27 -> 35 (headroom against the merge-blocking HE gate)"
affects:
  - "02-09 (LANDSCAPE.md coverage map: financial_sextortion_minor + phantom_hacker are now new-P2)"
  - "Phase 3 (calibration): D-ITEM-8 adult sextortion Hebrew patterns, D-ITEM-9 arc escalation-lift"
tech-stack:
  added: []
  patterns:
    - "A family whose whole reason to exist is that another family's action is WRONG for it gets its own action key, not a relabel — financial_sextortion_minor vs the adult sextortion bluff line"
    - "A cross-institution scam is its own family, not the union of its stages: every phantom_hacker pattern spans >=2 of the three stages, because a single stage is just tech_support or safe_account"
    - "An arc signal that cannot change any verdict (all its families already floor to DANGER) still earns its place on EXPLANATION — naming the hand-off is the harm D-10 describes"
    - "Mutation-test every benign distinction: a test that early-returns before reading the condition it claims to test passes for the wrong reason (caught two of ours)"
key-files:
  created:
    - ".planning/phases/02-comprehensive-single-source-fraud-knowledge-engine/02-08-SUMMARY.md"
  modified:
    - "backend/i18n.py"
    - "detection-data/taxonomy.yaml"
    - "backend/detection/conversation.py"
    - "tests/corpus.py"
    - "tests/test_detection.py"
    - "tests/red_team.py"
    - "backend/detection/_generated/taxonomy.py"
    - "backend/detection/_generated/parity.json"
    - "frontend/detection/_generated/taxonomy.js"
    - ".planning/phases/02-comprehensive-single-source-fraud-knowledge-engine/deferred-items.md"
key-decisions:
  - "financial_sextortion_minor gets a DISTINCT crisis action, not the extortion relabel: for a minor the offender genuinely holds the image, so 'these threats are almost always empty' is a lie the child can disprove — and disproving it makes him stop believing the rest of the advice"
  - "Every minor-family pattern is a THREE-part conjunction (image of the reader + money demand + youth-audience threat) because base_weight 0.55 is over CRITICAL_WEIGHT and the vocabulary (photos/school/followers) is ordinary teenage speech"
  - "No compiler change was needed: _known_actions() already resolves action against i18n.ACTIONS['en'] with an en-minus-he completeness gate, which is STRICTLY STRONGER than the union the plan proposed (a union would accept a he-only key and silently fall an EN reader back to the generic line)"
  - "phantom_hacker patterns require the MONEY stage BETWEEN the compromised device and the government body (a real breach notice has stages 1+3 but never the money) and a PROTECTIVE framing word beside the government word (a real Federal Credit Union receipt has transfer+federal+account without it)"
  - "conversation:phantom_hacker weight 0.30, below CRITICAL_WEIGHT: measured to change no verdict (every hand-off family already floors to DANGER), so it is deliberately an EXPLANATION signal, not a conviction signal"
patterns-established:
  - "The distinct-crisis-action pattern for a family whose correct advice contradicts a sibling family"
  - "The cross-institution-conjunction pattern for multi-stage scams"
requirements-completed: []  # DATA-06 stays PENDING (closed by LANDSCAPE.md in 02-09), same reasoning as 02-06/02-07
duration: ~2.5h
completed: 2026-07-20
---

# Phase 2 Plan 08: financial_sextortion_minor (crisis routing) + phantom_hacker (arc) Summary

**The two highest-harm P0 families shipped: a frightened teenager now gets told "not your fault, tell a trusted adult, report it at report.cybertip.org" instead of the adult scam's "it's an empty bluff", and the three-stage tech-support -> bank -> government hand-off that drains seniors' savings is caught as its own family with a corroborating arc signal — all with EN & HE FPR held at 0.0%.**

## Performance

- **Duration:** ~2.5h
- **Completed:** 2026-07-20
- **Tasks:** 3 (all committed atomically)
- **Files modified:** 10

## Accomplishments

- **`financial_sextortion_minor` routes a child to help, not a money verdict (D-09).** The teen case that used to classify as adult `sextortion` — and earn the "almost always an empty bluff" line — now classifies into a distinct family whose action reassures first (not your fault, you're not in trouble), then: don't pay, keep the messages (evidence), tell a trusted adult, report to a real child-safety channel.
- **The adult/minor split is proven per-case, not in aggregate.** Across the entire corpus + red-team + arcs (276 shared behavioural-profile rows) **exactly one verdict changed** — the intended reclassification. Both pre-existing adult sextortion cases are byte-identical.
- **`phantom_hacker` catches the cross-institution hand-off (D-10)** at the single-message level, plus a first-cut `conversation:phantom_hacker` arc signal that corroborates a tech-support→money-move sequence from one sender.
- **Both new critical families hold >=95% at EN and HE** with the per-language FPR budget intact (0.0% both), no threshold touched, no family deferred — D-02's escape hatch was measured and not needed.
- **8 new Hebrew benign cases** (HE benign 27 → 35), deliberately building headroom against the now-merge-blocking Hebrew gate.
- **Mutation-tested throughout:** 18 mutations across the two families and the arc; 16 killed by unit tests (all blind to the harness), 2 near-equivalent mutants. Two of my own tests were caught passing for the wrong reason and fixed.

## Task Commits

1. **Task 1: financial_sextortion_minor — crisis action + family + corpus reclassification** — `1a0a3ef` (feat)
2. **Task 2: phantom_hacker — family + cross-institution arc** — `f11be95` (feat)
3. **Task 3: Hold the budget across both new critical families** — `3122ef3` (test)

**Plan metadata:** _(this SUMMARY + STATE/ROADMAP)_ — final `docs` commit.

## The crisis string (the most important text in this product)

Verbatim final `crisis:sextortion_minor` action, both languages:

- **EN:** `Not your fault. You're not in trouble. Don't pay. Keep the messages. Tell a trusted adult now, and report it at report.cybertip.org.`
- **HE:** `זו לא אשמתך ואתה לא בצרות. אל תשלם. אל תמחק את ההודעות. ספר עכשיו למבוגר שאתה סומך עליו, והתקשרו יחד למוקד 105.`

**Reporting channels cited, and confidence each is real and correctly named:**

| Channel | Where | Confidence | Basis |
|---|---|---|---|
| **NCMEC CyberTipline — `report.cybertip.org`** | EN string | **High** | The plan specifies it; NCMEC's CyberTipline is the US national reporting channel for child sexual exploitation and `report.cybertip.org` is its report-intake host. Named exactly, no invented number. |
| **מוקד 105 (dial 105)** | HE string | **High** | The plan specifies it; 105 is Israel's national hotline (the "Safe Net"/מוקד 105 of the Ministry of Public Security) for protecting children from online harm. Cited as a dial-105 hotline, which is how it is reached; no URL or additional number invented. |

Honesty posture (D-12): only these two channels are named, each is the one the plan specified, and neither string invents a phone number, URL, or organization name. The EN string points to a specific report host; the HE string points to a specific national dial code. Nothing was embellished — where I was not certain of a further specific, I stayed with the trusted-adult route rather than fabricating precision. The quality gate passes: 24 words, FK grade ~1.5, no jargon, imperative.

## Verification (all gates green)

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

**Before / after (baseline `dd2eb30` → final):**

| Metric | Before | After | Budget |
|---|---|---|---|
| EN FPR | 0.0% [0/100] | **0.0% [0/106]** | ≤ 4% |
| HE FPR | 0.0% [0/27] | **0.0% [0/35]** | ≤ 4% |
| Red-team | 96.3% [26/27] | **96.4% [27/28]** | ≥ 90% |
| Flag recall (other scams) | 100% [60/60] | **100% [60/60]** | ≥ 85% |
| `sextortion` (adult) | 100% [3/3] EN | **100% [4/4] EN** | ≥ 95% |
| `financial_sextortion_minor` | *(did not exist)* | **100% — EN 2/2, HE 2/2** | ≥ 95% |
| `phantom_hacker` | *(did not exist)* | **100% — EN 2/2, HE 1/1** | ≥ 95% |
| Evidence violations | 0 | **0** | 0 |

Other gates: `test_detection.py` **78/78** (was 68), `test_compiler.py` 8 checks + 14 portability cases, `test_schema_contracts.py` PASS, `test_verdict_quality.py` PASS (66 strings), `check_js_artifact.mjs` PASS (50 families, 158 regexes), `py tools/compile_detection.py && git diff --exit-code` **clean**.

### Per-case behavioural profile — the equivalence proof (constraint #6)

The aggregate cannot prove a reclassification is safe: total extortion recall reads 100% no matter which side of the adult/minor line each case lands on. A per-case profile (verdict + confidence + family + variant + action + every signal, keyed by message hash) was captured for all corpus/evasion/arc cases at baseline and again at the end.

**Baseline → final, 276 shared rows: exactly ONE verdict changed** — the teen case `danger / sextortion / "don't pay, it's a bluff"` → `danger / financial_sextortion_minor / "not your fault, tell a trusted adult, report it"`. The other 6 shared-row diffs are **novelty-only** (the adaptive layer's benign vocabulary growing with the corpus — level, confidence, family and full signal set identical), the same benign drift documented in 02-07. **Adult sextortion: both cases byte-identical.** The minor family did not swallow any adult case; phantom_hacker did not swallow either pre-existing safe_account "bitcoin-ATM / police safe-account" case.

### Mutation testing

18 mutations. **16 killed by the unit tests, every one of them blind to the harness** (i.e. the harness still printed `PASS ✓` with the mutation live — the granularity-floor failure 02-07 warned about, reproduced 16 times). 2 near-equivalent mutants, understood and dispositioned. **Crucially, mutation caught two of my own tests passing for the wrong reason.**

Task 1 (financial_sextortion_minor), 7 mutations + 4 follow-ups:

| Mutation | Killed by | Notes |
|---|---|---|
| drop money component (EN possession pattern) | units only | harness blind |
| point family at generic `extortion` action | units only | harness blind |
| base_weight 0.55 → 0.3 (adult family out-ranks) | units + harness | |
| drop money component (HE possession pattern) | units only | harness blind |
| crisis action reverts to money/bluff wording | units only | harness blind |
| crisis action loses its report channel | units only | harness blind |
| widen youth audience to contacts/family (all patterns) | units only | harness blind |
| widen EN pay-or-send audience (remove youth) | units only | harness blind |
| **widen HE audience to `אנשי הקשר`/`כולם`** | **SURVIVED → then killed** | **real hole: no HE adult-extortion case existed to notice; added an assertion + logged D-ITEM-8** |
| EN possession-pattern window 20 → 60 chars | SURVIVED | **equivalent mutant** — proven no observable behaviour change on any adult/teen/benign case |

Task 2 (phantom_hacker + arc), 9 mutations:

| Mutation | Killed by | Notes |
|---|---|---|
| pattern 1 loses the MONEY stage | units only | harness blind |
| pattern 2 loses the PROTECTIVE framing word | units only | harness blind |
| pattern 3 loses its money-context gate | SURVIVED → then killed | **my test had no benign stage-3 case; added the FOIA/police-breach negatives** |
| HE pattern 1 loses the MONEY stage | SURVIVED → then killed | same fix (HE breach-notice negative) |
| family weight below tech_support | units only | harness blind |
| **arc fires without the earlier tech stage** | **SURVIVED → then killed** | **my arc test's negative case early-returned on empty history before the tech condition was ever read — it was testing the early return, not the arc. Rewrote it with a has-history-but-no-tech-stage negative** |
| arc weight raised to critical floor | units only | harness blind |
| arc signal loses its Hebrew text (truncation) | near-equivalent | truncation leaves valid distinct Hebrew; the two realistic drifts it stands for (he→en, he empty) are both killed by the strengthened assertion |
| tracker starts storing message text | units only | harness blind — killed by the privacy assertion |

## Adult sextortion intact through the reclassification (proven per-case)

Constraint #6 called this out specifically. Evidence:

- **Per-case profile:** both baseline adult-sextortion rows (`I have recorded you through your webcam…`, `I placed malware on an adult site…`) are **byte-identical** before and after — same level (danger), confidence (0.69, 0.752), family (`sextortion`), action (the bluff line), and full signal set.
- **Harness:** adult `sextortion` EN recall 100% **[4/4]** (was 3/3 — two new adult cases added so the split does not leave the adult family at N=2).
- **Unit test** `test_adult_webcam_sextortion_is_not_swallowed_by_the_minor_family` asserts, per-case at the engine layer, that three adult webcam-bluff messages classify as `sextortion` and that the minor family scored zero on them.

## Hebrew headroom

HE benign corpus **27 → 35** (+8). Added: 5 in Task 1 (school-trip photo request; "I have your party photos, bring them tomorrow"; a followers-milestone note; a "school closed tomorrow" text; "your mum called, call her back") and 3 in Task 2 (a corporate IT malware notice; a "new sign-in, no action needed" notice; a real Bank Hapoalim transfer receipt). HE FPR stays **0.0% [0/35]**, so headroom widened from one-case-from-the-edge (1/27 = 3.7%) to a more comfortable 1/35 = 2.9%. Building HE headroom was explicitly welcomed by the plan handoff, not scope creep.

## Deviations from Plan

### Auto-fixed / auto-added

**1. [Rule 2 — Missing critical functionality] Added a Hebrew adult-extortion assertion + logged the underlying gap (D-ITEM-8)**
- **Found during:** Task 1, mutation-testing the audience discriminator. A mutation widening the Hebrew youth-audience list to include `אנשי הקשר` ("contacts") SURVIVED, because no Hebrew adult-extortion case existed anywhere to notice.
- **Root cause (pre-existing, not this plan):** the adult `sextortion` family has **no Hebrew patterns at all** — a Hebrew webcam bluff scores SAFE today. Documented as **D-ITEM-8** for Phase 3.
- **Fix:** added an assertion pinning that the *minor* family does not match Hebrew adult extortion aimed at "contacts" (the attribution question this plan owns), without adding a HE adult-sextortion SCAM case that would be a guaranteed recall miss for a gap this plan did not create.
- **Committed in:** `1a0a3ef`.

**2. [Rule 1 — Bug in my own test] The arc negative case was testing the early-return, not the arc**
- **Found during:** Task 2 mutation M13 (deleting the `earlier_tech` condition survived).
- **Issue:** the negative case sent the final message with an empty tracker, but `assess()` early-returns on empty history before `earlier_tech` is ever read — so the test passed while the condition was deleted outright.
- **Fix:** rewrote the negative to a conversation that HAS history but no tech-support stage in it; M13 now dies. Also added benign stage-3 negatives (FOIA notice, HE breach notice) after M10/M11 revealed pattern 3 had no money gate under test.
- **Committed in:** `f11be95`.

**3. [Scope, plan-directed] Added a phantom_hacker arc to the red-team pack**
- The plan's Task 2 action invited "single message and, if practical, a short arc". Task 3 added the three-stage arc to `tests/red_team.py ARCS` so the hand-off is exercised end-to-end in CI (not only in unit tests). Red-team 26/27 → 27/28 (the arc hit).

---

**Total deviations:** 3 (1 missing-critical + log, 1 self-inflicted test bug caught by mutation, 1 plan-directed scope). **No threshold touched. No family deferred.** No scope creep — all three sharpen the exact guarantees the plan and its constraints demanded.

## Issues Encountered

- **A fragile confidence comparison in the arc test.** My first rewrite compared `with_history.confidence` against the `no_tech_stage` run, which pushes a different number of messages through the adaptive learner and so perturbs novelty independently of the arc — it read 0.786 vs 0.801 and failed. Fixed by comparing against `alone` (the identical final message with an empty tracker), which isolates the arc signal as the only difference that carries. All 78 tests green after.

## Known Stubs

None. Both families and the arc signal are wired, read at runtime from the compiled SSOT by both emitted artifacts, and each is exercised by a corpus case, a benign twin, and a mutation-tested unit assertion. The crisis action resolves in both languages through `i18n.action_for`.

## Threat Flags

None beyond the register the plan already carried. No new network endpoint, auth path, file access, or schema change at a trust boundary. `conversation.py` was re-checked to confirm it still stores detected signals only and never message text (asserted by `test_the_arc_tracker_still_stores_no_message_text`). The register's four dispositions are mitigated and pinned:

| Threat | Mitigation | Pinned by |
|---|---|---|
| T-02-08a minor case misrouted to a money/bluff verdict | distinct `crisis:sextortion_minor` action; asserted not-a-bluff and routes to adult+report; passes verdict-quality gate | `test_a_minor_sextortion_message_routes_to_crisis_help_not_a_money_verdict`, `test_the_crisis_action_exists_in_both_languages...` |
| T-02-08b new critical families over-fire | three-part conjunction patterns; 8 benign twins; thresholds untouched | `test_a_school_photo_request_is_never_the_minor_family`, `test_phantom_hacker_needs_the_money_stage...`, `test_a_real_federal_credit_union_receipt...`, harness FPR 0.0% |
| T-02-08c fabricated hotline references (D-12) | only NCMEC CyberTipline + מוקד 105 named, exactly as the plan specified; no invented numbers/URLs; `examples[].provenance = reconstructed` | verdict-quality gate, compiler provenance gate |
| T-02-08d dangling action key | `_known_actions()` resolves `action` against `i18n.ACTIONS` with an en-minus-he completeness gate; a typo'd action fails the build | `test_compiler.py`, mutation M3 (killed) |

## Deferred (logged, not fixed)

- **D-ITEM-8** — adult `sextortion` has no Hebrew patterns; a Hebrew webcam bluff is missed (scores SAFE, or reaches DANGER only via the wrong `family_emergency` label). Surfaced by mutation; the honest fix is a new HE detection surface priced against the Hebrew slice, which is Phase 3 work.
- **D-ITEM-9** _(recorded here; see below)_ — the escalation-lift version of the phantom_hacker arc (firing on a money-move ask that classified into NO family, where an arc would genuinely rescue a miss) is deferred with the rest of the arc work; it widens a false-alarm path the current corpus has almost no sender-threaded cases to price. The in-code comment in `conversation.py` names this.

## Requirements

**DATA-06 deliberately left PENDING**, same reasoning as 02-06/02-07: this plan closes the child-safety and elder-fraud P0 gaps DATA-06 names, but the requirement asks for the documented catalog mapping every researched category to a family or a reasoned exclusion — that is `LANDSCAPE.md` in 02-09. Ticking it here would be a lie.

## Next Phase Readiness

- **02-09** (the last Phase 2 plan) can now list `financial_sextortion_minor` and `phantom_hacker` as `new-P2` in `LANDSCAPE.md` and close DATA-06.
- Phase 3 (calibration & corpus) inherits D-ITEM-8 (HE adult sextortion) and D-ITEM-9 (arc escalation-lift), both of which need the larger corpus to price safely.

---
*Phase: 02-comprehensive-single-source-fraud-knowledge-engine*
*Completed: 2026-07-20*

## Self-Check: PASSED

All claimed files exist on disk; all 3 task commits (`1a0a3ef`, `f11be95`, `3122ef3`) resolve in `git log`. The compiled artifact confirms `financial_sextortion_minor` and `phantom_hacker` in `FAMILY_BY_ID`, and `crisis:sextortion_minor` present in `i18n.ACTIONS` for both `en` and `he`. Gates re-run green at `3122ef3`: `eval_harness` PASS (EN/HE FPR 0.0%, both new families 100% EN+HE, adult sextortion 100%, red-team 96.4%, 0 evidence violations), `test_detection` 78/78, `test_compiler` 8 checks, `test_schema_contracts` PASS, `test_verdict_quality` PASS (66 strings), `check_js_artifact` PASS (50 families, 158 regexes), drift gate clean.
