---
phase: 02-comprehensive-single-source-fraud-knowledge-engine
plan: 03
subsystem: detection
tags: [ssot, migration, taxonomy, payment-rails, tactics, brands, hebrew, regex-portability, equivalence, yaml]

# Dependency graph
requires:
  - phase: 02-01
    provides: "detection-data/schema/*.schema.json Draft 2020-12 contracts; extended Channel enum"
  - phase: 02-02
    provides: "tools/compile_detection.py (5 compile gates + D-07 portability lint), check_js_artifact.mjs, parity manifest, CI drift gate"
provides:
  - "detection-data/taxonomy.yaml — all 47 shipping fraud families, every regex/weight/channel/action/EN+HE sentence preserved exactly"
  - "detection-data/indicators.yaml — the 10 payment rails as one record each (regex + weight + EN/HE evidence), plus both brand lists"
  - "detection-data/tactics.yaml — the full 8-lever registry"
  - "Generated SENDER_BRANDS / URL_BRANDS (D-03b) — engine._BRANDS and url_intel.KNOWN_BRANDS now have their authoritative home in the SSOT"
  - "tests/test_ssot_equivalence.py — field-for-field proof that generated == fraud_taxonomy.py, mutation-tested"
affects: [02-04, 02-05, 02-06, 02-07, phase-03-calibration, phase-10-offline-first]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Transcribe from the imported module object, never by re-typing — the regex written to YAML is the exact string the engine compiles"
    - "YAML single-quoted scalars for regexes: the only escape is '' for a quote, so every backslash survives untouched"
    - "Authoring comments migrate WITH the data, because the file people edit is where the rationale has to live"
    - "Ordered lists stay ordered through the compiler when order is behavior (first-match-wins loops), even though everything else is sorted for the drift gate"
    - "Mutation-test an equivalence suite before trusting it green"

key-files:
  created:
    - tests/test_ssot_equivalence.py
  modified:
    - detection-data/taxonomy.yaml
    - detection-data/indicators.yaml
    - detection-data/tactics.yaml
    - detection-data/schema/indicators.schema.json
    - detection-data/schema/taxonomy.schema.json
    - tools/compile_detection.py
    - tools/check_js_artifact.mjs
    - tests/test_compiler.py
    - backend/detection/fraud_taxonomy.py
    - backend/detection/_generated/taxonomy.py
    - backend/detection/_generated/parity.json
    - frontend/detection/_generated/taxonomy.js
    - .github/workflows/ci.yml

key-decisions:
  - "Fixed the `זכית\\b` D-07 defect in BOTH the SSOT and fraud_taxonomy.py rather than granting the equivalence test an exception — an equivalence proof with a carve-out is not a proof."
  - "The two brand lists are emitted in AUTHORED order, never sorted, because both consumers break on the first hit and url_intel's typosquat loop turns that into a 0.6-vs-0.5 weight difference."
  - "The brand lists are kept as two separate arrays rather than one list with membership tags: _BRANDS and KNOWN_BRANDS differ in order as well as membership, so no single sequence can reproduce both."
  - "`_danger`/`_caution` are legitimate action keys, not private fallbacks — excluding them would have re-pointed three shipping families at worse advice."
  - "The transcription script was run from the scratchpad and deliberately NOT committed: keeping it would imply fraud_taxonomy.py stays authoritative, and from 02-04 it is not."

patterns-established:
  - "Separate 'did we transcribe correctly' (this plan) from 'does the runtime swap preserve behavior' (02-04), so a transcription error cannot hide behind a corpus that does not exercise it"
  - "Equivalence failures name id + field + both values, because 'families differ' means diffing 1,100 lines by eye"

requirements-completed: [DATA-01, DATA-04]

# Metrics
duration: ~35min
completed: 2026-07-20
---

# Phase 2 Plan 03: Behavior-Preserving Migration of the 47 Families Summary

**All 47 families, 10 rails, 8 levers and both brand lists now live in `detection-data/`, and a mutation-tested equivalence suite proves the compiled result is field-for-field identical to the module it replaced — including the one shipping regex that already meant two different things in the two engines.**

## Performance

- **Duration:** ~35 min
- **Tasks:** 3/3
- **Files created:** 1 · **modified:** 13
- **Commits:** 3 (atomic, one per task)

## Task Commits

1. **Task 1: the rail, tactic and brand registries** — `e0bf0ac` (feat)
2. **Task 2: all 47 families into taxonomy.yaml** — `642617f` (feat)
3. **Task 3: the structural-equivalence proof** — `9cc93d4` (test)

## Accomplishments

- **The full dataset is authored once.** 47 families (108 patterns), 10 payment rails, 8 tactic levers, 46 brand entries. Every regex was copied out of the *imported module object* rather than re-typed, then written as a YAML single-quoted scalar — the one YAML style whose only escape is `''`, so a backslash cannot be silently reinterpreted. Both generators verified their own round-trip before anything was committed.
- **A rail is now one record.** It used to be three Python literals in two files: the regex in `fraud_taxonomy.PAYMENT_RAILS`, the weight in `engine._RAIL_WEIGHT`, the EN/HE sentence in `engine._RAIL_TEXT`. Three places to edit means two places to forget. They travel together now.
- **D-03b's other half landed.** `engine._BRANDS` and `url_intel.KNOWN_BRANDS` compile to `SENDER_BRANDS`/`URL_BRANDS`, which those modules read from 02-04 onward — so there is no write-only shadow copy left to drift.
- **The authoring comments came with the data.** "Deliberately BELOW the critical-danger floor (0.40) because a genuine friend's *oops, sent you $20 by mistake* is textually identical" is the kind of note that stops someone helpfully rounding 0.36 up to 0.4 next quarter. 40 comment blocks were lifted into the YAML with `tokenize`+`ast`, landing on the family or the individual pattern they were written about. From 02-04 the YAML is where people edit; a rationale left behind in a module nobody opens is a rationale that gets re-litigated.
- **The equivalence suite is mutation-tested, not assumed green.** 16 deliberate breakages, each confirmed to turn it red first.

## Verification Results

| Check | Result |
|---|---|
| `py tools/compile_detection.py` | **47 families, 8 tactics, 10 indicators** — all D-08 gates + D-07 lint clean |
| `node tools/check_js_artifact.mjs` | OK — **126 regexes constructed** as real JS RegExp, weights + brand order + normalize tables match the manifest |
| `py tests/test_ssot_equivalence.py` | **47 families / 108 patterns / 10 rails / 8 tactics / 16+30 brands identical** |
| `py tests/eval_harness.py` | PASS (unchanged — the live path was not repointed) |
| `py tests/test_detection.py` | 35/35 PASS (unchanged) |
| `py tests/test_compiler.py` | 9 checks, 14 portability cases — PASS (seed fidelity now covers all 47) |
| `py tests/test_schema_contracts.py` | PASS |
| `py tests/test_verdict_quality.py` | PASS — 62 strings |
| Drift gate (recompile + `git diff --exit-code`) | clean |
| Working tree after all commits | clean; `STATE.md` / `ROADMAP.md` untouched |

### The mutation proof

| Mutation | Caught as |
|---|---|
| one digit dropped: `{0,25}` → `{0,2}` | `family safe_account.patterns[3]` |
| one `?` dropped: `honou?rable` → `honourable` | `family advance_fee_419.patterns[1]` |
| a Hebrew letter swapped for a look-alike | `family accidental_transfer.patterns[3]` |
| `base_weight` nudged by 1e-9 | `family accidental_transfer.base_weight` |
| `base_weight` int `1` vs float `1.0` (compares equal!) | `...compares equal but is a different type/repr` |
| pattern list re-ordered | `family toll_fine.patterns[0]` |
| a family dropped / an `explain_he` blanked | named per id |
| rail regex / rail weight / rail HE evidence altered | named per rail |
| brand list **re-ordered, same members** | `URL_BRANDS.order` |
| a brand dropped / duplicated | `SENDER_BRANDS.membership` / `.order` |

## Deviations from Plan

### Auto-fixed / auto-added

**1. [Rule 1 — Bug] `lottery_prize` shipped a live D-07 defect: `זכית\b`**

- **Found during:** Task 2, running the portability lint across the full dataset — this is the single genuine violation in all 47 families.
- **Issue:** In Python, `\b` is Unicode-aware, so `זכית\b` correctly refuses to match inside `זכיתי` ("I won", a different word). In JS, `\b` is defined over `[A-Za-z0-9_]` only, so every Hebrew letter is a *non*-word character and the boundary **inverts** — it demands a following ASCII letter/digit instead of forbidding a following Hebrew one. Same source string, opposite meaning, and `new RegExp` compiles it happily. This is exactly the bug D-07 exists to catch, and it was already in the shipping taxonomy.
- **Fix:** `זכית(?![א-ת])` — the explicit form `normalize.py` already uses — applied to **both** `detection-data/taxonomy.yaml` and `backend/detection/fraud_taxonomy.py`, so the two stay byte-identical and the equivalence proof needs no exception. Only the trailing boundary was replaced; no leading boundary was added, because the original had none.
- **Behavior delta (Python side):** the new form matches a strict superset — it additionally allows `זכית` followed by a Latin letter or digit (`זכית 50,000` written without a space). The protection that mattered, not matching inside `זכיתי`, is preserved exactly. `eval_harness` and all 35 detection tests pass unchanged.
- **Why not carve out an exception in the test instead:** an equivalence proof with a documented exception is not a proof — and 02-04 would have inherited the exception permanently.
- **Files:** `backend/detection/fraud_taxonomy.py`, `detection-data/taxonomy.yaml` · **Commit:** `642617f`

**2. [Rule 3 — Blocking] The compiler's action gate rejected `_danger` / `_caution`**

- **Issue:** `_known_actions()` stripped every underscore-prefixed key, so `ransomware_lure`, `quishing_qr` and `subscription_trap` could not compile. Those keys *look* like private fallbacks but are deliberate, fully bilingual choices — "do not open this attachment", "do not scan this code", "read the small print". Excluding them would have forced three shipping families onto an action that gives worse advice: a behavior change this migration must not make.
- **Fix:** the gate accepts them and still requires an HE translation for every key. **Files:** `tools/compile_detection.py` · **Commit:** `642617f`

**3. [Rule 3 — Blocking] `match.target` could not express `[raw, normalized]`**

- **Issue:** the plan's field mapping requires `target: [raw, normalized]` on every family match; the committed schema declared `target` as a single string.
- **Fix:** `taxonomy.schema.json` now accepts a string **or** an array (backwards-compatible — the seed's implicit default still validates). The field is inert metadata today; it documents the true fact that the engine searches the raw message *and* its de-obfuscated copy. Rails and tactics keep the default, per the plan's mapping. **Commit:** `642617f`

**4. [Rule 3 — Blocking] The provenance-gate test assumed `families[0]` has examples**

- **Issue:** `check_provenance_gate` mutated `families[0]["examples"][0]`. With 47 families sorted by id, the first family carries none (`examples[]` is optional and most migrated families have none) → `KeyError`.
- **Fix:** it now mutates the first family that actually has an example. **Files:** `tests/test_compiler.py` · **Commit:** `642617f`

**5. [Rule 2 — Missing correctness] Brand-list order is preserved and checked, not just membership**

- The plan asked for `set(SENDER_BRANDS) == set(engine._BRANDS)`. A set comparison would wave through a re-ordering — and a re-ordering is a behavior change: `engine._sender_signals` and **both** of `url_intel.analyze_url`'s brand loops iterate and `break` on the first hit, so position decides which brand is reported, and in the typosquat loop it decides whether the emitted signal weighs **0.6** (look-alike) or **0.5** (misspelling). The compiler therefore emits these two lists in authored order — the one place it does not impose its own sort — and the equivalence test, the Node check and a new compile-time duplicate gate all compare them element-by-element. The plan's set assertions are included as well.

**6. [Rule 2 — Missing correctness] The equivalence test runs in CI**

- Added as a step on the existing `detection-data-drift` job. While `fraud_taxonomy.py` is still hand-written *and* `detection-data/` exists, there are two copies of the same knowledge that can drift apart before 02-04 lands. Marked TEMPORARY in the workflow with a pointer to delete it alongside the test file.

### Scoped differently from the plan text

**7. The brand lists are two ordered arrays, not per-brand records with membership tags**

The plan suggested per-brand entries noting "sender, url, or both". That shape cannot be made faithful: the two lists differ in **order** as well as membership — `_BRANDS` has `barclays` before `chase`, `KNOWN_BRANDS` has `chase` before `barclays` — so no single authored sequence reproduces both. They are authored as `brands: {sender: [...], url: [...]}` under a schema-validated block, with the ordering constraint documented in the schema, the YAML, the compiler and the generated artifact. Membership ("which list is this brand in") is derivable and is asserted in the equivalence test.

**8. The transcription was scripted, and the script was deliberately not committed**

Hand-retyping 108 dense bilingual regexes is the single highest-risk act in this plan, so both YAML files were generated by scratchpad scripts that read the *imported module objects* and verified their own round-trip before the output was accepted. The scripts are not committed: keeping them would imply `fraud_taxonomy.py` remains the source of truth, and from 02-04 it is not. The committed proof that the transcription is faithful is `tests/test_ssot_equivalence.py`, which does not depend on them.

**9. The three 02-02 seed families kept their richer metadata**

`otp_social_eng`, `safe_account` and `smishing_delivery` were authored in 02-02 with `subcategory`, `regions`, `risk_tier` and provenance-tagged `examples[]`. Those were carried through rather than flattened to the minimal field set the other 44 use.

## Transcription Surprises

- **`זכית\b` was real, and it was the only one.** The lint fired exactly once across 47 families, 10 rails and 8 tactics. An independent escape-aware scan (written separately, not reusing the compiler's logic) found the same single violation plus four `...)\b|<Hebrew>` alternation cases, which are correct — the boundary closes an English branch and never touches the Hebrew alternative. That the lint accepts those four and rejects the one is the discrimination 02-02 built it for.
- **`must_haves.artifacts` says `taxonomy.yaml` must contain `il_toll`; it does not, and should not.** The plan's own 47-id checklist has no `il_toll` — the Kvish 6 family is `il_toll_kvish6`, a P0 addition scheduled for **02-05**. Flagging the assertion as forward-looking rather than silently adding a family to satisfy it, which would have broken this plan's "numbers must not change" contract. `toll_fine` (foreign brands only) is present as specified.
- **Two of the 47 have no Hebrew patterns but IL-relevant content** — none needed invention; `names.he` was authored for all 47 from the existing `explain_he` wording, satisfying the bilingual gate without inventing detection behavior.

## Requirement Coverage

| Req | Status | Evidence |
|---|---|---|
| **DATA-01** (data half) — the full taxonomy/rails/tactics live as one schema-validated dataset | met | `detection-data/{taxonomy,tactics,indicators}.yaml`: 47 families, 8 levers, 10 rails, both brand lists; `py tools/compile_detection.py` exits 0 over all five compile gates |
| **DATA-04** (structural half) — the generated Python data is provably identical to the pre-migration module | met | `tests/test_ssot_equivalence.py`, mutation-tested with 16 breakages; ordered pattern lists, exact float weights, rail weight/evidence and both brand lists in order |

## Known Stubs

None. No hardcoded empty value, placeholder string or unwired data source was introduced. `frontend/detection/_generated/taxonomy.js` remains deliberately not loaded by `app.html` (unchanged from 02-02 — it is consumed by the Phase 10 on-device engine, which does not exist yet).

## Threat Flags

None. No new network endpoint, auth path, file-access pattern or trust-boundary schema change. The register's three `mitigate` dispositions are all implemented:

- **T-02-03a** (transcription tampering/error) — `test_ssot_equivalence.py` deep-equals generated vs legacy field-by-field including ordered pattern lists and exact float weights, and was mutation-tested rather than observed green.
- **T-02-03b** (YAML escaping altering a regex) — single-quoted scalars throughout (only `''` is an escape), a round-trip assertion at generation time, and 126 patterns constructed as real JS RegExp by the Node check.
- **T-02-03c** (bilingual gate bypass) — `names.he` authored for all 47; the compiler's bilingual gate and the schema's `minLength: 1` both hold.

## Notes for Next Plans

- **02-04 (engine swap) — three things:**
  1. `RAIL_WEIGHT`, `RAIL_TEXT`, `SENDER_BRANDS`, `URL_BRANDS` are emitted and proven equal to the engine/url_intel literals. Repointing is a delete-and-import, and D-03b is only *true at runtime* once that happens.
  2. **Delete `tests/test_ssot_equivalence.py` and its CI step** when the legacy literals go — there is no second copy left to compare against, and the eval harness becomes the ongoing guarantee.
  3. The equal-score tie-break risk recorded in `02-02-SUMMARY.md` still stands: the generated module sorts families by id, `fraud_taxonomy.py` is in authoring order, and `engine._match_families`' sort is stable. A family-classification change on an exactly-tied score is expected-and-explainable, not a regression.
- **02-05 (new families):** the registries are complete for the existing set. The 5 new tactic levers, `pay_to_withdraw`, `il_official_domain` and the 3 P0 families all slot in as data edits; `_BRANDS` extension is now an edit to `indicators.yaml` `brands.sender`, **and order matters** — append rather than re-sort.
- **Anyone adding a Hebrew pattern:** the lint will reject `\b` next to Hebrew. The fix is always `(?<![א-ת])…(?![א-ת])`. It is not a style rule; `זכית\b` is what it looks like when it is ignored.

## Self-Check: PASSED

- `tests/test_ssot_equivalence.py` verified present on disk.
- All 3 commit hashes (`e0bf0ac`, `642617f`, `9cc93d4`) verified in `git log`.
- All 47 family ids verified against the plan's checklist — none missing, none extra.
- Working tree clean; `STATE.md` and `ROADMAP.md` deliberately **not** modified (per orchestrator instruction).
