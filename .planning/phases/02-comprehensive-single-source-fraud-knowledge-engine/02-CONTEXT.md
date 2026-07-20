# Phase 2: Comprehensive Single-Source Fraud Knowledge Engine - Context

**Gathered:** 2026-07-20
**Status:** Ready for planning

<domain>
## Phase Boundary

Turn detection knowledge into one authoritative, schema-validated single source of truth (`detection-data/`) that compiles deterministically to Python **and** JS, killing the Python↔JS drift — AND make it demonstrably comprehensive against the researched 2026 global scam landscape.

**In scope:**
1. The `detection-data/` SSOT: `taxonomy.yaml`, `tactics.yaml`, `indicators.yaml`, `normalize.yaml`, JSON-Schema validators, and a deterministic compiler (`tools/compile_detection.py`) emitting `backend/detection/_generated/taxonomy.py` + `frontend/detection/_generated/taxonomy.js`, with a `git diff --exit-code` drift gate in CI.
2. Behavior-preserving migration of all **47 existing families** into the SSOT (the eval harness must pass unchanged — behavioral equivalence).
3. The **3 P0 new families**: `financial_sextortion_minor`, `phantom_hacker`, `il_toll_kvish6`.
4. The **9 cross-cutting additions** (§2-C of the catalog): `il_official_domain` indicator, the 5 tactic levers (`social_proof`, `reciprocity`, `sunk_cost`, `isolation`, `love_bombing`), `sms_sender_id_untrust`, `pay_to_withdraw`, `_BRANDS` extension, Hebrew final-form/translit normalization.
5. `detection-data/LANDSCAPE.md`: the coverage catalog mapping every researched fraud category to a family (existing / new-in-P2 / **planned-P3**), satisfying DATA-06 — no unmapped categories.
6. Identical single-source normalization feeding both engines (DATA-05).

**Out of scope (deferred to Phase 3 — Calibration & Corpus):**
- The **other 15 new families** from the catalog gap list (`crypto_investment_platform`, `realestate_wire_fraud`, `il_tax_authority`, `account_recovery_hijack`, `payment_app_support_impersonation`, `forex_binary_options`, `consumer_data_extortion`, `stock_pump_dump`, `immigration_impersonation`, `customs_drug_interdiction`, `messaging_device_link_ato`, `fake_wallet_support`, `online_retailer_account`, `money_mule_reshipping`, `address_poisoning`). They are documented in `LANDSCAPE.md` as **planned-P3** (so DATA-06 has no unmapped categories), and get built in Phase 3 alongside the ≥500-case corpus they need to stay FPR-safe.
- Fitting fusion weights / thresholds against the corpus (`calibration.yaml` is scaffolded as a file in the schema but thresholds stay where they are today until Phase 3) and version-stamping verdicts.
- The compact ML signal (Phase 4), URL live feeds (Phase 5).
</domain>

<decisions>
## Implementation Decisions

### Scope & sequencing
- **D-01:** Phase 2 = SSOT engine + migrate 47 + the 3 P0 families + the 9 cross-cutting additions. The remaining 15 new families are deferred to Phase 3 and listed in `LANDSCAPE.md` as `planned-P3`. Rationale: every new family needs corpus cases and must hold the per-language FPR budget (the Phase 1 gate); Phase 3 is where the corpus is built. The 3 P0s are high-harm enough to justify immediate coverage; the 9 cross-cutting additions mostly *strengthen existing families* (low FPR risk).
- **D-02 (governing constraint):** Every newly added family/indicator/tactic in this phase MUST ship with corpus cases (EN and, where the family is IL-relevant, HE) proving detection, and the full eval harness (`py tests/eval_harness.py`) MUST still pass — EN FPR ≤ 4% and per-family critical recall ≥ 95%. Comprehensiveness never buys a false alarm. If a P0 family can't be added without a corpus/threshold change that belongs in Phase 3, flag it and defer that family rather than weaken the budget.

### Schema (from catalog §4 — the concrete contract)
- **D-03:** SSOT is YAML under `detection-data/` with the field set in catalog §4.2 (`id`, `names.{en,he}`, `category`, `subcategory?`, `regions[]`, `era`, `channels[]`, `risk_tier` (advisory only), `base_weight`, `tactics[]` id-refs, `indicators.{rails,url,linguistic}[]` id-refs, `match[]` regexes, `examples[]` with provenance, `variants[]`, `action`, `evidence.{en,he}`). Tactics and indicators live in their own registries; families reference them by id (referential-integrity check at compile).
- **D-03b (FULL single-sourcing of rails + brands — user decision, post-plan-check):** NOTHING about detection data stays a hand-maintained Python literal after this phase. In addition to families/tactics, the payment-rail **weights + EN/HE evidence** (`engine._RAIL_WEIGHT`/`_RAIL_TEXT`) AND the brand-impersonation lists (`engine._BRANDS`, `url_intel.KNOWN_BRANDS`) are migrated into the SSOT and the generated module, and `engine.py`/`url_intel.py` **read them from generated** at runtime (no write-only shadow copy that could drift). This closes the plan-checker's warning-4 and makes Success-Criterion #1's "payment rails" and "brand lists live in one dataset" true at runtime. (Supersedes any earlier implication in `canonical_refs` that `_BRANDS`/`KNOWN_BRANDS` remain Python-native — their *starting* location is url_intel/engine, but their *authoritative* home becomes `detection-data/`.)
- **D-04 (channel enum):** **Extend** `schema.Channel` to add `dm`, `web`, `physical` (additive — existing values unchanged) so families keep their native channel names rather than being remapped. NOTE for the planner: this is an additive change to the public `Channel` Literal in `backend/schema.py`; it does not remove or rename any existing value, but any exhaustive `match`/switch on `Channel` (frontend + backend) must handle the three new values. Verify the frontend and Android reuse (`app.html`) tolerate the new values.
- **D-05 (variant reporting):** Add an optional `fraud_variant` field to `Verdict` (mirroring `fraud_family`) so a matched sub-campaign (e.g. `il_toll_kvish6` / `kvish6_enforcement_pressure`) can ride along. Optional/nullable — no breaking change.

### Compiler & drift gate
- **D-06:** Deterministic Python compiler in `tools/compile_detection.py`: SSOT → `backend/detection/_generated/taxonomy.py` + `frontend/detection/_generated/taxonomy.js`, stable key ordering + sorted families so `git diff --exit-code` is a meaningful stale-artifact gate. Generated files marked do-not-edit (header banner). Add a CI job (a fifth check alongside Phase 1's four) that regenerates and fails on diff (DATA-03).
- **D-07 (regex portability — the sharp edge):** The compiler MUST lint regexes for Python-`re`-vs-JS-`RegExp` portability: **reject `\b` adjacent to Hebrew** (JS `\b` is ASCII-only; require explicit `(?<![א-ת])…(?![א-ת])` as the code already does for `ביט`), translate `(?P<name>)`→`(?<name>)`, allow ES2018+ lookbehind (OK on Capacitor WebView), and emit identical numeric weights so both engines produce identical scores. A shared eval-corpus parity check (Python vs JS engine, tiny epsilon) is the proof — though full JS-engine parity execution can be scoped minimally here and deepened in Phase 10 (offline-first).

### Validation gates (compile-time)
- **D-08:** JSON-Schema enums for `category`, `channels`, `risk_tier`, `regions`, indicator `kind`, tactic ids. Required fields per catalog §4.5. Referential integrity: every `tactics[]`/`indicators[]`/`supersedes`/`action` ref resolves or the build fails. **Bilingual-completeness gate:** reject any family/tactic/indicator with an `en` value but empty `he` (protects the bilingual promise even though `Signal.text_he` falls back to EN at runtime). **Provenance gate:** every `examples[].provenance ∈ {verbatim, reconstructed}`.

### The 3 P0 families — specifics
- **D-09 (`financial_sextortion_minor`):** This is a **child-safety emergency**, not a money scam. Distinct `action` string that routes to **crisis resources / trusted adult / report channels** (e.g. NCMEC/CyberTipline-class guidance), NOT a "don't pay" money verdict. Phase 2 adds the family + its distinct action key; the depth of the crisis-resource content/UI can be refined later, but the action must not read like a generic financial warning.
- **D-10 (`phantom_hacker`):** The harm is the **multi-stage arc** (tech-support → "your bank" → "government/FBI" → move to a safe account). Phase 2 adds the family + patterns; scoring the full cross-institution hand-off in `conversation.py` may be partially arc-level — do what holds the FPR budget now, and note any deeper arc-tracking that belongs with the arc work.
- **D-11 (`il_toll_kvish6`):** Hebrew Kvish 6 / כביש 6 toll-debt smishing — the #1 impersonated brand in Israel (19.5%). `toll_fine` (foreign brands only) cannot fire on it. Add as its own family with HE patterns + Carmel Tunnels / Pango variants; pairs with the `il_official_domain` anchor (N1).

### Honesty (non-negotiable, per CLAUDE.md)
- **D-12:** No dollar/percentage statistic from the research is shown to end users — all figures are AI-summarized and internal-planning-only unless re-pulled from primary sources (FBI/IC3, FTC, Israel Cyber Directorate 119) and clearly attributed. Every `examples[]` entry carries `provenance`; a `reconstructed` Hebrew example is **never** presented to a user as a captured message.

### Claude's Discretion
- Exact YAML key spellings, compiler internals, how `variants[]` hit-counting rolls into the parent family, the precise weights for the new tactic levers and `pay_to_withdraw` (must be chosen to hold the FPR budget), and how much JS-engine parity to execute now vs. defer to Phase 10 — all planner's discretion within D-01/D-02.
</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### The catalog (authoritative for this phase)
- `.planning/research/scam-landscape/00-CATALOG.md` — the reconciliation of record: 65 families (47 existing + 18 gaps), the 18-gap ranked list (§2-A), the 9 non-family additions (§2-C), the 10 cross-cutting rules (§3), and **the full SSOT schema (§4)**. When docs and code disagree, this file is ground truth.
- `.planning/research/scam-landscape/01-IMPERSONATION.md`, `02-INVESTMENT-ROMANCE.md`, `03-EXTORTION-ATO-AI.md`, `04-TACTICS-HEBREW-SCHEMA.md` — the source detail for each family's mechanism, indicators, and EN/HE examples (esp. `04` for Kvish 6, il_official_domain, the tactic levers, and Hebrew samples).

### Architecture & requirements
- `.planning/research/ARCHITECTURE.md` §"Pattern 1 / Suggested Build Order" — the `detection-data/` compile-to-both-targets pattern this phase implements
- `.planning/REQUIREMENTS.md` — DATA-01..06 exact wording
- `.planning/ROADMAP.md` §"Phase 2" — elevated goal + 5 success criteria

### Existing code (what the SSOT must preserve / modify)
- `backend/detection/fraud_taxonomy.py` — the 47-family baseline; `FAMILIES`, `PAYMENT_RAILS`, `TACTIC_SIGNALS` structures the schema is a superset of
- `backend/detection/engine.py` — the rule scorer that consumes the taxonomy (noisy-OR fusion, dampers)
- `backend/detection/normalize.py` — anti-evasion normalization (homoglyph/zero-width/leet + `ביט` Hebrew boundary handling) — the `normalize.yaml` tables come from here
- `backend/detection/url_intel.py` — where `il_official_domain` and `_BRANDS` live; `sms_sender_id_untrust`
- `backend/detection/conversation.py` — arc tracker; `phantom_hacker`, `sunk_cost`, `isolation` are arc-level
- `backend/schema.py` — `Channel` Literal (D-04 extends it), `Signal.text_en/he`, `Verdict.fraud_family` (D-05 adds `fraud_variant`)
- `tests/corpus.py`, `tests/eval_harness.py` — the corpus (with the `lang` field from Phase 1) new families' cases go into; the harness that must stay green (D-02)
</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `fraud_taxonomy.py` already stores families as data dicts with `patterns`, `payment_rails`, `tactics`, `base_weight`, `explain_en/he` — the SSOT YAML is a faithful superset, so the migration is a re-serialization + a compiler, not a rewrite of engine logic.
- `normalize.py` already handles Hebrew `ביט` word-boundary correctly with `(?<![א-ת])…(?![א-ת])` — that exact idiom is the template for the D-07 portability lint.
- Phase 1 gave the corpus a `lang` field and the harness per-language EN/HE budgets + evidence-grounding — new families plug straight into that (every new family's cases need a `lang`, and every DANGER/CAUTION verdict needs non-empty evidence).
- The 5th CI check (drift gate) slots next to Phase 1's 4 named jobs in `.github/workflows/ci.yml`.

### Established Patterns
- Detector/signal IDs are colon-namespaced (`payment:p2p_app`, `tactic:platform_switch`); family ids are bare snake_case. Keep this.
- Tunable constants are module-level UPPER_CASE with justification comments; thresholds (`DANGER_T`, `CAUTION_T`) live in `orchestrator.py` today — leave them there this phase (calibration.yaml is scaffolded but not yet the source of truth until Phase 3).
- Tests are plain-assert, offline/deterministic, run `py tests/<name>.py`.

### Integration Points
- Generated `taxonomy.py` must import-drop-in replace what `engine.py` reads today (same symbols) so `engine.py`/`orchestrator.py` change minimally.
- `frontend/app.html` reuses via `android-app/copy-www.js`; the generated `taxonomy.js` must load into the single-file PWA idiom (dense vanilla JS) without a build step on the web side.
</code_context>

<specifics>
## Specific Ideas

- `LANDSCAPE.md` is the DATA-06 artifact: a table with a row per researched category → mapped family + status (`existing` / `new-P2` / `planned-P3` / `deliberate-exclusion`). "No unmapped categories" is the checkable acceptance.
- The compiler's do-not-edit banner should point editors back to `detection-data/*.yaml`.
- Keep the migration and the new-family additions as separable steps so behavioral equivalence (existing 47) can be proven *before* new families change any numbers.
</specifics>

<deferred>
## Deferred Ideas

- The 15 non-P0 new families → **Phase 3** (built with the ≥500-case corpus), documented as `planned-P3` in `LANDSCAPE.md`.
- Fitting fusion weights + `DANGER_T`/`CAUTION_T` against the harness and version-stamping verdicts → **Phase 3** (`calibration.yaml` is scaffolded here, activated there).
- Deep cross-institution arc tracking for `phantom_hacker`, and full Python↔JS engine parity execution → sharpen in the arc work / **Phase 10 (offline-first)**; Phase 2 does what holds the budget now.
- Crisis-resource content/UI depth for `financial_sextortion_minor` beyond the distinct action string → later refinement (the family + safe routing land now).
- `non_standard_hebrew` LLM-tier fluency flag (N9) → LLM phase.

None of these widen Phase 2 scope — they are the honest sequencing of a large ambition under the FPR budget.
</deferred>

---

*Phase: 2-Comprehensive Single-Source Fraud Knowledge Engine*
*Context gathered: 2026-07-20*
