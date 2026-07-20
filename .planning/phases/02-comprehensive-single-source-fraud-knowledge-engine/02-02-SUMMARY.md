---
phase: 02-comprehensive-single-source-fraud-knowledge-engine
plan: 02
subsystem: detection
tags: [ssot, compiler, codegen, regex-portability, hebrew, jsonschema, ci, drift-gate, yaml]

# Dependency graph
requires:
  - phase: 02-01
    provides: "detection-data/schema/*.schema.json (Draft 2020-12 contracts), extended Channel enum, PyYAML + jsonschema build deps"
provides:
  - "tools/compile_detection.py — deterministic SSOT→Python+JS compiler with five compile gates"
  - "Regex-portability lint (D-07): rejects ASCII \\b adjacent to Hebrew, translates (?P<n>)→(?<n>), rejects inline flags/atomic groups/\\A\\Z"
  - "backend/detection/_generated/taxonomy.py — do-not-edit Python artifact (FAMILIES/PAYMENT_RAILS/TACTIC_SIGNALS/INDICATORS/normalize tables)"
  - "frontend/detection/_generated/taxonomy.js — do-not-edit JS artifact with pre-constructed RegExp objects"
  - "backend/detection/_generated/parity.json — cross-runtime manifest that closes the Python↔JS parity triangle"
  - "detection-data/normalize.yaml — single-source homoglyph/invisible/leet tables (DATA-05)"
  - "tools/check_js_artifact.mjs — Node-side structural + numeric parity check"
  - "Fifth CI job: Detection-data drift gate (SSOT ↔ generated)"
affects: [02-03, 02-04, 02-05, 02-06, 02-07, phase-03-calibration, phase-10-offline-first]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Author-once YAML → deterministic compile → two runtime artifacts + a parity manifest"
    - "Compile gates as the enforcement point for cross-document invariants JSON-Schema cannot express"
    - "Codepoint-keyed (U+XXXX) tables for confusable/invisible characters so the data is reviewable"
    - "Parity manifest as a third artifact, so two runtimes are compared against one contract instead of each other"

key-files:
  created:
    - tools/compile_detection.py
    - tools/check_js_artifact.mjs
    - tests/test_compiler.py
    - detection-data/normalize.yaml
    - detection-data/taxonomy.yaml
    - detection-data/tactics.yaml
    - detection-data/indicators.yaml
    - backend/detection/_generated/__init__.py
    - backend/detection/_generated/taxonomy.py
    - backend/detection/_generated/parity.json
    - frontend/detection/_generated/taxonomy.js
    - .gitattributes
  modified:
    - backend/detection/normalize.py
    - .github/workflows/ci.yml

key-decisions:
  - "The portability lint is alternation-aware: `|` is a hard boundary, groups are transparent. A naive scanner rejects the shape most shipping rails are written in."
  - "A parity.json manifest is emitted as a third artifact so the Python test and the Node check each compare against one contract, rather than two artifacts agreeing with themselves."
  - "`action` refs resolve against backend/i18n.py ACTIONS rather than a list duplicated in the compiler, so a family can never point at an action with no user-facing text."
  - "normalize.yaml uses U+XXXX keys because a table of look-alike characters written with literal look-alikes cannot be code-reviewed."
  - "Generated artifacts always escape confusable/invisible characters, so a hand-tamper cannot hide in them."
  - "Seed YAML was transcribed programmatically from fraud_taxonomy.py, and seed fidelity is asserted in the test suite, so hand-authoring cannot silently change a shipping pattern."

patterns-established:
  - "Compile gates: schema → referential integrity → bilingual → provenance → regex portability, all fail-closed before any file is written"
  - "Drift gate: recompile + `git add --intent-to-add` + `git diff --exit-code` (intent-to-add because untracked files are invisible to git diff)"
  - "Mutation-testing new gate tests before trusting them green"

requirements-completed: [DATA-02, DATA-03, DATA-05]

# Metrics
duration: ~11min
completed: 2026-07-20
---

# Phase 2 Plan 02: SSOT Compiler & Drift Gate Summary

**A deterministic YAML→Python+JS compiler whose regex-portability lint catches the one bug that would otherwise ship silently: an ASCII `\b` next to Hebrew, which is valid JS but fires mid-word there.**

## Performance

- **Duration:** ~11 min
- **Tasks:** 3/3
- **Files created:** 12 · **modified:** 2
- **Commits:** 3 (atomic, one per task)

## Accomplishments

- **The compiler (`tools/compile_detection.py`, 975 lines).** Loads the four SSOT documents, validates each against its Draft 2020-12 schema, runs four custom gates JSON-Schema cannot express, and emits both runtime artifacts plus a parity manifest. Deterministic by construction — sorted ids, fixed key order, no timestamps — so `git diff --exit-code` means exactly "artifacts match source" and nothing else.
- **The portability lint (D-07), the sharp edge.** In Python `re`, `\bביטוח\b` behaves as intended because word boundaries are Unicode-aware. In JS, `\b` is defined over `[A-Za-z0-9_]` only, so every Hebrew letter is a non-word character and the boundary fires *inside* the word. The pattern then matches different text in the two engines **with no error anywhere** — `new RegExp` compiles it happily. Nothing downstream can catch this, which is why it had to be a compile-time rejection.
- **One normalize.yaml feeding both runtimes (DATA-05).** `normalize.py` no longer carries its own homoglyph/invisible/leet literals; it imports the compiled tables. An evasion the server de-obfuscates but the on-device engine does not is a scam that gets through on the phone.
- **The fifth CI job.** Recompiles, runs the drift diff, then the Node artifact check, then the compiler gate tests. No failure-swallowing construct; Phase 1's four jobs untouched.

## Task Commits

1. **Task 1: Compiler core — load, validate, gate, emit deterministic Python** — `5cd0151` (feat)
2. **Task 2: JS emit + regex-portability lint + Node artifact/parity check** — `668a826` (feat)
3. **Task 3: Single-source normalize.py, compiler test, fifth CI drift-gate job** — `7d6020f` (feat)

## Verification Results

| Check | Result |
|---|---|
| `py tools/compile_detection.py` | 3 families, 5 tactics, 5 indicators |
| Determinism (compile twice, diff) | byte-identical |
| `node tools/check_js_artifact.mjs` | OK — 22 regexes constructed, weights + normalize tables match manifest |
| `py tests/test_compiler.py` | 9 checks, 14 portability cases — PASS |
| `py tests/test_detection.py` | 35/35 PASS (unchanged) |
| `py tests/eval_harness.py` | PASS (unchanged) |
| `py tests/test_verdict_quality.py` | PASS — 62 strings |
| `py tests/test_schema_contracts.py` | PASS (unchanged) |
| Drift gate, clean tree | passes |
| Drift gate, hand-edited artifact | **fails correctly** |
| `grep -c "DO NOT EDIT"` both artifacts | 1 each |
| `(?P<` in taxonomy.js | none |
| ASCII `\b` adjacent to Hebrew in taxonomy.js | none |
| CI named jobs | 5 (`detection-tests`, `eval-harness`, `verdict-quality`, `dependency-audit`, `detection-data-drift`), `\|\| true` count 0 |

### The portability-lint proof

The lint's value is entirely in its **discrimination** — a rule that rejects everything is as useless as one that rejects nothing. All 14 cases are asserted in `tests/test_compiler.py`:

| Pattern | Verdict | Why |
|---|---|---|
| `\bביטוח\b` | **reject** | the plan's case — ASCII `\b` hugging Hebrew |
| `(?<![א-ת])ביט(?![א-ת])` | accept | the required explicit form (as `normalize.py` already used) |
| `\b(bank\|בנק)` | **reject** | a group is transparent; the Hebrew branch really is adjacent |
| `\b(?:ביט)` , `\b[א-ת]+` | **reject** | through a non-capturing group / a Hebrew char class |
| `(foo\b)ביט` | **reject** | across a group edge (the bridge rule) |
| `\b(gift ?cards?)\b\|כרטיס מתנה` | **accept** | alternation is *not* transparent — this `\b` closes the English branch |
| `\\b` + Hebrew | accept | an escaped backslash then `b` is not a boundary assertion |
| `(?i)…`, `(?>…)`, `\Afoo`, flag `x` | **reject** | no JS equivalent — would throw in `new RegExp` |

Named-group translation is asserted both directions: `(?P<name>\d+)` → `(?<name>\d+)` and `(?P<a>x)(?P=a)` → `(?<a>x)\k<a>`, with the Python artifact keeping `(?P<`.

**Mutation-tested, not assumed green:** disabling the Hebrew-boundary check makes the portability test fail; hand-editing a weight in the generated Python fails both the parity and seed-fidelity checks; hand-editing a weight in the generated JS makes the Node check exit 1.

## Deviations from Plan

### Auto-fixed / auto-added

**1. [Rule 1 — Bug] The first version of the lint rejected a valid shipping rail**
- **Found during:** Task 1, first compiler run
- **Issue:** My scanner treated `|` as a token to look *through*, so `\b(gift ?cards?)\b|כרטיס מתנה` was rejected — the `\b` closes the English branch and never touches the Hebrew alternative. Most shipping rails are written this way, so the lint would have been unusable for exactly the data it exists to protect.
- **Fix:** Rewrote the scanner to follow the regex grammar: groups are transparent (and *every* alternative inside them is checked, so `\b(bank|בנק)` is still caught), `|` is a hard boundary. Added a separate anchored "bridge" rule for the cross-group case the grammar walk does not model.
- **Files:** `tools/compile_detection.py`
- **Commit:** `5cd0151`

**2. [Rule 1 — Bug] The bridge rule mis-flagged an escaped backslash**
- **Issue:** It was a loose textual regex over the whole pattern, so `\\bשלום` (escaped backslash, literal `b`) looked like a boundary next to Hebrew.
- **Fix:** Anchored both bridge checks at the *real* boundary indices produced by the escape-aware tokenizer.
- **Commit:** `5cd0151`

**3. [Rule 1 — Bug] `deepFreeze` would break any future global/sticky regex**
- **Issue:** A `g`- or `y`-flagged regex writes its own `lastIndex` during `exec()`, which throws on a frozen object in strict mode. Current patterns are `i`-only so nothing breaks today, but this was a landmine for the Phase 10 engine.
- **Fix:** `deepFreeze` skips `RegExp` instances; their containers stay frozen.
- **Commit:** `668a826`

**4. [Rule 2 — Missing correctness] `.gitattributes` pinning the SSOT paths to LF**
- **Rationale:** The repo has `core.autocrlf=true`. The drift gate compares regenerated bytes, so its correctness would otherwise depend on each contributor's git config — a contributor with `autocrlf=false` committing CRLF artifacts would make the Linux CI runner fail forever on a difference that is not real drift. Not in the plan's `files_modified`, but the gate is the deliverable and this is what makes it platform-independent.
- **Commit:** `5cd0151`

**5. [Rule 2 — Missing correctness] `git add --intent-to-add` before the drift diff**
- **Rationale:** Untracked files are invisible to `git diff`. Without this, a newly emitted artifact that nobody committed would pass the gate silently.
- **Commit:** `7d6020f`

**6. [Rule 2 — Missing correctness] Portability rules beyond the two named in the plan**
- Added rejection of inline flag groups `(?i)`, atomic groups `(?>`, inline comments `(?#`, `\A`/`\Z`/`\z`, and the `x` flag. All are constructs where `new RegExp` throws or the semantics differ, so they serve the plan's "every emitted JS regex compiles" truth. Verified none of the 47 existing families use any of them, so the 02-03 migration is not at risk.

**7. [Rule 2 — Missing correctness] `action` refs resolve against `backend/i18n.py`**
- D-08 says "every `action` resolves to a known action-key". Resolving against the live `ACTIONS` table (rather than a list duplicated in the compiler) makes the gate meaningful: a family pointing at an action with no user-facing text would silently fall back to the generic `_danger` line. The gate also fails if an action key exists in EN but not HE.

### Scoped differently from the plan text

**8. Seed size is 5 tactics + 5 rails, not "2-3"**
- The referential-integrity gate requires the seed's *closure*: the three seed families reference `authority/fear/reward/secrecy/urgency` and `wire/bank_details/p2p_app/otp`. A smaller seed would dangle. `gift_card` was included as the fifth rail because it is the canonical bilingual pattern and exercises the lint's alternation handling.

**9. `backend/detection/_generated/parity.json` is a third emitted artifact**
- Not in the plan's `files_modified`. The plan asked the Node check to "assert ids and weights match a JSON summary the Python compiler also writes" — this is that file. It carries pattern sources and the full normalize tables (not just sizes), which is what makes DATA-05 a checked fact rather than an assumption. It sits inside `_generated/`, so the drift gate already covers it.

**10. `sameRegex` compares through the engine's normalization, not raw strings**
- Discovered during Task 2: `RegExp.prototype.source` rewrites `/` as `\/` so the source can legally sit between `/.../` delimiters, so `https?://` round-trips as `https?:\/\/`. Comparing raw strings would have been a false failure. The check now constructs both sides and compares normalized forms — which also makes constructing the manifest pattern part of the portability proof.

## TDD Gate Compliance

**Task 2 was marked `tdd="true"`; its implementation preceded its tests.** This is a real deviation and is recorded rather than papered over. The reason: the portability lint is a hard prerequisite for compiling the seed dataset at all (the seed contains Hebrew patterns, and the compiler cannot emit anything until the lint decides on them), so it had to exist inside Task 1. The RED→GREEN sequence was therefore not available for that behavior.

Mitigating: every behavior listed in the task's `<behavior>` block is asserted in `tests/test_compiler.py`, and the suite was **mutation-tested** (deliberately breaking the lint and the artifacts, confirming the tests go red) rather than merely observed green — which is the property RED was there to establish.

## Flagged Risk for Plan 02-04 (engine swap)

**Family ordering changes a tie-break.** `engine._match_families` ends with `out.sort(key=lambda x: x[1], reverse=True)`. Python's sort is **stable**, so families with an equal score are currently ordered by their position in `FAMILIES` — which is authoring order in `fraud_taxonomy.py`. The generated module sorts families by `id` (required for the drift gate to be meaningful), so when 02-04 swaps the engine over, **a message matching two families at exactly equal score may be classified differently.**

This is not a bug in either file; it is an ordering dependency that was previously invisible. 02-04 should treat a family-classification change in the eval harness as expected-and-explainable rather than a regression, and consider making the tie-break explicit (e.g. secondary sort on hit count then id) so it stops depending on list order at all.

## Deliberate Non-Wiring (not a stub)

`frontend/detection/_generated/taxonomy.js` is **not** loaded by `frontend/app.html`, per the plan's explicit instruction. It is consumed by the Phase 10 on-device engine, which does not exist yet. Here it is proven structurally valid and numerically at parity with the Python side; the file is standalone (`require` under Node, or a `<script src>` publishing `globalThis.FRAUDSAFE_TAXONOMY`) and needs no build step, so wiring it later is a one-line change. `android-app/copy-www.js` copies only `app.html` + icons, so nothing there needed updating.

## Requirement Coverage

| Req | Status | Evidence |
|---|---|---|
| **DATA-02** — deterministic build-time compiler emits do-not-edit Python + JS from one dataset | met | `tools/compile_detection.py`; byte-identical on re-run (asserted in `test_compiler.py`); both artifacts carry `DO NOT EDIT` banners pointing back to `detection-data/*.yaml` |
| **DATA-03** — a CI check fails the build when generated JS/Python diverge from source | met | Fifth job `detection-data-drift`: recompile → `git add --intent-to-add` → `git diff --exit-code`. Proven both directions locally (clean tree passes; hand-edit fails) |
| **DATA-05** — one normalize.yaml feeds the Python normalizer and the emitted JS normalizer | met (machinery half) | `normalize.py` imports the compiled tables; `parity.json` carries the full tables; the Node check asserts `taxonomy.js` matches them entry-by-entry and `test_compiler.py` asserts `taxonomy.py` does. Hebrew final-form / translit tables are scaffolded empty here and populated in 02-08 |

## Known Stubs

None. The `hebrew_final_form` and `translit` tables in `normalize.yaml` are intentionally absent (the schema declares them optional; they compile to empty dicts and are populated by 02-08's Hebrew normalization work) — the compiler, both emitters and the parity check already carry them end-to-end, so 02-08 is a data edit rather than a code change.

## Threat Flags

None. No new network endpoint, auth path, file-access pattern or trust-boundary schema change was introduced. The threat register's two `mitigate` dispositions are both implemented: **T-02-02a** (tampering with generated artifacts) via do-not-edit banners + the drift gate + always-escaped confusable characters; **T-02-02b** (regex portability) via the compile-time lint + the Node construction check. **T-02-02c** (ReDoS) remains `accept` as planned — no ReDoS lint was added, deferred to Phase 3 calibration.

## Notes for Next Plans

- **02-03 (migrate 47 families):** author YAML and run `py tools/compile_detection.py`. `tests/test_compiler.py::check_seed_fidelity` already asserts every migrated family is byte-equal to its `fraud_taxonomy.py` original — it skips ids it does not find, so it scales to all 47 with no edit. Expect the portability lint to reject any pattern with `\b` next to Hebrew; the fix is always the explicit `(?<![א-ת])…(?![א-ת])` form.
- **02-04 (engine swap):** read the Flagged Risk section above. Also available for free in the generated module: `RAIL_WEIGHT`, `RAIL_TEXT` and a full `INDICATORS` registry, which pre-stage D-03b's move of `engine._RAIL_WEIGHT`/`_RAIL_TEXT` into the SSOT.
- **Variants:** `variants[]` compile into the artifacts as structured data but are deliberately **not** merged into a family's `patterns` list, since that would silently change matching. Rolling variant hits into the parent's hit-count is 02-04's call.

## Self-Check: PASSED

All 12 created files verified present on disk; all 3 commit hashes verified in `git log`; working tree clean; `STATE.md` and `ROADMAP.md` deliberately **not** modified (per orchestrator instruction).
