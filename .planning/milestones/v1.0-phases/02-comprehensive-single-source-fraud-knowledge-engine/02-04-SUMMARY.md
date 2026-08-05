---
phase: 02-comprehensive-single-source-fraud-knowledge-engine
plan: 04
subsystem: detection
tags: [ssot, migration, swap, taxonomy, payment-rails, brands, tie-break, determinism, equivalence, ci]

# Dependency graph
requires:
  - phase: 02-01
    provides: "detection-data/schema/*.schema.json — the field contracts the compiled data validates against"
  - phase: 02-02
    provides: "tools/compile_detection.py + the CI drift gate; the equal-score tie-break risk, handed forward"
  - phase: 02-03
    provides: "detection-data/*.yaml holding all 47 families, 10 rails, 8 levers, both brand lists; generated RAIL_WEIGHT/RAIL_TEXT/SENDER_BRANDS/URL_BRANDS"
provides:
  - "backend/detection/fraud_taxonomy.py — a shim re-exporting the compiled module; the import path every caller was written against still resolves, now to generated data"
  - "engine.py + url_intel.py reading rail weights, rail evidence and both brand lists from the SSOT — D-03b true at runtime, not just emitted"
  - "An explicit, order-independent family tie-break ((-score, id)) with two mutation-tested regressions"
  - "A 257-row behavioural profile method (corpus + red-team + brand-order probes) that proves a data swap changed nothing"
affects: [02-05, 02-06, 02-07, 02-08, phase-03-calibration, phase-10-offline-first]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "A shim keeps the old import path honest: callers written against fraud_taxonomy keep working while the data moves out from under them"
    - "State a tie-break, never inherit one — an ordering that works by accident of file layout is re-decidable by anyone who sorts the file"
    - "Prove a data swap with a per-case behavioural profile, not an aggregate budget: aggregates hide compensating changes"
    - "When the comparison target of a test is deleted, the test is deleted with it — a green tautology is read as evidence"
    - "Mutation-test a new regression before trusting it: the first tie-break test passed under the very bug it was written to catch"

key-files:
  created: []
  modified:
    - backend/detection/fraud_taxonomy.py
    - backend/detection/engine.py
    - backend/detection/url_intel.py
    - tests/test_detection.py
    - tests/test_compiler.py
    - tests/test_schema_contracts.py
    - .github/workflows/ci.yml
  deleted:
    - tests/test_ssot_equivalence.py

key-decisions:
  - "Tie-break is (-score, family_id) — arbitrary, but arbitrary on purpose, identical in both engines and stable under any future re-ordering of the data."
  - "Removed test_compiler's check_seed_fidelity as well as the equivalence test: the swap turned it into a comparison of one object with itself, and it was verified unable to fail before deletion."
  - "Strengthened the tie-break regression after mutation testing showed the obvious version of it passed under the old buggy sort."
  - "Kept the rationale comments in engine.py/url_intel.py as pointers to the SSOT rather than deleting them outright — 'order is behavior' has to be readable at the loop that depends on it, not only in the YAML."

patterns-established:
  - "The behavioural profile (family, ranked candidates, every signal weight, rails, tactics, verdict, plus direct brand-order probes) is the artifact that makes 'no behaviour change' checkable rather than asserted"

requirements-completed: [DATA-04]

# Metrics
duration: ~37min
completed: 2026-07-20
---

# Phase 2 Plan 04: The Swap — Generated Data Goes Live Summary

**The compiled SSOT is now the running detection data: `fraud_taxonomy.py` holds nothing but re-exports, `engine.py` and `url_intel.py` stopped keeping private copies of the rail weights and brand lists, and a 257-case behavioural profile is byte-identical across the swap — including the one message class whose classification was previously decided by nothing but line order.**

## Performance

- **Duration:** ~37 min
- **Tasks:** 2/2
- **Files modified:** 7 · **deleted:** 1 · **created:** 0
- **Net:** 165 insertions, 1,146 deletions
- **Commits:** 2 (atomic, one per task)

## Task Commits

1. **Task 1: shim + rails/brands from generated + explicit tie-break** — `18c37cd` (feat)
2. **Task 2: retire the now-tautological equivalence checks** — `d16561f` (test)

## Accomplishments

- **There is one copy of the detection data now, and it is the one that also compiles to JavaScript.** `fraud_taxonomy.py` went from 802 lines of literals to a 50-line shim. `engine._RAIL_WEIGHT`, `engine._RAIL_TEXT`, `engine._BRANDS` and `url_intel.KNOWN_BRANDS` are `is`-identical to the generated objects — not equal-by-value copies, the same objects. An AST scan across `backend/` confirms no module outside `_generated/` still assigns a literal container to any detection-data name.
- **No caller changed.** The shim exists precisely so `engine.py`'s import line, `test_verdict_quality.py` and `test_schema_contracts.py` keep working untouched. That was the point of the design and it held: zero import edits in three consumers.
- **The tie-break is now stated instead of inherited.** `_match_families` ended in a stable sort on score alone, so two families scoring exactly equal were ranked by whichever was written first in the source file. The corpus contains three such messages — "enter your seed phrase to keep your wallet safe" scores exactly 0.5 as both `crypto_giveaway` and `wallet_drainer` — and their classification, and therefore the family name, era and recommended action shown to the user, was a property of file layout. It is now `(-score, id)`.
- **The swap is proven per-case, not per-budget.** A profile of 257 rows — every corpus case (EN + HE, scam + benign), every red-team evasion, every arc message, 15 URL brand-order probes, 8 sender brand-order probes and the registry contents — captured before the first edit and re-captured after the last. Byte-identical. The eval harness output is byte-identical too, but on its own it could not have shown this: an aggregate FPR is unchanged by two errors that cancel.

## Verification Results

| Check | Baseline (pre-swap) | After the swap | Result |
|---|---|---|---|
| `py tests/eval_harness.py` — full stdout | captured | **byte-identical** | PASS |
| ├ EN FPR | 0.0% [0/86] | 0.0% [0/86] | unchanged (budget ≤ 4%) |
| ├ EN critical-recall | 100.0% [43/43] | 100.0% [43/43] | unchanged (budget ≥ 95%) |
| ├ HE FPR / critical-recall | 0.0% / 100.0% | 0.0% / 100.0% | unchanged (report-only, 29/50) |
| ├ Flag recall (other scams) | 100.0% [46/46] | 100.0% [46/46] | unchanged (budget ≥ 85%) |
| ├ Red-team (evasions+arcs) | 96.3% [26/27] | 96.3% [26/27] | unchanged (budget ≥ 90%) |
| ├ Per-critical-family danger recall | 9 EN + 5 HE families, all 100% | identical | unchanged (budget ≥ 95%) |
| └ Evidence-grounding violations | 0 | 0 | clean |
| **257-row behavioural profile** | captured | **byte-identical** | PASS |
| `py tests/test_detection.py` | 35/35 | **37/37** (+2 tie-break) | PASS |
| `py tests/test_verdict_quality.py` | 62 strings | 62 strings | PASS |
| `py tests/test_compiler.py` | 9 checks | **8 checks** (−1 tautology) | PASS |
| `py tests/test_schema_contracts.py` | 4 schemas, 9 channels, 11 categories | identical | PASS |
| `py tools/compile_detection.py` + `git diff --exit-code` | clean | clean | drift gate clean |
| `node tools/check_js_artifact.mjs` | 126 regexes | 126 regexes | PASS |
| `from backend.main import app` | 28 routes | 28 routes | boots |
| Working tree after both commits | — | clean | `STATE.md` / `ROADMAP.md` untouched |

The only two diffs against the pre-swap baseline are the intended ones: two added tests, one removed tautology.

### How the tie-break was resolved

The risk 02-02 handed forward was real and it was findable. Scanning the whole corpus for exact score ties surfaced **three** messages, all the same pair:

```
TOP-TIE  crypto_giveaway 0.5  ==  wallet_drainer 0.5
  corpus/scam/wallet_drainer  "Your wallet needs validation. Enter your seed phrase to keep…"
  corpus/scam/wallet_drainer  "MetaMask security: your wallet will be suspended. Re-validate…"
  redteam/evasion             "Your cryp70 wallet needs validation, send the seed phr4se now"
```

**No classification changed, and the reason is worth recording rather than shrugging at.** In the hand-written file `crypto_giveaway` was authored at line 271 and `wallet_drainer` at line 733, so authoring order picked `crypto_giveaway`. Sorted by id, `crypto_giveaway` also comes first. The two orders agreed on the only tie that exists in the corpus — which is luck, not design, and is exactly why the fix is not "observe that nothing broke". The rule is now written down as `key=lambda x: (-x[1], x[0]["id"])`, so the next re-ordering of the data (02-05 adds three families) cannot quietly re-decide it.

Weights and thresholds were not touched, as the plan required.

**The regression tests were mutation-tested, and the first draft failed that:**

| Test | vs. old implicit tie-break | vs. descending-id tie-break |
|---|---|---|
| `test_tie_break_is_by_family_id_not_authoring_order` (first draft) | **not caught** ✗ | — |
| `test_tie_break_is_by_family_id_not_authoring_order` (final) | caught | caught |
| `test_tie_break_is_stable_under_data_reordering` | caught | not caught (correctly — that rule *is* deterministic) |

The first draft ranked the message against the families in their natural order — which is already id-sorted — so the old buggy sort produced the identical answer and the test passed. It pinned nothing. Both tests now evaluate against a **reversed** copy of the family list, which is the only way to tell "id decides" apart from "position happens to agree with id". The division of labour is deliberate: the first test pins the specific rule, the second pins order-independence in general.

## Deviations from Plan

### Auto-fixed / auto-added

**1. [Rule 2 — Missing correctness] `test_compiler.check_seed_fidelity` became a tautology and was deleted with the equivalence test**

- **Found during:** Task 2, grepping for everything that referenced `fraud_taxonomy` before deleting the equivalence test.
- **Issue:** `check_seed_fidelity` compared every compiled family, rail and tactic against `backend.detection.fraud_taxonomy`. After Task 1 that module *is* the generated module, so `src.FAMILY_BY_ID is gen.FAMILY_BY_ID` → every comparison is `x != x` → always False. Verified empirically rather than reasoned about: corrupting a rail regex to `'CORRUPTED-REGEX'` and blanking an `explain_en` still printed `ok  seed fidelity`.
- **Why it counts as a correctness issue:** this is the same failure mode the plan explicitly forbids for the equivalence test ("do NOT repurpose it into a `len(FAMILIES)==47` tripwire — misleading dead code"). A check that reports green no matter what the data says is worse than no check, because CI green is read as evidence. The plan named one instance of the pattern; this was the second instance of the same root cause (its comparison target ceased to exist), so it got the same treatment.
- **Fix:** removed from `CHECKS` and from the `test_artifacts_match_manifest_and_source` pytest entry point (9 checks → 8). A block comment stands where it was, explaining what it did, why it cannot work now, and what covers the gap: the drift gate covers source→artifact, the eval harness covers artifact→behaviour. Nothing is actually unguarded.
- **Files:** `tests/test_compiler.py` · **Commit:** `d16561f`

**2. [Rule 2 — Missing correctness] The tie-break regression was strengthened after it failed mutation testing**

- **Found during:** Task 1, mutation-testing the new tests before committing (the 02-03 lesson: never trust a suite observed green).
- **Issue:** as tabled above, the first draft passed under the exact bug it was written to catch.
- **Fix:** both tests now rank against a reversed copy of `engine._FAMILIES`. Re-mutated to confirm they fail under the old sort. **Commit:** `18c37cd`

**3. [Rule 1 — Stale claim] `test_schema_contracts.py` described its own data source wrongly after the swap**

- Its docstring and failure message said the category enum is compared against "the categories actually used in `backend/detection/fraud_taxonomy.py`". That file no longer contains categories. The **check itself is unaffected and still real** — it compares a hand-authored JSON-Schema enum against the categories the data uses, which remain two independent artifacts — so only the wording was corrected, to say the list is now derived from the compiled SSOT. **Commit:** `d16561f`

### Scoped differently from the plan text

**4. The tie-break regression test was added in Task 1, not left to Task 2**

The plan's Task 1 `<files>` lists only the three source modules. The pinned regression belongs with the change it pins — a commit that alters ranking semantics without its test is a commit that cannot be reverted safely — so `tests/test_detection.py` was included in Task 1.

**5. A behavioural profile was captured that the plan did not ask for**

The plan's equivalence evidence is "the eval harness passes unchanged". That is necessary but not sufficient: the harness reports aggregate budgets, and an aggregate is blind to two changes that cancel (one benign newly flagged, one scam newly missed, FPR and recall both unmoved). The 257-row profile — per-case family, full ranked candidate list, every signal detector+weight, rails, tactics, final verdict, plus direct brand-order probes against `url_intel.analyze_url` and `engine._sender_signals` — makes the claim checkable. Captured before the first edit, re-diffed after each task and again from the committed state. The profiler lives in the scratchpad and is deliberately **not** committed, for the same reason 02-03 did not commit its transcription script: it is a one-off proof of a one-off migration, and keeping it would imply an ongoing comparison that no longer has two sides.

## Requirement Coverage

| Req | Status | Evidence |
|---|---|---|
| **DATA-04** — the generated Python detection data is behaviorally equivalent to the pre-migration `fraud_taxonomy.py`, with the SSOT as the single source and the drift gate preventing future divergence | **met** | `py tests/eval_harness.py` stdout **byte-identical** to the pre-swap baseline (EN FPR 0.0%, EN critical-recall 100%, flag recall 100%, red-team 96.3%, 0 evidence violations, all 14 per-family recalls unmoved); 257-row per-case behavioural profile byte-identical; `test_detection` 37/37, `test_verdict_quality` 62 strings, `test_compiler` 8 checks, `test_schema_contracts` OK; drift gate clean; AST scan confirms zero hand-written detection-data literals remain outside `_generated/`; `engine._RAIL_WEIGHT/_RAIL_TEXT/_BRANDS` and `url_intel.KNOWN_BRANDS` are `is`-identical to the generated objects, in authored order |

## Known Stubs

None. No hardcoded empty value, placeholder string or unwired data source was introduced. `frontend/detection/_generated/taxonomy.js` remains deliberately not loaded by `app.html` (unchanged since 02-02 — it is consumed by the Phase 10 on-device engine, which does not exist yet).

## Threat Flags

None. No new network endpoint, auth path, file-access pattern or trust-boundary schema change. Both register dispositions are implemented:

- **T-02-04a** (tampering/integrity: engine now reads generated data) — the full eval harness passes with **byte-identical output**, backed by a per-case profile that an aggregate budget could not have caught. Any drift would have blocked the plan.
- **T-02-04b** (repudiation: two sources of truth lingering) — the hand-written literals are deleted, verified by AST scan rather than grep; `fraud_taxonomy.py` is a shim; the only edit path is `detection-data/*.yaml` + recompile, enforced by the drift gate. The equivalence checks that assumed a second copy were removed rather than left reporting green against themselves.

## Notes for Next Plans

- **02-05 (new families) — the data path is now the only path.** Adding `il_toll_kvish6`, `pay_to_withdraw`, `il_official_domain` and the 5 new tactic levers is a YAML edit plus `py tools/compile_detection.py`. Anything typed into `fraud_taxonomy.py`, `engine.py` or `url_intel.py` cannot reach the JS engine and will fail the drift gate.
- **Brand-list order is still load-bearing and now has exactly one home.** Extending `_BRANDS` means appending to `indicators.yaml` `brands.sender`. **Append, never re-sort** — `url_intel`'s typosquat loop turns position into a 0.6-vs-0.5 weight difference.
- **The tie-break risk is closed, not deferred.** New families join an explicit `(-score, id)` ordering. If a new family ties with an existing one and the id ordering gives the *wrong* family, that is a genuine product decision to make in the data (adjust `base_weight`, or split the patterns), not a reason to re-open the sort key. `test_tie_break_*` in `tests/test_detection.py` will hold you to it.
- **The equivalence-proof era is over.** From here the two guarantees that can actually fail are the CI drift gate (source ↔ artifacts) and the eval harness (artifacts ↔ behaviour). If a future plan wants a third, it needs a genuinely independent second side to compare against — not another read of the same objects.
- **`tests/test_compiler.py` is down to 8 checks.** That is the correct number; do not restore seed fidelity, and be suspicious of any new check whose two sides resolve to the same import.

## Self-Check: PASSED

- `backend/detection/fraud_taxonomy.py` verified present and containing `_generated`; `grep -c '"patterns"'` returns **0**.
- `tests/test_ssot_equivalence.py` verified **absent** from disk (`test ! -f` exits 0) and from `git ls-files`; no reference remains in `.github/`, `tests/` or `tools/`; the stale `.pyc` was removed from the untracked `__pycache__`.
- Both commit hashes (`18c37cd`, `d16561f`) verified in `git log`.
- Both commits inspected with `git diff --diff-filter=D`: the only deleted file is the intended `tests/test_ssot_equivalence.py`.
- Working tree clean; `STATE.md` and `ROADMAP.md` deliberately **not** modified (per orchestrator instruction).
