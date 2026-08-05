---
phase: 02-comprehensive-single-source-fraud-knowledge-engine
plan: 05
subsystem: detection
tags: [tactics, cialdini, supersedes, arc-level, reverse-flow, fpr-budget, bilingual, corpus]

# Dependency graph
requires:
  - phase: 02-01
    provides: "tactics.schema.json — already carried the arc_level and supersedes fields this plan is the first to use"
  - phase: 02-02
    provides: "tools/compile_detection.py + parity.json + the CI drift gate"
  - phase: 02-04
    provides: "the SSOT as the LIVE runtime source; the explicit (-score, id) tie-break new levers rank under"
provides:
  - "6 new SSOT levers (social_proof, reciprocity, sunk_cost, isolation, love_bombing, pay_to_withdraw) with EN+HE match, names and evidence"
  - "A supersedes mechanism: a finer lever absorbs the coarser one it specializes, so noisy-OR fusion cannot count one sentence twice"
  - "TACTIC_META (arc_level, supersedes) emitted to Python, JS and parity.json — metadata that changes scoring, checked like a weight"
  - "conversation:sunk_cost — reverse-flow arc escalation, gated on a REAL prior money ask"
  - "Benign dampers that suppress a lever AND its supersedes closure, derived from the graph rather than hard-coded"
  - "23 corpus cases (12 scam EN+HE, 11 hard negatives) covering every new lever"
affects: [02-06, 02-07, 02-08, phase-03-calibration, phase-10-offline-first]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Metadata that changes scoring is not metadata: supersedes rides in parity.json beside the weights because the two runtimes disagreeing about it is a scoring divergence"
    - "Ship the mechanism and the data that needs it in separate commits, so if a number moves you know which one moved it"
    - "A weight-neutral specialization buys precision for free: isolation 0.30 replaces secrecy 0.30, so a message tripping both scores exactly what it always did"
    - "Reject silently-dropped input rather than documenting it: a compiler that ignores match[1] is a compiler that ignores detection data"
    - "A guard the budget does not defend still needs a test — removing the damper closure costs 2 false alarms and the harness stays green"

key-files:
  created: []
  modified:
    - detection-data/tactics.yaml
    - tools/compile_detection.py
    - tools/check_js_artifact.mjs
    - backend/detection/engine.py
    - backend/detection/conversation.py
    - backend/detection/_generated/taxonomy.py
    - backend/detection/_generated/parity.json
    - frontend/detection/_generated/taxonomy.js
    - tests/corpus.py
    - tests/test_detection.py
    - tests/test_compiler.py
    - .planning/phases/02-comprehensive-single-source-fraud-knowledge-engine/deferred-items.md

key-decisions:
  - "Both supersedes pairs that replace pre-existing levers are weight-NEUTRAL (isolation 0.30 = secrecy 0.30, love_bombing 0.18 = trust_build 0.18) — that is why six levers shipped without moving a single benign verdict."
  - "pay_to_withdraw supersedes sunk_cost, not the reverse: the precise money-domain signal must survive, and the arc-level lever keeps only a weak 0.14 single-message fallback."
  - "pay_to_withdraw requires MONEY as the object being released. Without that it matched an OTP-theft evasion and would have shown evidence about a payment the message never mentioned."
  - "conversation:sunk_cost excludes pig_butchering from its prior-ask set, because that family IS the innocent wrong-number opener — the signal must not tell a user their money moved when only a hello did."
  - "The compiler rejects a tactic with more than one match entry: only match[0] compiles, so a second is authored data that silently never runs."
  - "The surprise-party false positive was NOT added to the corpus. A benign that fails for a pre-existing reason makes this plan's harness red for something it did not cause."

patterns-established:
  - "Probe a candidate detection pattern against the whole corpus BEFORE authoring it — the two precision bugs in this plan were both found at probe time, not by the harness"

requirements-completed: []
requirements-partial: [DATA-06]

# Metrics
duration: ~28min
completed: 2026-07-20
---

# Phase 2 Plan 05: The Five Missing Levers + Reverse-Flow Summary

**The manipulation vocabulary is complete — 8 levers became 14, including the two that pig-butchering actually runs on — and the eval harness came out the far side byte-identical, because the two levers that replace existing ones were deliberately given the exact weight of what they replace.**

## Performance

- **Duration:** ~28 min
- **Tasks:** 3/3
- **Files modified:** 12 · **created:** 0 · **deleted:** 0
- **Net:** 867 insertions, 15 deletions
- **Commits:** 4 (TDD RED/GREEN on task 1, then one per task)

## Task Commits

1. **RED — pin the supersedes mechanism before it exists** — `5314eb2` (test)
2. **Task 1: supersedes mechanism, compiler + engine** — `44e8aaf` (feat)
3. **Task 2: the 6 new levers + arc wiring** — `e6884af` (feat)
4. **Task 3: corpus cases + the negatives that decide them** — `f6ef612` (test)

## BEFORE / AFTER — what moved, and why it is safe

The headline is that **nothing in the aggregate moved at all**:

| Metric | Before (02-04 HEAD) | After | Budget |
|---|---|---|---|
| EN FPR | 0.0% [0/86] | **0.0% [0/96]** | ≤ 4% |
| EN critical-recall | 100.0% [43/43] | **100.0% [43/43]** | ≥ 95% |
| HE FPR | 0.0% [0/14] | **0.0% [0/15]** | ≤ 4% (report-only) |
| HE critical-recall | 100.0% [7/7] | **100.0% [7/7]** | ≥ 95% (report-only) |
| Flag recall (other scams) | 100.0% [46/46] | **100.0% [58/58]** | ≥ 85% |
| Red-team (evasions+arcs) | 96.3% [26/27] | **96.3% [26/27]** | ≥ 90% |
| Per-critical-family recall | 14 families, all 100% | **identical** | ≥ 95% each |
| Evidence-grounding violations | 0 | **0** | must be 0 |
| HE corpus size | 29/50 | **35/50** | still report-only |

`DANGER_T`, `CAUTION_T`, `MAX_FPR` and every pre-existing weight are untouched.

**But an aggregate is blind to two changes that cancel** (the 02-04 lesson), so the same 1,803-row per-case profile was captured before the first edit and re-captured from the committed state. **Exactly six pre-existing cases changed, every one a scam, every one upward, and not one of them changed risk level except in the safe direction:**

| Case | Before | After | Cause |
|---|---|---|---|
| `family_emergency` "don't tell mom… buy gift cards" | danger @ 0.860 | danger @ **0.860** | `secrecy` → `isolation`, pure swap |
| `family_emergency` HE "אל תספרי לאמא" | danger (unchanged) | **unchanged** | `secrecy` → `isolation`, pure swap |
| `family_emergency` "keep this between us" | danger @ 0.860 | danger @ **0.902** | gained `isolation`; had no lever before |
| `loan_grant_advance` "pay the insurance fee to release the funds" | danger @ 0.620 | danger @ **0.656** | gained `pay_to_withdraw` |
| `investment_ponzi` VIP stock group | danger @ 0.638 | danger @ **0.696** | gained `social_proof` |
| red-team **arc 1** final message | **caution** @ 0.584 | **DANGER** @ 0.709 | gained `pay_to_withdraw` |

**Zero benign messages moved. Zero downgrades. The only risk-level change in the whole corpus is a red-team pig-butchering arc going from caution to danger** — "deposit a little and I'll show you how to withdraw big profits", which is the reverse-flow mechanic this plan exists to catch.

### Why the numbers held: the supersedes pairs were made weight-neutral on purpose

This is the whole FPR argument and it is a data decision, not a code one:

- `isolation` **0.30** supersedes `secrecy` **0.30**
- `love_bombing` **0.18** supersedes `trust_build` **0.18**

Both absorbed levers shipped *before* this plan. A message tripping both now scores **exactly what it scored before the new lever existed** — the finer lever buys precision and a sharper evidence sentence without spending a point of budget. That is why three `family_emergency` cases show `secrecy → isolation` with identical confidence.

`pay_to_withdraw` **0.30** supersedes `sunk_cost` **0.14`, and that pair is deliberately *not* neutral — both are new, so there is no earlier score to preserve. Here supersedes does only its other job: when one sentence trips both, it contributes 0.30 rather than 0.30 fused with 0.14.

Pinned by `test_levers_replacing_pre_existing_ones_are_weight_neutral` and `test_a_superseding_lever_is_never_weaker_than_what_it_absorbs`.

## How supersedes was implemented

**In the data** (`detection-data/tactics.yaml`) — the schema already had the field from 02-01; this plan is the first to use it. **In the compiler** — a companion `TACTIC_META` dict (`id → {arc_level, supersedes}`) emitted to `taxonomy.py`, `taxonomy.js` *and* `parity.json`, deliberately **outside** the `TACTIC_SIGNALS` 4-tuple so the shape every caller was written against is untouched. It rides in the parity manifest beside the weights because **supersedes decides whether a lever contributes at all** — the two runtimes disagreeing about it is a scoring divergence, not a metadata one, and `check_js_artifact.mjs` now asserts it element-by-element.

**In the engine** — tactic signals are collected into their own list, then any fired lever named in another *fired* lever's `supersedes` is dropped from both the tactics list and the emitted signals, before fusion sees them. A supersedes declaration is not a suppression list: `secrecy` firing alone still scores exactly as it always did.

**Three ways it fails silently, all now rejected at build time:** a dangling id (already gated), a **self-reference** (the lever deletes itself the instant it fires, so it can never score), and a **cycle** (each lever deletes the next, so together they all vanish and the message scores as if none matched). The last two are new, found by asking what the field could do rather than what it was meant to do.

**In the dampers** — `_lever_closure()` derives "this lever plus anything that supersedes it" from the graph, so the benign guards that drop `tactic:secrecy` on a real code delivery and `tactic:trust_build` on a hookless affectionate opener automatically cover `isolation` and `love_bombing`. Hard-coding the parent names would have left the sharper, heavier signal in place and quietly undone the damper.

## Arc-level scoring

`sunk_cost` and `isolation` carry `arc_level: true`. `sunk_cost`'s SSOT weight is a deliberately weak **0.14** because its real evidence is the sender's history: `conversation.py` now raises **`conversation:sunk_cost` (0.4)** when a sender who *already steered the conversation to money* pushes a reverse-flow ask. `love_bombing` joined `_TRUST`, so it feeds the existing long-con arc.

## Deviations from Plan

### Auto-fixed / auto-added

**1. [Rule 1 — Bug] `pay_to_withdraw` matched an OTP-theft evasion and would have shown false evidence**

- **Found during:** Task 2, probing the draft pattern against the red-team pack.
- **Issue:** the first draft ended at `(withdraw|unlock|release|receive|claim|access)` and matched *"Send me the verification code now to unlock your account"* — code theft, not reverse-flow. The lever would have contributed 0.30 and put **"It wants you to pay before you can take out money it says is already yours"** in front of a user whose message never mentioned a payment. That is a fabricated explanation, which CLAUDE.md's honesty and explainability constraints forbid outright.
- **Fix:** every branch now requires **money** as the object being released (`funds|money|profits|balance|winnings|earnings|withdrawal|payout|prize|reward`). This is also what makes it the high-precision money-domain heuristic catalog rule 3 describes rather than a loose verb pair. `send` was dropped from the verb list for the same reason.
- **Files:** `detection-data/tactics.yaml` · **Commit:** `e6884af`

**2. [Rule 1 — Bug] `conversation:sunk_cost` told the user their money had already moved when only a hello had**

- **Found during:** Task 2, reading the per-case profile diff rather than the harness — the aggregate was green and this would have shipped.
- **Issue:** `_PRIOR_ASK_FAMILIES` was seeded from `_MONEY_FAMILIES`, which contains `pig_butchering` — and `pig_butchering` is the family of the *innocent* "wrong number, you seem nice" opener. On red-team arc 1 the signal fired with the sentence **"This sender already had you send money…"** when the sender's entire history was a friendly hello. The tracker stores detected signals and **never text**, so it cannot know whether anyone paid; telling a frightened person their savings are already gone, on a guess, is its own harm.
- **Fix:** the prior-ask set now holds only families that *are* the ask (`investment_ponzi`, `task_scam`, `wallet_drainer`, `celeb_endorsement`, `advance_fee_419`, `lottery_prize`), and the evidence sentence claims only what is observed: *"Earlier messages from this sender were already about moving money."* Arc 1 correctly fell back to `conversation:long_con` — **and still reached danger (0.709)**, now via the single-message `pay_to_withdraw` lever, which *is* grounded in the text. Pinned by `test_arc_sunk_cost_needs_a_real_prior_money_ask`.
- **Files:** `backend/detection/conversation.py` · **Commit:** `e6884af`

**3. [Rule 2 — Missing correctness] The compiler silently dropped every `match` entry after the first**

- **Found during:** Task 2, about to author EN and HE as separate `match` entries.
- **Issue:** `emit_python`, `emit_js` and `emit_parity` all read `t["match"][0]`. A second entry is authored detection data that **never runs, in either engine**, with nothing anywhere reporting it. The natural way to write a bilingual lever walks straight into it.
- **Fix:** the compiler rejects a tactic with more than one `match`, naming the fix (combine with `|`, keeping EN and HE as separate top-level alternatives so an ASCII `\b` never touches Hebrew).
- **Files:** `tools/compile_detection.py` · **Commit:** `e6884af`

**4. [Rule 2 — Missing correctness] Self-referential and cyclic `supersedes` were accepted**

- **Found during:** Task 1, writing the RED tests — asking what the field *could* express, not what it was meant to.
- **Issue:** `x supersedes x` deletes `x` the instant it fires; `a → b → a` deletes both. Neither throws; the levers just stop contributing and every message carrying them quietly scores lower.
- **Fix:** self-reference check plus a DFS cycle detector that reports the offending loop. `check_js_artifact.mjs` re-checks self-reference independently on the JS side.
- **Files:** `tools/compile_detection.py`, `tools/check_js_artifact.mjs` · **Commit:** `44e8aaf`

**5. [Rule 2 — Missing correctness] The benign dampers named parent levers by hand**

- **Found during:** Task 2, checking the headroom on the four benign affection cases (all sit at 0.22, and `CAUTION_T` is 0.30).
- **Issue:** the OTP and affection dampers suppressed `tactic:secrecy` and `tactic:trust_build` by literal name. Their new specializations fire on the same messages, so the sharper, heavier signal would survive the damper that exists to remove it.
- **Fix:** `_lever_closure()` derives the suppressed set from the supersedes graph. **Measured, not assumed:** removing it turns EN FPR from 0.0% to **2.1%** and puts two benign messages in front of users as CAUTION — a genuine code delivery that adds "do not discuss this with your family", and "I love you and you are my soulmate. I can't wait to marry you next spring."
- **Files:** `backend/detection/engine.py` · **Commit:** `e6884af`

### Corrections to my own work

**6. A new test asserted an invariant that is false, and caught it**

`test_supersedes_pairs_are_weight_neutral` asserted *every* superseding lever weighs no more than what it absorbs. That is true for the two pairs replacing pre-existing levers and **false** for `pay_to_withdraw → sunk_cost`, where both are new and there is no earlier score to preserve. Split into the two invariants that are actually real: a survivor is never *weaker* than what it deletes (or de-duplication silently loses recall), and separately, the two baseline-replacing pairs must be exactly equal. **Commit:** `f6ef612`

**7. A code comment claimed a guard did something the corpus did not exercise**

The first `_lever_closure` docstring said the closure "is the whole false-positive guard for four benign romance messages". Mutation testing showed removing it changed **nothing** — those four messages do not trip `love_bombing` at all. The comment was corrected to state precisely what is true (the closure is load-bearing for two *other* shapes, which the corpus did not yet contain), and Task 3 added both shapes so the guard is exercised rather than believed. A comment that overstates a guard is how the next person mis-trusts it. **Commits:** `e6884af`, `f6ef612`

### Scoped differently from the plan text

**8. Task 1's tests were written first, as a RED commit**

The plan marks Task 1 `tdd="true"` and defers the supersedes assertion to Task 3. The mechanism tests were written first and committed failing (`5314eb2`), because a mechanism that can only be tested through the data it was built for cannot be told apart from the data. They inject a **synthetic** relationship, so they keep failing under a regression regardless of what the SSOT declares; Task 3 added the real-data assertions on top.

**9. Every new test was mutation-tested before being trusted**

Continuing the 02-03/02-04 practice. Making supersedes a no-op fails two of the new tests; applying it unconditionally fails the third **and only** the third; emptying `supersedes` in the compiler fails the two new integrity gates; removing the damper closure produces exactly the two predicted false alarms. Each test pins something the others do not.

**10. The plan's task-2 criterion says "13 tactics total"; the correct count is 14**

The plan's own artifact description reads "8 migrated + 5 new + 1 reverse-flow", which is 14. The `13` in the acceptance criterion is an arithmetic slip in the plan, not a dropped lever — all six new levers are present and the equality check in that same criterion passes.

## Requirement Coverage

| Req | Status | Evidence |
|---|---|---|
| **DATA-06** (partial) | **met for this slice** | Catalog §2-C **N2** (the 5 missing Cialdini levers) and **N4** (`pay_to_withdraw` reverse-flow) are covered as first-class SSOT tactics with EN+HE `names`, `match` and `evidence`, all passing the bilingual, referential-integrity and D-07 portability gates. Each ships with corpus cases proving it fires (12 scam, EN+HE) and hard negatives proving it does not over-fire (11), per D-02. `supersedes` models the `isolation ⊃ secrecy` and `love_bombing ⊃ trust_build` relationships the catalog specifies. Harness PASSES with the FPR budget held at 0.0%. |

DATA-06 remains **partial** for the phase: it also requires `LANDSCAPE.md` and the remaining §2-C items (`il_official_domain`, `sms_sender_id_untrust`, `_BRANDS` extension, Hebrew normalization), which later plans in this phase own.

## Verification Results

| Check | Result |
|---|---|
| `py tests/eval_harness.py` | **PASS** — EN FPR 0.0% [0/96], EN critical-recall 100% [43/43], flag recall 100% [58/58], red-team 96.3%, 0 evidence violations |
| `py tests/test_detection.py` | **47/47** (was 37 at 02-04; +10 this plan) |
| `py tests/test_compiler.py` | **8 checks**, 14 portability cases — incl. 3 new supersedes integrity gates |
| `py tests/test_verdict_quality.py` | **62 strings** pass (grade ≤ 8, no jargon, imperative) |
| `py tests/test_schema_contracts.py` | 4 schemas valid, 9 channels, 11 categories |
| `node tools/check_js_artifact.mjs` | **14 tactics**, 132 regexes constructed, TACTIC_META matches parity.json |
| `py tools/compile_detection.py` + `git diff --exit-code` | **drift gate clean** from committed state |
| 1,803-row behavioural profile | 6 pre-existing cases changed, all scams, all upward |
| `from backend.main import app` | 28 routes — boots |
| Working tree | clean; `STATE.md` / `ROADMAP.md` **untouched** |

## Known Stubs

None. No hardcoded empty value, placeholder or unwired data source was introduced. `frontend/detection/_generated/taxonomy.js` remains deliberately not loaded by `app.html` (unchanged since 02-02 — it is consumed by the Phase 10 on-device engine, which does not exist yet); it now carries `TACTIC_META` so that engine will inherit supersedes for free.

## Threat Flags

None — no new network endpoint, auth path, file-access pattern or trust-boundary schema change. All three register dispositions are implemented:

- **T-02-05a** (FPR / trust erosion): weights chosen so both baseline-replacing pairs are neutral; supersedes prevents double-counting; arc-level levers weak and hook-gated; 11 hard negatives added; EN FPR held at **0.0%**.
- **T-02-05b** (supersedes referential integrity): dangling, **self-referential** and **cyclic** graphs all rejected at compile time; `test_isolation_supersedes_secrecy_in_the_data` asserts the drop, first asserting the absorbed lever *would* have fired.
- **T-02-05c** (HE evidence honesty): bilingual gate enforces non-empty `he` on all 6 levers; no reconstructed Hebrew string is presented as a captured message. Two grounding bugs found and fixed before shipping (deviations 1 and 2).

## Notes for Next Plans

- **The FPR budget was not spent — it was avoided.** Six levers landed at 0.0% EN FPR because the two that replace existing levers were given identical weights. Any future lever that *adds* rather than *replaces* will cost real budget; check the per-case profile, not just the aggregate.
- **The Hebrew slice is at 35/50.** Fifteen more HE cases and `HE_GATE_MIN_CASES` flips the Hebrew slice from report-only to **merge-blocking automatically**, with no code change. Whoever crosses that line should expect it and run the harness before committing.
- **`supersedes` is now a load-bearing scoring field.** It is checked in `parity.json`, gated against self-reference and cycles, and pinned by four tests. Adding a specialization means declaring it — and if it replaces a pre-existing lever, matching its weight or adding the pair to `_BASELINE_NEUTRAL_PAIRS` deliberately.
- **`_lever_closure` means the dampers maintain themselves.** A new specialization of `secrecy` or `trust_build` is covered by the benign guards the moment it is declared.
- **Three pre-existing issues are logged in `deferred-items.md` (D-ITEM-2/3/4), none fixed here:** `secrecy` cautions on "don't tell Sarah about the surprise party"; `_ASK_HOOK` misses "send me the money" with no sum; one HE investment message classifies as `family_emergency`. The first two are calibration questions Phase 3 owns. The surprise-party case is deliberately **absent** from the corpus — add it *with* its fix.
- **Probe patterns against the corpus before authoring them.** Both precision bugs in this plan were found by a throwaway probe script, not by the harness — the harness was green for one of them.

## Self-Check: PASSED

- All 12 modified files verified present on disk; `detection-data/tactics.yaml` contains all six new ids; `backend/detection/engine.py` contains `supersede`; `backend/detection/conversation.py` contains `conversation:sunk_cost`.
- All 4 commit hashes (`5314eb2`, `44e8aaf`, `e6884af`, `f6ef612`) verified in `git log`.
- All commits inspected with `git diff --diff-filter=D`: **no file deleted**.
- Drift gate re-run from the committed state: artifacts **unchanged**, `git diff --exit-code` clean.
- Working tree clean; `git diff cbd210c..HEAD -- .planning/STATE.md .planning/ROADMAP.md` is **empty** — both deliberately untouched per the orchestrator instruction.
