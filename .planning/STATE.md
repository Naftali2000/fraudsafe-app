---
gsd_state_version: 1.0
milestone: v1.0
milestone_name: milestone
status: executing
stopped_at: "Completed 02-09 (LANDSCAPE.md DATA-06 coverage map + coverage-assertion test). PHASE 2 COMPLETE (9/9): all five gates green, EN/HE FPR 0.0%, drift clean, real CVE check clean, 50-family taxonomy demonstrably covers the researched 2026 landscape. Next: plan Phase 3 (Calibration & Corpus)."
last_updated: "2026-07-20T15:24:57Z"
last_activity: 2026-07-20 — plan 02-09 (LANDSCAPE.md coverage map) executed; DATA-06 closed, Phase 2 complete (9/9)
progress:
  total_phases: 10
  completed_phases: 2
  total_plans: 11
  completed_plans: 11
  percent: 100
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-19)

**Core value:** A frightened person facing a convincing scam gets an instant, correct, plain-language verdict they trust — under a defended false-positive budget (FPR ≤ 4%, per language) that cannot regress.
**Current focus:** Phase 2 COMPLETE (9/9). Next: plan Phase 3 — Calibration & Corpus.

## Current Position

Phase: 2 of 10 (Comprehensive Single-Source Fraud Knowledge Engine) — ✅ COMPLETE
Plan: 9 of 9 complete (02-01..02-09 all done)
Status: Phase 2 closed; ready to plan Phase 3 (Calibration & Corpus)
Last activity: 2026-07-20 — plan 02-09 (LANDSCAPE.md DATA-06 coverage map) executed; DATA-06 closed, all five gates green

Progress: [██████████] 100% of the plans WRITTEN so far (11 of 11), and Phases 1–2 fully executed.
Phases 3–10 are not yet planned, so this is NOT project completion — that is nearer ~18% (2 of 10 phases delivered).

## Resume Here

Next action: plan Phase 3 (`/gsd:plan-phase 3`) — Calibration & Corpus.
Phase 2 is complete; there is no remaining Phase 2 plan.
Full context handoff: `.planning/HANDOFF.md`

**Phase 2 outcome (what Phase 3 inherits):**

- **The SSOT engine is comprehensive and proven.** 50 compiled families (47 migrated + 3 P0 new: `il_toll_kvish6`, `financial_sextortion_minor`, `phantom_hacker`), the 9 cross-cutting additions, a deterministic compiler + drift gate, and now `detection-data/LANDSCAPE.md` (DATA-06) — which maps all 65 researched families (47 existing + 3 new-P2 + 15 planned-P3) with zero unmapped categories, machine-checked by `tests/test_landscape_coverage.py` against `FAMILY_BY_ID`.
- **The 15 `planned-P3` families are Phase 3's build list.** They are documented-but-not-built (asserted absent from the taxonomy); each needs the ≥500-case corpus to hold the per-language FPR budget (D-01/D-02). When Phase 3 promotes one, it MUST edit BOTH `LANDSCAPE.md` and the two ground-truth constants in `tests/test_landscape_coverage.py` — the coverage gate is built to force that update.
- **Honesty is enforced, not promised (D-12).** No research dollar/percentage figure is user-facing; `LANDSCAPE.md` states figures are AI-summarized/internal-only; reconstructed HE examples are never shown as captures.
- **Nine deferrals wait for Phase 3** (deferred-items.md): D-ITEM-1 (audit_deps PATH note; the local pip-audit executable is not on PATH — verify via `py -m pip_audit -r requirements.txt`, which is clean; CI runs the gate for real), D-ITEM-2..7 (secrecy breadth, _ASK_HOOK gap, HE isolation label, mizrahi URL, critical-floor calibration, IL final-demand damp), D-ITEM-8 (adult `sextortion` has no Hebrew patterns), D-ITEM-9 (phantom_hacker arc corroborates but cannot yet rescue a miss). All reserve scoring/threshold work per D-02.
- `url_intel.token_pattern(token)` remains the sanctioned way to match an SSOT token against Hebrew or English with cross-runtime-safe boundaries. Never write `\b` next to Hebrew — the compiler rejects it. For plain family regexes, a bare Hebrew substring is usually right: it matches the attached ה/ב/ל/מ/ו prefixes for free.

## Pending Human Step

- ✓ **GitHub branch protection enabled** (Phase 1, GATE-01 tail) — 2026-07-20. The four CI checks are now required on `master`, so a failing gate (FPR regression, missing-evidence verdict, or HIGH/CRITICAL CVE) blocks merge. Phase 1 goal fully realized. No pending human steps.

## Performance Metrics

**Velocity:**

- Total plans completed: 11 (Phase 1: 2, Phase 2: 9)
- Average duration: ~1.7h per plan (measured over the plans that recorded one)
- Total execution time: not tracked for 02-01..02-05; 02-06 1h, 02-07 2h, 02-08 2.5h, 02-09 ~1.4h

**By Phase:**

| Phase | Plans | Total | Avg/Plan |
|-------|-------|-------|----------|
| 2 | 9 | ≥6.9h recorded | ~1.7h |

**Recent Trend:**

- Last 3 plans: 02-06 1h / 3 tasks, 02-07 2h / 2 tasks, 02-08 2.5h / 3 tasks
- Trend: fewer, larger tasks as the plans move from scaffolding to detection data; 02-08 the heaviest (two critical families + a conversation-arc signal + mutation-testing two families)

*Updated after each plan completion*
| Phase 2 P06 | 1h | 3 tasks | 12 files |
| Phase 2 P07 | 2h | 2 tasks | 10 files |
| Phase 2 P8 | 2.5h | 3 tasks | 10 files |

## Accumulated Context

### Decisions

Decisions are logged in PROJECT.md Key Decisions table.
Recent decisions affecting current work:

- Roadmap: Eval-gate sequenced FIRST (Phase 1) — the FPR safety net currently runs manually; every risky change this milestone depends on it as merge-blocking CI.
- Roadmap: Build order is data → logic → packaging (SSOT → calibration/ML → feeds → LLM → learning → backend → offline), per research dependency chain.
- Roadmap: CALIB split into Calibration & Corpus (P3) then Compact ML Signal (P4); BACKEND split into Postgres & Isolation (P8) then Stateless Ops (P9) for tighter, harness-verifiable phase goals.
- [Phase ?]: 02-06: mizrahi kept OUT of the sender brand list - sender:brand_mismatch weighs 0.40 == CRITICAL_WEIGHT, so an ordinary email from a common Israeli surname measured danger/0.62
- [Phase ?]: 02-06: Hebrew final-form canonicalization applies MID-WORD only - a blanket rewrite would mark every Hebrew message as evaded (+0.2), a per-language FPR regression the aggregate harness would not have caught
- [Phase ?]: 02-06: heuristic indicators carry token LISTS in params, never regexes - the compiler lints regex: for Python-vs-JS portability but cannot lint a string buried in params
- [Phase 2]: 02-07: il_toll_kvish6 patterns require a THIRD component (a same-day deadline or an enforcement threat) beyond toll+debt — measured, not assumed: toll+debt alone scored DANGER/0.620 on a GENUINE Derech Eretz overdue notice linking to the real kvish6.co.il. base_weight 0.46 is above CRITICAL_WEIGHT, so every pattern is a potential unaided DANGER verdict
- [Phase 2]: 02-07: a variant's patterns are FOLDED into its parent family, so every variant pattern must be self-sufficient evidence for that family — a folded pattern that matched alone would carry the family at full weight; each variant therefore names its own brand instead of leaning on the family for context
- [Phase 2]: 02-07: the HE corpus reached 53 cases, so the Hebrew slice crossed HE_GATE_MIN_CASES and is now MERGE-BLOCKING — checked deliberately before committing: HE FPR 0.0% [0/27], HE critical-recall 100% [12/12], every HE critical family at 100%
- [Phase 2]: 02-08: financial_sextortion_minor gets a DISTINCT crisis action (crisis:sextortion_minor), not the adult extortion relabel — for a minor the offender genuinely holds the image, so 'these threats are almost always empty' is a lie the child can disprove, and disproving it makes him distrust the rest of the advice. Routes to a trusted adult + NCMEC CyberTipline (EN) / מוקד 105 (HE).
- [Phase 2]: 02-08: no compiler change was needed for the new action key — _known_actions() already resolves 'action' against i18n.ACTIONS['en'] with an en-minus-he completeness gate, strictly stronger than the union the plan proposed (a union would accept a he-only key and silently fall an EN reader back to the generic line).
- [Phase 2]: 02-08: phantom_hacker patterns require the MONEY stage BETWEEN the compromised device and the government body, and a PROTECTIVE framing word beside the government word (a real breach notice has stages 1+3 but no money; a real Federal Credit Union receipt has transfer+federal+account without a protective word). The conversation:phantom_hacker arc (0.30, below CRITICAL_WEIGHT) changes no verdict — every hand-off family already floors to DANGER — so it is an EXPLANATION signal that names the hand-off, not a conviction signal.
- [Phase 2]: 02-08: financial_sextortion_minor and phantom_hacker patterns are THREE-part conjunctions because both base_weights (0.55, 0.50) exceed CRITICAL_WEIGHT (0.40), so any single pattern is an unaided DANGER verdict and the vocabulary (photos/school/computer/bank) overlaps ordinary speech. Mutation testing caught two of my own tests passing for the wrong reason (an arc negative early-returning before the tested condition; a pattern with no money gate under test).
- [Phase 2]: 02-09: DATA-06 comprehensiveness is made machine-checkable, not asserted — LANDSCAPE.md carries HTML-comment COVERAGE:* block markers so test_landscape_coverage.py parses it by fixed column and cross-checks every id+status against the compiled FAMILY_BY_ID. The strongest honesty check is a set-equality: built(existing ∪ new-P2) == set(FAMILY_BY_ID) catches both a claimed-but-unbuilt family AND a built-but-unmapped one. Mutation-tested 6/6 so the gate cannot pass vacuously.
- [Phase 2]: 02-09: the four-value status vocabulary (existing/new-P2/planned-P3/deliberate-exclusion) makes 'documented but deliberately not built' a first-class testable state, so comprehensiveness has zero gaps without over-building the phase. The 15 planned-P3 slots are reserved strictly for the families D-01 defers to Phase 3; N9 non_standard_hebrew is mapped 'planned' (LLM phase, Phase 6), not conflated with them.
- [Phase 2]: 02-09: the coverage test hardcodes the 3 new-P2 and 15 planned-P3 ground-truth sets on purpose — a future phase that promotes a family must consciously edit BOTH LANDSCAPE.md and the constants. A coverage gate that must be updated when coverage changes IS the honesty mechanism, not brittleness.
- [Phase 2]: 02-09: audit_deps.py FAILS LOCALLY only (the pip-audit executable is not on this machine's PATH → fail-closed UNKNOWN), NOT on a real CVE. The real check `py -m pip_audit -r requirements.txt` is clean; CI installs pip-audit and runs the gate for real. The gate was left unmodified (deliberately fail-closed, parked pending user OK).

### Pending Todos

None yet.

### Blockers/Concerns

- Cross-phase dependency: LLM cache/budget (Phase 6) introduces Redis, which Phase 9 then extends to the rate-limiter/adaptive-model singletons. Ensure Redis setup in Phase 6 is reused, not duplicated.
- Governing constraint for every detection phase (2–5, 7, 10): a change that raises recall but blows the per-language FPR budget does not ship.

## Deferred Items

Logged in `.planning/phases/02-.../deferred-items.md` for Phase 3 (all reserve scoring/threshold work per D-02):

| Category | Item | Status | Deferred At |
|----------|------|--------|-------------|
| HE detection surface | D-ITEM-8: adult `sextortion` has no Hebrew patterns — a HE webcam bluff scores SAFE (or mislabels as family_emergency) | open | 02-08 |
| Arc scoring | D-ITEM-9: phantom_hacker arc corroborates but cannot rescue a miss; escalation-lift + distinct-caller-per-stage needs sender-threaded corpus | open | 02-08 |
| Fusion/threshold | D-ITEM-1..7 (02-01..02-07): pip-audit env, secrecy breadth, _ASK_HOOK gap, HE isolation label, mizrahi URL, critical-floor calibration, IL final-demand damp | open | 02-01..02-07 |

## Session Continuity

Last session: 2026-07-20T15:24:57Z
Stopped at: Completed 02-09 (LANDSCAPE.md DATA-06 coverage map + coverage-assertion test). PHASE 2 COMPLETE (9/9). All five gates green: eval_harness PASS (EN/HE FPR 0.0% [0/106, 0/35], all critical families 100% EN+HE, red-team 96.4%, 0 evidence violations), test_detection 78/78, test_compiler 8 checks, test_schema_contracts OK, test_verdict_quality 66 strings, test_landscape_coverage OK (65 families mapped, built==FAMILY_BY_ID, 15 planned-P3 absent, 0 unmapped), compile deterministic + JS artifact OK + drift clean, real CVE check clean. Next: plan Phase 3 (Calibration & Corpus).
Resume file: None
