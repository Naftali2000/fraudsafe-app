---
gsd_state_version: 1.0
milestone: v1.0
milestone_name: milestone
status: executing
stopped_at: "Completed 02-08 (financial_sextortion_minor crisis routing + phantom_hacker cross-institution arc); all gates green, EN/HE FPR 0.0%, drift clean. Next: 02-09 (LANDSCAPE.md coverage map + final gates, closes DATA-06)."
last_updated: "2026-07-20T15:00:08.413Z"
last_activity: 2026-07-20 — plan 02-08 (financial_sextortion_minor + phantom_hacker) executed; both new critical families 100% EN+HE, budget intact
progress:
  total_phases: 10
  completed_phases: 1
  total_plans: 11
  completed_plans: 10
  percent: 91
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-19)

**Core value:** A frightened person facing a convincing scam gets an instant, correct, plain-language verdict they trust — under a defended false-positive budget (FPR ≤ 4%, per language) that cannot regress.
**Current focus:** Phase 2 — Comprehensive Single-Source Fraud Knowledge Engine (IN PROGRESS, 8/9 plans done)

## Current Position

Phase: 2 of 10 (Comprehensive Single-Source Fraud Knowledge Engine) — IN PROGRESS
Plan: 8 of 9 complete (02-01..02-08 done; next is 02-09)
Status: Ready to execute 02-09
Last activity: 2026-07-20 — plan 02-08 (financial_sextortion_minor + phantom_hacker) executed; all gates green

Progress: [█████████░] 91% of the plans WRITTEN so far (10 of 11).
Phases 3–10 are not yet planned, so this is not project completion — that is nearer ~18%.

## Resume Here

Next action: execute plan 02-09 (`/gsd:execute-phase 2` continues from the first incomplete plan, or run 02-09 directly).
Remaining Phase 2 plans: 02-09 (LANDSCAPE.md coverage map + final gates — the plan that closes DATA-06).
Full context handoff: `.planning/HANDOFF.md`

**Carried into 02-09 from 02-08:**

- **The two P0 families that route to non-money outcomes are live.** `financial_sextortion_minor` (0.55, action `crisis:sextortion_minor` → trusted adult + NCMEC CyberTipline / מוקד 105) and `phantom_hacker` (0.50, the tech→bank→gov hand-off) are both critical, both 100% EN+HE. When 02-09 writes `LANDSCAPE.md`, these two move from gap to **new-P2**; DATA-06 closes there.
- **The Hebrew slice headroom widened: HE benign 27 → 35.** HE FPR 0.0% [0/35]; a single HE false alarm is now 2.9% (was 3.7%). Still merge-blocking — keep pairing any new HE scam case with a benign twin.
- **A family weighing ≥ 0.40 needs conjunction patterns, and the harness cannot see a single high-consequence false alarm.** Both re-confirmed this plan: `financial_sextortion_minor` and `phantom_hacker` are three-part conjunctions, and 16 of 18 mutations were killed by unit tests while the harness stayed green under every one. New/changed families need unit tests naming their specific benign shape (school-photo request, "no action needed" notice, real Federal Credit Union receipt), and those tests must themselves be mutation-tested — two of this plan's tests were passing for the wrong reason until mutation caught them.
- **A reclassification must be proven per-case, never by aggregate.** The adult→minor sextortion split moved exactly one verdict across 276 shared behavioural-profile rows; adult sextortion stayed byte-identical. Capture a `verdict + confidence + family + signals` profile keyed by message hash before and after any change that moves cases between families.
- **Two new deferrals for Phase 3** (deferred-items.md): D-ITEM-8 (adult `sextortion` has no Hebrew patterns — a HE webcam bluff is missed) and D-ITEM-9 (the phantom_hacker arc corroborates but cannot yet rescue a miss; the escalation-lift + distinct-caller-per-stage model needs sender-threaded corpus).
- `url_intel.token_pattern(token)` remains the sanctioned way to match an SSOT token against Hebrew or English with cross-runtime-safe boundaries. Never write `\b` next to Hebrew — the compiler rejects it. For plain family regexes, a bare Hebrew substring is usually right: it matches the attached ה/ב/ל/מ/ו prefixes for free.

## Pending Human Step

- ✓ **GitHub branch protection enabled** (Phase 1, GATE-01 tail) — 2026-07-20. The four CI checks are now required on `master`, so a failing gate (FPR regression, missing-evidence verdict, or HIGH/CRITICAL CVE) blocks merge. Phase 1 goal fully realized. No pending human steps.

## Performance Metrics

**Velocity:**

- Total plans completed: 10 (Phase 1: 2, Phase 2: 8)
- Average duration: ~1.7h per plan (measured over the plans that recorded one)
- Total execution time: not tracked for 02-01..02-05; 02-06 1h, 02-07 2h, 02-08 2.5h

**By Phase:**

| Phase | Plans | Total | Avg/Plan |
|-------|-------|-------|----------|
| 2 | 8 | ≥5.5h recorded | ~1.7h |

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

Last session: 2026-07-20T15:00:08.413Z
Stopped at: Completed 02-08 (financial_sextortion_minor crisis routing + phantom_hacker cross-institution arc); all gates green, EN/HE FPR 0.0% [0/106, 0/35], both new critical families 100% EN+HE, adult sextortion byte-identical per-case, red-team 96.4%, drift clean. Next: 02-09 (LANDSCAPE.md + final gates, closes DATA-06).
Resume file: None
