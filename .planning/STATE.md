---
gsd_state_version: 1.0
milestone: v1.0
milestone_name: milestone
status: executing
stopped_at: "Completed 02-07 (il_toll_kvish6 + Carmel Tunnels/Pango variants + the fraud_variant mechanism); all gates green, drift clean, HE slice now merge-blocking. Next: 02-08 (financial_sextortion_minor + phantom_hacker)."
last_updated: "2026-07-20T14:08:07.052Z"
last_activity: 2026-07-20 — plan 02-07 (il_toll_kvish6 + fraud_variant) executed; all gates green, HE slice now merge-blocking
progress:
  total_phases: 10
  completed_phases: 1
  total_plans: 11
  completed_plans: 9
  percent: 82
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-19)

**Core value:** A frightened person facing a convincing scam gets an instant, correct, plain-language verdict they trust — under a defended false-positive budget (FPR ≤ 4%, per language) that cannot regress.
**Current focus:** Phase 2 — Comprehensive Single-Source Fraud Knowledge Engine (IN PROGRESS, 7/9 plans done)

## Current Position

Phase: 2 of 10 (Comprehensive Single-Source Fraud Knowledge Engine) — IN PROGRESS
Plan: 7 of 9 complete (02-01..02-07 done; next is 02-08)
Status: Ready to execute 02-08
Last activity: 2026-07-20 — plan 02-07 (il_toll_kvish6 + Carmel Tunnels/Pango variants + fraud_variant) executed; all gates green

Progress: [████████░░] 82% of the plans WRITTEN so far (9 of 11: Phase 1's 2 + Phase 2's 9).
Phases 3–10 are not yet planned, so this is not project completion — that is nearer ~17%.

## Resume Here

Next action: execute plan 02-08 (`/gsd:execute-phase 2` continues from the first incomplete plan, or run 02-08 directly).
Remaining Phase 2 plans: 02-08 (financial_sextortion_minor crisis routing + phantom_hacker arc), 02-09 (LANDSCAPE.md coverage map + final gates).
Full context handoff: `.planning/HANDOFF.md`

**Carried into 02-08 from 02-07:**

- **The Hebrew slice is now MERGE-BLOCKING.** HE reached 53 cases, past `HE_GATE_MIN_CASES = 50`, so `eval_harness.py` gates HE exactly like EN from now on. Current headroom is thin: HE FPR is 0.0% [0/27], and at 27 benign cases a SINGLE Hebrew false alarm is 3.7% — inside the 4% budget but one case from the edge. Any new HE scam case should arrive with a benign twin.
- **A family weighing ≥ 0.40 needs conjunction patterns, not keyword patterns.** `CRITICAL_WEIGHT` is 0.40 and `_critical_present` uses `>=`, so every single pattern of such a family is an unaided DANGER verdict (D-ITEM-6). `il_toll_kvish6` (0.46) is the worked example: toll identity + debt + pressure, because toll+debt alone measured DANGER/0.620 on a *genuine* toll bill. `financial_sextortion_minor` and `phantom_hacker` will both want high weights — price them against a real hard negative before trusting the aggregate.
- **The eval harness will not catch a single high-consequence false alarm.** Proven by mutation in 02-07: removing the pressure requirement false-alarms on a real bill at DANGER, yet the harness still prints `PASS ✓` because 1/27 is inside the budget. New families need unit tests naming their specific benign shape, not just corpus coverage.
- **`fraud_variant` is available end to end** (D-05). Author `variants:` with `add_match` in `taxonomy.yaml`; the compiler folds the patterns into the parent family and emits `variant_patterns`. Because they are folded, **every variant pattern must be self-sufficient evidence for its family** — one that matched alone would carry the family at full weight.
- `url_intel.token_pattern(token)` remains the sanctioned way to match an SSOT token against Hebrew or English with cross-runtime-safe boundaries. Never write `\b` next to Hebrew — the compiler rejects it. For plain family regexes, a bare Hebrew substring is usually right: it matches the attached ה/ב/ל/מ/ו prefixes for free.

## Pending Human Step

- ✓ **GitHub branch protection enabled** (Phase 1, GATE-01 tail) — 2026-07-20. The four CI checks are now required on `master`, so a failing gate (FPR regression, missing-evidence verdict, or HIGH/CRITICAL CVE) blocks merge. Phase 1 goal fully realized. No pending human steps.

## Performance Metrics

**Velocity:**

- Total plans completed: 9 (Phase 1: 2, Phase 2: 7)
- Average duration: ~1.5h per plan (measured over the plans that recorded one)
- Total execution time: not tracked for 02-01..02-05; 02-06 1h, 02-07 2h

**By Phase:**

| Phase | Plans | Total | Avg/Plan |
|-------|-------|-------|----------|
| 2 | 7 | ≥3h recorded | ~1.5h |

**Recent Trend:**

- Last 2 plans: 02-06 1h / 3 tasks, 02-07 2h / 2 tasks
- Trend: fewer, larger tasks as the plans move from scaffolding to detection data

*Updated after each plan completion*
| Phase 2 P06 | 1h | 3 tasks | 12 files |
| Phase 2 P07 | 2h | 2 tasks | 10 files |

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

### Pending Todos

None yet.

### Blockers/Concerns

- Cross-phase dependency: LLM cache/budget (Phase 6) introduces Redis, which Phase 9 then extends to the rate-limiter/adaptive-model singletons. Ensure Redis setup in Phase 6 is reused, not duplicated.
- Governing constraint for every detection phase (2–5, 7, 10): a change that raises recall but blows the per-language FPR budget does not ship.

## Deferred Items

Items acknowledged and carried forward from previous milestone close:

| Category | Item | Status | Deferred At |
|----------|------|--------|-------------|
| *(none)* | | | |

## Session Continuity

Last session: 2026-07-20T14:08:07.039Z
Stopped at: Completed 02-07 (il_toll_kvish6 + Carmel Tunnels/Pango variants + the fraud_variant mechanism); all gates green, drift clean, HE slice now merge-blocking. Next: 02-08 (financial_sextortion_minor + phantom_hacker).
Resume file: None
