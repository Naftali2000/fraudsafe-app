---
gsd_state_version: 1.0
milestone: v1.0
milestone_name: milestone
status: executing
stopped_at: "Completed 02-06 (il_official_domain + IL tells + Hebrew final forms); all gates green, drift clean. Next: 02-07 (il_toll_kvish6 + fraud_variant)."
last_updated: "2026-07-20T13:02:13.521Z"
last_activity: 2026-07-20 — plan 02-06 (il_official_domain + IL tells + Hebrew final forms) executed; all gates green
progress:
  total_phases: 10
  completed_phases: 1
  total_plans: 11
  completed_plans: 8
  percent: 10
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-19)

**Core value:** A frightened person facing a convincing scam gets an instant, correct, plain-language verdict they trust — under a defended false-positive budget (FPR ≤ 4%, per language) that cannot regress.
**Current focus:** Phase 2 — Comprehensive Single-Source Fraud Knowledge Engine (IN PROGRESS, 6/9 plans done)

## Current Position

Phase: 2 of 10 (Comprehensive Single-Source Fraud Knowledge Engine) — IN PROGRESS
Plan: 6 of 9 complete (02-01..02-06 done; next is 02-07)
Status: Ready to execute 02-07
Last activity: 2026-07-20 — plan 02-06 (il_official_domain + IL tells + Hebrew final forms) executed; all gates green

Progress: [██░░░░░░░░] ~17% (Phase 1 complete; Phase 2 at 6/9 plans)

## Resume Here

Next action: execute plan 02-07 (`/gsd:execute-phase 2` continues from the first incomplete plan, or run 02-07 directly).
Remaining Phase 2 plans: 02-07 (il_toll_kvish6 + fraud_variant), 02-08 (financial_sextortion_minor crisis routing + phantom_hacker arc), 02-09 (LANDSCAPE.md coverage map + final gates).
Full context handoff: `.planning/HANDOFF.md`

**Carried into 02-07 from 02-06:**

- `il_official_domain` (0.35) already fires on a Kvish 6 claim with an off-`.il` link — the HE corpus case for it flags on that anchor ALONE at caution/0.350. Adding the `il_toll_kvish6` family should push it to danger; the anchor case is also what prices the 0.35 weight (drop it below 0.30 and that case goes safe).
- `url_intel.token_pattern(token)` is the sanctioned way to match an SSOT token against Hebrew or English with cross-runtime-safe boundaries. Use it rather than writing `\b` — the compiler rejects `\b` next to Hebrew, and this handles the attached ה/ב/ל/מ prefixes for tokens of 4+ letters.
- HE corpus is **45/50**. Five more HE cases will trip `HE_GATE_MIN_CASES` and make the Hebrew slice **merge-blocking**. 02-07 will almost certainly cross it — that is intended, but check HE FPR and HE per-family recall deliberately before committing.

## Pending Human Step

- ✓ **GitHub branch protection enabled** (Phase 1, GATE-01 tail) — 2026-07-20. The four CI checks are now required on `master`, so a failing gate (FPR regression, missing-evidence verdict, or HIGH/CRITICAL CVE) blocks merge. Phase 1 goal fully realized. No pending human steps.

## Performance Metrics

**Velocity:**

- Total plans completed: 0
- Average duration: —
- Total execution time: 0 hours

**By Phase:**

| Phase | Plans | Total | Avg/Plan |
|-------|-------|-------|----------|
| - | - | - | - |

**Recent Trend:**

- Last 5 plans: —
- Trend: —

*Updated after each plan completion*
| Phase 2 P06 | 1h | 3 tasks | 12 files |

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

Last session: 2026-07-20T13:02:13.514Z
Stopped at: Completed 02-06 (il_official_domain + IL tells + Hebrew final forms); all gates green, drift clean. Next: 02-07 (il_toll_kvish6 + fraud_variant).
Resume file: None
