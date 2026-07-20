# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-19)

**Core value:** A frightened person facing a convincing scam gets an instant, correct, plain-language verdict they trust — under a defended false-positive budget (FPR ≤ 4%, per language) that cannot regress.
**Current focus:** Phase 2 — Single Source of Truth Detection Data (next)

## Current Position

Phase: 2 of 10 (Single Source of Truth Detection Data) — next to plan
Plan: Phase 1 complete (2/2 plans); Phase 2 not yet planned
Status: Phase 1 verified passed; ready to plan Phase 2
Last activity: 2026-07-20 — Phase 1 executed & verified (13/13 must-haves)

Progress: [█░░░░░░░░░] 10% (1 of 10 phases complete)

## Pending Human Step

- **Enable GitHub branch protection** (Phase 1, GATE-01 tail): mark the four CI checks required on `master`/`main` per `docs/branch-protection.md`. Until done, the gates run and fail PRs but do not yet *block* merge. Maintainer-only (Claude cannot mutate repo settings — locked decision D-01).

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

## Accumulated Context

### Decisions

Decisions are logged in PROJECT.md Key Decisions table.
Recent decisions affecting current work:

- Roadmap: Eval-gate sequenced FIRST (Phase 1) — the FPR safety net currently runs manually; every risky change this milestone depends on it as merge-blocking CI.
- Roadmap: Build order is data → logic → packaging (SSOT → calibration/ML → feeds → LLM → learning → backend → offline), per research dependency chain.
- Roadmap: CALIB split into Calibration & Corpus (P3) then Compact ML Signal (P4); BACKEND split into Postgres & Isolation (P8) then Stateless Ops (P9) for tighter, harness-verifiable phase goals.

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

Last session: 2026-07-20
Stopped at: Phase 1 (CI Eval-Gate Enforcement) executed and verified passed (13/13); ROADMAP/STATE/REQUIREMENTS updated. Next: plan Phase 2 (Single Source of Truth Detection Data).
Resume file: None
