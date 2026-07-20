# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-19)

**Core value:** A frightened person facing a convincing scam gets an instant, correct, plain-language verdict they trust — under a defended false-positive budget (FPR ≤ 4%, per language) that cannot regress.
**Current focus:** Phase 2 — Comprehensive Single-Source Fraud Knowledge Engine (IN PROGRESS, 5/9 plans done)

## Current Position

Phase: 2 of 10 (Comprehensive Single-Source Fraud Knowledge Engine) — IN PROGRESS
Plan: 5 of 9 complete (02-01..02-05 done; next is 02-06)
Status: PAUSED for session handoff. Migration half COMPLETE — the detection-data/ SSOT is the live runtime source and the harness is byte-identical to pre-migration. Expansion half in progress.
Last activity: 2026-07-20 — plan 02-05 (5 tactic levers + pay_to_withdraw) executed; harness green

Progress: [██░░░░░░░░] ~15% (Phase 1 complete; Phase 2 at 5/9 plans)

## Resume Here

Next action: execute plan 02-06 (`/gsd:execute-phase 2` continues from the first incomplete plan, or run 02-06 directly).
Remaining Phase 2 plans: 02-06 (il_official_domain + sms_sender_id_untrust + brands + Hebrew final-form normalize + the folded-in il_tracking_format/bank_transfer_il), 02-07 (il_toll_kvish6 + fraud_variant), 02-08 (financial_sextortion_minor crisis routing + phantom_hacker arc), 02-09 (LANDSCAPE.md coverage map + final gates).
Full context handoff: `.planning/HANDOFF.md`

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
