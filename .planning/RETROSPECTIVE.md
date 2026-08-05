# Retrospective: FraudSafe

A living document, appended at each milestone close.

## Milestone: v1.0 — Hardened Production

**Shipped:** 2026-08-05
**Phases:** 11 | **Plans:** 56 | **Commits:** ~406 over 30 days (2026-07-07 → 2026-08-05)

### What Was Built

A working single-household demo became a mass-deployable, bilingual (EN/HE) scam-protection product: single-source detection knowledge compiled to both engines, fitted calibration, a bounded ML signal, live signed threat feeds, a governed LLM tier, a human-gated learning loop, Postgres/Redis production, and offline-first Android distribution with a WCAG 2.2 AA audit. Full inventory: `MILESTONES.md`, `milestones/v1.0-ROADMAP.md`.

### What Worked

- **Measure, do not reason.** Four "obviously correct" fixes were built and rejected on measurement in the final week alone (character-split join: 14.3% Hebrew FPR — 3.5× budget). The sacred, never-edited `eval_harness.py` plus per-language budgets made this reflexive.
- **"A gate is wired into a CI job in the same commit, or it is not a gate."** Coined after the audit found 16 suites running in no job while every check was green; `check_ci_coverage.py` now makes orphan suites a red build.
- **SSOT + deterministic compiler.** Python↔JS drift died structurally, and `parity_eval.mjs` turned the on-device faithful-subset claim from a promise into a per-push measurement.
- **PR-only master with five required checks** made every gate real; no approving-review requirement kept velocity.

### What Was Inefficient

- **Self-reported state drifted, repeatedly.** At one point the handoff, tracker, STATE.md, and progress bar gave four different completion figures. Fixed structurally only late: `check_requirements_coverage.py` (checkbox ↔ traceability agreement) and the handoff rewritten as a work queue.
- **The tuning corpus was written alongside the rules**, so its ~100% recall measured the loop, not the world. The independently-authored held-out ratchet (real recall 58.7%, FPR 18.9%) arrived in the final week; it should have existed from Phase 1.
- **Docs asserted external state confidently and wrongly** — a 404ing host in DEPLOY.md, a nonexistent GitHub Rulesets screen in the runbook, a privacy claim contradicted by live RDAP. Standing rule now: probe, don't read.
- **gsd-sdk state writes are unreliable on this repo** (progress clobbering in two different directions within one session, decimal-phase ID mangling). Every SDK write to STATE.md was hand-verified and usually hand-corrected.

### Patterns Established

- Per-language FPR budgets (≤ 4% EN and HE independently), enforced in CI, never regressed knowingly.
- Detection data edited only in `detection-data/*.yaml`, compiled by `tools/compile_detection.py`; `_generated/` is untouchable.
- Keep-last-good feed semantics with an `/api/health` `feeds.detail` string that names the actual blocker in words.
- Signed, version-pinned, downgrade-refusing bundles; the device trusts the pin, not the server; localStorage is not a trust boundary.
- Handoff as ordered work queue with a HISTORICAL banner below; state claims live in one place.

### Key Lessons

1. An eval corpus written alongside the rules measures fit. Hold out an independently-authored set, ratchet it, and let the ugly number stand until real work moves it.
2. A checkbox and its traceability row must agree — and a machine must check that they do.
3. Every claim about external state (a URL, a dashboard screen, an API shape) is a hypothesis with a cheap probe attached. Run the probe.
4. Bilingual products need bilingual budgets: a fix that is safe in English can be 3.5× over budget in Hebrew.

### Cost Observations

- Model mix: not tracked this milestone.
- Notable: the 2026-08-04 five-lens audit (business/security/detection/UI/investor + QA + meta-review) shipped six merged fixes in one evening — the densest value-per-session of the milestone.

## Cross-Milestone Trends

*(First milestone — trends begin when v1.1 closes.)*
