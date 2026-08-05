# Roadmap: FraudSafe

## Milestones

- ✅ **v1.0 Hardened Production** — Phases 1–10 (+ inserted 3.1), shipped 2026-08-05 — [full archive](milestones/v1.0-ROADMAP.md)
- 📋 **Next milestone** — not yet defined; start with `/gsd:new-milestone`

## Phases

<details>
<summary>✅ v1.0 Hardened Production (Phases 1–10, incl. 3.1) — SHIPPED 2026-08-05</summary>

- [x] **Phase 1: CI Eval-Gate Enforcement** — the three harness gates became hard, merge-blocking CI checks (completed 2026-07-20)
- [x] **Phase 2: Comprehensive Single-Source Fraud Knowledge Engine** — one schema-validated fraud dataset (EN+HE) compiled to Python + JS, killing drift (completed 2026-07-20)
- [x] **Phase 3: Calibration & Corpus** — fitted, versioned thresholds; leakage-safe ≥500-case corpus; human-gated beta capture (completed 2026-07-21)
- [x] **Phase 3.1: App UX & Detection-Context Makeover** (INSERTED 2026-07-20) — alert policy, notification fixes, sender/intent context (completed 2026-07-21)
- [x] **Phase 4: Compact ML Signal** — calibrated, bounded, rule-corroborated ML signal (completed 2026-07-22)
- [x] **Phase 5: URL Threat Intelligence** — real signed URL feeds as weighted, freshness-decayed, off-critical-path signals (completed 2026-07-22)
- [x] **Phase 6: LLM Tier Hardening** — cached, budgeted, timed, circuit-broken cloud adjudication (completed 2026-07-23)
- [x] **Phase 7: Learning Loop & Community Feed** — human-gated, poisoning-resistant learning; honest k-anonymous aggregates (completed 2026-07-23)
- [x] **Phase 8: Postgres Backend & Multi-User Isolation** — Postgres behind `store.py`, migrated safely, tenant-scoped (completed 2026-07-26)
- [x] **Phase 9: Stateless API Tier & Ops** — singletons to Redis, structured logging, health probes (completed 2026-07-26)
- [x] **Phase 10: Offline-First Distribution & Accessibility** — signed on-device parity engine, version-pinned sync, native integration, WCAG 2.2 AA (completed 2026-08-05)

Full phase details (goals, requirements, success criteria, plan lists): `milestones/v1.0-ROADMAP.md`

</details>

## Progress

| Phase | Milestone | Plans Complete | Status | Completed |
|-------|-----------|----------------|--------|-----------|
| 1. CI Eval-Gate Enforcement | v1.0 | 2/2 | Complete | 2026-07-20 |
| 2. Single-Source Fraud Knowledge Engine | v1.0 | 9/9 | Complete | 2026-07-20 |
| 3. Calibration & Corpus | v1.0 | 8/8 | Complete | 2026-07-21 |
| 3.1 App UX & Detection-Context Makeover | v1.0 | 8/8 | Complete | 2026-07-21 |
| 4. Compact ML Signal | v1.0 | 6/6 | Complete | 2026-07-22 |
| 5. URL Threat Intelligence | v1.0 | 7/7 | Complete | 2026-07-22 |
| 6. LLM Tier Hardening | v1.0 | 6/6 | Complete | 2026-07-23 |
| 7. Learning Loop & Community Feed | v1.0 | 3/3 | Complete | 2026-07-23 |
| 8. Postgres Backend & Multi-User Isolation | v1.0 | 4/4 | Complete | 2026-07-26 |
| 9. Stateless API Tier & Ops | v1.0 | 3/3 | Complete | 2026-07-26 |
| 10. Offline-First Distribution & Accessibility | v1.0 | 0/0 (executed via PRs, no plan files) | Complete | 2026-08-05 |

**v1.0: 11/11 phases, 56/56 plans, 47/47 requirements. Shipped 2026-08-05.**
