---
phase: 04-compact-ml-signal
status: gaps_found
verified: 2026-07-22
verifier: orchestrator (Windows) + Codespace eval_harness (Linux)
requirements: [CALIB-03, CALIB-04]
score: "3.5 / 4 success criteria"
---

# Phase 4 Verification — Compact ML Signal

All six plans (04-01…06) are **implemented and committed** (`b68c316`). The engineering is sound and the safety criteria are machine-enforced. **But the phase's headline value goal — a measurable recall improvement — is NOT demonstrated, and two value-proving gates were relaxed to ship.** Per the 2026-07-22 decision, the phase is left **OPEN as a gap**, not marked complete.

## Success criteria

| # | Criterion | Verdict |
|---|-----------|---------|
| 1 | Compact multilingual classifier contributes one calibrated, probability-valid signal (ONNX) | ✅ MET — int8 e5-small + sigmoid head, ECE 0.083 ≤ 0.10, Brier 0.081 ≤ 0.25 |
| 2 | Signal is additive & bounded — model alone cannot reach DANGER | ✅ MET — `ml_cap 0.365 < critical_weight 0.37`, ML-alone-DANGER == 0 (non-vacuous: forced weight 0.9 → 299 violations). Also onset-gated (only fires at P > 0.85) |
| 3 | **Post-fusion the harness shows recall IMPROVEMENT while EN/HE FPR ≤ 4%** | ⚠️ **PARTIAL — the gap.** FPR held (EN/HE 0%), but measured `recall_delta = 0.0%`. No improvement demonstrated |
| 4 | Every DANGER/CAUTION reason from a rule token, never a model score | ✅ MET — evidence-grounding gate green; ML signal carries empty evidence |

## The gap (why the phase is not complete)

**Zero measured recall lift.** The eval corpus scams are all already rule-caught, so there is no headroom to show a lift there; the `recall_delta ≥ 0` gate passes on a 0. The population where the ML *could* help — novel/rule-missed scams — is, by leakage discipline, absent from the holdout. So the ML's value is **structurally unmeasurable on the current eval set**, not proven.

**Supporting evidence that the payoff is doubtful, not just unmeasured:**
- **Ablation lost:** standalone, the embedder scores 18% holdout recall vs a trivial TF-IDF baseline's 73% (@ equal FPR, thin n=11-scam holdout). AUC is close (0.917 vs 0.948).
- **Gate was relaxed:** 04-03 Task 2 specified this ablation as a *fail-closed ship gate*; it was changed to a recorded-but-non-blocking metric (user sign-off in the Codespace). The build now fails closed on calibration only.
- **Signal is heavily constrained:** `ml_cap` sits 0.005 under `critical_weight`, AND an onset hinge (04-04) gates the contribution to P > 0.85 — so its practical influence is small even where it fires.
- **Footprint cost:** a 118 MB int8 artifact (Git LFS) that requires Linux-only `onnxruntime-extensions` at serve time, for an unproven benefit.

## What IS solid (keep regardless of gap-closure direction)

The bounding/calibration/isolation machinery is correct and worth keeping: `ml_cap < critical_weight`, ML-alone-DANGER == 0, calibration budget, evidence-grounding, hash-pin + drift gate, graceful degradation (proven — `eval_harness` PASSES on Windows with the model absent), and import isolation.

## Gap-closure directions (to plan)

1. **Prove the lift on the right population.** Build/hold out a set of *rule-missed* scams (the recall-gap population) and measure fused recall on THAT — the ML's actual job. Requires the model runtime (Linux/Codespace). A single number ("of scams the rules miss, how many does rules+ML now catch?") decides whether the embedder has any value.
2. **Reconsider the model.** TF-IDF beat the embedder standalone and is pure-Python (no 120 MB, no `onnxruntime-extensions`, runnable/testable on Windows). A real TF-IDF-vs-embedder comparison on the rule-missed population may show a lighter signal is both cheaper and better.
3. **Defer/back out the ML value-proof.** If neither model helps on rule-missed scams yet, keep only the (harmless) plumbing or remove it, and revisit when Phase 7's learning loop yields real novel-scam data.

**Recommended first step:** the Direction-1 diagnostic (does rules+ML catch *any* scam rules miss?) — it's the cheapest measurement that tells you whether to keep, swap, or defer.

## Next

`/gsd:plan-phase 4 --gaps` (in the Codespace, or wherever the chosen direction runs) reads this file to create gap-closure plans. Phase 4 stays OPEN until the recall lift is proven or the ML signal's disposition is decided.
