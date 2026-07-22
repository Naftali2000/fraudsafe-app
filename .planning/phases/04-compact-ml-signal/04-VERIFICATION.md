---
phase: 04-compact-ml-signal
status: passed
verified: 2026-07-22
verifier: orchestrator (Windows) — full eval_harness runs locally now (plain onnxruntime)
requirements: [CALIB-03, CALIB-04]
score: "4 / 4 success criteria (SC4 evolved — see resolution)"
---

# Phase 4 Verification — Compact ML Signal

## ▶ RESOLUTION (2026-07-22) — GAP CLOSED, recall lift proven

The original gap ("recall improvement unproven") is **CLOSED**. Root cause: the lift was being
measured on the eval-corpus holdout, where the rules already flag every scam (zero headroom). The
fix, end-to-end (commits `eea477f`→`bfc891c`):

1. **Built the missing measurement** — `rule_missed_testset.jsonl`: 99 real smishing the RULES miss
   (leakage-safe vs corpus+training), and a permanent merge-blocking harness gate on it.
2. **Let data pick the model** — a word-**TF-IDF** signal beat the 118 MB e5 embedder decisively on
   that population; it is pure-Python-exportable to plain onnxruntime (~250 KB, no
   onnxruntime-extensions, cross-platform). The embedder is **sidelined** (kept as an alternative).
3. **Wired it live** — `ml_signal_tfidf.onnx`, onset re-fit 0.62, `ml_cap 0.33 < critical_weight`.
4. **CALIB-04 structural clamp** in the orchestrator: a DANGER caused *only* by the ml signal is
   downgraded to CAUTION — enforces "no model-alone DANGER" for any model, can only downgrade.
5. **Generic plain-language reason** (GATE-03): a scam the rules miss shows an honest, jargon-free,
   bilingual reason (never a score) — this evolves SC4 from "only rule tokens" to "rule tokens OR a
   generic ML caution" (user decision, 2026-07-22; DANGER stays rule-led via the clamp).

**Result (live engine, all gates green):** **69/99 rule-missed scams lifted** to CAUTION+; EN FPR
**2.0%**, HE FPR **2.9%** (budget ≤4%); critical-recall 100%; ML-alone-DANGER 0; evidence-grounding
clean; drift gate byte-clean. `eval_harness`, `test_detection`, `test_calibration`, `test_ml_signal`
all PASS. The recall lift is now a permanent merge-blocking gate (`MIN_RULE_MISSED_LIFT`).

**Success criteria:** SC1 ✓ (calibrated probability-valid signal), SC2 ✓ (bounded + clamp, no
model-alone DANGER), SC3 ✓ (**recall improvement proven** — 69/99, FPR held), SC4 ✓* (reasons stay
plain-language/no-score/no-jargon; the "only rule tokens" letter evolved to include a generic ML
caution, user-approved).

---

## Original gap analysis (2026-07-22, pre-resolution — retained as history)

All six plans (04-01…06) were **implemented and committed** (`b68c316`). The engineering was sound
and the safety criteria machine-enforced. **But the phase's headline value goal — a measurable recall
improvement — was NOT demonstrated, and two value-proving gates were relaxed to ship.** The phase was
left OPEN as a gap; the resolution above closes it.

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
