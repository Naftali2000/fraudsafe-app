# Phase 3: Calibration & Corpus - Context

**Gathered:** 2026-07-20
**Status:** Ready for planning

<domain>
## Phase Boundary

Phase 3 turns two hand-tuned things into fitted, versioned, leakage-safe data:

1. **Calibration (CALIB-01):** `DANGER_T` / `CAUTION_T` (and, if it holds the budget, fusion weights) stop being code constants in `backend/detection/orchestrator.py` and become values *fitted* against the labeled corpus, stored in a versioned `calibration.yaml`.
2. **Versioning (CALIB-02):** every `Verdict` is stamped with the `ruleset_version` and `model_version` that produced it.
3. **Corpus (CALIB-05):** the eval corpus grows from **265 cases (201 EN / 64 HE)** to **≥500 human-confirmed EN+HE labeled cases**, split by campaign/template family, with time-based and novelty holdout slices — labels never derived solely from the current engine.

**Explicitly OUT of scope (Phase 4, do not build here):** the compact ML classifier (CALIB-03) and its bounded-additive fusion (CALIB-04). Phase 3 is thresholds + (maybe) weights + corpus + version stamping only.

**The governing constraint is unchanged and absolute:** after re-fitting, the harness must still pass EN & HE FPR ≤ 4% and every critical-family recall ≥ 95%, evaluated per language. A calibration that improves recall but blows FPR does not ship. Thresholds are being *fitted* here — that is the sanctioned way to change them; it is NOT a license to loosen the budget.
</domain>

<decisions>
## Implementation Decisions

### Corpus sourcing (user-directed: "look online for legitimate scam fraud databases and take it from there")

- **D-01 — Grow the corpus from REAL, human-labeled scam text in legitimate licensed public databases, mapped onto the FraudSafe family taxonomy by a human confirmer.** This is the honest reading of CALIB-05 ("human-confirmed, never derived solely from the current engine") and D-12. We ingest already-labeled real messages; we do not synthesize cases and call them confirmed, and we never let the current engine assign the ground-truth label.

- **D-02 — EN half: anchor on the Mendeley "SMS Phishing Dataset for Machine Learning and Pattern Recognition" (CC BY 4.0).** 5,971 messages, human-labeled: **638 smishing + 489 spam + 4,844 ham**. The *smishing* subset is real scam text that maps to our scam families; ham supplies benign hard-negatives. Supplement benign/ham from the UCI SMS Spam Collection if more benign volume is needed. **CC BY 4.0 requires attribution** → credit the source in `detection-data/LANDSCAPE.md` and/or a `NOTICE` file. **Do NOT bulk-ingest all ~6k messages** — sample to keep EN:HE balanced and per-family representative (see D-08 risk).

- **D-03 — HE half is hand-assembled from real reported Israeli campaigns; there is NO off-the-shelf Hebrew scam dataset.** Verified across Kaggle, HuggingFace, and academic sources — Hebrew is low-resource and no labeled scam/phishing corpus exists. Assemble HE cases by transcribing **real reported campaigns** with provenance:
  - **Israel National Cyber Directorate (INCD)** publications — already our catalog's source of record (they publish the exact impersonation mix Phase 2 encoded: Kvish 6 19.5%, banks/cards 12%, Israel Post 10%, Tax Authority 3.25%, El Al 3%; 31,657 phishing attacks blocked in 2025).
  - Press-documented Israeli campaigns (e.g. fake Home Front Command "shelter app," GOV.IL message-thread injection, IRGC panic texts).
  - Each case carries `provenance` + a source; reconstructed wording is **never** shown to a user as captured (D-12). This is manual curation, not a download — a real effort/time reality the plan must budget for.

- **D-04 — The "human confirmer" must be named, and family/channel labels are a human judgment.** Public-dataset labels are human-confirmed only at the coarse *scam / ham / smishing* level. Mapping each ingested case to a **specific FraudSafe family + channel** is a separate labeling decision that a human (the user or a designated reviewer) must confirm — the engine must not assign it. Scrub PII from benign/ham samples before they enter the repo (privacy is a core product promise; scam messages are the attacker's artifacts and are fine as-is).

### Claude's Discretion — recommended defaults for the three gray areas not selected for discussion (planner/researcher to confirm)

- **D-05 — What gets fitted (recommend: thresholds first, weights only if the budget holds).** Fit the two decision thresholds (`DANGER_T`, `CAUTION_T`) against the corpus first and keep the noisy-OR fusion weights fixed. Rationale: 500 cases is a small fit set and the per-language FPR budget is sacred — fewer knobs = less overfitting. Store fitted values in a versioned `calibration.yaml` **loaded at runtime, mirroring the Phase 2 `detection-data/` SSOT pattern** (compile step + drift gate so the fitted values can't silently drift from what ships). Per-signal weight fitting is a *stretch*, admissible only if it does not regress held-out FPR.

- **D-06 — Leakage-safe splitting (recommend).** Define a **campaign/template family** by shared template / URL / indicator signature and keep an entire family on one side of the train/holdout split — scam kits reuse templates, so a naive random split leaks and inflates the numbers (per the Phase 2 handoff warning). Add a **time-based** holdout (fit on older cases, validate on newer) and a **novelty** slice. Validate the FPR/recall budget on the **held-out** slice, not the fit set.

- **D-07 — Versioning scheme (recommend).** `ruleset_version` = version/content-hash of the `detection-data/` SSOT; `model_version` = version of `calibration.yaml`. They change independently, so two fields. Stamp both on the `Verdict` (schema field) and in the audit log; **never shown to end users** (no raw scores / versions in user-facing copy).

### Governing rules carried forward (from Phase 2 CONTEXT D-02, D-12, and the handoff)

- Never renegotiate the FPR budget to make a fit "work." If the fitted thresholds can't hold EN/HE FPR ≤ 4% with critical recall ≥ 95%, that is a signal about the corpus or the weights — fix those, don't loosen the gate.
- Aggregate metrics cannot prove equivalence; re-fitting is a scoring change, so diff a per-case behavioural profile before/after (handoff lesson #2).
- No research statistic (the INCD percentages, dollar figures) reaches a user. They are internal provenance only (D-12).
</decisions>

<canonical_refs>
## Canonical References

**Downstream agents (researcher, planner) MUST read these before planning or implementing.**

### Requirements & scope
- `.planning/REQUIREMENTS.md` — CALIB-01, CALIB-02, CALIB-05 (Phase 3); CALIB-03/04 are Phase 4 and must NOT be built here.
- `.planning/ROADMAP.md` §"Phase 3: Calibration & Corpus" — goal + 4 success criteria.
- `.planning/phases/02-comprehensive-single-source-fraud-knowledge-engine/02-CONTEXT.md` — D-02 (never touch thresholds outside calibration), D-12 (honesty/provenance) carry forward.

### The fraud catalog (source of record for families + the Israeli impersonation mix)
- `.planning/research/scam-landscape/00-CATALOG.md` — the reconciliation of record; the INCD impersonation percentages already live here.
- `detection-data/LANDSCAPE.md` — the coverage map; the 15 `planned-P3` families listed here are candidates the ≥500-case corpus is a prerequisite for.

### Current calibration + corpus code (what this phase replaces/extends)
- `backend/detection/orchestrator.py:20-35` — `DANGER_T = 0.62`, `CAUTION_T = 0.30`, `CRITICAL_WEIGHT = 0.40` (the hand-tuned constants to be fitted).
- `tests/corpus.py` — `SCAMS`, `BENIGN`, `RED_TEAM`, `CRITICAL_FAMILIES`, `all_cases()`; the `lang` field; where new cases land.
- `tests/eval_harness.py` — the budget gate the re-fit must still pass; `HE_GATE_MIN_CASES` auto-flip logic.
- `backend/schema.py` — `Verdict` model; where `ruleset_version` / `model_version` fields get added.

### External data sources (real, licensed) — verified 2026-07-20
- Mendeley SMS Phishing Dataset (CC BY 4.0), 638 smishing + 489 spam + 4,844 ham — `https://data.mendeley.com/datasets/f45bkkt8pr/1`. EN scam + benign anchor. **Attribution required.**
- UCI SMS Spam Collection — `https://archive.ics.uci.edu/dataset/228/sms+spam+collection`. Supplemental EN ham/spam.
- HuggingFace `ealvaradob/phishing-dataset` — aggregated phishing text/URL/email; secondary EN source (verify per-record license).
- Israel National Cyber Directorate (INCD) — the HE source of record for real reported campaigns and the impersonation mix (no downloadable corpus; transcribe with provenance).
- MAFAT Hebrew/Arabic NLP resource hub — `https://resources.nnlp-il.mafat.ai/` — lead for Hebrew NLP assets (not a scam dataset, but the place to check for one).

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- **The Phase 2 SSOT machinery** (`tools/compile_detection.py`, the `_generated/` targets, the CI drift gate) is the exact pattern to mirror for `calibration.yaml` → runtime: author data, compile, gate against drift. Reuse the discipline, don't reinvent it.
- **`tests/corpus.py`** already carries the `lang` field and per-family structure the corpus growth extends — new cases slot in with `lang` + `family_hint` + `provenance`.
- **`tests/eval_harness.py`** already reports EN/HE independently and auto-gates HE at `HE_GATE_MIN_CASES` — the re-fit validation harness already exists.

### Established Patterns
- Fitted values, like detection data, must be **read from a generated/compiled source at runtime**, never a hand-maintained shadow constant (Phase 2 D-03b). `calibration.yaml` should follow the same no-shadow-copy rule.
- Provenance on every example; reconstructed ≠ captured (D-12).

### Integration Points
- `orchestrator.py` reads the fitted thresholds (today: module constants) → change to load from the compiled calibration source.
- `schema.Verdict` gains `ruleset_version` + `model_version` (additive, like the Phase 2 `fraud_variant` field).
- `eval_harness.py` / a new calibration script consumes the campaign-split corpus and produces `calibration.yaml`.

</code_context>

<specifics>
## Specific Ideas

- The user's explicit direction: source the corpus from **legitimate scam/fraud databases found online**, then proceed. The research done during this discussion (2026-07-20) found EN is well-covered by CC BY 4.0 public datasets; HE has no off-the-shelf dataset and must be hand-assembled from real reported Israeli campaigns (INCD + press). This EN/HE asymmetry is the single biggest planning reality for the phase.
</specifics>

<deferred>
## Deferred Ideas

- **The 15 `planned-P3` families** (`crypto_investment_platform`, `forex_binary_options`, `address_poisoning`, `money_mule_reshipping`, … — full list in `detection-data/LANDSCAPE.md`). They are documented-not-built and depend on this phase's ≥500-case corpus to stay FPR-safe. Building them is downstream of the corpus, not part of the calibration/versioning work itself — sequence them after the corpus lands.
- **Per-signal fusion-weight fitting** — admissible as a stretch within D-05 only if held-out FPR does not regress; otherwise defer beyond the two-threshold fit.
- **The ML classifier (CALIB-03/04)** — Phase 4, explicitly not this phase.

</deferred>

---

*Phase: 3-Calibration & Corpus*
*Context gathered: 2026-07-20*
