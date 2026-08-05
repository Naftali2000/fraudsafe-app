# Phase 3: Calibration & Corpus - Context

**Gathered:** 2026-07-20
**Status:** Ready for planning

<domain>
## Phase Boundary

Phase 3 turns hand-tuned constants into fitted, versioned, leakage-safe data, and stands up the mechanism that grows the corpus from real traffic:

1. **Calibration (CALIB-01):** `DANGER_T` / `CAUTION_T` (and, if it holds the budget, fusion weights) stop being code constants in `backend/detection/orchestrator.py` and become values *fitted* against the labeled corpus, stored in a versioned `calibration.yaml`.
2. **Versioning (CALIB-02):** every `Verdict` is stamped with the `ruleset_version` and `model_version` that produced it.
3. **Corpus (CALIB-05):** the eval corpus grows from **265 cases (201 EN / 64 HE)** to **≥500 human-confirmed EN+HE labeled cases**, split by campaign/template family, with time-based and novelty holdout slices — labels never derived solely from the current engine. **HE stays at its current ~64 (user decision 2026-07-20: "keep what we have for the Hebrew, train as we go"); the ≥500 is EN-carried (EN → ~436). The EN:HE imbalance is a deliberate, accepted deferral — the Hebrew slice grows via the LEARN-01 beta-capture pipeline as real HE traffic arrives.**
4. **Beta-capture foundation (NEW — user-directed 2026-07-20, pulls LEARN-01 forward):** a consented capture → encrypted review queue → human-confirmed → corpus-export pipeline, so real messages seen during beta grow the corpus. This is the *foundation* the Phase 7 continuous-learning loop later extends — same substrate, not a throwaway.

**Explicitly OUT of scope (later phases, do NOT build here):**
- The compact ML classifier (CALIB-03) + bounded-additive fusion (CALIB-04) → **Phase 4**.
- Automated ruleset promotion, multi-reporter weight-corroboration, coordinated-burst dedup, k-anonymous community aggregates (**LEARN-02/03/04/05**) → **Phase 7**. Phase 3 builds the human-gated capture substrate ONLY; no report may move a detection weight or enter the shipping model automatically.

**The governing constraint is unchanged and absolute:** after re-fitting, the harness must still pass EN & HE FPR ≤ 4% and every critical-family recall ≥ 95%, per language. Fitting thresholds is the sanctioned way to change them; it is NOT a license to loosen the budget.
</domain>

<decisions>
## Implementation Decisions

### A. Corpus sourcing (user-directed: "look online for legitimate scam fraud databases … find as much online for use as possible")

Deep research on 2026-07-20 (documented in DISCUSSION-LOG) established a clear EN/HE asymmetry: **English is abundant and licensed; Hebrew has no off-the-shelf dataset anywhere** (verified across Kaggle, HuggingFace, academia, and SpamShield's 23-language list — Hebrew is not among them).

- **D-01 — Grow the corpus from REAL, human-labeled scam text, mapped onto the FraudSafe family taxonomy by a human confirmer.** Honest reading of CALIB-05 ("human-confirmed, never derived solely from the current engine") + D-12. We ingest already-labeled real messages and/or human-confirm captured ones; we never let the current engine assign the ground-truth label.

- **D-02 — EN sources (real, licensed):**
  - **SMS:** Mendeley "SMS Phishing Dataset for ML and Pattern Recognition" — **CC BY 4.0**, 638 smishing + 489 spam + 4,844 ham. The *smishing* subset is real scam text; ham gives benign hard-negatives. Anchor source.
  - **SMS (supplemental):** UCI SMS Spam Collection — more ham/spam volume.
  - **SpamShield and Nazario/MeAJOR were dropped 2026-07-20** for commercial-licensing reasons (the product is for-profit, so only directly-verified CC BY 4.0 sources are committed — SpamShield's CC BY 4.0 is only secondarily attested and it aggregates community datasets whose individual licenses aren't clear; Nazario states no commercial license). The email channel they'd have covered is deferred to the beta-captured corpus.
  - **CC BY 4.0 requires attribution** → credit sources in `detection-data/LANDSCAPE.md` and/or a `NOTICE` file. **Do NOT bulk-ingest** — sample to hold per-family representativeness (the EN:HE imbalance is now an accepted deferral — HE grows via capture, see D-03; risk note under D-05-fit).

- **D-03 — HE stays as-is; growth is capture-driven (REVISED 2026-07-20).** No Hebrew scam dataset exists anywhere; rather than a large hand-curation, the user chose to keep the current ~64 HE cases and grow the slice via the LEARN-01 beta-capture pipeline ("train as we go"). The existing HE cases keep their provenance; the documented sources below remain the provenance record for them (and for any minimal fit-insurance buffer):
  - **Israel Post** publishes actual fake-SMS examples on its official phishing-warning pages (israelpost.co.il) — authoritative, citable.
  - **gov.il / Israel Police** page on Israel-Post SMS impersonation — official examples.
  - **Israel Tax Authority** phishing warnings (and reputable secondary coverage) with documented example wording.
  - **Ynet / ICE** and similar consumer coverage showing real scam SMS text/screenshots.
  - **INCD** — source of record for the impersonation mix (Kvish 6 19.5%, banks 12%, Israel Post 10%, Tax Authority 3.25%, El Al 3%; report to the 119 hotline). No downloadable corpus.
  - Each HE case carries `provenance` + a source URL; reconstructed wording is **never** shown to a user as captured (D-12). The large hand-curation is DROPPED (user decision 2026-07-20) — HE grows via beta-capture; only a minimal HE-benign fit-insurance buffer (≤ ~50 total) may be added if the n=35 FPR knife-edge needs slack.

- **D-04 — The "human confirmer" is named, and family/channel labels are a human judgment.** Public-dataset labels are human-confirmed only at the coarse scam/ham/smishing level; mapping each case to a **specific FraudSafe family + channel** is a separate labeling decision a human (the user or a designated reviewer) confirms — never the engine. Scrub PII from benign/ham samples before they enter the repo (privacy is a core promise; scam artifacts like the scammer's URL/phone are the signal and stay).

### B. Beta capture → continuous learning (user-directed: "both beta learning and continuous learning as the product grows — take the best path")

**The chosen path: build the shared human-gated capture substrate in Phase 3; layer the automated learning on top in Phase 7.** The review-queue/labeling/export substrate serves beta corpus-growth now AND is exactly what the Phase 7 loop plugs into later — one foundation, extended, not rebuilt.

- **D-05 — Phase 3 delivers the capture substrate (pulls LEARN-01 forward, in service of CALIB-05):**
  1. **Consent (external testers are in scope):** an explicit, revocable opt-in, separate from the core protection consent — "allow flagged messages to be reviewed and possibly added to the training set." A tester consented to protect their device, not to donate data, so the training-capture consent is its own affirmative step. No capture without it.
  2. **Capture:** on `/api/report`, `/api/feedback`, or an explicit "add to training" action, enqueue `{message, engine_verdict (SUGGESTION only), channel, lang, device_pseudonym, timestamp}` into an **encrypted pending-review store** (reuse `store.py` Fernet-at-rest). NOT the corpus.
  3. **Human review gate = the poisoning defense:** nothing enters the corpus without the reviewer's per-case confirmation. A malicious tester can flood the queue but cannot reach the corpus. Add submission **rate-limiting + queue caps** (reuse `security.LIMITER`) so the queue itself can't be DoS'd. The engine verdict only *pre-fills* a suggestion to speed review; it is never auto-accepted as ground truth (CALIB-05).
  4. **PII scrub on capture:** strip the recipient-side PII (the tester's name, their contacts' numbers) from benign content; keep the scam artifacts (the scammer's URL/phone/wallet) which are the detection signal.
  5. **Export:** confirmed cases → `tests/corpus.py` format with `lang`, `family_hint`, `provenance: beta-confirmed`, source pseudonym + capture date. The capture date feeds CALIB-05's **time-based** holdout; the dedup/cluster id feeds the **campaign/template-family** split.
  6. **Design for Phase 7 extension:** shape the queue + case schema so Phase 7's automated promotion, multi-reporter corroboration, and k-anon aggregates attach without a rewrite.

- **D-06 — Phase 7 owns the automation (NOT built here):** automated candidate-ruleset promotion (LEARN-02 full), multi-distinct-reporter corroboration before any weight moves + coordinated-burst dedup by device+indicator (LEARN-03), and salted-hash k-anonymous community aggregates (LEARN-04/05). These need a reporter base (scale) to be meaningful and are a security boundary — premature/rushed here. `adaptive.py`'s existing runtime weight-learning stays as-is; Phase 3 does not touch it and does not let any report auto-move a weight.

### C. Claude's Discretion — recommended defaults for the calibration mechanics (planner/researcher to confirm)

- **D-07 — What gets fitted (recommend: fit the THREE decision thresholds; hold fusion weights as a versioned scalar).** Research (03-RESEARCH.md) corrected this from "two thresholds": measuring the live engine, **9 of 64 critical-family detections reach DANGER only via the `CRITICAL_WEIGHT = 0.40` critical floor, not by clearing `DANGER_T`** — so `CRITICAL_WEIGHT` is a third operating-point threshold and must move into `calibration.yaml` alongside `DANGER_T` and `CAUTION_T` (all three live in `orchestrator.py` today). Fit all three by **constrained operating-point selection** — the score is a noisy-OR fusion, not a probability, so Platt/isotonic calibration does NOT apply here (that's the Phase 4 ML head). The corpus yields only ~91 distinct fused scores → an exhaustive **stdlib** grid search finds every achievable operating point; **add no numpy/sklearn/datasketch.** Per-signal fusion-weight fitting stays deferred; satisfy CALIB-01's "fusion weights" clause with a versioned held `fusion_scale = 1.0` scalar (honoring the small-corpus / sacred-budget logic). Store fitted values in a versioned `calibration.yaml` **loaded at runtime, mirroring the Phase 2 `detection-data/` SSOT pattern** (compile step + drift gate, no shadow constant).
- **D-08 — Leakage-safe splitting.** Define a **campaign/template family** by shared template / URL / indicator signature; keep a whole family on one side of the split (scam kits reuse templates → naive random split leaks and inflates numbers, per the Phase 2 handoff). Add a **time-based** holdout (fit older, validate newer) and a **novelty** slice. Validate the budget on the **held-out** slice, not the fit set. Beta-captured near-duplicates cluster into one family so many testers reporting one campaign can't leak across the split.
- **D-09 — Versioning.** `ruleset_version` = version/content-hash of the `detection-data/` SSOT; `model_version` = version of `calibration.yaml` (they change independently → two fields). Stamp both on the `Verdict` (schema field, additive like `fraud_variant`) + audit log; **never shown to end users** (no raw scores/versions in user copy).

### Governing rules carried forward (Phase 2 CONTEXT D-02/D-12 + the handoff)
- Never renegotiate the FPR budget to make a fit "work." If fitted thresholds can't hold EN/HE FPR ≤ 4% at critical recall ≥ 95%, fix the corpus or weights — don't loosen the gate.
- Aggregate metrics can't prove equivalence; re-fitting is a scoring change → diff a per-case behavioural profile before/after (handoff lesson #2).
- No research statistic (INCD percentages, dollar figures) reaches a user — internal provenance only (D-12).
</decisions>

<canonical_refs>
## Canonical References

**Downstream agents (researcher, planner) MUST read these before planning or implementing.**

### Requirements & scope
- `.planning/REQUIREMENTS.md` — CALIB-01, CALIB-02, CALIB-05 (Phase 3). CALIB-03/04 are Phase 4; **LEARN-01 is pulled forward into Phase 3 as the capture substrate, LEARN-02/03/04/05 stay Phase 7** — do NOT build the automated loop here.
- `.planning/ROADMAP.md` §"Phase 3" (goal + criteria) and §"Phase 7: Learning Loop & Community Feed" (the automation this phase's substrate feeds).
- `.planning/phases/02-comprehensive-single-source-fraud-knowledge-engine/02-CONTEXT.md` — D-02 (thresholds only via calibration), D-12 (honesty/provenance) carry forward.

### The fraud catalog (families + the Israeli impersonation mix)
- `.planning/research/scam-landscape/00-CATALOG.md` — reconciliation of record.
- `detection-data/LANDSCAPE.md` — coverage map; the 15 `planned-P3` families the ≥500 corpus is a prerequisite for.

### Current calibration + corpus + learning code (what this phase fits / extends / must NOT auto-touch)
- `backend/detection/orchestrator.py:20-35` — `DANGER_T = 0.62`, `CAUTION_T = 0.30`, `CRITICAL_WEIGHT = 0.40` (hand-tuned constants to fit).
- `tests/corpus.py` — `SCAMS`, `BENIGN`, `RED_TEAM`, `CRITICAL_FAMILIES`, `all_cases()`, the `lang` field; where cases land.
- `tests/eval_harness.py` — the budget gate the re-fit must still pass; `HE_GATE_MIN_CASES` auto-flip.
- `backend/schema.py` — `Verdict`; where `ruleset_version` / `model_version` fields get added.
- `backend/main.py:186-207` — `/api/report` + `/api/feedback` endpoints (the consented capture hooks).
- `backend/store.py` (`add_report`, `REPORT_FILE`, Fernet-at-rest) — the persistence pattern the review queue reuses.
- `backend/detection/adaptive.py` — existing runtime weight-learning (`ingest_report`, `ingest_feedback`, `observe`). **Phase 3 must NOT let capture auto-move these weights** — that is Phase 7.
- `backend/security.py` (`LIMITER`) — rate-limiting reused for queue-flood protection.

### External data sources (real, licensed) — verified 2026-07-20
- Mendeley SMS Phishing Dataset (CC BY 4.0) — `https://data.mendeley.com/datasets/f45bkkt8pr/1` (638 smishing + 489 spam + 4,844 ham). **Attribution required.**
- UCI SMS Spam Collection — `https://archive.ics.uci.edu/dataset/228/sms+spam+collection`.
- ~~SpamShield / Nazario / MeAJOR~~ — **DROPPED 2026-07-20 for commercial-licensing reasons** (product is for-profit; only directly-verified CC BY 4.0 sources committed). EN = Mendeley + UCI only.
- HE (no dataset — cite per case): Israel Post phishing pages (israelpost.co.il), gov.il/Israel Police Israel-Post SMS impersonation page, Israel Tax Authority warnings, Ynet/ICE consumer coverage, INCD (impersonation mix + 119 hotline).
- MAFAT Hebrew/Arabic NLP hub — `https://resources.nnlp-il.mafat.ai/` — lead to re-check for any Hebrew asset (not currently a scam dataset).

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- **The Phase 2 SSOT machinery** (`tools/compile_detection.py`, `_generated/`, the CI drift gate) is the exact pattern to mirror for `calibration.yaml` → runtime: author data, compile, gate drift.
- **`/api/report` + `/api/feedback` + `store.add_report`** already carry a human judgment and are consented — the capture pipeline builds on them rather than siphoning all traffic.
- **`store.py` Fernet-at-rest + `security.LIMITER`** give encrypted persistence + rate-limiting for the review queue for free.
- **`tests/corpus.py`** already carries `lang` + per-family structure; **`eval_harness.py`** already reports EN/HE independently and auto-gates HE.

### Established Patterns
- Fitted values, like detection data, must be **read from a compiled source at runtime** — no hand-maintained shadow constant (Phase 2 D-03b). `calibration.yaml` follows the same no-shadow rule.
- Provenance on every example; reconstructed ≠ captured (D-12).
- Report/feedback → `adaptive.py` weights is RUNTIME learning; it is **separate** from the eval corpus and must not become its label source.

### Integration Points
- `orchestrator.py` reads thresholds → change from module constants to the compiled calibration source.
- `schema.Verdict` gains `ruleset_version` + `model_version` (additive).
- `/api/report`/`/api/feedback` (+ a new capture/consent path) → encrypted review queue → human confirm → `tests/corpus.py` export.

</code_context>

<specifics>
## Specific Ideas

- User's explicit direction (2026-07-20): (1) source the corpus from legitimate online scam databases — done, EN abundant / HE hand-assembled; (2) as the app is beta-tested by **external testers**, learn from received messages to grow the corpus; (3) support **both** beta learning now **and** continuous learning as the product grows — "take the best path." Best path chosen: shared human-gated capture substrate in Phase 3 (serves the corpus + is the Phase 7 foundation), automated learning layered on in Phase 7.
- The EN/HE asymmetry (EN downloadable, HE hand-curated) is the dominant corpus-sourcing reality.
- The human review gate doubles as the corpus poisoning-defense for untrusted external testers — no case enters the corpus without per-case confirmation.
</specifics>

<deferred>
## Deferred Ideas

- **Phase 7 continuous-learning automation (LEARN-02/03/04/05):** automated candidate-ruleset promotion, multi-reporter weight-corroboration + coordinated-burst dedup, k-anonymous salted-hash community aggregates. Built on the Phase 3 capture substrate once a reporter base exists. This is the "continuous learning as the product grows" half.
- **The 15 `planned-P3` families** (`detection-data/LANDSCAPE.md`) — documented-not-built; depend on the ≥500 corpus. Promote after the corpus lands.
- **Per-signal fusion-weight fitting** — stretch within D-07, only if held-out FPR holds.
- **The ML classifier (CALIB-03/04)** — Phase 4.

</deferred>

---

*Phase: 3-Calibration & Corpus*
*Context gathered: 2026-07-20*
