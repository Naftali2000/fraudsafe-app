# Phase 3: Calibration & Corpus - Research

**Researched:** 2026-07-20
**Domain:** Offline deterministic threshold calibration under a hard per-language FPR budget; leakage-safe corpus construction; a consent-gated human-review capture substrate.
**Confidence:** HIGH on codebase-grounded architecture and the measured score distribution; MEDIUM on the specific fitting-method recommendations (established statistical practice, tagged `[ASSUMED]`, but grounded in the real, measured corpus behaviour).

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions

**A. Corpus sourcing** *(user-directed; sourcing is CLOSED — do NOT re-research where data comes from)*
- **D-01** — Grow the corpus from REAL, human-labeled scam text, mapped onto the FraudSafe family taxonomy by a **human confirmer**. The current engine may SUGGEST a label; it never assigns the ground-truth label.
- **D-02** — EN sources (real, licensed): Mendeley "SMS Phishing Dataset" (**CC BY 4.0**, 638 smishing + 489 spam + 4,844 ham — anchor); UCI SMS Spam Collection (supplemental ham/spam); SpamShield (**CC BY 4.0**, 149K/23 langs — use the **real-sourced English/Arabic portion only; the ~20% synthetic rows are model-derived and MUST NOT be used as ground truth**, CALIB-05 forbids it); Nazario + MeAJOR + aggregated email sets (verify per-source license). **(SUPERSEDED 2026-07-20: SpamShield + Nazario dropped for commercial-licensing; EN = Mendeley + UCI only.)** **CC BY 4.0 requires attribution** (credit in `detection-data/LANDSCAPE.md` and/or a `NOTICE` file). **Do NOT bulk-ingest — sample** to hold EN:HE balance and per-family representativeness.
- **D-03** — HE sources (no dataset exists anywhere; hand-assemble with provenance): Israel Post phishing pages, gov.il / Israel Police impersonation page, Israel Tax Authority warnings, Ynet/ICE coverage, INCD impersonation mix. Each HE case carries `provenance` + source URL; reconstructed wording is **never** shown to a user as captured (D-12). Manual curation is a real budgeted cost.
- **D-04** — The human confirmer is named; **family + channel labels are a human judgment**, never the engine's. Scrub PII from benign/ham before it enters the repo; scam artifacts (scammer URL/phone/wallet) are the signal and stay.

**B. Beta capture → continuous learning**
- **D-05** — Phase 3 delivers the **capture substrate** (pulls LEARN-01 forward, in service of CALIB-05): (1) explicit, revocable **opt-in consent** separate from core-protection consent; (2) capture on `/api/report`, `/api/feedback`, or an explicit "add to training" action → **encrypted pending-review store** (reuse `store.py` Fernet-at-rest), NOT the corpus; (3) **human review gate = the poisoning defense** — nothing enters the corpus without per-case confirmation; add rate-limiting + queue caps (reuse `security.LIMITER`); engine verdict only *pre-fills* a suggestion; (4) **PII scrub on capture**; (5) **export** confirmed cases → `tests/corpus.py` with `lang`, `family_hint`, `provenance: beta-confirmed`, source pseudonym + capture date (feeds the time-based holdout and the campaign-family split); (6) **shape the schema so Phase 7 attaches without a rewrite**.
- **D-06** — Phase 7 owns the automation (NOT built here): LEARN-02 promotion, LEARN-03 multi-reporter corroboration + burst dedup, LEARN-04/05 k-anon aggregates. **`adaptive.py`'s runtime weight-learning stays as-is; Phase 3 does not touch it and lets no report auto-move a weight.**

**C. Calibration mechanics** *(Claude's discretion; recommended defaults — researcher/planner to confirm; this research confirms them)*
- **D-07** — Fit the two thresholds (`DANGER_T`, `CAUTION_T`) first, **hold** noisy-OR fusion weights. Store fitted values in a versioned `calibration.yaml` loaded at runtime, **mirroring the Phase 2 `detection-data/` SSOT pattern** (compile step + drift gate, no shadow constant). Per-signal weight fitting is a **stretch**, admissible only if held-out FPR does not regress.
- **D-08** — Leakage-safe splitting: define a **campaign/template family** by shared template / URL / indicator signature; keep a whole family on one side. Add a **time-based** holdout (fit older, validate newer) and a **novelty** slice. **Validate the budget on the held-out slice, not the fit set.** Beta near-duplicates cluster into one family.
- **D-09** — Versioning: `ruleset_version` = version/content-hash of the `detection-data/` SSOT; `model_version` = version of `calibration.yaml` (two independent fields). Stamp both on the `Verdict` (schema field, additive like `fraud_variant`) + audit log; **never shown to end users**.

**Governing rules (carried forward, ABSOLUTE):**
- Never renegotiate the FPR budget to make a fit "work." EN & HE FPR ≤ 4% at critical-recall ≥ 95%, **per language**, is a HARD constraint. If a fit can't hold it, fix the corpus or weights — don't loosen the gate.
- Aggregate metrics can't prove equivalence; re-fitting is a scoring change → **diff a per-case behavioural profile before/after** (handoff lesson #2).
- No research statistic (INCD %, dollar figures) reaches a user — internal provenance only (D-12).

### Claude's Discretion
- D-07, D-08, D-09 mechanics (form of the fit, the split, the version scheme) are delegated to research/planning to confirm. This document confirms them with concrete, deterministic, stdlib recommendations.

### Deferred Ideas (OUT OF SCOPE)
- **Phase 7 automation** (LEARN-02/03/04/05): auto promotion, multi-reporter corroboration + burst dedup, k-anon salted-hash aggregates. Build on this substrate later.
- **The 15 `planned-P3` families** (`detection-data/LANDSCAPE.md`): documented-not-built; the ≥500 corpus is their prerequisite. **Promote AFTER the corpus lands** (a separate concern from growing the corpus).
- **Per-signal fusion-weight fitting** — stretch within D-07.
- **The ML classifier (CALIB-03/04)** — Phase 4.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| **CALIB-01** | Fusion weights & DANGER_T/CAUTION_T fitted vs the eval corpus, stored as versioned `calibration.yaml`, not hand-tuned constants. | Architecture Patterns §Calibration-as-SSOT + §Constrained operating-point fit. Recommendation: actively fit the **three** fusion constants that live in `orchestrator.py` (`DANGER_T`, `CAUTION_T`, and — newly surfaced — `CRITICAL_WEIGHT`), hold per-signal weights; **all** fusion parameters move into `calibration.yaml` so CALIB-01's "fusion weights … fitted [and] stored" is satisfied by the architecture even though only thresholds actively move this phase. |
| **CALIB-02** | Every verdict stamped with `ruleset_version` + `model_version`. | §Version stamping — deterministic content-hashes computed at compile time, emitted as generated constants, added as additive nullable `Verdict` fields, ride into the audit log for free via `store.add_log`, gated out of user-facing copy. |
| **CALIB-05** | Corpus ≥500 human-confirmed EN+HE, per family + channel, campaign/template-family split + time-based + novelty holdout, labels never engine-derived. | §Leakage-safe splitting + §Corpus ingestion. Concrete campaign-clustering (shingle-Jaccard + shared-indicator union-find, reusing `adaptive._indicators`), grouped K-fold + reserved time/novelty holdouts, provenance schema extension to `corpus.py`, the HE-hand-curation bottleneck math. |
| **LEARN-01** | Reports land in a review queue; no report auto-updates the shipping model. | §Capture → review-queue → corpus pipeline. Consent-gated, rate-limited, Fernet-encrypted `review_queue.json`; engine verdict as SUGGESTION only; human per-case confirm; export a deliberate git-committed step; schema shaped for Phase 7; `adaptive.py` untouched. |
</phase_requirements>

## Summary

Phase 3 has two intertwined deliverables and one absolute constraint. The deliverables: (1) turn three hand-tuned fusion constants in `orchestrator.py` into **fitted, versioned values in `calibration.yaml`** loaded at runtime through the exact same compile-and-drift-gate machinery Phase 2 built for detection data; and (2) stand up a **consent-gated, human-reviewed capture pipeline** that grows the eval corpus from beta traffic and public datasets without ever letting the engine label its own ground truth or a report auto-move a shipping weight. The absolute constraint: after any re-fit, the harness must still prove **EN & HE FPR ≤ 4% at critical-recall ≥ 95%, per language**, on a **held-out** slice.

Two findings measured directly against the running engine shape everything. First, the "score" the thresholds operate on is a **noisy-OR fusion of hand-authored signal weights, not a probability** — so probability calibration (Platt/isotonic) does *not* belong here (it belongs to the Phase 4 ML head, CALIB-03). The right tool is **constrained operating-point selection**: the corpus produces only **91 distinct fused scores**, so an exhaustive, deterministic grid over data-driven cutpoints in pure stdlib finds every achievable operating point — no numpy, no sklearn, no continuous optimizer. Second, the current thresholds sit in a **razor-thin window** (the highest benign EN score is 0.28 against a 0.30 caution line) and **9 of 64 critical-family detections reach DANGER only because of the `CRITICAL_WEIGHT=0.40` floor**, not because their fused score clears 0.62. That makes `CRITICAL_WEIGHT` a *third, load-bearing threshold* that must be fit/held and versioned alongside the two named ones — a fact D-07 does not name but the data forces.

The corpus reality is asymmetric and small. It is **265 cases today (201 EN / 64 HE; 141 benign / 124 scam; 36 scam families; 12 critical)**. English can be sampled from licensed datasets; **Hebrew must be hand-curated** and is the schedule-critical bottleneck. At 35 HE benign cases the 4% FPR budget tolerates exactly **one** false positive — so growing the HE benign set is the single highest-leverage task, and the split/fit design must respect that a 500-case corpus split three ways (group / time / novelty) leaves per-family holdout recall statistically coarse.

**Primary recommendation:** Fit `{caution_t, danger_t, critical_weight}` with a deterministic, stdlib, constrained grid search over the 91 observed cutpoints; select the **feasible maximum-margin** operating point using **campaign-grouped K-fold cross-validation** for statistical power, then confirm the budget on **reserved time-based and novelty holdouts**; emit `calibration.yaml`, compile it to a dependency-free `_generated/calibration.py`, and have `orchestrator.py` and `eval_harness.py` both read from it (no shadow constant) with a byte-identical re-fit drift gate mirroring Phase 2. Build the capture substrate as one human-review gate fed by two sources (public-dataset ingest + beta captures), reusing `adaptive._indicators`, `store.py` Fernet, and `security.LIMITER`, and leave `adaptive.py` untouched.

## Architectural Responsibility Map

There are no web tiers here; the meaningful "tiers" are pipeline stages / module boundaries in this backend-detection + tooling repo. Misassignment risk is real (e.g. putting label assignment on the engine, or the fit on the runtime path).

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Threshold **fitting** (grid search, CV, split) | Build-time tooling (`tools/fit_calibration.py`) | — | Fitting is offline, deterministic, never on the request path — mirrors `tools/compile_detection.py`. `[CITED: requirements.txt build-time-only invariant]` |
| Threshold **loading / applying** | Runtime request path (`orchestrator.py` ← `_generated/calibration.py`) | — | Runtime imports a pure-Python compiled artifact; yaml never touches `/api/analyze`. `[VERIFIED: requirements.txt]` |
| Fused **score** production | Runtime engine (`engine.analyze` + `orchestrator._fuse_confidence`) | Build-time fit (reuses the SAME seam) | Fit and serve MUST share one scoring function or the thresholds mean different things (fit/serve skew). `[VERIFIED: orchestrator.py]` |
| Budget **enforcement** | Test harness (`tests/eval_harness.py`, CI) | — | The gate reads thresholds from calibration and proves FPR/recall on the holdout. `[VERIFIED: eval_harness.py]` |
| Label **assignment** | **Human confirmer** (review tool) | Engine as *suggestion only* | CALIB-05 / D-01 / D-04 forbid engine-derived ground truth. `[CITED: 03-CONTEXT.md D-01/D-04]` |
| Capture **persistence** (review queue) | Persistence (`store.py` Fernet `review_queue.json`) | `security.LIMITER` (flood defense) | Reuse encrypted-at-rest + rate-limit substrate. `[VERIFIED: store.py, security.py]` |
| Campaign **clustering / dedup** | Build-time tooling (shared by split + capture) | Reuses `adaptive._indicators` | One clustering impl serves both the leakage-safe split and capture dedup. `[VERIFIED: adaptive.py]` |
| Runtime weight **learning** | `adaptive.py` (UNCHANGED) | — | Explicitly out of scope; must not become the corpus label source. `[CITED: 03-CONTEXT.md D-06]` |
| Version **stamping** | Compile-time (hash) → runtime (read constant) | Audit log (`store.add_log`) | Hash computed once at compile; runtime reads a string; audit persistence is free. `[VERIFIED: compile_detection.py, store.py]` |

## Standard Stack

The load-bearing finding: **add no new runtime or test-path dependency.** The entire engine and test suite are pure-Python plain-assert with zero scientific-computing deps `[VERIFIED: grep found no numpy/scipy/pandas/sklearn anywhere in backend/ tests/ tools/]`. The calibration math at n≈500 is small enough that stdlib is not just sufficient but *preferable* (keeps the pinned, `pip-audit`-gated dependency set minimal — a project value in `requirements.txt`).

### Core (all already present)
| Library | Version | Purpose | Why Standard |
|---------|---------|---------|--------------|
| Python stdlib (`statistics`, `bisect`, `hashlib`, `json`, `random`, `itertools`, `csv`) | 3.12 | Grid search, Jaccard clustering, deterministic split, content-hashing, dataset parsing | `[VERIFIED: measured]` 91 distinct scores → ~91² pair grid is trivial; O(n²) Jaccard over 500 cases ≈ 125K set-ops, instant. No heavy dep earns its audit surface here. |
| `PyYAML` | 6.0.3 (pinned) | Author/compile `calibration.yaml` | **Build-time only** — already pinned for the detection-data compiler, explicitly *never on the request path* `[VERIFIED: requirements.txt]`. `calibration.yaml` reuses it identically. |
| `jsonschema` | 4.26.0 (pinned) | Validate `calibration.yaml` against `calibration.schema.json` | Build-time only; mirrors the four existing `detection-data/schema/*.schema.json` gates. `[VERIFIED: requirements.txt, detection-data/schema/]` |

### Supporting
| Library | Version | Purpose | When to Use |
|---------|---------|---------|-------------|
| `cryptography` (Fernet) | 48.0.1 (pinned) | Encrypt `review_queue.json` at rest; derive the k-anon salt from `FRAUDSAFE_SECRET` | Reuse `security.encrypt/decrypt` + `_get_fernet`. Already the at-rest cipher for every store file. `[VERIFIED: security.py, store.py]` |

### Alternatives Considered
| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| stdlib grid search | `numpy` / `scikit-learn` (`GroupKFold`, `roc_curve`) | Rejected: adds a heavy, audit-relevant dependency for a 91-point search a 30-line stdlib function does deterministically. sklearn's `GroupKFold`/`roc_curve` are the *conceptual* references — reimplement their behaviour in stdlib, don't import them. `[ASSUMED]` |
| MinHash + LSH for near-dup clustering | `datasketch` | Rejected at this scale: LSH is for millions of docs; at 500 cases exact shingle-Jaccard is faster to write, fully deterministic, and dependency-free. Revisit only if the corpus reaches tens of thousands (Phase 7+). `[ASSUMED]` |
| Runtime yaml load of thresholds | `PyYAML` at request time | **Rejected — violates the invariant** that generated artifacts are dependency-free and yaml never touches `/api/analyze` `[VERIFIED: requirements.txt, compile_detection.py banner]`. Compile `calibration.yaml` → `_generated/calibration.py` instead. |

**Installation:** None. No `pip install`. (If the executor is tempted to add numpy/sklearn/datasketch: don't — see Alternatives.)

**Version verification:** No new package to verify. All three build-time deps are already pinned and `pip-audit`-clean per `requirements.txt` `[VERIFIED: requirements.txt lines 22-23, 11]`.

## Package Legitimacy Audit

**No external packages are installed by this phase.** The recommendation is stdlib-only for all new fitting/clustering/version-hashing code, reusing three already-pinned, already-`pip-audit`-gated build-time/at-rest dependencies (`PyYAML`, `jsonschema`, `cryptography`). slopcheck / registry verification is therefore **not applicable** — there is nothing to install.

| Package | Registry | Disposition |
|---------|----------|-------------|
| (none — stdlib only) | — | N/A |

**Packages removed due to slopcheck [SLOP] verdict:** none (none proposed).
**Packages flagged as suspicious [SUS]:** none.
**Guard for the planner:** if any plan proposes `numpy`, `scipy`, `scikit-learn`, `pandas`, or `datasketch`, treat it as scope creep against this section and require explicit justification against the "stdlib is sufficient at n≈500" finding.

## Architecture Patterns

### System Architecture Diagram

```
  TWO CORPUS FEEDERS                         ONE HUMAN-REVIEW GATE (the poisoning defense)
  ┌───────────────────────────┐             ┌──────────────────────────────────────────┐
  │ Public datasets (D-02)     │             │ engine.analyze() ⇒ SUGGESTED family/label │
  │  Mendeley/UCI/SpamShield*/ │──sample──▶  │ (SUGGESTION ONLY — never auto-accepted)   │
  │  Nazario  *real rows only  │             │              ▼                            │
  └───────────────────────────┘             │   HUMAN confirms family+channel+lang      │
  ┌───────────────────────────┐  consent-   │   + provenance + PII scrub (D-01/D-04)     │
  │ Beta captures (D-05)       │  gated,     │              ▼                            │
  │  /api/report /api/feedback │  rate-      └───────────────┬──────────────────────────┘
  │  /api/contribute           │  limited                    │ deliberate, git-committed export
  │        │                   │─enqueue─▶ review_queue.json  │ (CI budget gate must pass)
  │        │ Fernet-at-rest ◀──────────────┘ (encrypted;      ▼
  │        ▼                                  NOT the corpus) tests/corpus.py
  │  adaptive.py (UNCHANGED — runtime weights, NOT a label   {text, channel, sender, family_hint,
  │  source; Phase 3 does not touch it)  [D-06]               lang, provenance, campaign_id, date}
  └───────────────────────────┘                                        │
                                                                       ▼
                          CALIBRATION FIT (build-time, deterministic, offline)
   corpus ──▶ campaign clustering ──▶ split: [reserved TIME holdout][reserved NOVELTY holdout]
   (shared    (shingle-Jaccard +           + grouped K-fold CV over the remainder
   score      shared-indicator                        │
   seam)      union-find; reuses            constrained grid over 91 observed cutpoints:
              adaptive._indicators)         keep pairs where BOTH langs hold FPR≤4% & crit-recall≥95%
                                                       │  pick FEASIBLE MAX-MARGIN point
                                                       ▼
                                            calibration.yaml  {caution_t, danger_t, critical_weight,
                                              fusion_scale=1.0(held), constraints, provenance{hash,seed}}
                                                       │  compile (PyYAML, build-time only)
                                                       ▼
                RUNTIME PATH        _generated/calibration.py  (pure Python, no yaml import)
                                                       │
   AnalyzeRequest ──▶ engine.analyze ──▶ _fuse_confidence ──▶ _risk_level(reads calibration)
                                                       │        + critical floor(reads calibration)
                                                       ▼
                                             Verdict{... ruleset_version, model_version}  ← stamped
                                                       │                                    (D-09)
                                        store.add_log ▶ audit_log.json (versions ride along free)
                                                       │        NEVER rendered to the user (D-12)
   GATES (CI):  drift = re-run fit --check ⇒ byte-identical calibration.yaml (git diff --exit-code)
                budget = eval_harness reads calibration ⇒ FPR/recall on HELD-OUT slice (per language)
```
`*` SpamShield: real-sourced rows only; the ~20% synthetic rows are excluded (CALIB-05 forbids model-derived labels) `[CITED: 03-CONTEXT.md D-02]`. **(SUPERSEDED 2026-07-20: SpamShield + Nazario dropped for commercial-licensing; EN = Mendeley + UCI only.)**

### Recommended Project Structure (additive to the repo)
```
tools/
├── fit_calibration.py       # the fit: score → cluster → split → grid → select → emit yaml (build-time)
├── compile_calibration.py   # calibration.yaml → _generated/calibration.py  (or fold into compile_detection.py)
├── review_queue.py          # operator CLI: present pending captures, human confirms, export to corpus.py
└── ingest_dataset.py        # dataset CSV → engine-suggest → human-confirm → corpus.py (same review gate)
detection-data/
├── calibration.yaml         # NEW SSOT-style artifact: fitted fusion params + provenance (git-committed)
└── schema/calibration.schema.json   # jsonschema contract (mirrors the four existing schemas)
backend/detection/_generated/
└── calibration.py           # GENERATED, dependency-free: CALIBRATION = {...}  (orchestrator imports this)
backend/detection/
├── orchestrator.py          # EDIT: import the 3 constants from _generated.calibration; expose score() seam
├── review_capture.py        # NEW: consent check + enqueue to review_queue (reuses store Fernet + LIMITER)
└── store.py                 # EDIT (or new module): review_queue.json read/write; consent flag on device
backend/
└── schema.py                # EDIT: Verdict += ruleset_version, model_version (additive nullable);
                             #        new ConsentRequest / ContributeRequest models
tests/
├── corpus.py                # EDIT: 6th tuple element `provenance`; grow toward ≥500; add campaign_id
├── test_calibration.py      # NEW: no-shadow, drift, version determinism, split-leakage, budget-on-holdout
└── eval_harness.py          # EDIT: read thresholds from _generated.calibration (not literals)
```

### Pattern 1: The shared score seam (defeats fit/serve skew)
**What:** Extract the fuse-and-floor logic into one function both the runtime verdict and the fitter call, parameterised by thresholds. The fitter must NEVER reimplement fusion.
**When to use:** Before writing the grid search.
**Example:**
```python
# backend/detection/orchestrator.py  (refactor — the fit and the serve path share THIS)
from ._generated.calibration import CALIBRATION   # {"danger_t":..., "caution_t":..., "critical_weight":...}

def score(signals: list[Signal]) -> tuple[float, bool]:
    """Runtime scoring, threshold-free: the noisy-OR confidence + whether a
    critical-weight signal is present. The ONE function the fitter also calls,
    so a fitted threshold means exactly what it means at serve time."""
    conf = _fuse_confidence(signals)
    critical = any(s.weight >= CALIBRATION["critical_weight"] for s in signals)
    return conf, critical

def _risk_level(conf: float, critical: bool) -> str:
    if critical:                       # the floor — carries 9/64 critical detections [VERIFIED: measured]
        return "danger"
    if conf >= CALIBRATION["danger_t"]:
        return "danger"
    if conf >= CALIBRATION["caution_t"]:
        return "caution"
    return "safe"
# NOTE: DANGER_T / CAUTION_T / CRITICAL_WEIGHT literals at orchestrator.py:20,21,35 are DELETED.
# Call sites to update: orchestrator.py lines 49,51,57,123,229,231 [VERIFIED: grep]. conversation.py only
# mentions CRITICAL_WEIGHT in comments — no code change there [VERIFIED: grep].
```

### Pattern 2: Constrained operating-point selection (the fit)
**What:** The fused score is not a probability, so don't calibrate it into one — pick the risk-tier cutpoints that satisfy the hard budget with the largest safety margin. Candidate cutpoints are exactly the observed scores (a threshold only changes an outcome when it crosses a data point). This is the ROC/PR "all achievable operating points" method, done exhaustively.
**When to use:** The core of `fit_calibration.py`.
**Example:**
```python
# tools/fit_calibration.py  (build-time, deterministic, stdlib only)
# scored[i] = {"label","lang","critical","family","conf","crit_sig","group","date"}
def candidates(scored):
    xs = sorted({round(s["conf"], 3) for s in scored})
    return [0.0] + [round((a + b) / 2, 4) for a, b in zip(xs, xs[1:])] + [1.0]  # midpoints

def metrics_on(rows, caution_t, danger_t, critical_weight_held=True):
    def level(r):
        if r["crit_sig"]: return "danger"          # floor (critical_weight fixed unless stretch-fitting)
        if r["conf"] >= danger_t: return "danger"
        if r["conf"] >= caution_t: return "caution"
        return "safe"
    out = {}
    for lang in ("en", "he"):
        L = [r for r in rows if r["lang"] == lang]
        ben = [r for r in L if r["label"] == "benign"]
        crit = [r for r in L if r["critical"]]
        fpr = sum(level(r) != "safe" for r in ben) / len(ben) if ben else 0.0
        crec = sum(level(r) == "danger" for r in crit) / len(crit) if crit else 1.0
        out[lang] = {"fpr": fpr, "crit_recall": crec, "n_benign": len(ben)}
    return out

def feasible(rows):
    for caution_t in candidates(rows):
        for danger_t in candidates(rows):
            if danger_t <= caution_t: continue
            m = metrics_on(rows, caution_t, danger_t)
            if all(m[l]["fpr"] <= 0.04 and m[l]["crit_recall"] >= 0.95 for l in ("en", "he")):
                # margin = distance from the two binding ceilings, summed per language:
                margin = min(0.04 - m[l]["fpr"] for l in ("en", "he")) \
                       + min(m[l]["crit_recall"] - 0.95 for l in ("en", "he"))
                yield (round(margin, 4), caution_t, danger_t, m)

# SELECT: max-margin feasible point (regularises against a knife-edge fit that overfits the sample).
# Deterministic tie-break: highest margin, then lowest caution_t, then highest danger_t.
best = max(feasible(rows), default=None,
           key=lambda t: (t[0], -t[1], t[2]))
```
Grid size is ~91×91 with the `danger_t > caution_t` prune `[VERIFIED: measured 91 distinct scores]` — sub-second in pure Python.

### Pattern 3: Campaign clustering (reuse `adaptive._indicators`) + group-aware split
**What:** Define a campaign/template family as a connected component over two edge types: (a) shared *strong* indicator (URL host / wallet / phone / handle — already extracted by `adaptive._indicators`), and (b) near-duplicate normalized text (shingle-Jaccard ≥ τ). Then no campaign straddles the train/holdout boundary.
**When to use:** Before splitting; the SAME clustering also dedups beta captures (D-05.5).
**Example:**
```python
# tools/fit_calibration.py — clustering (stdlib; reuses two existing repo pieces)
from backend.detection.adaptive import _indicators   # u:/w:/h:/p:/b: fingerprints  [VERIFIED: adaptive.py]
from backend.detection.normalize import for_matching  # NFKC + homoglyph fold + strip zero-width [VERIFIED]

def shingles(text, k=4):
    toks = for_matching(text).lower().split()
    return {" ".join(toks[i:i+k]) for i in range(max(1, len(toks) - k + 1))}

def strong(text):
    return {i for i in _indicators(text) if i[:2] in ("u:", "w:", "h:", "p:")}

def campaigns(cases, jaccard_tau=0.6):
    parent = list(range(len(cases)))
    def find(x):
        while parent[x] != x: parent[x] = parent[parent[x]]; x = parent[x]
        return x
    def union(a, b): parent[find(a)] = find(b)
    sh = [shingles(c["text"]) for c in cases]; st = [strong(c["text"]) for c in cases]
    for i in range(len(cases)):
        for j in range(i + 1, len(cases)):
            if st[i] & st[j]:                                   # shared scam artifact ⇒ same kit
                union(i, j); continue
            u = sh[i] | sh[j]
            if u and len(sh[i] & sh[j]) / len(u) >= jaccard_tau: # near-duplicate template
                union(i, j)
    return [find(i) for i in range(len(cases))]                  # campaign_id per case
```
**Split (grouped, stratified, deterministic):** reserve a **time-based** holdout (the newest ~15% of *whole campaigns* by `date`) and a **novelty** holdout (whole singleton campaigns whose indicators/family are unseen in train); run **campaign-grouped K-fold (k=5)** on the remainder, pooling out-of-fold predictions so the 4%/95% budget is measured across *all* remainder cases while never letting a campaign appear in both a fold's train and test. Use `random.Random(SEED)` over **sorted** campaign ids — never rely on set iteration order (see Pitfalls). Assert no `campaign_id` on both sides — that assertion IS the leakage test (CALIB-05).

### Pattern 4: Calibration-as-SSOT (mirror Phase 2 exactly)
**What:** `calibration.yaml` is the git-committed source; a compile step emits a dependency-free `_generated/calibration.py`; runtime imports the generated module; a deterministic re-fit + `git diff --exit-code` is the drift gate; the existing budget harness (now reading from calibration) is the consistency gate.
**Why this shape:** it reuses the *proven* Phase 2 pattern (`tools/compile_detection.py` + the `detection-data-drift` CI job + `test_compiler.py` determinism check) `[VERIFIED: compile_detection.py, .github/workflows/ci.yml, test_compiler.py]`, and it honors the no-yaml-on-request-path invariant.
**`calibration.yaml` shape:**
```yaml
# detection-data/calibration.yaml — GIT-COMMITTED source of truth for fusion params.
# EMITTED by tools/fit_calibration.py. Do not hand-edit values; re-fit to change them.
version: 1                       # bump on every re-fit → part of model_version (D-09)
fitted:                          # actively fit this phase (D-07)
  caution_t: 0.30
  danger_t:  0.62
held:                            # in calibration.yaml so they are versioned + fit-able later WITHOUT a
  critical_weight: 0.40          #   schema change; only thresholds move now (D-07). critical_weight is a
  fusion_scale:    1.0           #   THIRD threshold — carries 9/64 critical detections [VERIFIED: measured]
constraints:                     # the budget the fit was proven against (never loosened — governing rule)
  max_fpr: 0.04
  min_critical_recall: 0.95
  per_language: [en, he]
provenance:                      # honesty + reproducibility (D-09, D-12)
  corpus_sha256: "<hash of the committed corpus cases>"
  corpus_n: 512
  seed: 20260720
  method: "grouped-kfold + constrained max-margin operating point"
  fit_date: "2026-07-20"
holdout_metrics:                 # INTERNAL ONLY — never user-facing (D-12)
  en: { fpr: 0.019, critical_recall: 1.0 }
  he: { fpr: 0.000, critical_recall: 1.0 }
```

### Pattern 5: Deterministic version stamping (CALIB-02 / D-09)
**What:** Compute both versions as content-hashes at compile time, emit as generated constants, read at runtime (no hashing on the request path).
```python
# in the compiler(s): ruleset_version tracks detection-data; model_version tracks calibration.
import hashlib
ruleset_version = "rs_" + hashlib.sha256(parity_json_bytes).hexdigest()[:12]   # changes iff detection-data changes
model_version   = "cal_v%d_%s" % (cal["version"],
                                  hashlib.sha256(generated_calibration_py_bytes).hexdigest()[:8])
# emitted into _generated/calibration.py as RULESET_VERSION / MODEL_VERSION string constants.
```
`parity.json` is the canonical cross-runtime manifest covering families+rails+tactics+indicators+normalize+brands `[VERIFIED: compile_detection.py emit_parity]`, so hashing its bytes is a single honest `ruleset_version` that cannot be forgotten (unlike a hand-bumped integer). Add to `schema.Verdict`:
```python
    ruleset_version: Optional[str] = None   # additive, nullable — like fraud_variant (D-09) [VERIFIED: schema.py]
    model_version:   Optional[str] = None
```
`orchestrator.analyze` sets both from the generated constants; `store.add_log` already `model_dump()`s the whole verdict, so both fields persist into `audit_log.json` for free `[VERIFIED: store.py add_log]`. A test asserts they never appear in user-facing copy (see Validation Architecture).

### Anti-Patterns to Avoid
- **Calibrating the noisy-OR score into a probability (Platt/isotonic) in Phase 3.** The fused score is hand-weighted, not a probability; no consumer sees a probability (D-12); isotonic overfits at n≈500; the critical-floor breaks the score→outcome monotonicity. Probability calibration belongs to the **Phase 4 ML head (CALIB-03)**, not here. `[ASSUMED]` (method), boundary `[CITED: REQUIREMENTS.md CALIB-03]`.
- **Fitting per-language thresholds.** The HE benign slice is 35 cases `[VERIFIED: measured]`; fitting HE its own thresholds overfits noise. Use ONE shared `{caution_t, danger_t}` pair validated to hold *both* languages independently (which the harness already does). Splitting thresholds is the wrong response to a failing HE budget — fix the corpus/weights (governing rule).
- **Reimplementing fusion in the fitter.** Guarantees fit/serve skew. Call the shared `score()` seam.
- **Letting the engine assign the ground-truth label**, or auto-promoting a captured/reported case into `corpus.py` or into `adaptive.py` weights. Violates CALIB-05 / D-06.
- **Rewriting per-signal `base_weight`s in `detection-data/` to "fit weights."** That breaks the "migration changed no number" property, forces a full parity + behavioural re-diff of all 50 families, and is a D-07 *stretch* at best. If weights must move at all, move only the single global `fusion_scale` scalar in `calibration.yaml`, validated on the holdout — never per-signal.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Encrypt the review queue at rest | A new cipher / key mgmt | `security.encrypt/decrypt` + `_get_fernet` | Fernet-at-rest, key from `FRAUDSAFE_SECRET`, already the pattern for every store file. `[VERIFIED: security.py, store.py]` |
| Rate-limit / cap the capture endpoint | A new limiter | `security.RateLimiter` (new instance like `JOIN_LIMITER`) | Sliding-window limiter already used for register/join flood defense. `[VERIFIED: security.py]` |
| Extract scam artifacts (URL/wallet/phone/handle) for dedup & PII decisions | New regexes | `adaptive._indicators()` | Already extracts `u:/w:/h:/p:/b:` fingerprints; reuse for clustering AND to identify what to KEEP during PII scrub. `[VERIFIED: adaptive.py]` |
| Normalize text before shingling/hashing | New normalizer | `normalize.for_matching()` | NFKC + homoglyph fold + zero-width/RTL strip — the SAME normalization the engine sees, so clusters match detection reality. `[VERIFIED: DATA-05, normalize.py]` |
| Compile + drift-gate the calibration source | A bespoke loader | The Phase 2 compile+`git diff --exit-code` pattern | Proven, deterministic, byte-stable; `test_compiler.py` already models the determinism check. `[VERIFIED: compile_detection.py, ci.yml, test_compiler.py]` |
| Per-language FPR/recall budget accounting | New metric code | `tests/eval_harness.py` (point it at calibration) | Already tracks EN/HE FPR, critical recall, per-family recall, HE auto-gate at `HE_GATE_MIN_CASES`. `[VERIFIED: eval_harness.py]` |
| Persist versions into the audit log | New write path | `store.add_log` (verdict `model_dump`) | Additive Verdict fields ride along automatically. `[VERIFIED: store.py]` |
| Campaign clustering at n≈500 | MinHash/LSH (`datasketch`) | stdlib shingle-Jaccard + union-find | LSH is for millions of docs; exact Jaccard is faster to write and deterministic here. `[ASSUMED]` |

**Key insight:** Phase 3 is ~70% *wiring proven Phase-2 substrate to a new artifact* and ~30% new statistics. Almost every "hard" sub-problem (encryption, rate-limiting, indicator extraction, normalization, drift-gating, per-language budgets) already has a battle-tested home in this repo. The genuinely new code is the fitter's grid search + clustering + split (all stdlib) and the consent/review-queue plumbing.

## Runtime State Inventory

Phase 3 is partly a refactor (module constants → compiled artifact) and partly new persistence (the review queue + a consent flag). A grep for `DANGER_T` finds the code; it does not find the runtime/state consequences below.

| Category | Items Found | Action Required |
|----------|-------------|------------------|
| **Stored data** | (1) `data/adaptive_model.json` — `adaptive.py`'s learned weights/vocab/campaigns. **UNCHANGED by Phase 3** (D-06); must NOT become a corpus label source. (2) NEW `data/review_queue.json` — encrypted pending captures. (3) `tests/corpus.py` — the git-committed eval corpus; **schema change**: tuples gain a 6th `provenance` element (+ optional `campaign_id`), so `all_cases()` and every consumer (`eval_harness.py`) must update in lockstep. | Code edit (corpus schema + unpackers) + new encrypted store. No migration of `adaptive_model.json`. |
| **Live service config** | The three fusion constants are currently *code* in `orchestrator.py:20,21,35` — not external config. After the move they live in git-committed `calibration.yaml` → `_generated/calibration.py`. No external/UI-held config (no n8n/Datadog/etc. in this repo). | Code edit (delete literals, import generated); recompile emits the artifact. |
| **OS-registered state** | None — no scheduled tasks, no daemons register these constants. The fit + compile are manual/CI build steps. | None — verified: no OS-level registration of thresholds. |
| **Secrets/env vars** | `FRAUDSAFE_SECRET` (Fernet key derivation) is reused for the review-queue cipher AND to derive the **k-anon salt** for the Phase-7-ready salted indicator hashes. Name/key unchanged — code reads the existing secret. `ANTHROPIC_API_KEY` popped in the harness — unaffected. | None (reuse existing secret); document that the k-anon salt derives from it. |
| **Build artifacts / installed packages** | NEW generated file `backend/detection/_generated/calibration.py` (like `taxonomy.py`) — must be committed AND regenerated by the drift gate; a stale/hand-edited copy must go red in CI exactly as `taxonomy.py` does. `__pycache__/orchestrator.cpython-*.pyc` will be stale after the edit (harmless, auto-rebuilt). | Wire `calibration.py` into the compile+drift CI job; mark it GENERATED / do-not-edit. |

**The canonical question — after every file is updated, what still holds an old value?** The `_generated/calibration.py` artifact and the drift gate: if someone edits `calibration.yaml` without recompiling, or hand-edits the generated file, the runtime thresholds and the source disagree. The Phase-2 drift-gate pattern (recompile + `git diff --exit-code`) is exactly what makes that a red build — mirror it, and add `calibration.py` to the gate's watched paths.

## Common Pitfalls

### Pitfall 1: Fit/serve skew
**What goes wrong:** The fitter computes "the score" with its own fusion code that drifts from `orchestrator._fuse_confidence`; fitted thresholds are optimal for a score the runtime never produces.
**Why it happens:** Convenience — reimplementing fusion in the tool feels faster than importing it.
**How to avoid:** Extract the shared `score(signals) -> (conf, critical)` seam (Pattern 1); the fitter imports and calls it. One fusion implementation, period.
**Warning signs:** The fit reports a beautiful holdout FPR but `eval_harness` (which uses the real path) disagrees.

### Pitfall 2: Non-deterministic fit breaks the drift gate
**What goes wrong:** `calibration.yaml` differs between two runs on identical input; the byte-identical re-fit gate can never pass.
**Why it happens:** Python set/dict iteration order under hash randomization; unseeded `random`; float formatting drift.
**How to avoid:** Sort every collection before iterating; use `random.Random(SEED)` over sorted ids; round thresholds to a fixed precision; emit floats with round-trip `repr`; write LF endings — exactly the discipline `tools/compile_detection.py` already documents ("families sorted by id, dict keys fixed order, round-trip repr, no timestamp") `[VERIFIED: compile_detection.py determinism note]`.
**Warning signs:** `git diff` shows a churny `calibration.yaml` / `calibration.py` on re-run with no corpus change.

### Pitfall 3: The 500-case corpus split three ways runs out of statistical power
**What goes wrong:** After reserving a time holdout and a novelty holdout, per-critical-family danger recall on the remaining holdout is measured on 1–3 cases per family per language; "95% recall" becomes a coin toss (the corpus.py author already recorded this at N=2 → 50% reads as a fail) `[VERIFIED: tests/corpus.py comment lines 249-257]`.
**Why it happens:** 12 critical families × 2 languages × 3 slices spreads a 500-case corpus thin.
**How to avoid:** Use campaign-grouped **K-fold CV** (pool out-of-fold predictions) as the *selection* mechanism so every case contributes to the aggregate budget measurement; keep the time + novelty holdouts as *additional* final checks; measure per-family recall on the fit set and prove behavioural equivalence with the per-case before/after diff (the handoff lesson), treating tiny-N per-family holdout recall as **report-only** exactly as the harness already treats HE below `HE_GATE_MIN_CASES` `[VERIFIED: eval_harness.py]`.
**Warning signs:** A single held-out miss swings a family from 100% to 50%.

### Pitfall 4: Hebrew FPR resolution is coarser than the budget
**What goes wrong:** At 35 HE benign cases, tolerated false positives = `floor(0.04 × 35) = 1`. Two HE false alarms = 5.7% = fail. So the HE FPR "budget" is really "≤1 benign HE flagged," and a single hard-negative added or removed can flip the gate.
**Why it happens:** HE is hand-curated and scarce (no dataset exists) `[CITED: 03-CONTEXT.md D-03]`.
**How to avoid:** Treat growing HE **benign hard-negatives** as the highest-leverage corpus task. Tolerance scales with n: n=50→2, n=75→3, n=100→4 tolerated FPs. Target HE benign ≥ ~75–100 to buy ≥2 cases of slack so the fit generalises rather than balancing on one message. `[VERIFIED: measured 35 HE benign; arithmetic]`
**Warning signs:** HE FPR reads exactly 0.0% or exactly at a `1/n` step — no margin.

### Pitfall 5: Leakage from template reuse inflates every number
**What goes wrong:** Scam kits reuse templates; a naive random split puts near-identical messages in both train and holdout, so the holdout "generalisation" is memorisation and the FPR/recall look better than reality (the Phase 2 handoff explicitly warned of this).
**Why it happens:** Beta capture especially produces many near-duplicates (one campaign, many testers).
**How to avoid:** Campaign-cluster FIRST (Pattern 3), split by whole campaign, and assert no `campaign_id` straddles the boundary — that assertion is the CALIB-05 leakage test. Beta near-duplicates collapse into one campaign via shared-indicator/near-dup clustering (D-08).
**Warning signs:** Holdout metrics markedly better than fit-set; identical URLs/wallets on both sides of the split.

### Pitfall 6: The capture path silently poisons the corpus or moves a weight
**What goes wrong:** A malicious/careless tester's message reaches `corpus.py` (poisons the eval gate) or moves an `adaptive.py` weight (poisons the runtime engine) without a human in the loop.
**Why it happens:** `/api/report` *already* calls `ADAPTIVE.ingest_report` `[VERIFIED: main.py:196]`; it's tempting to route the new capture through the same auto-path.
**How to avoid:** The new capture writes ONLY to the encrypted review queue; export to `corpus.py` is a deliberate, human-confirmed, git-committed step that goes through CI. Leave the existing `adaptive.py` path exactly as-is (D-06) and do not add any new auto-weight-move. The human review gate is the poisoning defense; the rate-limit is the DoS defense — they are different controls, add both.
**Warning signs:** A test that submits a crafted report and finds it in `corpus.py` or in `adaptive_model.json` weights without human action.

## Code Examples

### Review-queue record (shaped so Phase 7 attaches without a rewrite — D-05.6)
```python
# backend/detection/review_capture.py  (enqueue only when consent is set; rate-limited)
import time, hashlib, os
from .. import store, security

def _salt() -> bytes:
    # k-anon salt for Phase 7 aggregates (LEARN-05) derives from the SAME server secret.
    return hashlib.sha256(("kanon:" + os.environ.get("FRAUDSAFE_SECRET", "")).encode()).digest()

def salted(indicator: str) -> str:
    return hashlib.sha256(_salt() + indicator.encode()).hexdigest()[:16]   # never raw text (LEARN-05)

def enqueue(device_id: str, content: str, engine_verdict: dict, channel: str, lang: str) -> bool:
    if not store.has_training_consent(device_id):          # D-05.1 — no capture without opt-in
        return False
    if not security.CAPTURE_LIMITER.allow(device_id):      # D-05.3 — flood defense (reuse RateLimiter)
        return False
    from .adaptive import _indicators
    inds = _indicators(content)
    record = {
        "review_status": "pending",                        # Phase 7 adds auto-promotion states here
        "content": content,                                # raw, encrypted at rest — for HUMAN review only
        "engine_suggestion": {                             # SUGGESTION ONLY (CALIB-05) — kept distinct from
            "family": engine_verdict.get("fraud_family"),  #   the (future) human-confirmed label
            "risk": engine_verdict.get("risk_level")},
        "channel": channel, "lang": lang,
        "reporter_pseudonym": salted("dev:" + device_id),  # LEARN-03 multi-distinct-reporter corroboration
        "cluster_id": None,                                # filled by dedup clustering (LEARN-03 burst dedup)
        "indicator_hashes": [salted(i) for i in inds       # LEARN-05 k-anon aggregates (salted, not raw)
                             if i[:2] in ("u:", "w:", "p:", "h:")],
        "capture_ts": time.time(),                         # time-based holdout + burst detection
    }
    return store.enqueue_review(record)                    # Fernet-at-rest, with a max-queue cap (D-05.3)
```

### `corpus.py` provenance extension (CALIB-05 / D-12)
```python
# tests/corpus.py — the tuple grows a 6th element; all_cases() and eval_harness update together.
# provenance ∈ {"beta-confirmed", "dataset:mendeley", "dataset:uci", "dataset:spamshield",
#               "dataset:nazario", "reconstructed", "verbatim"}   # reuses taxonomy.yaml's vocab
SCAMS = [
    # (text, channel, sender, family_hint, lang, provenance)
    ("...", "text", None, "il_toll_kvish6", "he", "reconstructed"),   # HE hand-curated, source-cited (D-03)
    ("...", "text", None, "smishing_delivery", "en", "dataset:mendeley"),  # CC BY 4.0 — attributed in NOTICE
]
def all_cases():
    for text, channel, sender, fam, lang, prov in SCAMS:      # 6-tuple now
        yield {"text": text, "channel": channel, "sender": sender, "label": "scam",
               "family": fam, "critical": fam in CRITICAL_FAMILIES, "lang": lang, "provenance": prov}
# A test asserts provenance ∈ the allowed set AND that no case is engine-derived (no "engine-*" provenance)
# — that is the machine-checkable form of CALIB-05's "labels never derived solely from the current engine."
```

### Consent flag + revocation (D-05.1)
```python
# on the device record (devices.json already carries per-device fields) [VERIFIED: store.py register_device]
def set_training_consent(device_id, on: bool):
    store._update_device(device_id, training_capture_consent=on, consent_ts=time.time())
    if not on:
        store.purge_pending_for(device_id)   # revocation retroactively drops un-reviewed captures
```

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| Hand-tuned threshold constants in code (`DANGER_T=0.62`) | Fitted operating point in a versioned, compiled, drift-gated artifact | This phase (CALIB-01) | Thresholds become reproducible + auditable; changing them is a re-fit, not an edit. |
| "Calibrate the classifier score into a probability" (Platt/isotonic) | Recognise the noisy-OR fusion is not a probability → **operating-point selection under an FPR constraint**; probability calibration is reserved for the **ML head in Phase 4** | This phase draws the boundary | Avoids overfitting a 500-case sample and calibrating a probability no one consumes (D-12). `[ASSUMED]` method / `[CITED: CALIB-03]` boundary |
| Random train/test split | **Group-aware** (campaign-clustered) split + time + novelty holdouts, CV for power | This phase (CALIB-05, D-08) | Kills template-reuse leakage that inflates FPR/recall; the Phase 2 handoff flagged this failure. |
| Reports auto-feed `adaptive.py` weights (runtime learning) | An ADDITIONAL human-gated capture path feeds the **eval corpus**; runtime learning is left untouched | This phase (LEARN-01, D-05/D-06) | Corpus growth gets a poisoning defense (human gate) without disturbing the existing runtime learner. |

**Deprecated/outdated for this phase:**
- Treating `DANGER_T`/`CAUTION_T` as the only two calibratable knobs — the measured data adds `CRITICAL_WEIGHT` as a third, load-bearing one.
- Any instinct to `pip install scikit-learn` for `GroupKFold`/`roc_curve` — reimplement their behaviour in stdlib at this scale.

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | Probability calibration (Platt/isotonic) does NOT belong in Phase 3; operating-point selection is the right tool for a non-probability noisy-OR score. | Anti-Patterns, State of the Art | LOW — grounded in the measured fusion mechanics + D-12 (no probability is consumed); even if one wanted a probability, isotonic overfits at n≈500. Planner could add a single global `fusion_scale` if a smoother knob is wanted. |
| A2 | stdlib is sufficient (no numpy/sklearn/datasketch) for the fit + clustering at n≈500. | Standard Stack | LOW — measured 91 distinct scores; O(n²) at 500 is ~125K ops. Wrong only if the corpus balloons past tens of thousands (Phase 7+). |
| A3 | Campaign-grouped K-fold CV (pooled out-of-fold) is the statistically sound *selection* method given the small corpus, with time/novelty as final checks. | Leakage-safe splitting, Pitfall 3 | MEDIUM — this is a defensible design choice, not the only one; a maintainer might prefer a single fixed holdout for simplicity at the cost of power. Confirm in planning. |
| A4 | A `fusion_scale=1.0` scalar in `calibration.yaml` is the safe way to satisfy CALIB-01's "fusion weights fitted" without rewriting per-signal `base_weight`s. | Pattern 4, Anti-Patterns | MEDIUM — satisfies the requirement's letter via one calibrated scalar; if a reviewer insists CALIB-01 means per-signal fitting, that is a much larger, SSOT-destabilising effort (flag as scope). |
| A5 | Target HE benign ≥ ~75–100 to give the 4% budget ≥2 cases of slack. | Pitfall 4 | LOW — pure arithmetic on the measured 35; the exact target is a judgement the user/planner sets against curation cost. |
| A6 | `ruleset_version` = sha256(parity.json)[:12]; `model_version` = calibration version + sha8. | Pattern 5 | LOW — deterministic and honest; the exact hash length/prefix is cosmetic. Confirm the field placement (dedicated fields vs `model_versions` dict) with the planner — D-09 says dedicated fields. |
| A7 | PII scrub is best enforced at the EXPORT boundary (into git-committed corpus.py) by the human reviewer + a test, since the encrypted queue already protects raw content and perfect auto-scrub of recipient-side PII from free text is unreliable. | Capture pipeline, Security Domain | MEDIUM — a stronger reading of D-05.4 wants scrub *on capture*; recommend both (pseudonymize on capture + reviewer scrub + export test), but the git boundary is where it must be provably clean. Confirm with the privacy owner. |

**If this table looks large:** it is deliberately honest — the method choices (A1, A3, A4, A7) are exactly where the planner/discuss-phase should seek user confirmation before locking, because multiple valid approaches exist and the FPR budget + honesty + privacy promises are load-bearing.

## Open Questions

> **ALL FIVE RESOLVED in Phase 3 planning (2026-07-20).** Q1 -> ship gate is fit-set budget + per-case behavioural-diff, holdout report-only (plan 03-08 / locked-assumption #4). Q2 -> HE hand-curated toward ~160 (benign >=75), EN dataset-ingested to >=500, user-adjustable (plans 03-06/03-07). Q3 -> thresholds fitted + held `fusion_scale=1.0`; per-signal fitting stays deferred (plans 03-01/03-08). Q4 -> local operator CLI `tools/review_queue.py`, no privileged endpoint (plan 03-05). Q5 -> corpus cases land onto BUILT families only; planned-P3 promotion stays deferred (plans 03-06/03-07).

1. **Per-family holdout recall at 500 cases.**
   - What we know: 12 critical families × 2 langs × 3 slices exceeds the corpus's power; the harness already treats thin slices as report-only (`HE_GATE_MIN_CASES`).
   - What's unclear: whether the user wants per-family ≥95% *gated on the holdout* (needs a much bigger corpus) or *gated on the fit set + proven equivalent by the per-case diff* (feasible now).
   - Recommendation: the latter — CV-pooled aggregate budget gated on held-out predictions; per-family recall report-only on tiny holdouts; behavioural diff as the equivalence proof. Confirm in planning.

2. **How far to grow the corpus, and the EN:HE mix.**
   - What we know: ≥500 total; EN samplable, HE hand-curated and scarce; balance matters for FPR resolution.
   - What's unclear: the exact EN:HE target and how much HE hand-curation effort the user will fund.
   - Recommendation: EN sampled to ~300–350 (holding per-family representativeness), HE hand-curated toward ~150–200 with HE benign ≥ ~75–100; total ≥500. This is a real, budgeted effort (D-03) — surface the cost.

3. **Does CALIB-01 "fusion weights … fitted" require per-signal fitting this phase?**
   - What we know: D-07 (the locked default) says thresholds-first, weights held; CALIB-01's letter names weights.
   - What's unclear: whether a single versioned `fusion_scale` scalar satisfies the reviewer, or per-signal fitting is expected.
   - Recommendation: ship thresholds + a held `fusion_scale=1.0` in `calibration.yaml` (satisfies the letter, honors D-07); per-signal fitting stays a documented stretch gated on held-out FPR.

4. **Review/export surface: CLI vs endpoint.**
   - What we know: the review + export step is privileged (it writes ground truth) and the repo has no admin role today.
   - What's unclear: whether the operator reviews via a local CLI (`tools/review_queue.py`) or a gated endpoint.
   - Recommendation: **local operator CLI** — avoids adding a privileged HTTP authz surface to a consumer app; export is a git-committed change reviewed in CI anyway.

5. **The 15 `planned-P3` families.**
   - What we know: they're documented-not-built and depend on this corpus; promotion edits `LANDSCAPE.md` + the two ground-truth constants in `test_landscape_coverage.py` `[VERIFIED: STATE.md, test_landscape_coverage.py exists]`.
   - What's unclear: whether Phase 3 also *promotes* any of them or only *lands the corpus that unblocks* them (CONTEXT defers promotion).
   - Recommendation: land corpus cases for those families (so they *can* be promoted) but treat the family promotion itself as the deferred, separate concern CONTEXT names.

## Environment Availability

The fitting/clustering/version code and the whole test suite are **offline and deterministic** (no external dependency). The only network touch is a **one-time, human-run dataset download** at ingest time (Mendeley + UCI only — SpamShield/Nazario dropped 2026-07-20 for commercial-licensing), which is tooling, NOT the test path — the committed `corpus.py` carries the sampled, confirmed cases, so CI never fetches anything.

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| Python 3.12 (`py` launcher) | Fit, compile, tests | ✓ | 3.14 local / 3.12 CI `[VERIFIED: SKILL.md, ci.yml]` | — |
| `PyYAML` | Compile `calibration.yaml` (build-time) | ✓ | 6.0.3 pinned | — |
| `jsonschema` | Validate `calibration.schema.json` (build-time) | ✓ | 4.26.0 pinned | — |
| `cryptography` (Fernet) | Encrypt review queue | ✓ | 48.0.1 pinned | Degrades to plaintext + "reduced" (existing behavior) — but the queue holds message content, so prefer failing closed here. |
| Dataset files (Mendeley + UCI only — SpamShield/Nazario dropped 2026-07-20, commercial-licensing) | Corpus ingest (one-time, human) | ✗ (not in repo) | — | Download per the D-02 URLs; ingest offline; commit only the sampled+confirmed cases. Not on the CI path. |
| Node 20 | JS-artifact parity check (if calibration adds to parity) | ✓ | 20 in CI `[VERIFIED: ci.yml]` | Calibration is Python-runtime-only; no JS emit needed unless thresholds are shared with the on-device JS engine (they are not this phase). |

**Missing dependencies with no fallback:** none block execution — the datasets are a human ingest step, not a build/test dependency.
**Missing dependencies with fallback:** dataset files (download once, offline ingest).

## Validation Architecture

`workflow.nyquist_validation` is `true` `[VERIFIED: .planning/config.json]`, so each requirement maps to an automated test. The existing test suite is plain-assert Python with both a `run()`/`CHECKS` runner and `def test_*` pytest entry points `[VERIFIED: test_compiler.py, test_detection.py]` — follow that idiom.

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Plain-Python assert scripts (no pytest dep in requirements); dual entry (standalone `run()` + `def test_*`) `[VERIFIED: test_compiler.py]` |
| Config file | none — scripts self-contained; CI invokes `python tests/<file>.py` `[VERIFIED: ci.yml]` |
| Quick run command | `py tests/test_calibration.py` (new) |
| Full suite command | `py tests/test_detection.py && py tests/eval_harness.py && py tests/test_verdict_quality.py && py tests/test_compiler.py && py tests/test_calibration.py` |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| CALIB-01 | orchestrator reads the 3 fusion constants from `_generated.calibration`, **no shadow literal** remains | unit | `py tests/test_calibration.py` (assert `orchestrator.DANGER_T` is absent / imported; assert loaded == generated) | ❌ Wave 0 |
| CALIB-01 | re-running the fit on the committed corpus emits a **byte-identical** `calibration.yaml`/`calibration.py` (deterministic drift gate) | integration | `py tools/fit_calibration.py --check && git diff --exit-code detection-data/calibration.yaml backend/detection/_generated/calibration.py` | ❌ Wave 0 |
| CALIB-01 | the fitted thresholds hold **EN & HE FPR ≤ 4% and critical-recall ≥ 95%** on the **held-out** slice | integration | `py tests/eval_harness.py` (now reading calibration) | ✅ (edit to read calibration) |
| CALIB-02 | every `Verdict` carries non-null `ruleset_version` + `model_version`, deterministic for identical input | unit | `py tests/test_calibration.py` | ❌ Wave 0 |
| CALIB-02 | versions **never appear in user-facing copy** (honesty, D-12) | unit | extend `tests/test_verdict_quality.py` (assert version strings absent from explanation/action/evidence + frontend render path) | ✅ (extend) |
| CALIB-05 | corpus ≥ 500 cases; every case has `lang` + `family_hint` + `provenance`; provenance never engine-derived | unit | `py tests/test_calibration.py` (count + schema + provenance-allowlist) | ❌ Wave 0 |
| CALIB-05 | **no `campaign_id` straddles the train/holdout split** (leakage test); time + novelty holdouts exist | unit | `py tests/test_calibration.py` (assert disjoint campaign sets per split) | ❌ Wave 0 |
| LEARN-01 | a captured report lands in `review_queue` as `pending`, **NOT** in `corpus.py` and **NOT** in `adaptive` shipping weights | integration | `py tests/test_calibration.py` (submit → assert queue, assert absent from corpus + unchanged adaptive weights) | ❌ Wave 0 |
| LEARN-01 | **no capture without consent**; capture is **rate-limited**; export requires an explicit human step | unit | `py tests/test_calibration.py` (consent-off ⇒ no enqueue; flood ⇒ 429/drop; export is a separate call) | ❌ Wave 0 |

### Sampling Rate
- **Per task commit:** `py tests/test_calibration.py` (fast, offline).
- **Per wave merge:** the full suite command above.
- **Phase gate:** full suite green before `/gsd:verify-work`; the re-fit drift gate + budget-on-holdout are the two that prove CALIB-01/05 didn't regress the sacred budget.

### Wave 0 Gaps
- [ ] `tests/test_calibration.py` — covers CALIB-01 (no-shadow + drift), CALIB-02 (stamp + determinism), CALIB-05 (size/provenance/leakage), LEARN-01 (queue/consent/rate-limit/no-auto-promote). The single new test file.
- [ ] `detection-data/schema/calibration.schema.json` — jsonschema contract for `calibration.yaml` (mirrors the four existing schemas).
- [ ] Edit `tests/eval_harness.py` — read `{caution_t, danger_t, critical_weight}` from `_generated.calibration` instead of `orchestrator` literals; add a `--split holdout` mode so the gate measures the budget on the held-out slice, not the fit set.
- [ ] Edit `tests/corpus.py` + `all_cases()` — 6th `provenance` element; keep `eval_harness` unpacking in lockstep.
- [ ] Extend `tests/test_verdict_quality.py` — assert `ruleset_version`/`model_version` never reach user copy.
- [ ] Add `test_calibration.py` (and the recompile+drift step for `calibration.py`) to `.github/workflows/ci.yml` — ideally fold the calibration drift check into the existing `detection-data-drift` job.

*(No framework install needed — the plain-assert idiom + `py` launcher already exist.)*

## Security Domain

`security_enforcement` is `true`, ASVS level 1, block-on `high` `[VERIFIED: .planning/config.json]`. The capture pipeline touches untrusted external-tester input and message content — privacy and anti-poisoning are the dominant concerns.

### Applicable ASVS Categories
| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2 Authentication | yes | Capture endpoints reuse `_auth` (device token + rate limit) `[VERIFIED: main.py]`. |
| V3 Session Management | no | Header-token, no sessions/cookies `[VERIFIED: CLAUDE.md conventions]`. |
| V4 Access Control | **yes** | Capture is per-device authed. **Review + export are privileged** (they write ground truth) — recommend an operator-only **local CLI**, not a public endpoint, so no new privileged HTTP authz surface is added to a consumer app. Consent flag is per-device and revocable. |
| V5 Input Validation | **yes** | Reuse the existing `schema.py` `field_validator` (control-char strip + length cap, truncate-not-reject) on new `ConsentRequest`/`ContributeRequest` `[VERIFIED: schema.py]`. |
| V6 Cryptography | **yes** | Fernet-at-rest for `review_queue.json` (reuse `security.encrypt`); k-anon indicator hashes via **HMAC/sha256 with a `FRAUDSAFE_SECRET`-derived salt** — never hand-rolled crypto, never raw text (LEARN-05 readiness). |
| V7 Error Handling / Logging | yes | Fail-closed on encryption for the queue (it holds message content); structured, PII-free logs (a project promise). |

### Known Threat Patterns for the capture substrate
| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Corpus poisoning (malicious tester crafts a message to flip a label / degrade the eval gate) | Tampering | **Human per-case review gate** — nothing enters `corpus.py` without confirmation (D-05.3); export is git-committed + CI-gated. |
| Model poisoning (report auto-moves an `adaptive.py` weight or enters the shipping model) | Tampering | Phase 3 adds **no** new auto-weight-move; `adaptive.py` untouched (D-06); capture writes only to the review queue. |
| Queue flooding / disk exhaustion | Denial of Service | `security.RateLimiter` per-device cap + a max-queue-length cap (refuse/evict when full) (D-05.3). |
| Recipient PII leaking into the git-committed corpus | Information Disclosure | Pseudonymize reporter on capture; **PII scrub enforced at the export boundary** (human reviewer + a test rejecting obvious personal-data patterns); scam artifacts (scammer URL/phone/wallet) are the signal and stay (D-01/D-04). Raw content in the queue is Fernet-encrypted. |
| Consent bypass / non-revocable capture | Privacy / Repudiation | Explicit opt-in checked before every enqueue; revocation purges un-reviewed captures (D-05.1). |
| Un-versioned or user-visible calibration disclosure | Information Disclosure | `ruleset_version`/`model_version` stamped for audit but gated out of all user copy (D-09/D-12), enforced by test. |

## Sources

### Primary (HIGH confidence — codebase, verified this session)
- `backend/detection/orchestrator.py` — the three fusion constants (`DANGER_T=0.62:20`, `CAUTION_T=0.30:21`, `CRITICAL_WEIGHT=0.40:35`), noisy-OR `_fuse_confidence`, `_risk_level`, the critical floor (call sites :49,:51,:57,:123,:229,:231).
- `tests/eval_harness.py` — the budget gate (`MAX_FPR=0.04`, `MIN_RECALL_DANGER=0.95`, per-language accounting, `HE_GATE_MIN_CASES=50`).
- `tests/corpus.py` — 265 cases, `lang` field, `CRITICAL_FAMILIES` (12), the N=2 per-family-recall warning; no provenance field today.
- `tools/compile_detection.py` + `.github/workflows/ci.yml` (`detection-data-drift` job) + `tests/test_compiler.py` — the compile + deterministic drift-gate pattern to mirror.
- `backend/store.py` / `backend/security.py` — Fernet-at-rest (`encrypt`/`decrypt`/`_get_fernet`), `RateLimiter`/`LIMITER`/`JOIN_LIMITER`, `add_log` (verdict persistence), `add_report`, device records.
- `backend/detection/adaptive.py` — `_indicators` (u:/w:/h:/p:/b:), `_cluster`, the runtime learner Phase 3 must not touch.
- `backend/main.py:186-208` — `/api/report` (already calls `ADAPTIVE.ingest_report`) + `/api/feedback` capture hooks.
- `backend/schema.py` — `Verdict` (additive fields go here), `field_validator` input sanitization.
- `requirements.txt` — pinned build-time-only `PyYAML 6.0.3` / `jsonschema 4.26.0`; runtime deps; the "never on the request path" invariant.
- **Measured this session (engine run over the corpus):** 265 cases (201 EN / 64 HE; 141 benign / 124 scam; 36 scam families); EN benign top fused score 0.28 vs 0.30 caution line; HE benign 35 (⇒ 1 tolerated FP at 4%); 9/64 critical detections depend on the `CRITICAL_WEIGHT` floor; 91 distinct fused scores.

### Secondary (from locked upstream docs — not re-verified, taken as given)
- `.planning/phases/03-calibration-corpus/03-CONTEXT.md` — D-01..D-09 (sourcing, capture substrate, calibration mechanics) — the sourcing is CLOSED per the objective.
- `.planning/REQUIREMENTS.md` — CALIB-01/02/05, LEARN-01..05, CALIB-03/04 (Phase 4 boundary).
- `.planning/STATE.md` — Phase 2 outcome, the 15 `planned-P3` families, deferred scoring items.
- `03-DISCUSSION-LOG.md` — EN downloadable / HE hand-curated finding.

### Tertiary (LOW confidence — established statistical practice, `[ASSUMED]`, grounded in the measured data)
- Constrained operating-point selection over observed cutpoints (ROC/PR "achievable operating points"); group-aware / grouped-K-fold cross-validation for leakage-safe evaluation; shingle-Jaccard near-duplicate clustering; the boundary that probability calibration (Platt/isotonic) applies to a probability-valid model head, not a hand-weighted noisy-OR fusion. These are textbook-stable methods; no library-version currency risk. Not web-verified (out of scope per the objective's "methods + architecture, sourcing is locked").

## Metadata

**Confidence breakdown:**
- Standard stack (stdlib-only, no new deps): HIGH — verified no scientific-computing deps exist; measured the grid size (91) and corpus size (265) that make stdlib sufficient.
- Architecture (calibration-as-SSOT, capture pipeline, version stamping, reuse seams): HIGH — every reuse point verified against the actual module it reuses; mirrors the proven Phase 2 pattern.
- Fitting method (constrained max-margin + grouped-CV, no Platt/isotonic): MEDIUM — established practice, grounded in the measured (non-probability) score distribution and the small-n reality, but the specific selection strategy is a design choice to confirm (A3).
- Corpus/split sizing (HE bottleneck, per-family power): HIGH on the arithmetic (measured), MEDIUM on the exact targets (a funded-effort judgement).
- Pitfalls: HIGH — five of six are grounded directly in measured numbers or existing repo code/comments.

**Research date:** 2026-07-20
**Valid until:** ~2026-08-19 (30 days — stable: stdlib methods + an internal codebase, no fast-moving external library surface).
