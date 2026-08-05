# Phase 3 Discussion Log

**Date:** 2026-07-20
**Mode:** discuss (default)

*Human-reference record of the discuss-phase session. Not consumed by downstream agents — see `03-CONTEXT.md` for the locked decisions.*

## Gray areas presented

Four phase-specific gray areas were offered (multiSelect), grounded in the current code (thresholds are hand-tuned constants in `orchestrator.py`; corpus at 265 cases / 201 EN / 64 HE):

1. **Corpus sourcing** — where ≥500 human-confirmed, non-engine-derived labels come from.
2. **What gets fitted** — thresholds only vs thresholds + fusion weights.
3. **Leakage-safe splitting** — campaign/template-family definition + holdout.
4. **Versioning scheme** — form + placement of `ruleset_version` / `model_version`.

## User selection & direction

> "look online for legitimate scam fraud databases and take it from there"

The user engaged the **Corpus sourcing** area and directed live research into legitimate online scam/fraud databases, delegating the follow-through.

## Research performed (2026-07-20)

- **EN:** legitimate, CC BY 4.0 data exists — Mendeley SMS Phishing Dataset (638 smishing + 489 spam + 4,844 ham), UCI SMS Spam Collection, HuggingFace aggregates. → D-02.
- **HE:** confirmed across Kaggle / HuggingFace / academia that **no off-the-shelf Hebrew scam dataset exists** (Hebrew is low-resource). Real reported campaigns via the Israel National Cyber Directorate + press are the source; hand-assembly with provenance is required. → D-03.
- Key finding: **EN can be downloaded; HE must be hand-curated** — the dominant planning reality.

## Decisions captured → `03-CONTEXT.md`

- D-01..D-04: corpus sourcing strategy (EN licensed ingest + HE hand-assembly + human family-confirmation + PII scrub).
- D-05..D-07: recommended defaults for the three unselected areas (fit thresholds first; campaign/time/novelty holdout; two-field versioning mirroring the Phase 2 SSOT pattern) — flagged for planner/researcher confirmation.

## Deferred

- The 15 `planned-P3` families (corpus is their prerequisite), per-signal weight fitting (stretch), the ML classifier (Phase 4).
