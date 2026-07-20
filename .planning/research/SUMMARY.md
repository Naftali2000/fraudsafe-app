# Project Research Summary

**Project:** FraudSafe
**Domain:** Consumer anti-scam / fraud-detection guardian (brownfield upgrade)
**Researched:** 2026-07-19
**Confidence:** HIGH (backend, feeds, resilience); MEDIUM (exact on-device ML model pick — must be settled by a corpus bake-off, not asserted)

## Executive Summary

FraudSafe is a working FastAPI + PWA + Capacitor anti-scam app moving from a single-household demo to a mass-deployable product. Four researchers examined the stack, feature landscape, target architecture, and failure modes for the four declared upgrade dimensions (detection core, learning loop, multi-user backend, mass distribution). The consistent conclusion: this is a **targeted evolution of a sound layered pipeline**, not a rewrite. The `Verdict`/`Signal` contract and the `store.py` interface are the two invariants everything pivots around.

The single most important cross-cutting finding — surfaced independently by the architecture and pitfalls research — is that the naive ordering in `UPGRADE-PROMPT.md` (start with the ML layer) is backwards. The CI eval-gate that enforces the false-positive budget currently runs **manually**, so every risky change this milestone introduces (ML fusion, imported feed false-positives, poisoned community reports, fabricated feeds) could merge without the harness ever running. The eval-gate must be wired as a hard, merge-blocking CI gate **first**, as scaffolding for everything else. After that, the dependency chain is: single-source detection data → calibrated fusion config → stateless multi-user API tier → offline-first signed sync.

The governing constraint reframes most work: **the defended false-positive budget (FPR ≤ 4%) is the one thing that cannot regress** — for seniors, a false alarm erodes trust as badly as a miss. Every ML, feed, and learning-loop change is therefore judged as "did we quietly trade FPR for recall without the harness catching it."

## Key Findings

### Recommended Stack

The existing Python 3.12 / FastAPI / vanilla-JS PWA / Capacitor 8 / Anthropic tier is fixed; every recommendation preserves the `store.py` seam and single-`app.html` reuse.

**Core technologies:**
- **On-device ML**: frozen `paraphrase-multilingual-MiniLM-L12-v2` embeddings + calibrated scikit-learn logistic head, exported to ONNX (server: `onnxruntime`; device: Transformers.js **v3** / `onnxruntime-web` WASM) — NOT a distilled end-to-end transformer (kills calibration on a ≤500-case corpus), NOT BGE-M3 (too large for mobile). Final model pick (MiniLM vs `multilingual-e5-small`) settled by an eval-harness bake-off on the EN+HE holdout.
- **URL feeds**: URLhaus (abuse.ch, Auth-Key mandatory since 2025-06-30) + OpenPhish community + Google Safe Browsing **v5**; `whodap` for RDAP domain-age. Avoid PhishTank as a required dependency (registration closed since 2020), avoid Safe Browsing v4 (ends 2027-03-31). Ship signed hashed daily bundles, never live per-request fetches on the verdict path.
- **Backend**: SQLAlchemy **2.0 async** + `asyncpg` + Alembic behind the unchanged `store.py`; `redis.asyncio` (redis-py 5.2+) for rate limiting + LLM cache; `limits` for rate limiting.
- **LLM hardening**: `purgatory` (asyncio-native circuit breaker — not `pybreaker`, whose async is Tornado-only), breaker outside / SDK `max_retries`+`timeout` inside, falling back to the offline engine so the live path never blocks.

### Expected Features

**Must have (table stakes for a 2026 anti-scam product):**
- Human-gated learning (review queue), not opaque auto-learning
- Real community/threat feed with data-freshness labeling (the current `/api/community` fabricated demo must be deleted)
- Native integration: Android CallScreeningService + SMS handling; iOS Share-sheet / message-filter extension
- STIR/SHAKEN caller verification surfaced in plain language

**Should have (differentiators — mostly already FraudSafe's moat):**
- Plain-language, rule-grounded verdicts with no raw scores (existing, must be protected from ML erosion)
- Anonymized indicator aggregation + named campaign clustering (real, not fabricated)
- Rollback-able, harness-gated, anti-poisoning learning loop

**Defer (v2+):**
- End-to-end distilled/fine-tuned transformer (only past a few thousand labels)
- Per-region CDN feed edges, async campaign-clustering workers (only at 100k+ users)

### Architecture Approach

Evolve the layered pipeline in place. Author detection knowledge once as schema-validated YAML in a new `detection-data/` SSOT; a deterministic build-time compiler emits `taxonomy.py` + `taxonomy.js` + a signed feed snapshot + a version stamp. The device engine (rules + compact ML + cached signed feed) is authoritative and produces full verdicts with no network; the cloud tier only sharpens ambiguous cases behind a timeout + circuit breaker. Thresholds and fusion weights become versioned `calibration.yaml` data, not code constants, stamped into every verdict for traceability.

**Major components (build order = dependency order):**
1. **CI eval-gate** — make the three harness gates merge-blocking (pulled to the front; everything depends on it)
2. **Single Source of Truth detection data + compiler** — kills Python↔JS drift; foundation for all engine work
3. **Calibration/fusion config + compact ML signal** — fitted weights/thresholds as versioned data; ML as one bounded, rule-corroborated signal
4. **Real URL feeds + shared resilience wrapper** — weighted signal, freshness decay, allowlist, off-critical-path
5. **LLM tier hardening** — Redis cache + per-device budget + timeout + circuit breaker
6. **Learning loop + real community feed** — review queue as a security boundary; salted-hash-only, k-anonymous aggregates
7. **Stateless multi-user API tier** — Postgres behind `store.py`, Redis for the three singletons, version-stamped verdicts
8. **Offline-first signed sync** — device/cloud parity proven by running the shared corpus against both engines

### Critical Pitfalls

1. **Eval-gate isn't actually enforced** (P0, sequence first) — the safety net runs manually; wire the three gates as merge-blocking CI before anything else.
2. **ML layer silently trades FPR for recall** — uncalibrated fused scores fire on benign OTPs/bank alerts. Calibrate (Platt/isotonic) per-language before fusion; fit thresholds against the harness; keep the ML signal additive and rule-corroborated.
3. **Train/test leakage** — near-duplicate scam templates leak across a naive split; split by campaign/template family, add time-based + novelty holdout slices; never derive labels solely from the current engine.
4. **"Multilingual" is quietly monolingual** — enforce independent EN and HE FPR/recall budgets; ensure statistically meaningful HE case counts.
5. **ML eats explainability** — the reason must always come from a rule/tactic hit, never a score; add a harness check that every DANGER/CAUTION verdict carries a human-readable evidence token.
6. **Feeds import other people's false positives** — treat a feed hit as one weighted signal with freshness decay + allowlist; never domain-block shorteners/CDNs; add feed cases to the corpus.
7. **Community loop poisoned by fake reports** — no report auto-updates the shipping model; review queue + corroboration for all indicators + harness-gated promotion.
8. **Migration data loss / multi-user isolation leak** — row-count + checksum verification, tested downgrade, repository-level tenant scoping, negative authz tests.

## Roadmap Implications

- **Sequence the eval-gate first** — it is a prerequisite, not a P3 afterthought.
- **Build data before logic before packaging** — SSOT → calibration → API tier → offline sync.
- **Share one resilience wrapper** for LLM and feed calls (timeout + circuit breaker + offline fallback).
- **Every new detection surface gets a corresponding harness budget line** (per-language FPR/recall, evidence-grounding, feed-FP cases, promoted-report-must-pass-harness, cross-engine parity) — otherwise it ships unmeasured.
- **Fine granularity fits**: the eight components above split cleanly into focused phases with tight, harness-verifiable goals.

---
*Research summary for: FraudSafe consumer anti-scam brownfield upgrade*
*Researched: 2026-07-19*
