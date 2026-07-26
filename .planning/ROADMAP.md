# Roadmap: FraudSafe

## Overview

This milestone upgrades FraudSafe from a working single-household demo to a mass-deployable product without ever regressing the one thing that cannot fail: the defended false-positive budget (FPR ≤ 4%, per language). The journey follows the research-validated dependency chain. First we make the eval-harness safety net machine-enforced so every risky change afterward is caught. Then we build **data before logic before packaging**: a single source of truth for detection data (killing Python↔JS drift), fitted calibration plus a bounded ML signal, real URL threat feeds, a governed LLM tier, a poisoning-resistant learning loop and honest community feed, a stateless multi-user Postgres backend, and finally offline-first signed distribution with a WCAG 2.2 AA accessibility audit. The `Verdict`/`Signal` contract and the `store.py` interface stay invariant throughout.

## Phases

**Phase Numbering:**

- Integer phases (1, 2, 3): Planned milestone work
- Decimal phases (2.1, 2.2): Urgent insertions (marked with INSERTED)

Decimal phases appear between their surrounding integers in numeric order.

- [x] **Phase 1: CI Eval-Gate Enforcement** - Make the three harness gates hard, merge-blocking CI checks so no later change regresses FPR silently
- [x] **Phase 2: Comprehensive Single-Source Fraud Knowledge Engine** - One schema-validated, exhaustively-researched fraud dataset (every known scam family, EN+HE) compiled to Python + JS at build time, killing drift
- [x] **Phase 3: Calibration & Corpus** - Fitted, versioned thresholds/weights, a leakage-safe ≥500-case corpus, and a human-gated beta-capture pipeline (LEARN-01 foundation)
- [x] **Phase 3.1: App UX & Detection-Context Makeover** (INSERTED 2026-07-20) - Alert-threshold notification policy, notification-listener bug fixes (stuck/repeat alert, deep-link), and first-cut sender/channel/intent "big-picture" detection — from real beta issues. All 8 plans + 7 requirements delivered; end-of-phase interactive human smoke test is the remaining gate (`human_verify_mode: end-of-phase`)
- [x] **Phase 4: Compact ML Signal** - A calibrated, bounded, rule-corroborated ML signal fused into the engine (completed 2026-07-22)
- [x] **Phase 5: URL Threat Intelligence** - Real signed URL feeds as weighted, freshness-decayed, off-critical-path signals
 (completed 2026-07-22)
- [x] **Phase 6: LLM Tier Hardening** - Cached, budgeted, timed, circuit-broken cloud adjudication that never blocks a verdict
- [x] **Phase 7: Learning Loop & Community Feed** - Human-gated, poisoning-resistant learning and honest k-anonymous aggregates
 (completed 2026-07-23)
- [x] **Phase 8: Postgres Backend & Multi-User Isolation** - JSON store swapped for Postgres behind store.py, migrated safely, tenant-scoped
- [x] **Phase 9: Stateless API Tier & Ops** - Singletons moved to Redis, structured logging, health/ready probes for horizontal scale
- [ ] **Phase 10: Offline-First Distribution & Accessibility** - Signed on-device parity engine, version-pinned sync, native integration, WCAG 2.2 AA

## Phase Details

### Phase 1: CI Eval-Gate Enforcement

**Goal**: The false-positive safety net becomes machine-enforced — the three harness gates block every merge, so no later phase can regress the FPR budget silently. This is the scaffolding every downstream phase depends on.
**Depends on**: Nothing (first phase)
**Requirements**: GATE-01, GATE-02, GATE-03, GATE-04
**Success Criteria** (what must be TRUE):

  1. Opening a PR runs `test_detection.py`, `eval_harness.py`, and `test_verdict_quality.py` as required checks; a failing gate blocks merge (not run-when-remembered)
  2. The harness fails CI if EN or HE FPR exceeds 4% or critical-family recall drops below 95%, evaluated per-language independently
  3. The harness fails any DANGER or CAUTION verdict that carries no human-readable evidence token
  4. `pip-audit` (or equivalent) runs in CI with a visible pass/fail status and no `|| true` swallow

**Plans**: 2 plans

  - [x] 01-01-PLAN.md — CI enforcement structure (3 named gate jobs + HIGH/CRITICAL pip-audit) & branch-protection doc [GATE-01, GATE-04]
  - [x] 01-02-PLAN.md — Harness per-language EN/HE budgets + evidence-grounding gate [GATE-02, GATE-03]

### Phase 2: Comprehensive Single-Source Fraud Knowledge Engine

**Goal**: Detection knowledge becomes both *authoritative* and *comprehensive*: one schema-validated dataset holding an exhaustively-researched catalog of the global scam landscape (every known fraud family, its variants, payment rails, tactic patterns, brand targets — EN+HE), compiled deterministically to Python and JS so drift is structurally impossible. This is the knowledge core of the product; Phases 3-5 make it measurable, adaptive, and live. Coverage expansion is governed by the Phase 1 gates — every added family ships with corpus cases and must hold the per-language FPR budget (comprehensiveness never buys a false alarm).
**Depends on**: Phase 1
**Requirements**: DATA-01, DATA-02, DATA-03, DATA-04, DATA-05, DATA-06
**Success Criteria** (what must be TRUE):

  1. Taxonomy, payment rails, tactic patterns, brand lists, and homoglyph/normalization maps live in one schema-validated dataset under `detection-data/`, with generated Python and JS artifacts marked do-not-edit
  2. A CI check fails the build when the compiled JS dataset and the Python source diverge (drift is a red build)
  3. The eval harness passes against the generated Python data — behavioral equivalence for pre-existing families, and every NEWLY added family has corpus cases proving detection while EN FPR stays within budget
  4. Text is normalized identically (NFKC, homoglyph folding, zero-width / RTL-override stripping) before both the Python and JS engines see it, from the single-source normalizer
  5. The taxonomy demonstrably covers the researched 2026 global scam landscape: a documented landscape catalog (`detection-data/LANDSCAPE.md`) maps every researched fraud category to a taxonomy family (or a documented deliberate exclusion), with no unmapped categories

**Plans**: 9 plans

  - [x] 02-01-PLAN.md — SSOT JSON-Schema contract + additive schema.Channel/Verdict changes + build deps [DATA-01]
  - [x] 02-02-PLAN.md — Deterministic compiler (regex-portability lint) + single-source normalize + CI drift gate [DATA-02, DATA-03, DATA-05]
  - [x] 02-03-PLAN.md — Migrate all 47 families + rails + tactics into the SSOT (structural equivalence) [DATA-01, DATA-04]
  - [x] 02-04-PLAN.md — Swap engine to generated data + behavioral-equivalence proof (harness unchanged) [DATA-04]
  - [x] 02-05-PLAN.md — 5 tactic levers + pay_to_withdraw (supersedes-aware, arc-level) [DATA-06]
  - [x] 02-06-PLAN.md — il_official_domain + sms_sender_id_untrust + _BRANDS + Hebrew final-form normalize [DATA-05, DATA-06]
  - [x] 02-07-PLAN.md — il_toll_kvish6 (+ variants) + fraud_variant reporting [DATA-06]
  - [x] 02-08-PLAN.md — financial_sextortion_minor (crisis routing) + phantom_hacker (arc) [DATA-06]
  - [x] 02-09-PLAN.md — LANDSCAPE.md coverage map + final gates [DATA-06]

### Phase 3: Calibration & Corpus

**Goal**: Thresholds and fusion weights become fitted, versioned data (not hand-tuned constants); the corpus grows to a leakage-safe ≥500 cases that both the calibration fit and the later ML signal depend on; and a human-gated beta-capture pipeline lets real messages seen during beta grow that corpus (the foundation the Phase 7 learning loop later extends).
**Depends on**: Phase 2
**Requirements**: CALIB-01, CALIB-02, CALIB-05, LEARN-01 *(pulled forward 2026-07-20 — the review-queue capture substrate; LEARN-02..05 automation stays Phase 7)*
**Success Criteria** (what must be TRUE):

  1. Fusion weights and DANGER_T / CAUTION_T thresholds are fitted against the eval corpus and stored as versioned `calibration.yaml`, not code constants
  2. Every verdict is stamped with the `ruleset_version` and `model_version` that produced it
  3. The corpus reaches ≥500 human-confirmed EN+HE labeled cases, split by campaign/template family, with time-based and novelty holdout slices
  4. After re-fitting, the harness still passes FPR ≤ 4% and critical-family recall ≥ 95% independently for EN and HE
  5. Beta messages (external testers, opt-in) land in an encrypted review queue with the engine verdict as a suggestion only; a case enters the corpus only on per-case human confirmation; no report auto-moves a detection weight or the shipping model (LEARN-01); queue submission is rate-limited and PII-scrubbed

**Plans**: 8 plans

  - [x] 03-01-PLAN.md — Calibration SSOT scaffold + version hashing (bootstrap = current constants) [CALIB-01, CALIB-02]
  - [x] 03-02-PLAN.md — Capture substrate: consent + encrypted review queue + hooks [LEARN-01 ingress half; export is 03-05]
  - [x] 03-03-PLAN.md — Corpus provenance schema (6-tuple, behavior-preserving) + leakage-safe campaign split machinery (tools/campaign_split.py) + mechanism gates; >=500 gate honestly RED [CALIB-05 mechanism half]
  - [x] 03-04-PLAN.md — Orchestrator: score() seam + read calibration + stamp versions + honesty gate [CALIB-02 complete; CALIB-01 runtime-load half — fit is 03-08]
  - [x] 03-05-PLAN.md — Operator review + export CLI (tools/review_queue.py: queue -> human confirm -> corpus; PII re-scrub at export; local, no HTTP surface). LEARN-01 COMPLETE (ingress 03-02 + export 03-05); CALIB-05 export path [LEARN-01, CALIB-05]
  - [x] 03-06-PLAN.md — Hebrew kept as-is (~64: 35 benign / 29 scam); "train as we go" capture-driven growth documented in corpus.py; HE FPR budget verified holding at n=35 (measured 0.12 margin below caution — no fit-insurance buffer needed) [CALIB-05 HE half; fit is 03-08]
  - [x] 03-07-PLAN.md — EN corpus growth: stdlib ingest CLI (suggest→human-confirm→export) + 249 human-confirmed Mendeley cases + 46 curated EN hard-negatives (recruiter/finance FP class) → corpus 265→560 (>=500 GREEN); CC BY 4.0 attribution (NOTICE + LANDSCAPE.md §7); budget held (EN FPR 0/238, HE 0/35, crit 67/67 & 15/15) [CALIB-05 corpus half — fit is 03-08]
  - [x] 03-08-PLAN.md — Fit (constrained max-margin operating point over the 560-case corpus): caution_t 0.30→0.29, critical_weight 0.40→0.37, danger_t retained 0.62 (non-identifiable under the critical floor); budget holds per language, drift-gated + behavioural-diff non-regressing [CALIB-01, CALIB-05]

### Phase 3.1: App UX & Detection-Context Makeover (INSERTED)

**Goal**: Fix the trust-eroding issues surfaced in real beta use — the app should alert only for high-confidence fraud (not spam), never re-alert stale/duplicate notifications, deep-link a tapped alert to the right verdict, and weigh the *big picture* (sender, channel, intent) so legitimate messages with scam-adjacent words aren't flagged. Governed by the same FPR budget.
**Depends on**: Phase 3 (needs the calibrated confidence + version stamp + the corpus/regression guards)
**Requirements**: CORROB-01, NOTIF-01, NOTIF-02, SENDER-01, INTENT-01, FEEDBACK-01, RECALL-01
**Intake**: `.planning/phases/03.1-app-ux-detection-makeover/INTAKE.md` (root-cause analysis of all 5 issues)
**Success Criteria** (what must be TRUE):

  1. A distinct alert threshold: the app pushes a user-facing notification only for high-confidence fraud; spam/caution is logged, not alerted (cutoff — danger-only vs danger+confidence-floor — to be confirmed with the user)
  2. An updating/summary messaging notification (e.g. Telegram) never re-alerts on unchanged content; only genuinely new message text is analyzed; alert state clears when the message is read/dismissed
  3. Tapping an alert opens that specific verdict, not the app's front page
  4. Legitimate messages carrying scam-adjacent keywords (recruiter/job emails, genuine finance) are not flagged — a payment rail alone does not alert without corroboration (sender/channel/intent weighed), holding the per-language FPR budget
  5. The real false-alarms captured in beta (the LinkedIn "payments analyst" case, reproduced from the actual message) are added as corpus regression guards

**Plans**: 8 plans

  - [x] 03.1-01-PLAN.md — CORROB-01 rail-aware corroboration damper (live crypto-FP fix) + D-15 hard-negatives + re-fit [CORROB-01]
  - [x] 03.1-02-PLAN.md — Fitted, bounded, drift-gated alert_floor calibration output [NOTIF-01 partial — alert_floor half; should_alert is 03.1-03]
  - [x] 03.1-03-PLAN.md — Server should_alert output + spam-family tag (single-source alert policy) [NOTIF-01]
  - [x] 03.1-04-PLAN.md — Trusted-sender prior + demand-vs-mention intent (first-cut big-picture) [SENDER-01, INTENT-01]
  - [x] 03.1-05-PLAN.md — Android listener: MessagingStyle delta, dedup/stable-id, clear-on-remove, deep-link + should_alert gate [NOTIF-02]
  - [x] 03.1-06-PLAN.md — PWA verdict-detail view (window.__fsVerdict) + web-push parity [NOTIF-02]
  - [x] 03.1-07-PLAN.md — Budget-guarded "prize + call-to-claim number" recall pattern + recall guards [RECALL-01]
  - [x] 03.1-08-PLAN.md — POST /api/alert-feedback (adaptive-free, enqueue-only) -> LEARN-01 human-gated queue + give-feedback control on the verdict-detail view; per-item consent = the submit tap (D-14); suggest_readonly snapshot/restore leaves adaptive.py byte-identical [FEEDBACK-01]

### Phase 4: Compact ML Signal

**Goal**: A calibrated, on-device-capable classifier contributes one bounded, rule-corroborated signal that lifts recall without touching the FPR budget or eroding explainability.
**Depends on**: Phase 3
**Requirements**: CALIB-03, CALIB-04
**Success Criteria** (what must be TRUE):

  1. A compact multilingual (EN+HE) text classifier (embedding + calibrated logistic head, ONNX-exported) contributes one calibrated, probability-valid signal to fusion
  2. The ML signal is additive and bounded — a benign-looking message cannot be pushed to DANGER by the model alone without a corroborating explainable rule
  3. Post-fusion, the harness shows recall improvement while EN and HE FPR each stay ≤ 4%
  4. Every DANGER/CAUTION reason still originates from a rule evidence token, never a model score (evidence-grounding gate stays green)

**Plans**: 6 plans

  - [x] 04-01-PLAN.md — Two-tier ML deps (lean onnxruntime runtime + build-only train stack) + package-legitimacy gate + calibration schema/compiler extension (ml_weight/ml_cap) + bootstrap [CALIB-03]
  - [x] 04-02-PLAN.md — External training-data curation (Mendeley recall-gap + public phishing): human-confirmed, attributed, TRAINING-ONLY, leakage-safe [CALIB-03]
  - [x] 04-03-PLAN.md — tools/train_ml_signal.py: embed (e5-small) -> sigmoid-calibrated head -> bundled int8 ONNX artifact + train-time ECE/Brier + TF-IDF ablation gates [CALIB-03]
  - [x] 04-04-PLAN.md — Fit bounded ml_cap/ml_weight (< critical_weight) on the leakage-safe holdout + emit SSOT + hash-pin the .onnx + CI drift gate [CALIB-03, CALIB-04]
  - [x] 04-05-PLAN.md — Runtime ml_signal.py (singleton ORT, empty evidence, graceful [], validity gate) + engine fusion insertion + orchestrator verify [CALIB-03, CALIB-04]
  - [x] 04-06-PLAN.md — eval_harness ML gates (recall lift + per-language FPR fused + ML-alone-DANGER == 0) + test_ml_signal fault-injection + import-isolation [CALIB-03, CALIB-04]

### Phase 5: URL Threat Intelligence

**Goal**: Real URL threat feeds contribute weighted, freshness-decayed signals from a signed local cache that never blocks the live verdict path.
**Depends on**: Phase 4
**Requirements**: URL-01, URL-02, URL-03, URL-04, URL-05
**Success Criteria** (what must be TRUE):

  1. The engine integrates URLhaus (bundled) plus Google Web Risk (cached live-query) — refreshed by a background job into a local hashed cache; the verdict path reads the cache and never blocks on a live fetch (feed set revised 2026-07-22 per CONTEXT D-01/D-08: OpenPhish dropped, Safe Browsing swapped to Web Risk on for-profit licensing grounds)
  2. Feeds ship as Ed25519-signed, versioned bundles that the client verifies before swap-in
  3. A feed hit is one weighted signal with freshness decay and a high-trust allowlist; a feed hit alone on a shortener/CDN/shared host never yields DANGER
  4. RDAP domain-age lookup (`whodap`) contributes a cached, timed signal off the live critical path with graceful fallback
  5. Each integrated feed has a documented license summary in the repo confirming caching/redistribution/attribution terms

**Plans**: 7 plans

  - [x] 05-01-PLAN.md — SSOT foundation: fitted feed/RDAP calibration params + shared_hosts/high_trust_allowlist DATA lists [URL-03, URL-04] (foundation only — URL-03/04 consumed in 05-04/05-06/05-07)
  - [x] 05-02-PLAN.md — Ed25519 signed-bundle machinery (sign/verify-before-swap/downgrade-refusal) + FEEDS singleton + keygen CLI [URL-02] (machinery only — URL-02 consumed in 05-04/05-05/05-07; unit-proven 6/6, no new crypto dep)
  - [x] 05-03-PLAN.md — Per-feed license summaries in NOTICE + machine-checked license gate [URL-05]
  - [x] 05-04-PLAN.md — feed_intel: sub-critical, freshness-decayed, capped/allowlisted feed-hit signal read from the in-memory cache (never-block) [URL-02, URL-03]
  - [x] 05-05-PLAN.md — Background refresh daemon: URLhaus fetch + Web Risk local prefix DB + build/sign/verify/swap [URL-01] (refresh mechanism only — URL-01 goes live at 05-07 when the daemon is started at startup + the real key is re-pinned; 11/11 tests, off-path so eval_harness byte-identical)
  - [x] 05-06-PLAN.md — RDAP domain-age (whodap, gated by a package-legitimacy checkpoint): rdap_intel.py — cached_signal (cache-only hot read), warm (off-path hard-timed lookup, except WhodapError -> [] covers .il/.io/.de + rate-limit + timeout), maybe_warm (default-ON deduped fire-and-forget, suppressed only by FRAUDSAFE_RDAP_DISABLED); sub-critical asserted at import [URL-04] (signal module only — URL-04 goes live at 05-07 engine fusion; whodap==0.1.16 pinned post-checkpoint, runtime-tier audit clean; test_rdap_intel 7/7, off-path so eval_harness byte-identical)
  - [x] 05-07-PLAN.md — Integration wiring: engine fusion + refresh startup + signed-bundle serve + health staleness [URL-01, URL-02, URL-03, URL-04]

### Phase 6: LLM Tier Hardening

**Goal**: The opt-in cloud adjudication tier becomes governed — cached, budgeted, timed, and circuit-broken — so it never blocks a verdict or runs away on cost. Introduces Redis for the request cache and budget.
**Depends on**: Phase 5
**Requirements**: LLM-01, LLM-02, LLM-03, LLM-04
**Success Criteria** (what must be TRUE):

  1. Identical/near-identical adjudications are served from a Redis request cache keyed on `(normalized_text, model, prompt_version)`
  2. A per-device daily budget gates LLM invocation; over budget, the engine degrades gracefully to the rules/ML verdict
  3. Every LLM call has a hard timeout and is wrapped in an async circuit breaker; an open circuit or timeout falls straight to the offline engine and never blocks the live verdict
  4. Cost and escalation-rate (fraction of messages hitting the LLM) metrics are emitted

**Plans**: 6 plans in 4 waves
  - [x] 06-01-PLAN.md — Package-legitimacy gate + pin redis==8.0.1 / purgatory==3.0.1 (Wave 1)
  - [x] 06-02-PLAN.md — LLM call-seam hardening: 3s timeout + max_retries=0, usage return, breaker hook (Wave 1)
  - [x] 06-03-PLAN.md — Fail-fast get_redis() client + Render Key Value wiring (Wave 1)
  - [x] 06-04-PLAN.md — Governance wrapper: cache -> budget -> circuit-breaker -> cost/escalation metrics (Wave 2)
  - [x] 06-05-PLAN.md — Request-path wiring (device_id, governed_adjudicate) + admin GET /api/metrics (Wave 3) [LLM-02, LLM-04]
  - [x] 06-06-PLAN.md — Gap-closure: govern the vision tier (shared budget + 'llm-vision' breaker + honest metrics + image cache); device_id into /api/analyze-image (Wave 4) [LLM-02, LLM-03, LLM-04]

### Phase 7: Learning Loop & Community Feed

**Goal**: The learning loop becomes a poisoning-resistant security boundary, and the fabricated community feed is replaced with honest, k-anonymous, privacy-preserving real aggregates.
**Depends on**: Phase 6
**Requirements**: LEARN-01, LEARN-02, LEARN-03, LEARN-04, LEARN-05
**Success Criteria** (what must be TRUE):

  1. User reports land in a review queue; no report auto-updates the shipping model
  2. Confirmed reports update a candidate ruleset; promotion is an explicit, versioned, human-approved release with rollback that must pass the full eval harness before shipping
  3. All indicator types (including specific URLs/phones/handles) require corroboration from multiple distinct reporters; coordinated bursts are rate-limited and deduplicated by device and indicator
  4. The fabricated `/api/community` demo feed is deleted and replaced with real aggregates, each labeled with data freshness (or "not enough data yet" — never a fabricated number)
  5. Community aggregation uses only server-secret-salted indicator hashes, never raw message text (enforced by a test), and a trend surfaces only after ≥k distinct reporters

**Plans**: 3 plans

  - [x] 07-01-PLAN.md — k=5 distinct-device corroboration (all indicator types gated) + salt-basis reconcile + s: template hash [LEARN-03, LEARN-05]
  - [x] 07-02-PLAN.md — Eval-gated versioned promote/rollback CLI (extends review_queue.py; refuses on FPR regression) [LEARN-02]
  - [x] 07-03-PLAN.md — Honest k-anonymous /api/community (salted family trends + freshness, or "not enough data yet") [LEARN-04, LEARN-05]

### Phase 8: Postgres Backend & Multi-User Isolation

**Goal**: The JSON-file store becomes Postgres behind the unchanged `store.py` interface, migrated without data loss and with proven per-tenant isolation and fail-closed crypto.
**Depends on**: Phase 7
**Requirements**: BACKEND-01, BACKEND-02, BACKEND-03, BACKEND-06
**Success Criteria** (what must be TRUE):

  1. The JSON-file store is replaced by Postgres (SQLAlchemy 2.0 async + Alembic) behind the unchanged `store.py` interface
  2. The JSON→Postgres migration verifies row counts and field checksums, fails loudly on any mismatch, has a tested downgrade, and backs up the source immutably before cutover
  3. Every `/api/*` route is scoped to the authenticated device/family at a single repository choke point; negative authz tests prove device B cannot read device A's data
  4. Crypto fails closed — a missing `cryptography` package or secret aborts startup rather than storing plaintext; corrupt reads fail loudly rather than returning empty

**Plans**: 08-01 (Postgres store behind store.py) · 08-02 (JSON->PG migrator) · 08-03 (tenant isolation) · 08-04 (fail-closed crypto) — ALL COMPLETE 2026-07-26

### Phase 9: Stateless API Tier & Ops

**Goal**: The API tier becomes stateless and observable — the in-process singletons move to Redis and structured logging plus health probes make it operable across a horizontally scaled fleet.
**Depends on**: Phase 8
**Requirements**: BACKEND-04, BACKEND-05
**Success Criteria** (what must be TRUE):

  1. Rate limiting and the LLM cache move to Redis so limits hold across a stateless, multi-instance API tier; the `MODEL`/`TRACKER`/`LIMITER` singletons are removed
  2. The API tier has structured logging with request IDs and PII scrubbing
  3. `/healthz` and `/readyz` probes report tier health and readiness
  4. Rate limits demonstrably hold across a simulated multi-instance restart (no reset-on-deploy)

**Plans**: 09-01 (shared rate limits) · 09-02 (shared detection state) · 09-03 (observability) — ALL COMPLETE 2026-07-26

### Phase 10: Offline-First Distribution & Accessibility

**Goal**: The device produces full offline verdicts at proven parity with the server, syncs signed version-pinned bundles, deepens native integration, and passes a WCAG 2.2 AA accessibility audit.
**Depends on**: Phase 9
**Requirements**: OFFLINE-01, OFFLINE-02, OFFLINE-03, OFFLINE-04, OFFLINE-05
**Success Criteria** (what must be TRUE):

  1. The on-device engine produces a full explainable verdict with no network, from the single-source compiled rules (families, rails, tactics, dampers, fitted thresholds) — and is a FAITHFUL SUBSET of the server: equal-or-less confident, never more. AMENDED 2026-07-26 (was: "single-source rules + compact ML + cached signed feed snapshot"). The compact ML head and the cached signed feed snapshot stay SERVER-SIDE by decision: the ML port would add ~0.5 MB to every phone plus sklearn-vs-JS numeric-skew risk for a signal that is capped below the critical floor and can never floor DANGER alone (CALIB-04), and the feed snapshot is OFFLINE-03's signed-bundle work. The subset claim is not a promise — `tools/parity_eval.mjs` measures it every CI run (benign false alarms must stay 0). Deferred sub-item, not silently dropped: an on-device ML head is revisitable if the parity gate ever shows the rules-only device missing scams the server catches
  2. The shared eval corpus runs against both the Python and JS engines in CI and proves identical risk-tier parity for a sampled case set
  3. Feeds and rulesets sync to devices as signed, version-pinned bundles; unsigned or downgrade bundles are refused, and a bundle older than N days surfaces an honest staleness note
  4. Android integrates CallScreeningService and in-place SMS handling (iOS Share-sheet extension REMOVED from scope 2026-07-26 — no Apple hardware; Android + PWA only)
  5. Large-text and high-contrast modes, full RTL polish, and screen-reader labels on every verdict element are audited against WCAG 2.2 AA

**Plans**: TBD
**UI hint**: yes

## Progress

**Execution Order:**
Phases execute in numeric order: 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 → 9 → 10

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. CI Eval-Gate Enforcement | 2/2 | Complete | 2026-07-20 |
| 2. Comprehensive Single-Source Fraud Knowledge Engine | 9/9 | Complete | 2026-07-20 |
| 3. Calibration & Corpus | 8/8 | Complete | 2026-07-21 |
| 4. Compact ML Signal | 6/6 | Complete   | 2026-07-22 |
| 5. URL Threat Intelligence | 7/7 | Complete   | 2026-07-22 |
| 6. LLM Tier Hardening | 6/6 | Complete   | 2026-07-23 |
| 7. Learning Loop & Community Feed | 3/3 | Complete   | 2026-07-23 |
| 8. Postgres Backend & Multi-User Isolation | 4/4 | Complete | 2026-07-26 |
| 9. Stateless API Tier & Ops | 3/3 | Complete | 2026-07-26 |
| 10. Offline-First Distribution & Accessibility | 0/TBD (no plan files) | In progress — OFFLINE-01/02 closed | - |
