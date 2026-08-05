# Requirements: FraudSafe

**Defined:** 2026-07-19
**Core Value:** A frightened person facing a convincing scam gets an instant, correct, plain-language verdict — right often enough that they trust it — under a defended false-positive budget that cannot regress.

## v1 Requirements

Requirements for this milestone: the upgrade from working single-household demo to mass-deployable product. Each maps to exactly one roadmap phase. Categories are ordered by the research-validated dependency chain (eval-gate first, then data → logic → packaging).

### Eval-Gate & Test Enforcement (GATE)

- [x] **GATE-01**: `tests/test_detection.py`, `tests/eval_harness.py`, and `tests/test_verdict_quality.py` run as hard, merge-blocking CI checks on every pull request (not manually)
- [x] **GATE-02**: The eval harness enforces FPR ≤ 4% and critical-family recall ≥ 95% independently for English and Hebrew, failing CI if either language regresses
- [x] **GATE-03**: The harness fails any DANGER or CAUTION verdict that carries no human-readable evidence token (evidence-grounding gate)
- [x] **GATE-04**: `pip-audit` (or equivalent dependency scan) runs in CI and its pass/fail status is visible (no silent `|| true`)

### Single Source of Truth Detection Data (DATA)

- [x] **DATA-01**: Taxonomy, payment rails, tactic patterns, brand lists, and homoglyph/normalization maps live in one schema-validated dataset under `detection-data/`
- [x] **DATA-02**: A deterministic build-time compiler emits the Python and JS detection artifacts from the single dataset; generated files are marked do-not-edit
- [x] **DATA-03**: A CI check fails the build when the compiled JS dataset and the Python source diverge (drift becomes a red build)
- [x] **DATA-04**: Generated Python detection data is behaviorally equivalent to the pre-migration `fraud_taxonomy.py`, proven by the eval harness passing unchanged
- [x] **DATA-05**: Text is normalized identically (NFKC, homoglyph folding, zero-width / RTL-override stripping) before both the Python and JS engines see it, from the single-source normalizer
- [x] **DATA-06**: The taxonomy comprehensively covers the researched 2026 global scam landscape — a documented landscape catalog maps every researched fraud category to a taxonomy family or a deliberate, reasoned exclusion; every newly added family ships with corpus cases and holds the per-language FPR budget

### Calibration & Compact ML Signal (CALIB)

- [x] **CALIB-01**: Fusion weights and DANGER_T / CAUTION_T thresholds are fitted against the eval corpus and stored as versioned `calibration.yaml`, not hand-tuned code constants — **COMPLETE 2026-07-21** (03-08): `tools/fit_calibration.py` re-fits the three thresholds by constrained max-margin operating-point selection over the ≥500 corpus (caution_t 0.30→0.29 above the benign ceiling; critical_weight 0.40→0.37 at the benign/critical signal-separation midpoint; danger_t retained 0.62 — non-identifiable because the critical floor carries 100% of critical recall), fusion_scale held 1.0, emitted to versioned `calibration.yaml` with real provenance + a byte-identical re-fit drift gate; the per-language budget holds and the re-fit is non-regressing
- [x] **CALIB-02**: Every verdict is stamped with the `ruleset_version` and `model_version` that produced it
- [x] **CALIB-03**: A compact multilingual (EN+HE) text classifier (embedding + calibrated logistic head, ONNX-exported) contributes one calibrated, probability-valid signal to fusion — **COMPLETE 2026-07-22** (Phase 4, verification `passed`): the word-TF-IDF classifier (`ml_signal_tfidf.onnx`, ~250 KB, plain onnxruntime) contributes one calibrated, bounded signal to fusion; 69/99 rule-missed scams lifted to CAUTION+ with EN/HE FPR held at 2.0%/2.9%, enforced by the permanent `MIN_RULE_MISSED_LIFT` harness gate
- [x] **CALIB-04**: The ML signal is additive and bounded — a benign-looking message cannot be pushed to DANGER by the model alone without a corroborating explainable rule — **COMPLETE 2026-07-22** (Phase 4, verification `passed`): `ml_cap 0.33 < critical_weight 0.37` plus the orchestrator structural clamp (a DANGER caused ONLY by the ml signal is downgraded to CAUTION); enforced every run by the merge-blocking `ML-alone-DANGER == 0` gate in tests/eval_harness.py
- [x] **CALIB-05**: The corpus reaches ≥500 labeled cases (EN+HE, per fraud family and channel) split by campaign/template family, with time-based and novelty holdout slices, and labels are human-confirmed (never derived solely from the current engine) — **COMPLETE 2026-07-21**: corpus at 560 (EN 496 / HE 64), leakage-safe campaign split + time/novelty holdouts (03-03), human-confirmed labels (never engine-derived); the 03-08 fit CONSUMES it (score→cluster→split→grid→select) and the per-language budget holds on the fit set with the time/novelty holdout built and reported (D-05: too coarse per family to gate)

### App UX & Detection Context (NOTIF / SENDER / INTENT / CORROB / FEEDBACK / RECALL) — Phase 3.1 (INSERTED)

Real beta-issue fixes: a notification-alert policy, Android listener correctness, a first-cut sender/channel/intent "big-picture" layer, per-alert feedback capture, and a measured recall pattern. Every detection change holds the standing per-language budget (EN & HE FPR ≤ 4%, critical-family recall ≥ 95%) — the budget is never a knob.

- [x] **CORROB-01**: A lone payment rail (e.g. `payment:crypto`) with no actionable hook, no fraud family, and no corroborating strong signal does not floor a verdict to danger; the confirmed live crypto false-positive (the LinkedIn/Fireblocks "crypto" fragment) scores SAFE, and legit crypto-mention benign hard-negatives are added as corpus regression guards — holding EN & HE FPR ≤ 4% and critical recall ≥ 95% (D-11, D-15)
- [x] **NOTIF-01**: The verdict carries a server-computed `should_alert` output — true only when `risk_level == danger` AND the message's family is not a spam category AND confidence ≥ a fitted, drift-gated, bounded `alert_floor` (≤ danger_t, so it can never drop a critical-family danger below the alert line); spam/caution is logged in-app, never pushed; clients obey this single server source instead of deciding from `risk_level` alone (D-01, D-02, D-03, D-04)
- [x] **NOTIF-02**: The Android notification listener analyzes only the new message (MessagingStyle delta, with the big-text fallback retained), warns once per app+conversation with a stable notification id, clears alert state on `onNotificationRemoved`, and deep-links a tapped alert to that specific verdict-detail view via the notification `PendingIntent` extras (no server lookup); the PWA mirrors the push for high-confidence fraud (D-05, D-06, D-07, D-08, D-04b)
- [x] **SENDER-01**: A first-cut trusted-sender prior damps content-keyword flags for known-legitimate senders/domains without ever reducing risk on a spoofable channel or un-flooring a critical signal, holding the per-language FPR budget (D-09)
- [x] **INTENT-01**: The engine distinguishes a message demanding money/action from one merely mentioning payment (a job posting), so a payment mention alone does not alert, holding the per-language FPR budget (D-10)
- [x] **FEEDBACK-01**: A per-alert "give feedback" control submits a verdict correction (+ optional note) to a NEW `POST /api/alert-feedback` that enqueues into the existing LEARN-01 encrypted, PII-scrubbed, human-gated review queue as a strong-but-human-confirmed suggestion; the submit tap is the per-item consent; `adaptive.py` is never touched and no submission auto-moves a weight or the corpus (D-13, D-14) — CLOSED 03.1-08 (suggest_readonly snapshot/restore neutralizes analyze()'s observe() back-door; adaptive byte-identical proven THROUGH the endpoint in tests/test_alert_feedback.py)
- [x] **RECALL-01**: A budget-guarded structural "unsolicited prize + call-to-claim number" pattern catches the measured Mendeley smishing misses; it ships only if EN & HE FPR ≤ 4% and critical recall ≥ 95% still hold, and the newly-caught cases are added as corpus recall guards (D-12)

### URL Threat Intelligence (URL)

- [x] **URL-01**: The engine integrates at least **one** obtainable live URL feed — URLhaus — refreshed by a background job into a local hashed cache. **AMENDED 2026-08-05 from two feeds to one, by an explicit owner decision.**

  **The decision.** Google Web Risk requires a Google Cloud project with billing on file. The Update API itself is free, but the owner declined to attach billing pre-launch, with zero users and no revenue. That is a reasonable call and it is recorded as a decision rather than left to drift — this requirement previously read as two feeds while two documents described the second as "genuinely optional", which is how a required thing quietly becomes optional without anyone deciding anything.

  **What is NOT weakened, corrected from an earlier claim in this audit.** URL-03's guard is `feed_sharedhost_cap`, a per-hit discount on shortener/CDN/shared hosts. It never depended on cross-feed corroboration and holds unchanged with one feed.

  **The real residual risk, stated plainly.** Web Risk's list was `SOCIAL_ENGINEERING` — *phishing pages*. URLhaus indexes *malware-distribution* URLs. The dominant threat in this product is a credential-harvesting link inside a scam message, so the absent list is the one closer to the threat model. Expect weaker coverage of phishing URLs specifically. The rules, taxonomy, ML signal and RDAP domain-age signal still score those messages; only the known-bad-URL lookup is thinner.

  **Nothing was deleted.** `backend/feeds/refresh.py:_update_webrisk` remains complete and tested — diff handling, 4-byte prefixes, DoS bounds, state across cycles. Setting `WEBRISK_API_KEY` turns it on with no code change. **Revisit before a Play Store launch**, when real users make phishing coverage worth a billing account.

- [x] **URL-02**: Feeds ship as Ed25519-signed, versioned bundles that the client verifies before swap-in; the verdict path reads the local cache and never blocks on a live feed fetch — **CLOSED 2026-08-04.** Shipped by `cb2746a` (serve the signed bundle from memory) and `09436ab` (OFFLINE-03: `frontend/detection/feed_client.js` verifies Ed25519 over the exact served bytes against the pinned key, refuses anything unverified, refuses any version ≤ the loaded one, and re-verifies on restore). Verified live against production: signature checks over the served 1,181,449 bytes and canonical re-serialization is byte-identical. *The box went unticked for a fortnight after the work landed — which is the drift `tools/check_requirements_coverage.py` now fails the build on.*
- [x] **URL-03**: A feed hit is one weighted signal with freshness decay and a high-trust-domain allowlist; a feed hit alone on a shortener/CDN/shared host never yields DANGER
- [x] **URL-04**: RDAP domain-age lookup (via `whodap`) contributes a signal, cached and off the live critical path with a timeout and graceful fallback
- [x] **URL-05**: Each integrated feed has a documented license summary in the repo confirming caching/redistribution/attribution terms for the on-device bundle use case

### LLM Tier Hardening (LLM)

- [x] **LLM-01**: Identical/near-identical adjudications are served from a Redis request cache keyed on `(normalized_text, model, prompt_version)`
- [x] **LLM-02**: A per-device daily budget gates LLM invocation; over budget, the engine degrades gracefully to the rules/ML verdict
- [x] **LLM-03**: Every LLM call has a hard timeout and is wrapped in an async circuit breaker (`purgatory`); an open circuit or timeout falls straight to the offline engine and never blocks the live verdict
- [x] **LLM-04**: Cost and escalation-rate (fraction of messages hitting the LLM) metrics are emitted

### Learning Loop & Community Feed (LEARN)

- [x] **LEARN-01**: User reports land in a review queue; no report auto-updates the shipping model *(review-queue capture substrate pulled forward to Phase 3, 2026-07-20, to grow the CALIB-05 corpus from beta traffic; the automated promotion/corroboration/aggregation in LEARN-02..05 stays Phase 7)* — **COMPLETE 2026-07-20**: ingress (03-02, encrypted consent-gated queue) + export CLI (03-05, human-confirm + deliberate PII-scrubbed export, `tools/review_queue.py`); no report auto-moves an adaptive weight or the corpus (proven by `test_capture_queue.py` + `test_review_export.py`)
- [x] **LEARN-02**: Confirmed reports update a candidate ruleset; promotion to production is an explicit, versioned, human-approved release with rollback, and must pass the full eval harness before shipping — **COMPLETE 2026-07-23** (07-02): `tools/review_queue.py` `promote` appends a schema-valid versioned delta into detection-data/indicators.yaml -> recompiles (RULESET_VERSION rolls) -> runs the SACRED tests/eval_harness.py via an injectable-but-real subprocess seam and REFUSES + reverts (SystemExit) on any FPR/recall regression, leaving the SSOT byte-clean; `rollback` git-reverts detection-data to the prior committed RULESET_VERSION + recompiles. Harness INVOKED, never edited (byte-identical). Offline, no HTTP (D-03). Proven by `tests/test_promote_gate.py` (refuse+revert / commit / rollback / reality / byte-identity)
- [x] **LEARN-03**: All indicator types (including specific URLs/phones/handles) require corroboration from multiple distinct reporters before any detection weight moves; coordinated bursts are rate-limited and deduplicated by device and indicator — **RE-CLOSED 2026-08-04 after an audit found this box was ticked while the code contradicted it.** The requirement says corroboration is required before *any* weight moves. Promotion was correctly gated at k=5 distinct devices; **suppression was not gated at all** — `ingest_feedback(was_fine=True)` accepted `device_id` and never used it, so ~14 calls from ONE device decayed and deleted indicators five devices had built, fleet-wide (`adaptive.MODEL` is a process-global) and invisibly (`eval_harness` runs on a pristine model by design, so no gate could observe it). A second, cheaper vector existed in `observe()`, which had no `device_id` parameter at all, so ordinary `/api/analyze` traffic moved weights with no consent gate. Both now pass through the same `SUPPRESSION_K` (= `CORROBORATION_K` = 5) gate: unteaching costs at least as much as teaching. Proven by six checks in `tests/test_corroboration.py`, negative-tested — all three exploit cases fail against the pre-fix behaviour.
- [x] **LEARN-04**: The fabricated `/api/community` demo feed is deleted and replaced with real aggregates, each labeled with data freshness (or "not enough data yet" — never a fabricated number) — **COMPLETE 2026-07-23** (07-03): the fabricated `/api/community` demo feed (hardcoded "+38% today", `demo:True`) is DELETED; the endpoint now serves real salted, k>=5 distinct-device aggregates on BOTH the family and tactic axes (D-07) with coarse freshness, or an honest `not_enough_data` status below k — never a fabricated number (proven by tests/test_community_kanon.py)
- [x] **LEARN-05**: Community aggregation uses only server-secret-salted indicator hashes (URL hosts, wallet addresses, phone numbers, template hashes) — never raw message text — enforced by a test; a trend surfaces only after ≥k distinct reporters (k-anonymity) — **COMPLETE 2026-07-23** (07-03): the served AND persisted community ledger holds only server-secret-salted device pseudonyms + public SSOT family/tactic ids + counts + coarse ages — zero raw message text (canary test proves it on both axes); a trend surfaces only at ≥ k = 5 distinct salted device pseudonyms, below which the feed is honest-unknown (`not_enough_data`)

### Multi-User Backend & Ops (BACKEND)

- [x] **BACKEND-01**: The JSON-file store is replaced by Postgres (SQLAlchemy 2.0 async + Alembic) behind the unchanged `store.py` interface — **COMPLETE 2026-07-26** (08-01): Postgres via SQLAlchemy 2.0 async + asyncpg behind the byte-stable store.py interface (main.py untouched); content Fernet-encrypted inside rows; FRAUDSAFE_DATABASE_URL seam keeps detection/eval DB-free
- [x] **BACKEND-02**: The JSON→Postgres migration verifies row counts and field checksums, fails loudly on any mismatch, has a tested downgrade, and backs up the source immutably before cutover — **COMPLETE 2026-07-26** (08-02): tools/migrate_json_to_postgres.py — immutable sha256-manifested backup first, transactional per-store insert, mandatory row-count + field-checksum verify (runs in full even on an empty store), tested downgrade, idempotent re-run
- [x] **BACKEND-03**: Every `/api/*` route is scoped to the authenticated device/family at a single repository choke point; negative authz tests prove device B cannot read device A's data — **COMPLETE 2026-07-26** (08-03): repository.Scope + the _scoped() choke point (fail-closed on an empty scope); family_view/stats no longer read every tenant; 10 negative-authz checks
- [x] **BACKEND-04**: Rate limiting and the LLM cache move to Redis so limits hold across a stateless, multi-instance API tier (the `MODEL`/`TRACKER`/`LIMITER` singletons are removed) — **COMPLETE 2026-07-26** (09-01/09-02): all six limiters share a Redis sliding window (cross-instance + cross-restart) with an in-process fallback flagged as rate_limit:"local_only"; adaptive weights moved to a durable encrypted Postgres row and conversation arcs to TTL'd Redis, both fail-soft so an outage degrades learning/arc-joining, never detection
- [x] **BACKEND-05**: The API tier has structured logging with request IDs and PII scrubbing, plus `/healthz` and `/readyz` probes — **COMPLETE 2026-07-26** (09-03): JSON logs with a propagated request_id, content NEVER written (canary-tested through a real analyze()), ids only as salted hashes; /healthz liveness does no I/O and /readyz returns 503 with coarse reasons
- [x] **BACKEND-06**: Crypto fails closed — a missing `cryptography` package or secret aborts startup rather than silently storing plaintext; corrupt data reads fail loudly rather than returning empty — **COMPLETE 2026-07-26** (08-04): require_encryption() default-on in production aborts boot rather than storing plaintext; StoreCorruptionError makes corrupt reads loud; /api/health store_status

### Offline-First Distribution & Accessibility (OFFLINE)

- [x] **OFFLINE-01**: The on-device engine (single-source rules + compact ML + cached signed feed snapshot) produces a full explainable verdict with no network — *closed `6f55fc8`; box ticked 2026-08-04 after verifying `frontend/detection/engine.js` is loaded at `app.html:19` and `localScan` is the no-network fallback at `app.html:1361`. SC1 was amended to the rules-only subset the parity gate defends: the ML head and the feed snapshot stay server-side (recorded as a deferred sub-item, not a silent gap).*
- [x] **OFFLINE-02**: The shared eval corpus runs against both the Python and JS engines in CI and proves identical risk-tier parity for a sampled case set — *box ticked 2026-08-04 after verifying `node tools/parity_eval.mjs` actually runs at `ci.yml:333`, inside a REQUIRED check. This gate previously existed while running in no job at all — the reason "a gate is wired into a job in the same commit or it is not a gate" is a standing rule here.*
- [x] **OFFLINE-03**: Feeds and rulesets sync to devices as signed, version-pinned bundles; unsigned or downgrade bundles are refused, and an on-device bundle older than N days surfaces an honest staleness note — *closed 2026-08-04. `frontend/detection/feed_client.js` fetches `/api/feed-bundle` + `.sig`, verifies Ed25519 over the EXACT served bytes against a pinned public key, refuses anything unverified, refuses any version ≤ the loaded one (a signed rollback is an attack — it returns the device to before a scam URL was known), persists to localStorage and **re-verifies on restore** (localStorage is not a trust boundary), and reports staleness past 7 days in both languages. Fails closed everywhere, including a WebView with no Ed25519 — an unverifiable bundle is never accepted, and the device keeps the rules-only engine it already had.*<br>*Two silent-failure gates in CI, both negative-tested: the client pin must equal `bundle.PINNED_PUBKEY_B64` (a drift there makes every device refuse every bundle forever, indistinguishable from being offline), and `feed_client.urlHash` must be byte-identical to `feed_intel._url_hash` over a 33-URL corpus (a drift there makes every lookup miss while the device reports a healthy feed). Verified in Node **and** in a real browser.*<br>*Delivery split, stated plainly: the **feed** syncs as a signed bundle as above; the **rulesets** (`taxonomy.js`/`calibration.js`) ship inside the app package and are version-pinned by the app signature itself, so they cannot be substituted or rolled back either — but updating them needs an app update, not a sync.*
- [x] **OFFLINE-04**: Android integrates CallScreeningService and in-place SMS handling (SCOPE CHANGE 2026-07-26: the iOS Share-sheet extension is REMOVED from this milestone — no Mac/Xcode available; Android + the PWA are the shipping surfaces. Revisit if/when Apple hardware exists.) — *box ticked 2026-08-04 after verifying `CallScreener.java` exists and is registered in `AndroidManifest.xml:52` against the `android.telecom.CallScreeningService` action. Behavioural check on an Android 7–9 handset is part of the Step-5 on-device pass.*
- [x] **OFFLINE-05**: Large-text and high-contrast modes, full RTL polish, and screen-reader labels on every verdict element are audited against WCAG 2.2 AA — **CLOSED 2026-08-05 by a real on-device pass on the rebuilt APK.** Mechanical half: `tests/test_accessibility.py` now runs **14** checks (was 8) — AA text contrast in BOTH themes, element contrast, no theme-blind surfaces, tap-target minimums, accessible names, visible focus, `prefers-contrast` support, text scaling, minimum font size, icon scaling with text, lang/dir, reduced motion. Human half (the part no CI can decide): offline verdict, call screening, layout under rotation, **TalkBack reading order**, large text at the OS maximum, and light/dark — **five of six passed on device**. The sixth finding was **no in-app light/dark toggle**: the app follows `prefers-color-scheme` and the user cannot override it. That is recorded as a **product gap, not a WCAG 2.2 AA failure** — no AA success criterion requires a user-facing theme switch; 1.4.3 requires the contrast be met in whatever theme is presented, and the gate verifies exactly that in both. Filed separately rather than folded in here, because closing a requirement on a criterion it does not contain is how these boxes go wrong.

## v2 Requirements

Deferred to a future milestone. Tracked but not in this roadmap.

### Detection (DET2)

- **DET2-01**: End-to-end distilled/fine-tuned multilingual transformer (only past a few thousand labeled cases)
- **DET2-02**: Live deepfake / voice-clone analysis on call audio streams (PRD Phase 2/3 scope)

### Scale (SCALE2)

- **SCALE2-01**: Async campaign-clustering worker off the request path (100k+ users)
- **SCALE2-02**: Per-region CDN feed edges and batched LLM sharpening (100k+ users)

## Out of Scope

Explicitly excluded. Documented to prevent scope creep.

| Feature | Reason |
|---------|--------|
| General antivirus / endpoint-security suite | FraudSafe is anti-scam messaging protection, not device security |
| Enterprise / SOC product | Audience is consumers and families, especially vulnerable individuals |
| Hardcoded pricing / billing | Business model validated separately; do not encode a price |
| Replacing user judgment | Goal is to strengthen scam-spotting skill; education is core, not cosmetic |
| Required PhishTank feed integration | Registration closed since 2020, future uncertain — consume opportunistically only |
| Live per-request feed/LLM fetch on the verdict path | Blows latency budget; the live path must read local cache and never block |

## Traceability

Which phases cover which requirements. Filled during roadmap creation.

| Requirement | Phase | Status |
|-------------|-------|--------|
| GATE-01 | Phase 1 | Complete |
| GATE-02 | Phase 1 | Complete |
| GATE-03 | Phase 1 | Complete |
| GATE-04 | Phase 1 | Complete |
| DATA-01 | Phase 2 | Complete |
| DATA-02 | Phase 2 | Complete |
| DATA-03 | Phase 2 | Complete |
| DATA-04 | Phase 2 | Complete |
| DATA-05 | Phase 2 | Complete |
| DATA-06 | Phase 2 | Complete |
| CALIB-01 | Phase 3 | Complete |
| CALIB-02 | Phase 3 | Complete |
| CALIB-05 | Phase 3 | Complete |
| CALIB-03 | Phase 4 | Complete |
| CALIB-04 | Phase 4 | Complete |
| CORROB-01 | Phase 3.1 | Complete |
| NOTIF-01 | Phase 3.1 | Complete |
| NOTIF-02 | Phase 3.1 | Complete |
| SENDER-01 | Phase 3.1 | Complete |
| INTENT-01 | Phase 3.1 | Complete |
| FEEDBACK-01 | Phase 3.1 | Complete |
| RECALL-01 | Phase 3.1 | Complete |
| URL-01 | Phase 5 | Complete (amended: one feed) |
| URL-02 | Phase 5 | Complete |
| URL-03 | Phase 5 | Complete |
| URL-04 | Phase 5 | Complete |
| URL-05 | Phase 5 | Complete |
| LLM-01 | Phase 6 | Complete |
| LLM-02 | Phase 6 | Complete |
| LLM-03 | Phase 6 | Complete |
| LLM-04 | Phase 6 | Complete |
| LEARN-01 | Phase 3 | Complete |
| LEARN-02 | Phase 7 | Complete |
| LEARN-03 | Phase 7 | Complete |
| LEARN-04 | Phase 7 | Complete |
| LEARN-05 | Phase 7 | Complete |
| BACKEND-01 | Phase 8 | Complete |
| BACKEND-02 | Phase 8 | Complete |
| BACKEND-03 | Phase 8 | Complete |
| BACKEND-06 | Phase 8 | Complete |
| BACKEND-04 | Phase 9 | Complete |
| BACKEND-05 | Phase 9 | Complete |
| OFFLINE-01 | Phase 10 | Complete |
| OFFLINE-02 | Phase 10 | Complete |
| OFFLINE-03 | Phase 10 | Complete |
| OFFLINE-04 | Phase 10 | Complete |
| OFFLINE-05 | Phase 10 | Complete |

**Coverage:**

- v1 requirements: 47 total
- Mapped to phases: 47 (100%)
- Unmapped: 0

---
*Requirements defined: 2026-07-19*
*Last updated: 2026-07-21 — Phase 3.1 (INSERTED) COMPLETE: all 7 requirements closed (CORROB-01, NOTIF-01, NOTIF-02, SENDER-01, INTENT-01, RECALL-01, and FEEDBACK-01 closed by 03.1-08 — the phase closer). Phase 3 COMPLETE: CALIB-01 + CALIB-05 closed by 03-08, joining CALIB-02 + LEARN-01. Phase 1 (GATE-01..04) + Phase 2 (DATA-01..06) already complete. Remaining Phase 3.1 gate: the end-of-phase interactive human smoke test (human_verify_mode: end-of-phase)*
