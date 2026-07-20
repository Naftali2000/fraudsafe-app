# Pitfalls Research

**Domain:** Consumer anti-scam / fraud-detection (hybrid rules+ML, live threat feeds, community learning, multi-user backend)
**Researched:** 2026-07-19
**Confidence:** HIGH (grounded in codebase concerns + established ML/security/data-engineering failure modes; a few feed/licensing specifics are MEDIUM)

Governing constraint for every pitfall below: **the defended false-positive budget (FPR ≤ 4%) is the one thing that cannot regress.** For seniors, a false alarm erodes trust as badly as a miss. Any change that raises recall but blows FPR must not ship. This reframes most "accuracy" pitfalls as "did we quietly trade FPR for recall without the harness catching it."

Phase labels map to the four-phase upgrade in `PROJECT.md`:
- **P1 — Detection core** (ML scoring layer, calibration, real URL feeds, LLM hardening, corpus growth, red-team expansion)
- **P2 — Learning loop** (human-in-the-loop review queue, campaign clustering, real community feed, privacy)
- **P3 — Backend** (Postgres/Alembic, Redis, multi-user isolation, ops hardening, CI eval-gate)
- **P4 — Mass distribution** (single-source detection data, native integration, offline sync, WCAG)

---

## Critical Pitfalls

### Pitfall 1: The ML layer silently trades FPR for recall (uncalibrated fusion)

**What goes wrong:**
A compact multilingual classifier is fused into the rules engine as "another signal," headline recall jumps, everyone celebrates — but the fused score is uncalibrated, so the DANGER_T/CAUTION_T thresholds tuned for the old rule scores now fire the ML signal on benign messages (real OTPs, genuine bank alerts, "my love" from a real partner). FPR creeps from 4% toward 8–12% and, because seniors act on every DANGER verdict, real-world trust collapses before the metric is noticed.

**Why it happens:**
Raw model outputs (especially from small/quantized on-device models) are not probabilities — they are arbitrary logits that look like confidences. Teams add the ML score to hand-tuned rule weights (`orchestrator.py` fusion is currently hand-tuned per CONCERNS.md) and re-tune thresholds by eye instead of fitting them against the harness. Recall is visible and rewarded; FPR damage hides in the tail.

**How to avoid:**
- Calibrate the classifier output (Platt/isotonic) on the holdout split so scores are true probabilities before fusion. Re-check calibration separately for EN and HE — a single global calibration will be wrong for the smaller-data language.
- Fit fusion weights AND DANGER_T/CAUTION_T against `eval_harness.py`, not by hand; store as versioned config stamped into every verdict (already a P1 requirement — treat it as non-negotiable, not optional polish).
- Make the eval-gate a hard CI blocker (P3 item, but pull it forward): no ML merge lands until `python tests/eval_harness.py` passes FPR ≤ 4% AND per-family critical recall ≥ 95%. Today gates run manually — that is the single biggest structural risk to this whole milestone.
- Keep the ML signal *additive and bounded* (it can raise or nudge, but a single benign-looking message can't be pushed to DANGER by the model alone without a corroborating rule) so a miscalibrated model degrades gracefully.

**Warning signs:**
Aggregate recall improves but per-family FPR on `BENIGN` hard-negatives (OTPs, genuine alerts) ticks up; model "confidence" clusters near 0 or 1 with nothing in between (classic miscalibration); threshold changes were committed in the same PR as the model.

**Phase to address:** P1 (calibration + fusion), with the CI eval-gate from P3 pulled forward as a prerequisite.

---

### Pitfall 2: Train/test leakage inflates the classifier, hiding real-world failure

**What goes wrong:**
The corpus grows to 500+ cases, the model scores 97% on holdout, ships — and performs far worse on live traffic. Near-duplicate scam templates (the same smishing body with one changed URL) landed in *both* train and holdout, so the model memorized templates rather than learning scam structure. It fails on the next campaign variant.

**Why it happens:**
Fraud corpora are full of near-duplicates because scam kits reuse templates. A naive random split leaks template families across the boundary. Also: labels derived from the *current rules engine* ("the engine flagged it, so label=scam") teach the model to imitate the rules, not to catch what the rules miss — circular, and it inflates apparent accuracy while adding zero new coverage.

**How to avoid:**
- Split by *campaign/template family*, not by row. Cluster near-duplicates (template hashes already exist in the P2 clustering design — reuse that) and keep an entire cluster on one side of the split.
- Never derive ground-truth labels solely from the existing engine's output. Use human-confirmed labels; hold out real-world reported cases the rules missed as a dedicated "novelty" slice.
- Track a time-based holdout: train on pre-date cases, test on newer ones, to simulate concept drift (scam landscape shifts fast — the 2025-26 wave in the WIP diff proves it).
- Report metrics per-family and on the red-team slice, not just aggregate.

**Warning signs:**
Holdout accuracy ≫ live/red-team accuracy; the same phone number or wallet appears in both splits; model does great on known families and near-zero on the "novelty" slice.

**Phase to address:** P1 (corpus growth with train/holdout split — the split methodology is the deliverable, not just the case count).

---

### Pitfall 3: Multilingual (EN+HE) model is quietly monolingual

**What goes wrong:**
The "multilingual" classifier is ~90% English corpus data. It works in English, underperforms badly in Hebrew, and no one notices because aggregate metrics are dominated by the English majority. Hebrew-speaking seniors — a core audience — get worse protection than the metrics claim. RTL/bidi and Hebrew tokenization edge cases (already a red-team category) compound the gap.

**Why it happens:**
Hebrew training data is scarcer, so it becomes a minority class the aggregate metric masks. Subword tokenizers trained mostly on English fragment Hebrew poorly. Homoglyph/RTL-override evasions (mixing Hebrew/Latin/zero-width) defeat naive normalization. Teams test "does it run on Hebrew input" (yes) rather than "is per-language recall/FPR within budget" (no).

**How to avoid:**
- Enforce per-language budgets in the harness: FPR ≤ 4% and critical recall ≥ 95% *for EN and HE independently*, not blended. Fail CI if either language regresses.
- Ensure the corpus has enough HE cases (scam and hard-negative benign) to make its per-language metric statistically meaningful — a handful is worse than honest.
- Normalize consistently before both the model and rules see text: NFKC, homoglyph folding, zero-width/RTL-override stripping — and make that normalizer single-source so Python and JS agree (ties to Pitfall 12).
- Keep HE red-team cases (bidi override, Hebrew homoglyphs, mixed-script) as their own budget line.

**Warning signs:**
HE case count is a tiny fraction of the corpus; no per-language metric exists; red-team HE line lags the EN line; tokenizer produces mostly `<unk>` or byte-fallback on Hebrew.

**Phase to address:** P1 (corpus + red-team expansion + per-language harness budgets).

---

### Pitfall 4: On-device model goes stale and drifts from the server

**What goes wrong:**
The exported on-device classifier is a frozen snapshot. Months pass; the scam landscape shifts (new families ship server-side); the offline model keeps giving confident *wrong* verdicts based on last quarter's world. Worse, on-device and server engines diverge — the same message gets DANGER on WiFi and CAUTION offline — which reads to a scared senior as the app being broken or untrustworthy.

**Why it happens:**
Model export is treated as a one-time build step, not a versioned, signed, refreshable artifact. There's no version stamp to detect divergence, no staleness signal, and offline sync (a P4 item) is easy to defer. The existing taxonomy duplication (Python↔JS drift, per CONCERNS.md) is the same disease at the data layer.

**How to avoid:**
- Version-stamp the model AND ruleset into every verdict (already a P3 requirement) so client/server divergence is *detectable* and auditable.
- Ship the model as a signed, version-pinned bundle over the offline-sync channel (P4); refuse unsigned/downgrade bundles.
- Surface staleness honestly: if the on-device model/feed bundle is older than N days, the offline verdict should say so in plain language rather than pretending freshness (ties to the honesty constraint — no fabricated freshness).
- Make on-device and server engines share the *same* single-source detection dataset (P4) so the rule layer at least never diverges even when the ML snapshot lags.

**Warning signs:**
No model version in the verdict payload; identical message yields different verdicts online vs offline; no "last updated" timestamp on the bundle; the only way to update the model is an app-store release.

**Phase to address:** P4 (signed offline sync + single-source data), with the version-stamp foundation in P3.

---

### Pitfall 5: The ML layer eats explainability

**What goes wrong:**
Verdicts start saying "our AI thinks this is risky" instead of "this message asks you to pay with gift cards, which real companies never do." The one-line reason degrades into a black-box confidence. For vulnerable users this is catastrophic: the product's entire value is a *justifiable* verdict that teaches, and `test_verdict_quality.py` (Grade-8, no jargon) may still pass on a vague-but-readable sentence, so the gate doesn't catch the rot.

**Why it happens:**
ML scores don't come with human reasons. The path of least resistance is to surface the score as the explanation. The verdict-quality gate checks readability, not *evidential grounding*, so "This looks like a scam (high confidence)" sails through while being exactly the black-box output the product forbids.

**How to avoid:**
- Architect the ML signal as a *ranking/nudging* input, never the *reason*. The reason must always come from a rule/tactic hit (payment rail, urgency + link, brand impersonation) that maps to plain-language evidence. If only the model fired and no explainable rule did, the verdict downgrades or asks rather than asserting a black-box DANGER.
- Add a harness check: every DANGER/CAUTION verdict must carry at least one human-readable evidence token, not just a score. Make it ship-blocking alongside the existing quality gate.
- Keep raw scores out of the UI entirely (existing constraint) — but also out of the *reason string*.

**Warning signs:**
Reason strings reference "AI," "model," "confidence," or "score"; verdicts fire with an empty evidence list; product reviewers can't answer "why did it say that?" from the verdict alone.

**Phase to address:** P1 (fusion architecture + evidence-grounding harness check).

---

### Pitfall 6: Live URL feeds import other people's false positives

**What goes wrong:**
Integrating OpenPhish/PhishTank/URLhaus/Safe Browsing seems like a pure win, but community blocklists are noisy: stale entries (domain long since remediated), over-broad entries (a whole shared-hosting IP or a URL shortener domain blocked wholesale), and occasional bad submissions. Blindly trusting them means FraudSafe flags a legitimate site a senior actually uses (their bank on a CDN, a shortened link from a real pharmacy) — a false positive imported wholesale, blowing the FPR budget through a channel the corpus never tested.

**Why it happens:**
Feeds are treated as ground truth. Teams don't model feed *freshness* or *breadth* — a hit is a hit. Shorteners, shared hosts, and CDNs get list entries that shouldn't imply the *specific* URL is malicious. And the eval harness scores the detection engine, not the feed's contribution, so imported FPs are invisible to the gate.

**How to avoid:**
- Treat a feed hit as *one weighted signal*, not an automatic DANGER — fuse it, don't override. A feed hit plus a scam tactic = DANGER; a feed hit alone on a shortener = CAUTION at most.
- Respect entry age: decay or expire feed entries (URLhaus/OpenPhish provide timestamps); drop entries past a freshness window.
- Never block at the *domain* level for shorteners, shared hosts, or CDNs — require path/URL specificity or corroboration.
- Maintain an allowlist of high-trust domains (banks, gov, major brands) that a feed hit cannot override without strong corroboration.
- Add feed-sourced cases (both true and false positives) to the corpus so the harness actually measures feed impact on FPR before it ships.

**Warning signs:**
FPR regresses only when online; complaints about a specific legitimate site; feed hits on `bit.ly`/`t.co`-class domains producing DANGER; no freshness field consulted.

**Phase to address:** P1 (URL intelligence with real feeds).

---

### Pitfall 7: Feed outage or licensing trap takes down (or legally endangers) the product

**What goes wrong:**
Two failure modes. (a) Operational: a feed endpoint 500s, rate-limits, or changes format; the synchronous fetch hangs the `/api/analyze` thread (the exact pattern already biting the un-timed LLM call per CONCERNS.md), and verdicts stall on the live path — worthless to someone about to tap a link. (b) Legal: PhishTank/Safe Browsing/commercial feeds have ToS that restrict redistribution, require attribution, cap query volume, or forbid caching/bundling — and "signed daily feed bundles" shipped to devices may violate the very license that made the feed free.

**Why it happens:**
Feeds are integrated on the happy path. No timeout/circuit-breaker around the network call. Licensing is skimmed ("it's free") without reading redistribution and caching clauses — Google Safe Browsing in particular has specific usage terms, and PhishTank requires an API key with attribution and rate limits.

**How to avoid:**
- Feed lookups must be *off the live critical path*: use the on-disk cache/local bundle for the synchronous verdict; refresh feeds asynchronously in the background. A verdict never blocks on a live feed fetch.
- Wrap every feed fetch in timeout + circuit breaker + graceful offline fallback (mirror the LLM-hardening pattern — build one shared resilience wrapper for LLM and feeds).
- Read each feed's ToS before integrating; document per-feed: attribution required, redistribution/bundling allowed, query cap, caching allowed. Prefer feeds whose license explicitly permits local caching and offline bundling (URLhaus is permissive; verify Safe Browsing and PhishTank terms for the on-device bundle use case specifically).
- Pin ≥2 independent feeds so one outage or one delisting doesn't blind the product.

**Warning signs:**
`/api/analyze` p95 latency spikes correlate with feed refreshes; verdicts hang when a feed is down; no signed license summary in the repo; a single feed is a hard dependency.

**Phase to address:** P1 (URL feeds + LLM hardening share the resilience pattern).

---

### Pitfall 8: Community learning loop gets poisoned by fake reports

**What goes wrong:**
The human-in-the-loop + community feed lets reports update detection. Attackers (the scammers themselves) submit crafted reports to (a) get a *legitimate* domain flagged as scam (weaponizing FraudSafe to attack a competitor or a bank), or (b) mass "mark safe" a real scam indicator to bleed its weight and slip campaigns through. CONCERNS.md already documents this surface: one global adaptive model, specific indicators promoted immediately with no corroboration, register limiter of only 10/5-min per IP.

**Why it happens:**
The learning loop is built for the trusting case. Reports from any registered device feed one global model; specific indicators (URLs, phones, handles) auto-promote. There's no review queue yet (a declared-but-unbuilt P2 item), so "learning" is really "unauthenticated write access to the detection model."

**How to avoid:**
- **No report auto-updates the shipping model.** Reports land in a review queue; only confirmed reports update a *candidate* ruleset; promotion is an explicit, versioned, human-approved release with rollback (this is exactly the P2 requirement — treat the review queue as the security boundary, not a nicety).
- Require corroboration for *all* indicator types, including specific ones (URLs/phones/handles) — the current immediate-promotion of specific indicators is the hole. Multiple distinct, trusted reporters before any weight moves.
- Reputation-weight reporters; rate-limit and deduplicate by device *and* by indicator; ignore coordinated bursts.
- Every promoted change must pass the *full eval harness* (including the FPR budget on the benign/allowlist set) before release — so a poisoned "flag the bank" report can't ship because it blows FPR on the allowlist.
- Never let "mark safe" feedback alone remove a real indicator's weight without corroboration (CONCERNS.md flags this `ingest_feedback` path).

**Warning signs:**
Sudden report spikes on one indicator; a legitimate/allowlisted domain appearing in candidate rules; model weights changing between releases without a human approval record; reports clustering from a narrow IP/device range.

**Phase to address:** P2 (human-in-the-loop review queue + campaign clustering).

---

### Pitfall 9: The community feed leaks private data or shows fabricated trends

**What goes wrong:**
Two honesty/privacy failures. (a) The campaign feed aggregates "anonymized indicators" but leaks: a raw scam text is quoted verbatim (containing the victim's name or a reporter's phone number), or a low-frequency indicator (a rare wallet address reported once) de-anonymizes the single reporter. (b) The current `/api/community` serves *fabricated* trend data ("+38% today", labeled demo but shown in a trust-critical app) — shipping fake numbers to seniors in an anti-fraud app is the exact betrayal the product exists to prevent.

**Why it happens:**
"Anonymized" is assumed rather than enforced — raw text sneaks into indicators; k-anonymity isn't checked so singleton indicators identify their reporter. And the fabricated feed is expedient demo scaffolding that's easy to forget to delete before it's in front of real users.

**How to avoid:**
- Aggregate *only* salted indicator hashes (URL hosts, wallet addresses, phone numbers, template hashes) — **never raw text**, matching the federated-privacy requirement. Enforce in code with a test that fails if raw message content can reach the feed path.
- Enforce a k-anonymity threshold: an indicator/trend only surfaces after ≥k distinct reporters, so a single reporter is never identifiable and a lone report can't drive a "trend."
- **Delete the fabricated `/api/community` feed** (explicit P2 requirement). Real aggregates only, each labeled with data freshness; if there isn't enough data for a real trend, show nothing or "not enough data yet" — never a fake number.
- Salt the indicator hashes with a server-side secret so hashes aren't reversible via rainbow tables of known phone numbers/wallets.
- Verify privacy doc and code match (existing constraint) — automate the check where possible.

**Warning signs:**
Any raw message substring in a community-feed response; trends computed from <k reporters; the string "demo" or hardcoded percentages still in `main.py`; unsalted hashes of low-entropy indicators (phone numbers are brute-forceable if unsalted).

**Phase to address:** P2 (real community feed + federated privacy; delete demo feed).

---

### Pitfall 10: Postgres migration loses or corrupts data during the JSON→DB cutover

**What goes wrong:**
Swapping the encrypted-JSON store for Postgres/SQLAlchemy, the migration script drops or mangles data: encrypted fields decrypted with the wrong key path, timestamps/timezones shifted, the audit log truncated, or family/join-code relationships broken. The existing store already has *silent* data-loss modes (corrupted file → `[]` with no alert, plaintext fallback on decrypt failure per CONCERNS.md) — those failure modes must not be carried into the migration as silent successes.

**Why it happens:**
One-shot migrations run without a reversible plan or verification. The current store's silent-degradation habits (empty-on-corruption, plaintext fallback) mean the migrator can read garbage as "no data" and happily create an empty Postgres DB that *looks* migrated. Alembic is set up for schema but the *data* backfill is hand-written and under-tested.

**How to avoid:**
- Keep the `store.py` interface stable (existing constraint) so the swap is behind one seam and both backends can run side-by-side for verification.
- Migrate with row-count and checksum verification: assert source record count == destination count per table; sample-verify decrypted field equality. Fail loudly, never silently, on any mismatch — the opposite of the current corrupt→`[]` behavior.
- Make the migration reversible (Alembic downgrade tested) and dry-run against a copy first; back up the JSON files immutably before cutover.
- Handle the crypto path explicitly: decide whether data stays Fernet-encrypted at the app layer or moves to DB-level encryption; test the exact key source (`FRAUDSAFE_SECRET` vs colocated key file) the production deploy will use. Fail closed if `cryptography` is missing rather than silently storing plaintext (existing CONCERNS.md risk).
- Add PII scrubbing at this boundary (structured logging with request IDs must scrub PII — a P3 ops item; the migration is when PII columns get defined, so classify them now).

**Warning signs:**
Migration "succeeds" but destination row counts are lower; no checksum/count assertions; no tested downgrade; the migrator reads a corrupted source file as empty without erroring; timezones shift by hours.

**Phase to address:** P3 (Postgres/Alembic migration).

---

### Pitfall 11: Multi-user isolation bug leaks one household's scans to another

**What goes wrong:**
Moving from single-household JSON to multi-user Postgres, a missing `WHERE device_id = ?` / tenant scope lets one user read another's scan history, audit log, or family data. In an anti-fraud app this is doubly bad: scan logs *are* sensitive (they reveal what scams/finances a vulnerable person is dealing with), and a leak is itself the kind of privacy violation the app promises to prevent. Current auth does linear scans over one device file (CONCERNS.md); the relational rewrite is where per-row scoping must become explicit and can be forgotten.

**Why it happens:**
Single-tenant code doesn't need row scoping (there's only one household), so the habit doesn't exist. In the DB rewrite, queries are written for the happy path; the family/guardian model adds legitimate cross-user access (a guardian sees a senior's alerts) which blurs "who may read what" and makes over-broad queries look intentional. Rate limiters are in-memory and per-process (CONCERNS.md) so they don't isolate across the planned autoscaled tier either.

**How to avoid:**
- Enforce tenant scoping at a single choke point, not per-query: a repository layer (behind the stable `store.py` interface) that always injects the authenticated `device_id`/`family_id`; consider Postgres Row-Level Security as defense-in-depth.
- Write explicit authz tests for every cross-user path: "device A cannot read device B's logs," "a non-head member cannot X," "a former family member loses access." The existing suite already has family-permission tests and expected-`PermissionError` patterns — extend that discipline to every table.
- Model the guardian/family access rules explicitly (who may see whom, consent for the auto-promote-to-head footgun flagged in CONCERNS.md) rather than implying them via query breadth.
- Move rate limiting + LLM cache to Redis (P3) so limits actually hold across the stateless autoscaling tier.

**Warning signs:**
Queries without a tenant predicate; authz tested only positively (never "B is denied A's data"); rate limits that reset on deploy or don't hold across instances; guardian access implemented as "see everything" rather than scoped consent.

**Phase to address:** P3 (multi-user isolation, Redis, ops).

---

### Pitfall 12: Detection-data drift between Python and JS ships two different products

**What goes wrong:**
The taxonomy/rails/patterns are duplicated between the Python backend and the JS in `frontend/app.html` (CONCERNS.md: duplicated `_URL_RE`, brand lists, homoglyph maps). They drift. The on-device (offline) engine and the server engine give *different verdicts* for the same message — which, for a scared senior comparing what the app said online vs offline, reads as the app being broken and untrustworthy. This is the same disease as the stale-model pitfall, at the rule layer.

**Why it happens:**
Duplication was expedient in early build (Key Decision in PROJECT.md, flagged "revisit"). Every taxonomy addition (like the WIP 2025-26 families) must be hand-ported to JS; the `ezpass` treadmill and the `KNOWN_BRANDS` manual extension show it's already slipping. Nothing checks the two copies agree.

**How to avoid:**
- Single source of truth: extract taxonomy/rails/patterns/homoglyph maps to one dataset compiled to both Python and JS at build time (explicit P4 requirement — this *is* the fix). Delete the hand-ported JS logic.
- Add a build/CI check that the compiled JS dataset hash matches the Python source, so drift becomes a failing build, not a silent divergence.
- Until single-source lands, add a cross-engine test: a sample of corpus cases must get the same risk *tier* from both engines.

**Warning signs:**
A new family works on server but not offline (or vice-versa); brand/regex lists edited in one language only; online and offline verdicts differ in QA; the JS `app.html` diff grows independently of the Python taxonomy.

**Phase to address:** P4 (single-source detection data), with a cross-engine parity test addable earlier.

---

### Pitfall 13: LLM tier cost blows up without budget + circuit breaker

**What goes wrong:**
Every ambiguous message pays a fresh Anthropic API call (CONCERNS.md: no cache, no per-device daily budget, no timeout, no circuit breaker). At single-household scale that's a rounding error; at mass-deployment scale, a scam campaign hitting thousands of devices — or one abusive/looping client — turns into a runaway API bill and a latency cliff, since the synchronous un-timed call ties up a FastAPI worker for the full round-trip. No budget means no ceiling on spend or on damage.

**Why it happens:**
The LLM tier was built to *work*, not to be *governed*. Cost/latency governance is invisible until traffic arrives. The synchronous-in-request design (threadpool worker held for the API round-trip) couples cost blowup to a latency/availability blowup.

**How to avoid:**
- Request cache (Redis, P3): identical/near-identical messages reuse a verdict instead of re-calling.
- Per-device daily budget + a global spend circuit breaker: when exceeded, degrade gracefully to the rules/ML verdict (the engine already returns `{"used": False}` cleanly — wire the budget to that path).
- Hard timeout on every LLM call so a slow API never blocks the live verdict; run it off the critical path where possible.
- Cap: the LLM is an *adjudication* tier for ambiguous cases, not a per-message call — gate invocation on genuine ambiguity, not "call it whenever."
- Emit cost/escalation-rate metrics (P3 ops requirement) so blowups are visible before the bill is.

**Warning signs:**
API spend scales linearly with traffic (no cache hit rate); `/api/analyze` p95 latency tracks API latency; escalation rate (fraction of messages hitting the LLM) is high or unbounded; no daily budget metric exists.

**Phase to address:** P1 (LLM hardening: cache/budget/timeout/breaker) using Redis from P3.

---

### Pitfall 14: The eval-gate isn't actually enforced, so any of the above ships silently

**What goes wrong:**
The FPR budget, per-family recall, and red-team budgets are the whole safety net — but CONCERNS.md/TESTING.md confirm they run *manually* ("when someone remembers"), and `.github/` exists without the gates wired as blocking. So the calibration regression (P1), the imported feed FPs (P6), the poisoned model change (P8), and the leaked/fabricated feed (P9) can all merge without the harness ever running. The one constraint that "cannot fail" is currently unenforced.

**Why it happens:**
The gates were built as scripts before CI was wired. Manual discipline feels sufficient at solo/demo scale. The `pip-audit` step is already `|| true` (non-blocking), signaling a "reports, doesn't block" culture that must not extend to the eval harness.

**How to avoid:**
- Make `test_detection.py`, `eval_harness.py`, and `test_verdict_quality.py` hard, merge-blocking CI gates on every PR (declared P3 "eval-gate on every change" — pull it to the *front* of the milestone since every other phase depends on it to catch regressions).
- Extend the harness with the new-surface budgets introduced this milestone: per-language FPR/recall (Pitfall 3), evidence-grounding (Pitfall 5), feed-FP cases (Pitfall 6), promoted-report must-pass-harness (Pitfall 8), cross-engine parity (Pitfall 12).
- Stamp ruleset/model versions into verdicts so a regression is traceable to a change.

**Warning signs:**
Gates green locally but never in CI; PRs merge without a harness run in the checks; new detection surfaces (feeds, ML, community) have no corresponding budget line.

**Phase to address:** P3 (CI eval-gate) — but sequence it FIRST, as scaffolding for P1/P2.

---

## Technical Debt Patterns

| Shortcut | Immediate Benefit | Long-term Cost | When Acceptable |
|----------|-------------------|----------------|-----------------|
| Hand-tuned fusion weights & thresholds in code | Fast iteration during early build | Every taxonomy add risks re-breaking FPR/recall; can't add ML cleanly | Only pre-ML; must be replaced by fitted config in P1 |
| Duplicated taxonomy/regex Python↔JS | One-file PWA reuse, no build step | Silent online/offline verdict drift; per-add hand-port treadmill | Only until P4 single-source lands; add parity test meanwhile |
| Feed hit treated as override, not signal | Simple integration | Imports other lists' false positives; blows FPR | Never — always fuse + allowlist |
| Report auto-updates global model | "Learning" works instantly | Model-poisoning write access to production detection | Never at multi-user scale; review queue is mandatory (P2) |
| Synchronous, un-budgeted LLM call in request | Simple code path | Cost + latency blowup at scale; worker starvation | Only single-household demo; harden in P1 |
| Silent degradation (corrupt→`[]`, plaintext fallback, crypto-missing→plaintext) | App keeps running | Silent data loss + silent unencrypted PII | Never for user data; fail loud/closed by P3 |
| Fabricated `/api/community` trend data | Demo looks alive | Fake numbers in a trust-critical anti-fraud app | Only if unmistakably labeled example; delete in P2 |

## Integration Gotchas

| Integration | Common Mistake | Correct Approach |
|-------------|----------------|------------------|
| OpenPhish/PhishTank/URLhaus | Trust as ground truth; domain-level blocks on shorteners/CDNs | Weighted signal + freshness decay + allowlist + path specificity |
| Google Safe Browsing | Assume free = unrestricted redistribution/caching | Read ToS for on-device bundle use; verify caching/redistribution allowed; attribute |
| RDAP domain-age lookup | Synchronous lookup on live path; rate-limit hang | Async/cached; domain age as one signal; timeout + fallback |
| Anthropic LLM tier | No cache/budget/timeout/breaker; sync in request | Redis cache + per-device budget + global breaker + hard timeout, off critical path |
| Redis (rate-limit + cache) | Assume single instance; limits reset on restart | Design for shared/multi-instance; persistent limits across autoscaling tier |
| Postgres + Alembic | Schema migration without verified data backfill | Row-count + checksum verification; tested downgrade; immutable pre-cutover backup |

## Performance Traps

| Trap | Symptoms | Prevention | When It Breaks |
|------|----------|------------|----------------|
| Full-file decrypt-parse-rewrite per request (`store.py`) | `/api/analyze` latency rises with device/log count | Postgres with indexed lookups (P3) | A busy family of devices / large audit log |
| Synchronous LLM/feed call holds a worker | p95 latency tracks external API; workers starve | Timeout + off-critical-path + breaker | Any external slowdown / traffic burst |
| Adaptive-model whole-object save on every report | Write churn, lock contention | Incremental/DB-backed persistence | High report volume at community scale |
| In-memory rate limiters | Limits reset on deploy; don't hold across instances | Redis-backed limits (P3) | The moment there's >1 API instance |
| No feed-refresh backpressure | Latency spikes during feed refresh | Background refresh, live path reads cache | Every feed update cycle under load |

## Security Mistakes

| Mistake | Risk | Prevention |
|---------|------|------------|
| Global adaptive model writable by any registered device | Model poisoning; weaponized false-flag of legit sites | Review queue + corroboration for all indicators + harness-gated promotion (P2) |
| Immediate promotion of specific indicators (URL/phone/handle) | One crafted report flags a real bank/competitor | Require multiple distinct trusted reporters even for specific indicators |
| Unsalted hashes of low-entropy indicators (phone numbers) | Reversible via rainbow table; de-anonymizes | Server-secret-salted hashing; k-anonymity threshold before surfacing |
| Missing tenant scope in multi-user queries | One household reads another's scan history | Repository choke-point scoping + Postgres RLS + negative authz tests (P3) |
| Crypto-missing → plaintext fallback | Silent unencrypted storage of sensitive scan logs | Fail closed; require `FRAUDSAFE_SECRET`; alert on reduced crypto |
| Raw message text reaching community feed | PII/victim-name/reporter-phone leak | Salted-indicator-hash-only path enforced by test |
| Colocated key file with data | Leak of both defeats encryption | Enforce env-var key in production; don't ship colocated default |

## UX Pitfalls

| Pitfall | User Impact | Better Approach |
|---------|-------------|-----------------|
| Verdict reason becomes "our AI thinks…" | Senior can't judge or learn; black box breaks trust | Reason always grounded in plain-language rule evidence (Pitfall 5) |
| Online vs offline verdicts disagree | App looks broken/untrustworthy at the scariest moment | Single-source data + parity; honest staleness note (Pitfalls 4, 12) |
| Fabricated trend numbers shown | Betrays the trust an anti-fraud app depends on | Real aggregates or "not enough data yet"; never fake |
| False alarm on a site/OTP the senior trusts | Erodes trust as badly as a miss; teaches them to ignore alerts | Defend FPR budget as hard as recall; allowlist trusted domains |
| Verdict arrives after they tapped the link | Worthless protection | Never block on cloud/feed; on-device verdict is instant |
| New-language (HE) verdicts read awkwardly / RTL breaks | Core audience underserved silently | Per-language quality + WCAG RTL audit (P1/P4) |

## "Looks Done But Isn't" Checklist

- [ ] **ML classifier:** Often missing *calibration* and *per-language* budgets — verify FPR ≤ 4% AND critical recall ≥ 95% hold independently for EN and HE on a template-family-split holdout.
- [ ] **URL feeds:** Often missing *freshness handling, allowlist, and off-critical-path fetch* — verify a feed outage doesn't raise `/api/analyze` latency and a shortener feed-hit alone never yields DANGER.
- [ ] **Community feed:** Often missing *raw-text exclusion and k-anonymity* — verify no message substring can reach the feed and no trend surfaces below k reporters; confirm the fabricated demo feed is deleted.
- [ ] **Human-in-the-loop:** Often missing *the review queue as a security boundary* — verify no report auto-updates the shipping model and every promotion passes the full harness.
- [ ] **Postgres migration:** Often missing *data-backfill verification* — verify row counts + checksums match and downgrade is tested before cutover.
- [ ] **Multi-user:** Often missing *negative authz tests* — verify device B is *denied* device A's data, not just that A can read its own.
- [ ] **LLM tier:** Often missing *budget + circuit breaker* — verify spend caps trigger graceful degradation and a hung API can't block a verdict.
- [ ] **Eval-gate:** Often missing *actual CI enforcement* — verify the three gates are merge-blocking on PRs, not run-when-remembered.
- [ ] **Single-source data:** Often missing *the JS drift deletion* — verify a build check fails when Python taxonomy and compiled JS dataset diverge.

## Recovery Strategies

| Pitfall | Recovery Cost | Recovery Steps |
|---------|---------------|----------------|
| Uncalibrated ML raised FPR in production | MEDIUM | Roll back to versioned prior config (stamped in verdicts); re-fit calibration + thresholds against harness; re-ship |
| Poisoned community/adaptive model | MEDIUM–HIGH | Roll back to prior versioned ruleset; purge poisoned candidate reports; add corroboration + reporter reputation before re-enabling |
| Imported feed false positives | LOW | Add offending domains to allowlist; tighten freshness/specificity; add cases to corpus so harness catches recurrence |
| Postgres migration data loss | HIGH | Restore from immutable pre-cutover JSON backup; fix backfill verification; re-run migration with count/checksum asserts |
| Multi-user data leak | HIGH | Contain (revoke tokens), notify per privacy obligations, add tenant scoping at choke-point + negative tests, audit access logs |
| LLM cost blowup | LOW–MEDIUM | Trip global breaker to rules/ML fallback; enable cache + per-device budget; investigate the looping/abusive client |
| Fabricated feed reached users | LOW | Delete endpoint immediately; replace with real aggregates or "not enough data"; audit for other placeholder data |

## Pitfall-to-Phase Mapping

| Pitfall | Prevention Phase | Verification |
|---------|------------------|--------------|
| 14. Eval-gate unenforced | **P3, sequenced FIRST** | Three gates merge-blocking on every PR; new-surface budget lines present |
| 1. Uncalibrated fusion trades FPR for recall | P1 | Fitted, versioned config; harness FPR ≤ 4% + per-family recall ≥ 95% |
| 2. Train/test leakage | P1 | Template-family split; time-based + novelty holdout slices |
| 3. Multilingual quietly monolingual | P1 | Per-language EN/HE budgets enforced independently |
| 4. On-device model staleness/drift | P4 (foundation P3) | Model version in verdict; signed pinned bundle; honest staleness note |
| 5. ML eats explainability | P1 | Every DANGER/CAUTION verdict carries rule-grounded evidence token |
| 6. Feed imports false positives | P1 | Feed cases in corpus; allowlist + freshness; shortener-hit ≤ CAUTION |
| 7. Feed outage / licensing trap | P1 | Timeout+breaker; live path reads cache; per-feed license summary in repo |
| 8. Community model poisoning | P2 | Review queue; corroboration for all indicators; promotion passes harness |
| 9. Feed privacy leak / fabricated trends | P2 | Salted-hash-only test; k-anonymity; demo feed deleted |
| 10. Migration data loss | P3 | Row-count + checksum asserts; tested downgrade; immutable backup |
| 11. Multi-user isolation bug | P3 | Repository-level tenant scoping; negative authz tests; Redis limits |
| 12. Python↔JS data drift | P4 (parity test earlier) | Build check on dataset hash; cross-engine tier parity |
| 13. LLM cost blowup | P1 (Redis from P3) | Cache hit-rate metric; per-device budget + global breaker; hard timeout |

## Sources

- `.planning/PROJECT.md` — four-phase upgrade plan, constraints (FPR budget, explainability, honesty, privacy, latency), key decisions [HIGH]
- `.planning/codebase/CONCERNS.md` — documented open items: un-hardened LLM tier, heuristics-only URL intel, fabricated `/api/community`, JSON-store silent data loss, global adaptive-model poisoning surface, no CI gates, taxonomy duplication [HIGH]
- `.planning/codebase/TESTING.md` — eval-harness budgets (FPR ≤ 4%, danger recall ≥ 95%, red-team ≥ 90%), corpus/red-team structure, manual-gate reality [HIGH]
- Established ML failure modes (calibration, template-leakage in duplicate-heavy corpora, multilingual minority-class masking) [HIGH, general knowledge]
- Threat-feed operational/licensing practice (URLhaus permissive; Safe Browsing/PhishTank ToS restrictions on redistribution/caching) [MEDIUM — verify each feed's current ToS before integration]
- Multi-tenant isolation & migration verification patterns (RLS, row-count/checksum backfill checks) [HIGH, general knowledge]

---
*Pitfalls research for: consumer anti-scam / fraud-detection (hybrid detection, threat feeds, community learning, multi-user backend)*
*Researched: 2026-07-19*
