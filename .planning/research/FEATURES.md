# Feature Research

**Domain:** Consumer anti-scam / fraud-detection guardian (mobile + PWA) — upgrade milestone
**Researched:** 2026-07-19
**Confidence:** MEDIUM-HIGH (platform APIs HIGH via official Android/Apple docs; community-feed and anti-poisoning patterns MEDIUM via published research + established feed providers)

## Scope note

This research covers ONLY the four upgrade areas for the next milestone. Already-shipped capabilities
(layered explainable engine, plain-language verdicts + readability gate, eval harness, opt-in cloud LLM,
offline fallback, device-token auth, EN/HE PWA, Capacitor Android live protection) are treated as the
existing baseline and are NOT re-researched. Categories below answer: for each upgrade area, what is
table stakes vs differentiating vs anti-feature in 2026, with complexity and dependencies.

---

## Area 1 — Learning Loop (human-in-the-loop review, candidate→production promotion, anti-poisoning)

### Table Stakes

| Feature | Why Expected | Complexity | Notes |
|---------|--------------|------------|-------|
| Report intake queue (reports land pending, not live) | Any crowdsourced-signal product that writes reports straight to a global model is known-broken; CONCERNS.md already flags the current immediate-promotion path as a poisoning surface | MEDIUM | Replaces today's `adaptive.py` direct write; queue is durable (survives restart) → needs the Postgres swap or at least a persistent table |
| Human review/moderation step before an indicator affects verdicts | Established crowdsourced-abuse-reporting norm: reports go to a trust-and-safety/moderation review before action (DataVisor, emerj) | MEDIUM | Even a single-operator household-scale review UI qualifies; the point is a gate, not headcount |
| Corroboration threshold for generic indicators | Current gate (2 distinct reports for generic; specific promoted immediately) is the minimum; specific indicators need a gate too | LOW-MEDIUM | Extends existing corroboration logic; close the "specific indicator promoted with no corroboration" hole |
| Versioned ruleset with explicit promotion + rollback | Reproducibility/traceability; PROJECT.md already requires ruleset version stamped into every verdict | MEDIUM | Candidate ruleset → signed/versioned release → deployable + revertible. Rollback is table stakes, not a nice-to-have, because a bad promotion degrades a trust-critical app |
| Provenance on every learned indicator (who/when/how many reports) | Required to review, audit, and roll back; also feeds freshness labeling in Area 2 | LOW | Store report count, first-seen, distinct-reporter count, source |

### Differentiators

| Feature | Value Proposition | Complexity | Notes |
|---------|-------------------|------------|-------|
| Reputation-weighted reporters (trusted history counts more) | Median-of-weighted-average / influence-function defenses from poisoning literature (arXiv 2102.09171) blunt Sybil/coordinated attacks better than flat counting | HIGH | Requires stable reporter identity; conflicts with pure anonymity — weight by hashed device reputation, not identity |
| Shadow/candidate evaluation against the eval harness before promotion | A promotion that lifts recall but blows the FPR budget is auto-blocked — turns the existing CI eval gate into a promotion gate | MEDIUM | High leverage: reuses `eval_harness.py`; directly protects the defended false-positive budget |
| Coordinated-campaign detection at report time (burst of similar reports from distinct devices) | Distinguishes an organic spike from an astroturf poisoning push | HIGH | Overlaps Area 2 clustering; same indicator-hash pipeline |
| "Mark safe" (dampening) held to same review bar as "mark scam" | CONCERNS.md flags unauthenticated `ingest_feedback` dampening as an attack to bleed weight from real scam indicators | MEDIUM | Symmetric anti-poisoning; often overlooked |

### Anti-Features

| Feature | Why Requested | Why Problematic | Alternative |
|---------|---------------|-----------------|-------------|
| Fully automatic real-time model updates from any device report | "Self-learning, gets smarter instantly" | This is exactly today's poisoning surface; one persistent device can steer a global model | Queue + review + corroboration + harness-gated promotion |
| Fully autonomous LLM auto-approval of reports (no human) | Scale reviews cheaply | An adversary who can prompt-inject the report text can inject the reviewer; removes the human circuit-breaker | LLM as a triage/pre-sort assistant that ranks the queue; human confirms promotion |
| Per-device local model that diverges per household | "Personalized protection" | Fragments the signal, defeats campaign clustering, un-auditable, un-rollbackable | One versioned global ruleset + optional local allowlist only |

---

## Area 2 — Community Threat Intelligence (real campaign clustering over anonymized indicators)

### Table Stakes

| Feature | Why Expected | Complexity | Notes |
|---------|--------------|------------|-------|
| Delete the fabricated `/api/community` demo feed | PROJECT.md honesty constraint: no fabricated stats in a trust-critical app; CONCERNS.md flags the hardcoded "+38% today" | LOW | Hard requirement; ship real aggregates or clearly-labeled examples only |
| Aggregation over anonymized indicators only (salted hashes of URL hosts, wallet addresses, phone numbers, template hashes) | PROJECT.md privacy promise; raw content never leaves device unless explicitly reported | MEDIUM | Salted/keyed hashing so the server holds indicators, not raw text; matches the federated-privacy requirement |
| Data-freshness labeling (first-seen, last-seen, confidence) | Every credible feed (URLhaus, OpenPhish, threat-intel norms) ships first-seen/confidence metadata; stale indicators mislead | LOW-MEDIUM | Show "last seen 3h ago", decay old indicators; do not present stale as current |
| Integrate ≥2 established external feeds | Solo crowdsource cold-starts empty; real anti-scam feeds federate (OpenPhish, PhishTank, URLhaus, Google Safe Browsing for URLs; Chainabuse for crypto wallets) | MEDIUM | Already in the roadmap for URL intel; extend the same feed-bundle/cache pattern to community view. On-disk cache + signed daily bundles + graceful offline |
| Confidence/consensus score per indicator | Community content varies in quality (OTX caveat); a single report ≠ established threat | LOW | Reuse corroboration count from Area 1 |

### Differentiators

| Feature | Value Proposition | Complexity | Notes |
|---------|-------------------|------------|-------|
| Real campaign clustering (group indicators into named campaigns: DMV/toll wave, phantom-hacker, pig-butchering rings) | Turns a flat blocklist into "this belongs to the toll-scam wave hitting your area" — actionable, story-shaped, senior-legible | HIGH | Cluster on shared template hashes, host/registrar, wallet reuse, timing bursts. This is the marquee differentiator vs generic SMS blockers |
| Cross-indicator linkage (same wallet across many templates; same host behind many numbers) | Surfaces the operator behind surface variety; strong signal even when text mutates | HIGH | Graph/co-occurrence over indicator types; depends on multi-indicator ingestion |
| Localized/region-aware feed (EN/HE, local brand impersonation) | Bilingual audience; scam waves are regional | MEDIUM | Tag indicators with locale; already have EN/HE infrastructure |
| Freshness-decayed "trending now" that is actually real | The honest version of the deleted demo feed — earns back the trust the fake one risked | MEDIUM | Only ship once real volume exists; otherwise show examples clearly labeled |

### Anti-Features

| Feature | Why Requested | Why Problematic | Alternative |
|---------|---------------|-----------------|-------------|
| Public raw report text / message gallery | "See what scams look like" | Privacy violation (raw content leaves device), re-identification risk, defamation/PII exposure | Show anonymized indicator + template category, never raw reporter text |
| Real-time global counter theatre ("2,341 scams blocked today!") | Engagement/marketing | Slides back into fabricated-trust territory; unverifiable, pressures honesty constraint | Conservative, sourced, freshness-labeled aggregates |
| Naming/exposing individuals behind phone numbers | "Catch the scammer" | Numbers are spoofed (STIR/SHAKEN confirms); risks accusing spoofed victims | Report indicators, never identities; defer attribution to authorities |
| Sub-minute "premium feed" freshness SLA | Enterprise feeds advertise <1 min | Consumer live-path doesn't need it and it inverts the offline-first, signed-daily-bundle model | Signed daily bundle + on-device cache; freshness labeled, not real-time-promised |

---

## Area 3 — Native Mobile Integration (Android SMS Consent / call screening; iOS Share extension)

### Table Stakes

| Feature | Why Expected | Complexity | Notes |
|---------|--------------|------------|-------|
| iOS Share-sheet extension (analyze a message/screenshot from any app) | Apple forbids background reading of arbitrary messages; the Share extension is THE compliant path and is the norm across 2026 App Store scam-scanners (Scam Scan, ScamScan) | MEDIUM | Reuses existing analyze pipeline + vision tier for screenshots. This is the only broadly-compliant iOS ingestion route for WhatsApp/iMessage/email content |
| Android CallScreeningService for call screening | Standard since API 29/30; screen unknown-number calls, optionally surface STIR/SHAKEN verdict via `getCallerNumberVerificationStatus()` | MEDIUM | Requires becoming the default caller-ID/spam app (RoleManager); app already has a call-screener component to harden |
| Respect platform policy — no fragile hacks | PROJECT.md constraint: no app-store-removal risk | — | Full SMS read (`READ_SMS`/`RECEIVE_SMS`) is Play-Store-restricted to default SMS handlers/limited use; do NOT chase full inbox access |
| Graceful "share to analyze" UX for seniors | The audience can't be asked to configure filter extensions | LOW-MEDIUM | One-tap share → verdict; accessibility-first, reuse the read-aloud verdict |

### Differentiators

| Feature | Value Proposition | Complexity | Notes |
|---------|-------------------|------------|-------|
| iOS `ILMessageFilterExtension` (auto-filter SMS from unknown senders, with optional network deferral) | Native, automatic SMS-from-strangers triage into Junk — no user action; the built-in-feeling protection | HIGH | Constraints: unknown senders only, cannot read known-contact/iMessage, ~tight time budget, network deferral needs associated domain + fast endpoint. Must never block or leak content |
| Android SMS User Consent API (one-tap consent to hand a single incoming SMS to the app) | Compliant single-message ingestion without full-inbox permission; good for "check this text" flows | MEDIUM | Per-message user consent; not silent background reading. Pairs with SMS Retriever for the app's own codes |
| STIR/SHAKEN verdict surfaced in plain language on call screen | "Carrier could not verify this caller" — turns a technical attestation into a senior-legible warning | LOW-MEDIUM | Available once default caller-ID app; strong, low-effort trust signal |
| Live on-call / on-notification protection deepening (existing Android notification-listener) | Real-time verdict as the message arrives | MEDIUM | Extends shipped live-protection; keep on-device latency low |

### Anti-Features

| Feature | Why Requested | Why Problematic | Alternative |
|---------|---------------|-----------------|-------------|
| Full silent SMS inbox reading on Android | "Scan everything automatically" | Play Store bans it outside default-SMS-handler/limited-use; app-store-removal risk violates a hard constraint | SMS User Consent (per-message) + share extension + notification listener |
| Reading iMessage / known-contact messages on iOS | "Catch scams from compromised contacts" | Apple forbids it; no compliant API exists | Share extension (user-initiated) covers any-app content including iMessage screenshots |
| Silently uploading every screened SMS to the server for analysis | "Better cloud detection" | Breaks privacy promise + iOS extension time/network limits; content leaves device without consent | On-device verdict first; cloud only for explicitly shared/opted-in content |
| Auto-blocking/auto-deleting messages without showing the user | "Just protect them" | A false positive that hides a real message erodes trust as badly as a miss (Core Value); removes the teachable moment | Flag + explain + one recommended action; user decides |

---

## Area 4 — Red-Team / Adversarial Coverage (evasion techniques)

### Table Stakes

| Feature | Why Expected | Complexity | Notes |
|---------|--------------|------------|-------|
| Unicode normalization + confusable/homoglyph folding before detection | Homoglyph domains/body text are the most common cheap evasion; url_intel already has a homoglyph map but only for URLs | MEDIUM | Normalize (NFKC + confusables map) across the whole message body, not just URLs; centralize the map (CONCERNS.md flags it lives only in url_intel) |
| Zero-width / invisible character stripping (ZWSP, ZWNJ, ZWJ, soft hyphen) | Classic token-splitting evasion — zero-width characters inserted between the letters of a brand name so string matching fails | LOW | Preprocessing pass; cheap and high-value |
| RTL/bidi override neutralization (U+202E and related bidi control chars) | Reverses displayed text to disguise URLs/extensions; especially relevant to an EN/HE bidi app | LOW-MEDIUM | Already in the roadmap red-team list; strip/flag bidi-override control chars |
| Leet-speak / substitution normalization | Cheap, ubiquitous; digit/symbol substitutions in family names | LOW-MEDIUM | Fuzzy folding of digit/symbol substitutions before family matching |
| Red-team suite covering all of the above as CI gate | Eval harness already targets red-team ≥90%; PROJECT.md explicitly lists expanding it | MEDIUM | Each evasion class becomes labeled cases; gate blocks regressions. Discipline must be enforced by test, not procedure (CONCERNS.md warns) |

### Differentiators

| Feature | Value Proposition | Complexity | Notes |
|---------|-------------------|------------|-------|
| QR-code payload extraction + analysis (quishing) | 2025-26 scam wave hides the malicious URL in an image QR to dodge text scanners; screenshot/share path makes this reachable | HIGH | Decode QR from shared image → run URL through same intel pipeline; pairs with vision tier and Share extension |
| Multi-message sequence scoring (pig-butchering / romance / phantom-hacker arcs) | Single messages look benign; the scam lives in the arc (trust-build → isolate → money hook). PROJECT.md lists scoring a sequence | HIGH | Stateful/session scoring across messages; hardest item. Must not false-flag genuine affection (CONCERNS.md romance FP risk) — money/link hook required |
| Adversarial mutation generator for the corpus (auto-produce evasion variants of known cases) | Continuously expands red-team coverage as attackers evolve; hardens ML layer | MEDIUM | Programmatic augmentation feeds the ≥500-case corpus target and train/holdout split |
| Injection-as-signal already treats prompt injection as evidence | Turns an attack into a detection feature (already partially shipped in llm_intent) | MEDIUM | Add the missing regression test that injection cannot flip a verdict (CONCERNS.md open item) |

### Anti-Features

| Feature | Why Requested | Why Problematic | Alternative |
|---------|---------------|-----------------|-------------|
| Aggressive over-normalization that collapses legitimate text | "Catch every trick" | Over-folding homoglyphs/leet inflates false positives and blows the FPR budget (the one thing that cannot fail) | Normalize conservatively; keep normalization as one explainable signal, gate against FPR |
| Blocking all messages containing any invisible/bidi character | "Invisible chars = malicious" | Legitimate Hebrew/RTL and emoji ZWJ sequences use these; in a bilingual app this is a recall-for-FP disaster | Strip for analysis, weight as a soft signal, never a hard block |
| Storing full multi-message conversation history server-side to score arcs | "Need context to detect pig-butchering" | Privacy violation; raw content retention contradicts the on-device promise | Score the arc on-device from local session state; send only anonymized indicators if reported |
| Chasing every novel evasion in real time via the LLM | "Let the model catch anything" | Cost/latency on the live path; LLM has no timeout/budget yet (CONCERNS.md) | Deterministic normalization on-device first; LLM only for opted-in ambiguous cases with budget/circuit-breaker |

---

## Feature Dependencies

```
[Postgres/durable store]  (backend milestone item)
    └──enables──> [Report review queue]  (Area 1)
                      └──enables──> [Candidate→production promotion + rollback]
                                        └──gated-by──> [Harness-as-promotion-gate]  (reuses eval_harness)

[Anonymized indicator hashing]  (Area 2 privacy core)
    └──feeds──> [Report review queue]  (Area 1 shares the indicator pipeline)
    └──feeds──> [Campaign clustering]   (Area 2 differentiator)
                    └──enhances──> [Coordinated-campaign / poisoning detection]  (Area 1)

[Delete fabricated /api/community]  (Area 2 table stakes, blocks nothing — do first)

[Unicode/homoglyph/zero-width/bidi normalization]  (Area 4 table stakes)
    └──required-by──> [Reliable indicator hashing]  (Area 2 — normalize before hashing or hashes fragment)
    └──required-by──> [ML scoring layer]  (detection milestone — clean input)

[Centralized detection dataset / single source of truth]  (distribution item)
    └──required-by──> [Homoglyph/brand maps shared Py<->JS]  (Area 4 — CONCERNS.md drift risk)

[iOS Share extension]  (Area 3)
    └──enables──> [QR payload analysis]  (Area 4 — screenshot ingestion route)

[Multi-message sequence scoring]  (Area 4)
    └──requires──> [On-device session state]  (no server retention — privacy)

[LLM budget + timeout + circuit breaker]  (detection milestone)
    └──required-by──> [iOS ILMessageFilter network deferral]  (Area 3 — tight time budget)
```

### Dependency Notes

- **Review queue requires a durable store:** an in-memory/JSON queue loses pending reports on the crash CONCERNS.md already documents; the Postgres swap is a prerequisite for a queue worth the name.
- **Promotion must be gated by the eval harness:** the single highest-leverage reuse — the existing FPR/recall CI gate becomes the promotion gate, directly defending the false-positive budget that "cannot fail."
- **Normalization must precede indicator hashing:** if homoglyph/zero-width variants aren't folded first, the same campaign produces many distinct hashes and clustering fragments — Area 4 is a prerequisite for Area 2 quality, not independent of it.
- **Clustering and poisoning-detection share one pipeline:** burst-of-similar-reports detection (Area 1 anti-poisoning) and campaign clustering (Area 2) are the same co-occurrence math over the same indicator hashes — build once.
- **Share extension unlocks QR analysis:** quishing detection needs an image ingestion route; the iOS Share extension (and Android share intent) is that route.
- **Homoglyph/brand maps must be centralized first:** CONCERNS.md flags these live only in `url_intel.py` while the frontend carries its own logic — expand-then-centralize risks widening the drift.

## MVP Definition (this milestone)

### Launch With (must-have to make the four areas honest)

- [ ] Delete fabricated `/api/community` demo feed — honesty constraint, blocks nothing, do first
- [ ] Report review queue + human-gated promotion with rollback and version stamping — closes the poisoning surface CONCERNS.md flags
- [ ] Corroboration gate for specific indicators + symmetric review of "mark safe" dampening
- [ ] Anonymized (salted-hash) indicator aggregation with first-seen/last-seen/confidence freshness labels
- [ ] Unicode normalization + homoglyph/zero-width/bidi/leet folding as a centralized preprocessing pass, covered by the red-team CI gate
- [ ] iOS Share-sheet extension reusing the analyze pipeline (the compliant iOS ingestion route)
- [ ] Android CallScreeningService hardening + STIR/SHAKEN verdict surfaced in plain language

### Add After Validation

- [ ] Real campaign clustering (named waves) — once real report volume + normalization-clean hashes exist
- [ ] QR-payload (quishing) extraction — after Share extension ships the image route
- [ ] Multi-message sequence scoring for pig-butchering/romance arcs — after on-device session state exists; guard the romance FP risk
- [ ] iOS `ILMessageFilterExtension` with network deferral — after LLM budget/timeout/circuit-breaker land (tight time budget)
- [ ] Reputation-weighted reporters — once report volume justifies the anti-Sybil machinery

### Future Consideration

- [ ] Cross-indicator graph linkage (wallet<->host<->number) — after clustering proves out
- [ ] Adversarial mutation generator for continuous corpus expansion — after the ≥500-case corpus + ML layer land

## Feature Prioritization Matrix

| Feature | User Value | Implementation Cost | Priority |
|---------|------------|---------------------|----------|
| Delete fabricated community feed | HIGH (trust) | LOW | P1 |
| Report review queue + gated promotion + rollback | HIGH | MEDIUM-HIGH | P1 |
| Anonymized indicator aggregation + freshness labels | HIGH | MEDIUM | P1 |
| Unicode/homoglyph/zero-width/bidi/leet normalization + red-team gate | HIGH | MEDIUM | P1 |
| iOS Share-sheet extension | HIGH | MEDIUM | P1 |
| Android CallScreeningService + STIR/SHAKEN plain-language | HIGH | MEDIUM | P1 |
| Harness-as-promotion-gate | HIGH | LOW-MEDIUM (reuse) | P1 |
| Real campaign clustering (named waves) | HIGH | HIGH | P2 |
| QR-payload (quishing) analysis | MEDIUM-HIGH | HIGH | P2 |
| Multi-message sequence scoring | HIGH | HIGH | P2 |
| Android SMS User Consent (per-message) | MEDIUM | MEDIUM | P2 |
| iOS ILMessageFilter + network deferral | MEDIUM-HIGH | HIGH | P2 |
| Reputation-weighted reporters | MEDIUM | HIGH | P3 |
| Cross-indicator graph linkage | MEDIUM | HIGH | P3 |
| Adversarial mutation generator | MEDIUM | MEDIUM | P3 |

## Competitor Feature Analysis

| Feature | Built-in OS (iOS Text Filter / Google Phone) | Standalone scanners (ScamScan / Scam Scan, SMS Filter apps) | Our Approach |
|---------|----------------------------------------------|-------------------------------------------------------------|--------------|
| SMS filtering | iOS filters unknown-sender SMS into folders; ILMessageFilter extension slot | On-device/AI SMS filter extensions, multilingual | Share extension (universal) + optional ILMessageFilter; explain, don't silently bin |
| Call screening | Google Phone fake-call detection via RCS handshake; STIR/SHAKEN | Caller-ID/spam DBs | CallScreeningService + STIR/SHAKEN surfaced in senior-legible language |
| Screenshot/any-app analysis | None | ScamScan/Scam Scan analyze pasted text + screenshots incl. logos/layout | Share extension → existing vision tier + URL intel; plain-language verdict + one action |
| Community/threat feed | Carrier/Google internal | Mostly per-app blocklists | Real anonymized indicator aggregation + named campaign clustering + freshness labels (the differentiator) |
| Explainability | Minimal | Score/verdict, varying | Plain-language reason + one action, no raw scores (existing moat) |
| Learning loop integrity | Opaque | Often opaque auto-learning | Human-gated, harness-gated, rollback-able, anti-poisoning (differentiator vs. black-box learners) |

## Sources

- [Screen calls — Android Developers](https://developer.android.com/develop/connectivity/telecom/dialer-app/screen-calls) — CallScreeningService, API 29/30 (HIGH)
- [Prevent caller ID spoofing — Android Developers](https://developer.android.com/develop/connectivity/telecom/dialer-app/prevent-spoofing) — getCallerNumberVerificationStatus / STIR-SHAKEN (HIGH)
- [CallScreeningService API reference — Android Developers](https://developer.android.com/reference/android/telecom/CallScreeningService) (HIGH)
- [Android fake call detection via RCS — Slashdot, Jun 2026](https://tech.slashdot.org/story/26/06/02/2357229/android-gets-fake-call-detection-that-uses-rcs) (MEDIUM)
- [Screen and filter texts on iPhone — Apple Support](https://support.apple.com/guide/iphone/screen-and-filter-texts-iph203ab0be4/ios) — built-in filtering + third-party filter extensions (HIGH)
- [Scam Scan — App Store](https://apps.apple.com/us/app/scam-scan-fraude-detection/id6752213542) and [ScamScan — App Store](https://apps.apple.com/us/app/scamscan-ai-scam-detector/id6760021038) — screenshot/share-based analysis norm (MEDIUM)
- [Data Poisoning Attacks and Defenses to Crowdsourcing Systems — arXiv 2102.09171](https://arxiv.org/pdf/2102.09171) — MWA / influence-function defenses (MEDIUM-HIGH)
- [Crowdsourced Abuse Reporting — DataVisor](https://www.datavisor.com/wiki/crowdsourced-abuse-reporting) and [Crowdsourced Content Moderation — emerj](https://emerj.com/crowdsourced-content-moderation-how-it-works-and-whats-possible/) — human-review norm (MEDIUM)
- [12 Free Threat Intelligence Feeds 2026 — VMRay](https://www.vmray.com/best-threat-intelligence-feeds/) — feed freshness/first-seen/confidence metadata, community-feed quality caveats (MEDIUM)
- Internal: `.planning/PROJECT.md`, `.planning/codebase/CONCERNS.md` (baseline + existing poisoning-surface flags)

---
*Feature research for: consumer anti-scam / fraud-detection guardian — upgrade milestone*
*Researched: 2026-07-19*
