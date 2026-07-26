# FraudSafe

## What This Is

FraudSafe is a consumer-grade, AI-powered fraud-protection guardian for phones. It analyzes the texts, links, calls, and media reaching a person's device, detects scams in real time, and returns a calm, plain-language verdict — a risk level, one short reason, and one clear next action — designed above all for vulnerable users (seniors especially). It ships today as a FastAPI backend + single-file bilingual (EN/HE) PWA, wrapped with Capacitor into an Android app with live-protection services.

## Core Value

A frightened person facing a convincing scam gets an instant, correct, plain-language verdict that says "this is a scam, here's what to do" — and it is right often enough that they trust it. A false alarm erodes that trust as badly as a miss, so accuracy under a defended false-positive budget is the one thing that cannot fail.

## Requirements

### Validated

<!-- Shipped and confirmed working in the codebase. -->

- ✓ Layered, explainable detection engine — taxonomy of ~35 fraud families, payment-rail/tactic regexes, URL intelligence, adaptive learning, orchestrated into a stable `Verdict` contract (`backend/detection/`)
- ✓ Plain-language verdicts — risk level + one-line reason + one recommended action, no raw scores shown; verdict-text readability enforced by a CI quality gate (`tests/test_verdict_quality.py`)
- ✓ Evaluation harness as CI gate — labeled corpus with per-family precision/recall/FPR budgets and a red-team suite (`tests/eval_harness.py`, `tests/corpus.py`)
- ✓ Optional cloud LLM adjudication tier (Anthropic Claude, text + vision), opt-in behind `FRAUDSAFE_CLOUD_AI=1`, with prompt-injection hardening (`backend/detection/llm_intent.py`)
- ✓ On-device offline fallback engine — full verdicts with no network (never goes silent mid-scam)
- ✓ Per-device token auth, Fernet-encrypted at-rest storage, rate limiting, security headers, family/guardian join-code model (`backend/security.py`, `backend/store.py`)
- ✓ Bilingual (EN/HE) PWA with RTL, screen-reader verdict announcements, "read verdict aloud" — accessibility-first for seniors (`frontend/app.html`)
- ✓ Installable Android app via Capacitor 8, reusing the same `app.html`, with native notification-listener + call-screener live protection

### Active

<!-- Current scope. The four-phase upgrade from working demo to mass-deployable product (UPGRADE-PROMPT.md). -->

**Detection core — from regexes to a calibrated hybrid classifier**
- [ ] On-device-capable ML scoring layer (compact multilingual classifier, exported for offline use) fused with rules as an additional explainable signal
- [ ] Proper calibration — fit fusion weights and DANGER_T/CAUTION_T thresholds against the harness instead of hand-tuning; store as versioned config
- [ ] URL intelligence with real feeds — integrate ≥2 of OpenPhish/PhishTank/URLhaus/Safe Browsing + RDAP domain-age lookup, on-disk cache, signed daily feed bundles, graceful offline fallback
- [ ] LLM tier hardening — request caching, per-device daily budget, timeout + circuit breaker so the engine never blocks on the API
- [ ] Expand red-team suite — leet-speak, zero-width/RTL-override/homoglyph body evasion, QR payloads, multi-message pig-butchering arcs scored as a sequence
- [ ] Grow corpus to ≥500 labeled cases (EN+HE) with train/holdout split (unblocks the ML layer)

**Learning loop worth the name**
- [ ] Human-in-the-loop report pipeline — reports land in a review queue; confirmed reports update a candidate ruleset; promotion is an explicit versioned release with rollback
- [ ] Server-side campaign clustering over anonymized indicators (URL hosts, wallet addresses, phone numbers, template hashes — never raw text) to power a real community feed
- [ ] Delete the fabricated `/api/community` demo feed; serve real aggregates labeled with data freshness
- [ ] Federated-style privacy — raw content never leaves the device unless explicitly reported; only salted indicator hashes aggregated; code matches the privacy doc

**Backend — multi-user, secure, scalable**
- [ ] Replace JSON-file store with Postgres (SQLAlchemy + Alembic), keeping the `store.py` interface; Redis for rate limiting + LLM cache
- [ ] Operational hardening — structured logging with request IDs, metrics (verdict latency, escalation rate, feed freshness), health/ready probes, error reporting with PII scrubbing
- [ ] Staged delivery — multi-stage Dockerfile, CI eval-gate on every change, ruleset/model version stamped into every verdict for traceability; stateless autoscaling API tier

**Mass distribution to devices**
- [ ] Single source of truth for detection data — extract taxonomy/rails/patterns to one dataset compiled to both Python and JS at build time; delete the drift
- [ ] Deepen native integration — Android SMS User Consent / call screening in place; iOS Share-sheet extension
- [ ] Offline-first sync — background feed/ruleset updates, signed and version-pinned
- [ ] WCAG 2.2 AA audit — large-text/high-contrast modes, full RTL polish, screen-reader labels on every verdict element

### Out of Scope

<!-- Explicit boundaries. -->

- General antivirus / endpoint-security suite — FraudSafe is anti-scam messaging protection, not device security
- Enterprise / SOC product — the audience is consumers and families, especially vulnerable individuals
- Hardcoded pricing / billing implementation — business model validated separately; do not encode a price
- Replacing the user's judgment — the goal is to strengthen scam-spotting skill, not outsource it (education is core, not cosmetic)

## Context

- **Brownfield, mid-flight.** The four-phase plan in `UPGRADE-PROMPT.md` is the upgrade blueprint. As of 2026-07-19, foundational items are shipped (eval harness, offline engine, Capacitor Android, accessibility, injection-hardened LLM tier); the harder core items (ML layer, calibration, real URL feeds, LLM operational hardening, Postgres, single-source detection data, real community feed) remain.
- **Codebase mapped** in `.planning/codebase/` (STACK, ARCHITECTURE, STRUCTURE, CONVENTIONS, TESTING, INTEGRATIONS, CONCERNS).
- **Uncommitted work in progress** at init: new fraud families + corpus expansion for the 2025-26 landscape (premium-rate smishing, virtual kidnapping, phantom-hacker "safe account", DMV/toll wave), plus substantial `frontend/app.html` UI changes. Needs the three validation gates run, then commit.
- **Source docs:** `01-PRD.md`, `02-Technical-Architecture.md`, `03-Privacy-Security-Compliance.md`, `04-Phased-Delivery-Plan.md` (in the parent directory) define product intent.

## Constraints

- **Tech stack**: Python 3.12 + FastAPI backend, single-file vanilla-JS PWA frontend, Capacitor 8 Android shell — keep the single-`app.html` reuse pattern and the `store.py` interface stable across the Postgres swap.
- **Accuracy**: A defended false-positive budget is enforced by CI (`tests/eval_harness.py`); a change that improves recall but blows the FPR budget does not ship. Never regress the false-positive tests.
- **Explainability**: Every verdict stays explainable — plain-language evidence, one calm action, no raw scores shown to end users. Enforced by `tests/test_verdict_quality.py`.
- **Honesty**: No fabricated data shown to users (trends, stats, campaign feeds must be real or clearly labeled as examples).
- **Privacy**: Privacy promises in the docs and the code must always match; raw message content stays on-device unless explicitly reported.
- **Platform policy**: Respect Google Play rules; no fragile hacks that risk app-store removal. (Apple/iOS is OUT OF SCOPE as of 2026-07-26 — no Mac available; Android + the PWA are the shipping surfaces.)
- **Latency**: A verdict that arrives after the user tapped the link is worthless — prioritize speed on the live path; the engine must never block on the cloud API.

## Key Decisions

| Decision | Rationale | Outcome |
|----------|-----------|---------|
| Layered explainable engine over a single black box | Every verdict must justify itself in plain language to vulnerable users | ✓ Good |
| Cloud LLM tier is opt-in (`FRAUDSAFE_CLOUD_AI=1`) | Privacy by default; on-device path must stand alone | ✓ Good |
| On-device offline fallback engine | Never go silent mid-scam when the network is down | ✓ Good |
| Capacitor to wrap the PWA for Android | Reuse one `app.html` codebase across web + native | ✓ Good |
| JSON-file encrypted store for now | Fine for single-household demo; Postgres deferred to the backend phase | ⚠️ Revisit (single-process, O(file), planned swap) |
| Detection taxonomy duplicated Python↔JS | Expedient during early build | ⚠️ Revisit (single-source-of-truth phase will delete the drift) |

## Evolution

This document evolves at phase transitions and milestone boundaries.

**After each phase transition:**
1. Requirements invalidated? → Move to Out of Scope with reason
2. Requirements validated? → Move to Validated with phase reference
3. New requirements emerged? → Add to Active
4. Decisions to log? → Add to Key Decisions
5. "What This Is" still accurate? → Update if drifted

**After each milestone:**
1. Full review of all sections
2. Core Value check — still the right priority?
3. Audit Out of Scope — reasons still valid?
4. Update Context with current state

---
*Last updated: 2026-07-19 after GSD project initialization (brownfield, codebase mapped)*
