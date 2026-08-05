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
- ✓ CI eval-gate enforcement — five required, merge-blocking checks incl. per-language FPR budgets and evidence grounding — Phase 1
- ✓ Single source of truth for detection data — schema-validated `detection-data/` compiled to Python AND JS, drift is a red build — Phase 2
- ✓ Calibration fitted against the harness (fusion weights, DANGER_T/CAUTION_T as versioned config) + corpus grown past 500 EN+HE cases with expanded red-team evasions — Phase 3
- ✓ Compact on-device-capable ML signal — word-TF-IDF ONNX (~250 KB), bounded below the critical floor, CALIB-04 clamped, explainable generic reason — Phase 4
- ✓ URL intelligence with real feeds — URLhaus live + RDAP domain-age, signed daily bundles, keep-last-good cache, offline fallback — Phase 5 (Web Risk code complete but unfunded; URL-01 amended to one feed by recorded decision 2026-08-05)
- ✓ LLM tier hardening — cache, per-device budget, timeout, circuit breaker, honest `/api/metrics`; vision governed under the same machinery — Phase 6
- ✓ Learning loop — human-gated report review queue, versioned promotion with rollback, corroborated suppression; server-side k≥5 campaign clustering over salted indicators only; fabricated community feed deleted and replaced with real labeled aggregates — Phase 7
- ✓ Postgres behind the byte-stable `store.py` interface + Redis rate limits/cache; migrator with backup + verified downgrade; fail-closed tenancy choke point — Phase 8
- ✓ Operational hardening — structured logging, metrics, honest `/api/health` with `feeds.detail`, stateless API tier — Phase 9 (Dockerfile REMOVED 2026-08-04: Render runs `runtime: python`; staged delivery is CI gates + PR-only master, not Docker)
- ✓ Offline-first distribution — on-device engine as a parity-gated faithful subset of the server, Ed25519 signed version-pinned bundle sync with downgrade refusal, CallScreeningService + notification-based scanning, WCAG 2.2 AA audit (14 mechanical CI checks + on-device human pass 2026-08-05) — Phase 10

### Active

<!-- v1.0 milestone complete 2026-08-05 — 47/47 requirements. Next scope is set by the next milestone; the working queue lives in .planning/HANDOFF.md. -->

- [ ] In-app light/dark/auto theme toggle (device-pass finding, product gap — HANDOFF queue item 3)
- [ ] Hebrew benign corpus growth beyond 45 messages (too small to catch new FP classes — HANDOFF known-open)
- [ ] Play Console submission (all artifacts exist; data-safety derivation recorded in PRIVACY-POLICY.md)

### Out of Scope

<!-- Explicit boundaries. -->

- iOS (Share-sheet extension et al.) — removed 2026-07-26, no Apple hardware; Android + PWA are the shipping surfaces. Revisit if/when a Mac exists
- General antivirus / endpoint-security suite — FraudSafe is anti-scam messaging protection, not device security
- Enterprise / SOC product — the audience is consumers and families, especially vulnerable individuals
- Hardcoded pricing / billing implementation — business model validated separately; do not encode a price
- Replacing the user's judgment — the goal is to strengthen scam-spotting skill, not outsource it (education is core, not cosmetic)

## Context

- **v1.0 milestone complete (2026-08-05).** All 11 phases done, 47/47 requirements closed, production live at `fraudsafe.onrender.com` (Postgres + Redis + live URLhaus feed + signed bundles), sideloaded APK is the current distribution channel, Play artifacts built. The honest detection numbers live in `HANDOFF.md §0`: the tuning harness reports ~100% recall / 2% FPR by construction; the independently-authored held-out corpus measures 58.7% recall / 18.9% FPR and ratchets — improvement happens only by real work.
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
| JSON-file encrypted store for now | Fine for single-household demo; Postgres deferred to the backend phase | ✓ Resolved — Phase 8 swapped Postgres in behind the byte-stable `store.py` interface |
| Detection taxonomy duplicated Python↔JS | Expedient during early build | ✓ Resolved — Phase 2 SSOT + drift gate deleted the duplication |
| Device engine is rules-only (SC1 amended 2026-07-26) | ML port adds ~0.5 MB + numeric-skew risk for a signal capped below the critical floor | ✓ Good — `parity_eval.mjs` defends the faithful-subset claim every CI run (benign false alarms must stay 0) |
| URL-01 amended to one live feed (2026-08-05) | Owner declined Web Risk billing; `_update_webrisk` stays complete — setting `WEBRISK_API_KEY` turns it on with no code change | ✓ Recorded decision, not drift |
| Held-out ratchet corpus beside the sacred harness (2026-08-04) | The tuning corpus was written alongside the rules, so its ~100% recall measures fit, not detection | ✓ Good — honest 58.7% baseline can only improve by real work |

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
*Last updated: 2026-08-05 after Phase 10 transition — v1.0 milestone complete (11/11 phases, 47/47 requirements)*
