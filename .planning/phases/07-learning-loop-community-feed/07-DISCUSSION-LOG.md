# Phase 7: Learning Loop & Community Feed - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-07-23
**Phase:** 7-learning-loop-community-feed
**Areas discussed:** Promotion & rollback, Corroboration threshold, Community feed content, Indicator set & hashing

---

## Promotion & Rollback (LEARN-02)

| Option | Description | Selected |
|--------|-------------|----------|
| Versioned file + eval-gated CLI | Corroborated indicators → a versioned candidate ruleset delta; human promote CLI (extend `tools/review_queue.py`) that MUST pass `eval_harness`; rollback = revert version | ✓ |
| Admin API endpoint | Review + promote/rollback from an authenticated admin endpoint inside the app | |
| Adaptive runtime snapshot | Promote corroborated `adaptive.MODEL` indicators as versioned "trusted set" snapshots; no SSOT taxonomy change | |

**User's choice:** Versioned file + eval-gated CLI
**Notes:** Detection changes become auditable, versioned releases; aligns with the SSOT drift-gate + the sacred eval gate. No auto-ship (carries forward LEARN-01/D-13/D-14).

---

## Corroboration Threshold (LEARN-03 / LEARN-05)

| Option | Description | Selected |
|--------|-------------|----------|
| k = 3 devices | Balance anti-poisoning vs responsiveness | |
| k = 2 devices | Faster to surface; weaker poisoning resistance | |
| k = 5 devices | Strongest anti-poisoning; feed often honestly shows "not enough data yet" early | ✓ |

**User's choice:** k = 5 distinct devices
**Notes:** "Distinct" = distinct server-issued `device_id`; dedup by `(device, indicator)`; per-device burst rate-limit. User deliberately chose the strongest anti-poisoning setting, accepting slower surfacing during beta.

---

## Community Feed Content (LEARN-04)

| Option | Description | Selected |
|--------|-------------|----------|
| Family/tactic trends | Aggregate corroborated reports by fraud family/tactic, counts + "as of <time>"; below k → "not enough data yet" | ✓ |
| Hashed indicator watch-list | Show specific corroborated indicators (URL hosts/wallets/phones), redacted/hashed, with counts | |
| Both | Family/tactic trends AND a corroborated indicator watch-list | |

**User's choice:** Family/tactic trends
**Notes:** Chose the lower privacy/abuse surface. Replaces the fabricated feed at `backend/main.py:533`; honesty rule (PROJECT.md) governs "not enough data yet".

---

## Indicator Set & Hashing (LEARN-05)

| Option | Description | Selected |
|--------|-------------|----------|
| All four types | URL hosts, wallet addresses, phone numbers, template/structure hashes — each salted-sha256, never raw text | ✓ |
| High-value subset first | URL hosts + phones + wallets now; defer template hashes | |
| URLs + template hashes | Focus on the two highest-signal types | |

**User's choice:** All four types
**Notes:** Comprehensive per LEARN-05; server-secret-salted (`security.secret_salt()`), no raw text, test-enforced; surfaces only after ≥k=5 distinct reporters.

## Claude's Discretion

- Exact candidate-ruleset file format + how the engine consumes a promoted version.
- Burst rate-limit window + where corroboration/aggregation state lives (adaptive_model.json / store / Phase-6 Redis).
- Feed aggregation window (7d/30d) and "as of" freshness computation.

## Deferred Ideas

- Hashed indicator "watch-list" feed (specific corroborated URLs/wallets/phones shown to users) — considered, deferred in favor of family/tactic trends. Possible future enhancement.
