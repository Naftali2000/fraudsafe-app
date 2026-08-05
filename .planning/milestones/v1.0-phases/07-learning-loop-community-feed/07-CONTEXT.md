# Phase 7: Learning Loop & Community Feed - Context

**Gathered:** 2026-07-23
**Status:** Ready for planning

<domain>
## Phase Boundary

Phase 7 turns the existing review-queue substrate (LEARN-01, built in Phase 3) into a
**poisoning-resistant learning loop** and replaces the fabricated community feed with an
**honest, k-anonymous one**. Concretely, it delivers LEARN-02..05:

- **LEARN-02** — a versioned, human-approved, eval-gated promotion path (with rollback) that turns
  confirmed/corroborated reports into a shipped detection change.
- **LEARN-03** — corroboration from multiple *distinct* reporters before any detection weight moves,
  with coordinated-burst rate-limiting and dedup.
- **LEARN-04** — delete the fabricated `/api/community` feed and serve real aggregates labeled with
  data freshness (or "not enough data yet").
- **LEARN-05** — aggregate only server-secret-salted indicator hashes (never raw text, test-enforced);
  a trend surfaces only after ≥k distinct reporters (k-anonymity).

**Out of scope (own phases):** the Postgres/multi-user backend (Phase 8), offline-first signed
distribution (Phase 10). LEARN-01 (review-queue capture + export CLI) is already COMPLETE (Phase 3).

</domain>

<decisions>
## Implementation Decisions

### Promotion & Rollback (LEARN-02)
- **D-01:** The "candidate ruleset" is a **versioned file** (a data delta of corroborated
  indicators/patterns), not a live-mutating store. Promotion is a **human-run CLI** that extends the
  existing `tools/review_queue.py`, and it **must pass the full `tests/eval_harness.py`** before it can
  ship — a failing eval blocks promotion.
- **D-02:** Promotion is **versioned**; **rollback = revert to the prior version**. Detection changes
  are auditable, versioned releases (aligns with the SSOT drift-gate and the sacred eval gate).
- **D-03:** **No report or corroborated indicator auto-ships.** Promotion is always an explicit human
  action (carries forward the locked LEARN-01 / D-13 / D-14 no-auto-update boundary).

### Corroboration Threshold (LEARN-03 / LEARN-05)
- **D-04:** **k = 5 distinct reporters** (deliberately strong anti-poisoning). "Distinct" = distinct
  **server-issued `device_id`**. No detection weight moves, and no trend surfaces, below 5 distinct
  devices. The user accepted that early-beta data will often honestly read "not enough data yet."
- **D-05:** **Dedup by `(device_id, indicator)`** — repeated reports of the same indicator from one
  device count once. Coordinated bursts are **rate-limited per device** (exact window is
  research/planning's call — reuse `security.LIMITER`).
- **D-06:** Self-observation (`adaptive.observe`) stays **capped below** report-confirmed weights and
  never substitutes for corroboration (existing adaptive discipline is preserved).

### Community Feed Content (LEARN-04)
- **D-07:** The fabricated `/api/community` feed (`backend/main.py:533`) is **DELETED** and replaced
  with real **scam family/tactic TRENDS** — counts aggregated from corroborated reports, each labeled
  with **data freshness ("as of &lt;time&gt;")**.
- **D-08:** Anything below **k = 5** distinct reporters shows **"not enough data yet"** — never a
  fabricated number (PROJECT.md honesty constraint is load-bearing here).

### Indicator Set & Hashing (LEARN-05)
- **D-09:** Aggregation covers **all four indicator types**: URL hosts, wallet addresses, phone
  numbers, and template/structure hashes.
- **D-10:** Every indicator is a **server-secret-salted sha256** (the `security.secret_salt()` /
  `FRAUDSAFE_SECRET` pattern from Phase 6) — **never raw message text**. A test enforces "no raw text
  is ever stored."
- **D-11:** A trend/indicator surfaces only after **≥ k = 5 distinct reporters** (k-anonymity).

### Claude's Discretion
- The exact **candidate-ruleset file format** and how the engine consumes a promoted version (does it
  extend the SSOT `fraud_taxonomy` data, or a separate loaded candidate file?) — research/planning.
- The exact **burst rate-limit window** and where dedup/corroboration state lives
  (`adaptive_model.json`, the encrypted store, or Phase-6's fail-closed `redis_client.get_redis()`) —
  research to recommend, honoring the never-block / fail-closed discipline.
- Feed aggregation windowing (rolling 7d? 30d?) and how "as of" freshness is computed.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Requirements & Roadmap
- `.planning/REQUIREMENTS.md` — LEARN-02..05 (this phase) + LEARN-01 (the COMPLETE Phase-3 substrate)
- `.planning/ROADMAP.md` §"Phase 7: Learning Loop & Community Feed" — goal + the 5 success criteria
- `.planning/PROJECT.md` — the **"no fabricated data shown to users"** honesty constraint (governs LEARN-04)

### Existing Learning / Feed Code
- `backend/detection/adaptive.py` — `AdaptiveModel`: `pending` (indicator → distinct report hashes
  awaiting corroboration — the k-corroboration substrate), `ingest_report` (existing poisoning gate),
  `observe` (capped self-learning), `campaigns` / `active_campaigns`
- `backend/main.py:533` — the fabricated `/api/community` feed to delete; report ingress at
  `/api/report:227`, `/api/feedback:259`, `/api/contribute:296`
- `tools/review_queue.py` — the Phase-3 review-queue export CLI (human-confirm, PII-scrubbed) to
  **extend** for the eval-gated promote/rollback
- `tests/eval_harness.py` — the **sacred** FPR gate the promotion CLI must pass (do NOT modify)
- `backend/security.py` — `secret_salt()` (LEARN-05 salted hashing) and `LIMITER` (burst rate-limit)

### Prior-Phase Decisions Carried Forward
- `.planning/phases/03-*/` — LEARN-01 substrate: encrypted, consent-gated review queue + `review_queue.py`
- `.planning/phases/06-llm-tier-hardening/06-CONTEXT.md` — the salted-hash privacy pattern and the
  `redis_client.get_redis()` fail-closed store seam now available

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `adaptive.MODEL.pending` — already tracks "indicator → distinct report hashes awaiting corroboration";
  the natural home for the k=5 corroboration gate.
- `tools/review_queue.py` — Phase-3 export CLI; extend it for the eval-gated **promote/rollback**.
- `security.secret_salt()` — the salted-hash seam for LEARN-05 indicator hashing (no raw text).
- `security.LIMITER` — per-key rate limiter for coordinated-burst dedup.
- `redis_client.get_redis()` (Phase 6) — optional fail-closed store for aggregation counters.
- `tests/eval_harness.py` — the promotion eval-gate; must stay byte-identical (sacred FPR budget).

### Established Patterns
- **No-auto-update boundary** (LEARN-01 / D-13 / D-14): a report never auto-moves a weight or the corpus.
- **Salted-sha256 privacy** (Phase-6 cache key / LEARN-05): store hashes, never raw text.
- **Honest-unknown** (PROJECT.md; `/api/health`, `/api/metrics` `available:false`): "not enough data
  yet" instead of a fabricated number.
- **SSOT + eval-gate**: detection changes must pass `eval_harness` before shipping.

### Integration Points
- Promote CLI: read corroborated indicators (review queue / `adaptive.pending`) → write a versioned
  candidate → run `eval_harness` → on pass, ship (update the SSOT/engine data); rollback reverts the version.
- `/api/community` rewritten to serve salted-hash, **k=5-gated** family/tactic aggregates with freshness.

</code_context>

<specifics>
## Specific Ideas

- **k = 5 was chosen deliberately** for strong poisoning resistance, explicitly accepting that the
  early-beta feed will frequently and honestly show "not enough data yet."
- Feed content is **family/tactic trends** (not a raw indicator watch-list) to keep the privacy/abuse
  surface small.

</specifics>

<deferred>
## Deferred Ideas

- **Hashed indicator "watch-list" feed** — showing specific corroborated indicators (URL hosts /
  wallets / phones) to users, redacted/hashed. Considered during discussion and deferred in favor of
  family/tactic trends (lower privacy/abuse surface). A possible future enhancement, not this phase.

</deferred>

---

*Phase: 7-learning-loop-community-feed*
*Context gathered: 2026-07-23*
