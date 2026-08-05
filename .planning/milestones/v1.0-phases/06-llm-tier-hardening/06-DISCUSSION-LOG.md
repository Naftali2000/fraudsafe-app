# Phase 6: LLM Tier Hardening — Discussion Log

**Date:** 2026-07-22
**Mode:** discuss (default, interactive)
*Human-reference only — not consumed by downstream agents (see 06-CONTEXT.md for the canonical decisions).*

Domain framed as: govern the opt-in cloud LLM adjudication tier (cache / budget / timeout+circuit-breaker / metrics) so it never blocks a verdict or runs away on cost. Roadmap-locked (not re-asked): Redis is the store; cache key `(normalized_text, model, prompt_version)`; per-device budgeting; over-budget → rules/ML.

## Round 1 — user selected all four areas

### Redis deployment & fallback (D-01)
- Options: fail-open (proceed without cache/budget) · **fail-closed on budget (skip LLM)** · hybrid.
- **Selected: fail-closed on budget** — a Redis outage → skip the LLM and use the offline engine (cost-safety over coverage; still never blocks). Service: Render Key Value.
- Note: user first asked "what type of budget?" → clarified budget = usage cap on the paid AI (see below), then decided.

### Budget policy (D-02)
- Options: **count of calls/device/day (~50, env-configurable)** · dollar cost cap · you-pick.
- **Selected: count of calls/day, ~50 default.**

### Cache freshness & near-identical (D-03) — *no preference → recommended default*
- **24h TTL, normalized-exact key, no fuzzy matching** (rely on normalize.py).

### Metrics surface (D-07) — *no preference → recommended default*
- **Structured logs + rate-limited admin `/api/metrics`** (cost + escalation-rate), mirroring /api/coverage. Real data only.

## Round 2 — user chose "explore more"

### Hard timeout / latency budget (D-05)
- Options: **~3s** · ~2s (favor speed) · ~5s (favor coverage).
- **Selected: ~3s hard timeout → fall to offline.**

### Prompt versioning (D-06)
- Options: **auto-hash the SYSTEM prompt** · manual version constant.
- **Selected: auto-hash** — any prompt edit auto-invalidates the cache; nothing to forget.

### Budget accounting (D-04)
- Options: **cache hits are free (only real API calls count)** · every adjudication counts.
- **Selected: cache hits free**; order cache → budget → call.

## Deferred ideas
- Fuzzy/embedding near-match caching; dollar-cost budgeting; escalation-rate spike alerting; family-shared budget (roadmap locks per-device).

## Claude's discretion
- Circuit-breaker thresholds; Redis client/serialization/pooling; budget-counter key rollover; exact /api/metrics schema + escalation window; token-cost estimation; wrapper integration point in orchestrator.py.
