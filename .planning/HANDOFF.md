# FraudSafe — Handoff (2026-07-22)

**HEAD:** `23c006b` == `origin/master`, clean. Phase 5 = code-complete (deploy-pending). **Phase 6 PLANNED — ready to execute.**

## ▶ Next: `/gsd:execute-phase 6` (LLM Tier Hardening — 5 plans, 3 waves)
All artifacts committed (`06-CONTEXT/RESEARCH/PATTERNS/VALIDATION` + `06-01..05-PLAN.md`); checker PASSED, 0 blockers. Two human touchpoints:
- **Wave 1 checkpoint (06-01):** vet `redis==8.0.1` + `purgatory==3.0.1` — `slopcheck scan --pkg pypi <name>` + `py tests/audit_deps.py`, then user OK. Identical flow to Phase 5's `whodap`.
- **Deploy step (post-merge, not blocking code):** Render Key Value → `REDIS_URL`, plus `FRAUDSAFE_METRICS_TOKEN`, `FRAUDSAFE_LLM_DAILY_CAP`, `FRAUDSAFE_CLOUD_AI=1`. Tier fails closed to offline until set (by design). Bookkeeping: back-fill `06-VALIDATION.md` per-task map during execution.

**Execution guardrails** (detail in `06-RESEARCH.md` Pitfalls 1–7 — the plans enforce them; don't let an executor drift): redis client `socket_timeout=0.3, retries=0` + anthropic `timeout=3.0, max_retries=0` (both libs' defaults HANG the verdict); breaker wraps the RAISING `_raw_call`, NOT `adjudicate`; `device_id=None` on eval/review paths → skip LLM → `eval_harness` byte-identical. Run the full suite after each wave.

## Phase 5 — code-complete, DEPLOY-PENDING (URL-01/02)
URL-03/04/05 live. To finish: set 3 Render secrets (`FEED_SIGNING_KEY`, `URLHAUS_AUTH_KEY`, `WEBRISK_API_KEY`) + re-pin `backend/feeds/bundle.py` `PINNED_PUBKEY_B64` to the `FEED_SIGNING_KEY` public half. Runbook: `docs/DEPLOY-FEEDS.md`, `05-HUMAN-UAT.md`. `/api/health` shows `feeds:"unconfigured"` until done.

## Invariants (do not violate)
- Repo root = **`fraudsafe-app/`** (subdir of the cwd); Windows, `py` launcher (3.14). cd subagents into it; absolute paths.
- **Execute sequentially — NO worktrees** (config says `use_worktrees:true`, but phases 1–5 all ran sequential on `master`; Windows/OneDrive fragility). One `gsd-executor` at a time, `run_in_background:false`, omit `isolation="worktree"`.
- **Never `git add -A`** — `.planning/phases/03.1-app-ux-detection-makeover/03.1-SECURITY.md` is intentionally untracked and must stay unstaged. Commit with explicit `git add <path>` (or `gsd-sdk query commit --files ...`).
- **FPR ≤4%/lang is sacred, never a knob** — `eval_harness.py` must stay byte-identical (all new tiers are additive/opt-in-off).

Memory already holds: `[[gsd-decision-coverage-gate]]` (CONTEXT `- **D-NN:**` format + cite D-NN in plan `must_haves`), `[[fraudsafe-execute-sequential-no-worktrees]]`, `[[fraudsafe-repo-is-subdir]]`, `[[gsd-sdk-decimal-phase-bug]]`.
