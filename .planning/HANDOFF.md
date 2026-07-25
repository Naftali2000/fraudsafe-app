# FraudSafe — Handoff (2026-07-23)

**HEAD:** `8af1611` == `origin/master`, pushed & clean. **Phases 6 (LLM Tier) and 7 (Learning Loop & Community Feed) are COMPLETE + verified.** Milestone v1.0 now: Phases 1–7 done, **Phase 8 (Postgres Backend & Multi-User Isolation) is next, not started.** CI runs 4 required checks (now incl. the 4 new Phase-7 tests wired into `detection-tests`).

## ▶ Next — pick one
- **Deploy what's shipped** (recommended first — everything below is code-complete but inert until env is set), OR
- **Start Phase 8:** `/gsd:discuss-phase 8` (fresh phase, no `.planning/phases/08-*` yet → discuss → plan → execute, same pipeline Phase 7 used).

## ⚠ DEPLOY-PENDING (human, at your pace) — see `06-HUMAN-UAT.md` + `07-HUMAN-UAT.md`
- **PoW rollout ordering (do this FIRST):** Phase-7 registration proof-of-work is **ON by default** and rejects no-proof registrations. PWA self-heals (sw.js → v20), but the in-market **Android APK can't solve it**. So: set **`FRAUDSAFE_REGISTER_POW=0`** on Render now → rebuild + ship the **v20 APK/AAB** → then set `FRAUDSAFE_REGISTER_POW=1`. Existing tokens unaffected. ([[fraudsafe-pow-rollout-ordering]])
- **Activate the LLM/vision tier (Phase 6):** Render Key Value → `REDIS_URL`, plus `FRAUDSAFE_CLOUD_AI=1` + `ANTHROPIC_API_KEY` + `FRAUDSAFE_METRICS_TOKEN`. Fails closed to offline until set (by design).
- **Confirm `FRAUDSAFE_SECRET`** set + stable on Render — now load-bearing for community k-anonymity AND the registration PoW HMAC.
- **Rebuild the Android APK/AAB** for `sw.js` v20 (PoW-solving + `?lang=` feed `app.html`) per the `fraudsafe-dev` skill. OneDrive lock gotcha still applies.
- **Live UAT:** P6 (cache hit / budget degrade / `/api/metrics`), P7 (feed shows "not enough data yet" until ≥5 distinct devices; run `promote` on a real indicator — eval-gated, refuses on FPR regression).
- **Phase 5 leftover (still open):** URL-01/02 feed-signing re-pin — 3 Render secrets + re-pin `backend/feeds/bundle.py` `PINNED_PUBKEY_B64`. Runbook `docs/DEPLOY-FEEDS.md`. `/api/health` shows `feeds:"unconfigured"` until done.

## Invariants (do not violate)
- Repo root = **`fraudsafe-app/`** (subdir of cwd); Windows, `py` launcher (3.14). cd subagents in; absolute paths. ([[fraudsafe-repo-is-subdir]])
- **Execute sequentially — NO worktrees** (one `gsd-executor` at a time, `run_in_background:false`, omit `isolation`). ([[fraudsafe-execute-sequential-no-worktrees]])
- **Never `git add -A`** — `.planning/phases/03.1-app-ux-detection-makeover/03.1-SECURITY.md` is intentionally untracked. Explicit `git add <path>`.
- **FPR ≤4%/lang + critical recall ≥95% is sacred** — `tests/eval_harness.py` stays byte-identical (proven so through all of P6+P7).
- gsd-sdk `state.*` write verbs are flaky here — executors patch STATE by hand; verify the honest phase-based progress line. ([[gsd-state-writes-flaky]]) · `audit_deps.py` exits 1 locally on 3.14 (train-tier onnxruntime), CI 3.12 green. ([[fraudsafe-audit-deps-local-314]])

Everything else the next chat needs is in the committed `.planning/phases/0{6,7}-*` docs (SUMMARY / VERIFICATION / REVIEW / HUMAN-UAT) — this handoff points at them rather than duplicating.
