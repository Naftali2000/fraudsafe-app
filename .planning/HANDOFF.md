# FraudSafe — Handoff (2026-07-26)

**HEAD:** `317e814` == `origin/master`, clean, **CI green on all 5 required checks.**
**Milestone v1.0:** Phases **1–9 COMPLETE**. Phase 10 in progress — 2 of 5 requirements effectively done.

## ▶ Next action (do this first)

**Wire `localScan` in `frontend/app.html` to the SSOT engine.** The blocker is gone — the parity
gate is GREEN (0 false alarms). `localScan` still runs ~15 hand-written regexes; replace it with
`frontend/detection/engine.js` (`FRAUDSAFE_ENGINE.analyze`), which is already built, SSOT-driven and
gate-verified. Add `engine.js` + `_generated/calibration.js` to the `sw.js` SHELL list and bump the
cache (currently **v21**). Verify in the browser, then re-run the gate.

```
py tools/export_parity_cases.py && node tools/parity_eval.mjs     # must stay: FALSE ALARMS 0
```

That closes **OFFLINE-01**. **OFFLINE-02** is already satisfied by the gate itself.

## State of Phase 10

| Req | Status |
|---|---|
| OFFLINE-01 offline verdict | engine + dampers done; **only the `localScan` swap remains** |
| OFFLINE-02 Python↔JS parity in CI | **DONE** — `tools/parity_eval.mjs`, 91.5% agreement, 0 false alarms |
| OFFLINE-03 signed device bundles | **BLOCKED on the human feed-key step (URL-01/02)** |
| OFFLINE-04 Android CallScreening | code exists; polish + on-device check (needs a phone) |
| OFFLINE-05 accessibility | **code complete + CI gate**; TalkBack/200%-zoom pass needs a phone |

## What changed this session (context you'd otherwise re-derive)

- **Phase 8 + 9 shipped** (Postgres store behind an unchanged `store.py`; tenant-isolation choke
  point; fail-closed crypto; Redis-shared rate limits; adaptive weights → Postgres, arcs → Redis;
  structured content-free logging; `/healthz` + `/readyz`).
- **CI was silently red since Phase 4** — the drift gate ran `train_ml_signal.py --check`, which
  builds the *sidelined* e5 model and imports `onnxruntime_extensions` (moved to
  `requirements-train.txt`). It's not a required check, so merges passed while the SSOT gate was
  off. Replaced with `tools/check_ml_model.py`. **The drift gate is now a REQUIRED check (5 of 5).**
- **The dampers were never in the SSOT.** The compiler emitted everything that RAISES a score and
  nothing that suppresses it, so any SSOT-built JS engine over-alarmed on legitimate bank OTP texts.
  All 7 dampers now live in `detection-data/indicators.yaml` as `kind: damper` (weight 0.0, guards
  never scorers) and reach both engines. False alarms **34 → 0**.
- `calibration.js` is now emitted alongside `calibration.py`, closing the offline-threshold drift
  (action-prompt P1-2).
- **iOS/Apple removed from milestone scope** (no Mac) — Android + PWA only.

## Invariants (do not violate)

- Repo root = **`fraudsafe-app/`** (subdir of cwd); Windows, `py` launcher (3.14). ([[fraudsafe-repo-is-subdir]])
- **`tests/eval_harness.py` stays byte-identical** and its output must not drift. Verify after every
  detection change: `py tests/eval_harness.py` (FPR ≤4%/lang, critical recall ≥95%).
- **Never `git add -A` or `git add <dir>`** — `.planning/phases/03.1-.../03.1-SECURITY.md` is
  intentionally untracked. I committed it once this session by using `git add .planning/`; caught and
  reverted pre-push. **Explicit file paths only.**
- Shared adaptive state is bypassed when `adaptive._MODEL_FILE` is rebound — that is what keeps
  `eval_harness._reset_adaptive()` pristine. Don't "simplify" it away.
- Detection dampers are DATA now. Add new ones to `indicators.yaml`, never as `re.compile` literals.
- Execute sequentially, no worktrees. ([[fraudsafe-execute-sequential-no-worktrees]])

## Local environment

- **PostgreSQL 16** installed (service `postgresql-x64-16`). Store tests need:
  `FRAUDSAFE_DATABASE_URL=postgresql+asyncpg://postgres:fraudsafe_dev@localhost:5432/fraudsafe_test`
  (dev-only password, never deployed).
- **No Redis locally** — those suites skip loudly; CI runs `redis:7`.
- `gh` is installed but **not authenticated**; the repo is private, so the public API 404s.

## Open — human only

1. **Feed keypair (URL-01/02)** → unblocks OFFLINE-03. `py tools/feed_keys.py gen`, private half to
   Render as `FEED_SIGNING_KEY`, re-pin `bundle.PINNED_PUBKEY_B64`. Runbook `docs/DEPLOY-FEEDS.md`.
   `/api/health` shows `feeds:"unconfigured"` until done.
2. **On-device passes:** Android CallScreening behavior; TalkBack + 200% zoom for OFFLINE-05.
3. **Deploy checklist** (parked until launch): `FRAUDSAFE_REGISTER_POW=0` before the v20 APK ships,
   Phase-6 tier env vars, **provision Postgres + `alembic upgrade head`**, set `REDIS_URL`, then
   re-enable PoW. ([[fraudsafe-pow-rollout-ordering]])

Everything else is in the committed `.planning/phases/0{8,9,10}-*` docs — especially
`10-FINDING-dampers-not-in-ssot.md`, which is now RESOLVED but explains why the design is shaped
this way.
