# FraudSafe — Handoff (2026-07-26)

**HEAD:** `6f55fc8`, clean, **1 commit ahead of `origin/master`** (not yet pushed).
**Milestone v1.0:** Phases **1–9 COMPLETE**. Phase 10 in progress — **OFFLINE-01 and -02 both closed.**

## ▶ Next action (do this first)

**Push `6f55fc8`** and confirm CI stays green on all 5 required checks. Then the only Phase-10 work
Claude can advance alone is **OFFLINE-04** (Android CallScreening polish) — 03 and 05 are blocked on
human steps (feed keypair; a physical phone).

`localScan` now runs the SSOT engine, so a taxonomy or calibration change reaches the device by
recompiling — but **the service worker will not**. `sw.js` `CACHE` must be bumped (now **v22**)
whenever `frontend/detection/**` is regenerated, or installed PWAs keep serving the old ruleset.

```
py tools/export_parity_cases.py && node tools/parity_eval.mjs     # must stay: FALSE ALARMS 0
```

## State of Phase 10

| Req | Status |
|---|---|
| OFFLINE-01 offline verdict | **DONE** (`6f55fc8`) — `localScan` delegates to `FRAUDSAFE_ENGINE` |
| OFFLINE-02 Python↔JS parity in CI | **DONE** — `tools/parity_eval.mjs`, 91.5% agreement, 0 false alarms |
| OFFLINE-03 signed device bundles | **BLOCKED on the human feed-key step (URL-01/02)** |
| OFFLINE-04 Android CallScreening | code exists; polish + on-device check (needs a phone) |
| OFFLINE-05 accessibility | **code complete + CI gate**; TalkBack/200%-zoom pass needs a phone |

## The offline path, as it now stands (`6f55fc8`)

- `app.html` loads `taxonomy.js` → `calibration.js` → `engine.js` with `defer` (order preserved,
  first paint unblocked). `localScan` is a ~20-line **adapter**: it calls `FRAUDSAFE_ENGINE.analyze`
  and maps the result onto the Verdict shape (`text_en`/`text_he` per the Signal contract, so the
  weighted trace and the family chip now render offline too).
- **No detection knowledge remains in `app.html`.** The nine `ls*` reason strings were deleted from
  both language dicts; reasons come from the SSOT `en`/`he` fields. Only `lsNote`/`lsSafe`/`lsAction`
  survive — banner, safe-state copy, and one generic action (the SSOT has no per-family action text;
  `i18n.ACTIONS` is server-side. Emitting it is the obvious follow-up if a specific offline action
  is ever wanted).
- **Engine missing ⇒ `localScan` returns `null`**, and the caller shows the honest "can't check"
  empty state. Deliberate: a second hand-maintained ruleset as a fallback is the drift we just paid
  to remove.
- Verified in-browser against a genuinely failing `fetch`: OTP-theft → danger 0.911 with the real
  family name; the benign "never share this code" bank text and a crypto-firm job mail both stay
  **safe** (dampers reach the device); Hebrew renders `explainHe`/`nameHe` RTL. All 8 SHELL paths 200.
- `copy-www.js` mirrors `frontend/detection/` → `www/static/detection/` and **hard-fails** if the
  artifacts were never compiled — otherwise an APK would silently ship with no offline verdict.

## What changed this session (context you'd otherwise re-derive)

- **`localScan` now runs the SSOT engine** (`6f55fc8`) — see the section above. The last
  hand-maintained detection knowledge in the frontend is gone.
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
- **No detection knowledge in `app.html`.** The offline verdict comes from the compiled SSOT via
  `FRAUDSAFE_ENGINE`; never reintroduce a regex or a threshold there. Recompiling
  `frontend/detection/**` requires bumping `sw.js` `CACHE` in the same commit.
- Execute sequentially, no worktrees. ([[fraudsafe-execute-sequential-no-worktrees]])

## Local environment

- **PostgreSQL 16** installed (service `postgresql-x64-16`). Store tests need:
  `FRAUDSAFE_DATABASE_URL=postgresql+asyncpg://postgres:fraudsafe_dev@localhost:5432/fraudsafe_test`
  (dev-only password, never deployed).
- **No Redis locally** — those suites skip loudly; CI runs `redis:7`.
- `gh` is installed but **not authenticated**; the repo is private, so the public API 404s.

## ⚠ Scope gap to settle before Phase 10 is verified

`ROADMAP.md` **SC1** reads: "the on-device engine (single-source rules **+ compact ML + cached
signed feed snapshot**) produces a full explainable verdict with no network." What shipped in
`6f55fc8` is the **rules layer only** — `engine.js` says so in its own docstring, and the parity
harness measures exactly that honest subset. So:

- the **ML head** (`ml_signal_tfidf.onnx`, Phase 4) has no JS/on-device port; and
- the **cached signed feed snapshot** on the device is OFFLINE-03, still human-blocked.

Either port both and re-run parity, or amend SC1 to match the subset the parity gate defends.
Do NOT let `/gsd:verify-work 10` discover this — decide it deliberately. The subset is defensible
(device equal-or-less confident than the server, never more), but it must be written down as the
intended contract rather than assumed closed.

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
