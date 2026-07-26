# FraudSafe — Handoff (2026-07-26)

**HEAD:** `6f55fc8`, clean, **1 commit ahead of `origin/master`** (not yet pushed).
**Milestone v1.0:** Phases **1–9 COMPLETE**. Phase 10 in progress — **OFFLINE-01 and -02 both closed.**

## ▶ Next action (do this first)

**Everything Claude can do alone in Phase 10 is done.** OFFLINE-01, -02 and -04 are code-complete
and pushed; -05 is code-complete + CI-gated. What remains are the two human steps below (feed
keypair; a physical phone), then `/gsd:verify-work 10` and the milestone close.

Sequence the on-device pass so it covers BOTH new things at once: the three call-screening fixes
(especially on an **Android 7–9** handset, where the old build crashed) and the offline verdict with
the phone in airplane mode.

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
| OFFLINE-04 Android CallScreening | **code complete** — crash + silent-block + ANR bugs fixed; APK builds; on-device behavioural check needs a phone |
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
  hand-maintained detection knowledge in the frontend is gone. The three artifacts are packaged
  into the APK too (verified inside `app-debug.apk` at `assets/public/static/detection/`).
- **OFFLINE-04 call screening — three real bugs fixed.** All found by reading, none by a phone:
  1. **Crash on Android 7–9.** `Details.getCallDirection()` is API 29+ and `minSdk` is 24, so on
     older handsets it threw `NoSuchMethodError` — an **`Error`**, which the `catch (Exception)`
     did **not** catch. The screener died before `respondToCall`, on precisely the ageing phones
     our users hold. Now `SDK_INT`-guarded (below 29 a `CallScreeningService` is incoming-only,
     so the missing API is the answer, not ambiguity) and every catch is `Throwable`.
  2. **A blocked call warned nobody.** The old path fed a synthesised English sentence
     ("Incoming call from a number on your scam blocklist: …") back through `Scanner.scan()` as
     if it were an incoming message; the server scored *that sentence*, returned safe,
     `should_alert` was false — so the call was rejected in total silence. `screenNumber()` now
     returns the verdict it already fetched and `alertBlockedCall()` shows the server's real reason.
  3. **4 s main-thread block per incoming call.** `onScreenCall` runs on the main thread and the
     old code did `Thread.join(4000)` on it — an ANR risk on slow handsets. Now async with a
     3 s watchdog that fails open, and an `AtomicBoolean` guaranteeing exactly one
     `respondToCall` (responding twice is an `IllegalStateException`).
- **Live warnings were English-only.** `Scanner.post()` never sent `lang`, so every notification
  raised while the app is CLOSED — the ones a frightened person can least afford to misread — came
  back in English regardless of the UI language. `lang` now rides in `Prefs`, set by `configure()`
  and by a new `setLang()` the UI calls on every toggle; the notification titles follow.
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

## Full-project audit — 2026-07-26 (`7ee80e0`, `7e515c4`)

The recurring failure mode in this repo is **a gate that exists but does not run.** Three
separate instances, all found in one pass:

1. **16 of 35 test suites ran in no CI job** — the whole Phase-5 feed set, Phase-6 LLM
   governance + vision, compact-ML, schema contracts, and the F2/F3/F5/F7 security gate.
2. **`tests/test_security_hardening.py` had already broken** and nobody knew. Phase 8/9
   moved the adaptive model to Postgres, so `_save()` returns before writing the encrypted
   file it asserted on. It could not pass in EITHER configuration. (F3 itself never
   regressed — `repository._enc` encrypts the row — but nothing proved it. It now asserts
   both the Postgres row and the file fallback.)
3. **The OFFLINE-02 parity gate ran in no job**, while STATE/HANDOFF called it "in CI —
   DONE". It is the entire basis of the on-device subset claim.

Two guards now make this class of bug loud instead of silent:

- `tools/check_ci_coverage.py` (a CI step) fails the build if any `tests/test_*.py` is
  named by no job. Negative-tested with a planted orphan.
- `tools/parity_eval.mjs` runs in `detection-data-drift` on every push.

**When adding a gate, add it to a job in the same commit.** Nothing else in this repo
distinguishes a gate that passes from a gate that never ran.

**⚠ Watch the first CI run after `78a38b8`.** The 16 newly-wired suites pass locally
against real Postgres, but have never executed in CI's environment. Checked already, so
don't re-derive: the three Redis-touching suites (`test_redis_client`,
`test_llm_governance`, `test_vision_governance`) are hermetic — they `pop("REDIS_URL")`
at import and inject an in-memory `FakeRedis` through the `gov._redis` seam, so the job's
real Redis service cannot change their behaviour; and `detection-tests` already checks out
with `lfs: true`, which is what `test_ml_signal` needs. The only untested dimension left is
**Linux/Python 3.12 vs the local Windows/3.14**. `gh` is unauthenticated and the repo is
private, so this could not be confirmed from here.

Also fixed: `DEPLOY.md` advertised `fraudsafe.onrender.com`, which is not the running
instance (`fraudsafe-app.onrender.com` — Render suffixes an already-taken service name).
Pointing a phone at a dead host is indistinguishable from the server being down: it
silently falls back to the offline subset on every scan. And `tests/audit_deps.py` now
prints pip-audit's stderr on a no-output failure — still fail-closed, just legible.

**Suite status:** 34 pass, 1 skip (Redis, absent locally — CI has it), 1 fail
(`audit_deps`, and only locally: `onnxruntime-extensions==0.15.2` has no wheel for local
Python 3.14. CI runs 3.12. `py -m pip_audit -r requirements.txt` → no known
vulnerabilities). ([[fraudsafe-audit-deps-local-314]])

**API auth surface audited clean:** every device-data endpoint calls `_auth`. The
unauthenticated set is intentional — register/challenge (PoW-hardened), health, static,
signed feed bundles, the k-anon community feed. `/api/refresh` authenticates by verifying
the old token (401 otherwise); `/api/metrics` is constant-time admin-gated and returns
**404**, not 401, so it never confirms it exists.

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
- **A new gate is wired into a CI job in the SAME commit**, or it is not a gate. Enforced for
  suites by `tools/check_ci_coverage.py`; for tools (like the parity gate) it is on you.
- Execute sequentially, no worktrees. ([[fraudsafe-execute-sequential-no-worktrees]])

## Local environment

- **PostgreSQL 16** installed (service `postgresql-x64-16`). Store tests need:
  `FRAUDSAFE_DATABASE_URL=postgresql+asyncpg://postgres:fraudsafe_dev@localhost:5432/fraudsafe_test`
  (dev-only password, never deployed).
- **No Redis locally** — those suites skip loudly; CI runs `redis:7`.
- `gh` is installed but **not authenticated**; the repo is private, so the public API 404s.

## ✅ SC1 scope — SETTLED 2026-07-26 (user decision)

**SC1 was amended to the subset the parity gate actually defends.** The on-device engine is
single-source compiled RULES only, and is a faithful subset of the server: equal-or-less confident,
never more. Rationale in `ROADMAP.md` §Phase 10 SC1.

- **compact ML head** — stays server-side. A JS port costs ~0.5 MB on every phone plus sklearn↔JS
  numeric-skew risk, for a signal capped below the critical floor that can never floor DANGER alone
  (CALIB-04). Recorded as a **deferred sub-item**, revisitable if parity ever shows the rules-only
  device missing scams the server catches.
- **cached signed feed snapshot** — that is OFFLINE-03's signed-bundle work, still key-blocked.

The subset claim is measured, not promised: `tools/parity_eval.mjs` every CI run, benign false
alarms must stay 0.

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
