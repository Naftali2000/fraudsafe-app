# FraudSafe — Handoff (2026-07-26)

**HEAD:** `307a68f` == `origin/master`, working tree clean.
**Milestone v1.0:** Phases **1–9 COMPLETE**. Phase 10 is the last phase — **OFFLINE-01, -02, -04
closed; -05 code-complete; -03 blocked on a human key step.**

Everything Claude can advance alone is done. What remains is deployment configuration and
on-device verification, both of which need the maintainer.

---

## ▶ START HERE — the live backend is running unconfigured

This is the biggest open item and it is not in any phase document, because it was found by
querying the deployment rather than reading the repo.

`GET https://fraudsafe-app.onrender.com/api/health` returns:

```json
"store_status":"unconfigured"      ← no Postgres
"rate_limit":"local_only"          ← no Redis
"key_source":"file"                ← FRAUDSAFE_SECRET is NOT set
```

Render auto-deploys on push, so the **code** is current — but the service was created before
Phase 8/9 and **a code push never creates new blueprint resources.** So the Postgres, Key Value
and env vars that `render.yaml` declares have never been provisioned. Consequences:

- Phase 8 moved persistence to Postgres and store operations **refuse loudly** without it, so
  device registration and every stored read/write is almost certainly failing. The app still
  works — it falls back to the on-device engine — so **every verdict in production right now is
  the offline rules-only subset.** (Verified: `store_status`. Inferred: the failing request path.
  Nothing was POSTed to production.)
- With no `FRAUDSAFE_SECRET`, the Fernet key is auto-generated into a file under
  `FRAUDSAFE_DATA_DIR`. On the **free** plan there is no persistent disk, so that key is
  regenerated on every deploy and **previously encrypted data becomes permanently unreadable.**

**The fix is one action plus one command.** `render.yaml` already declares `fraudsafe-db`,
`fraudsafe-kv`, `FRAUDSAFE_SECRET`, `FRAUDSAFE_METRICS_TOKEN` and `FRAUDSAFE_ENV=production` —
**re-sync the blueprint in the Render dashboard** and all five appear. Then once, from the
service's Shell tab:

```
alembic upgrade head
```

Confirm: `store_status` → `ok`, `key_source` → `env`, `rate_limit` no longer `local_only`.

> Free Postgres expires after 90 days — upgrade the plan before relying on it.

---

## Phase 10 status

| Req | Status |
|---|---|
| OFFLINE-01 offline verdict | **DONE** — `localScan` delegates to `FRAUDSAFE_ENGINE` |
| OFFLINE-02 Python↔JS parity in CI | **DONE** — 91.5% agreement, 0 false alarms, now actually runs in CI |
| OFFLINE-03 signed device bundles | **BLOCKED** on the human feed-key step |
| OFFLINE-04 Android CallScreening | **code complete** — three real bugs fixed; on-device check needs a phone |
| OFFLINE-05 accessibility | **code complete + CI gate**; TalkBack / 200%-zoom pass needs a phone |

Then `/gsd:verify-work 10` and the milestone close.

---

## Deployment & distribution

- **Backend:** Render auto-deploys on push to `master`. Real host is
  **`fraudsafe-app.onrender.com`** (`render.yaml` asks for `fraudsafe`; Render suffixes a taken
  name). Free tier sleeps after ~15 min idle — a cold start can 404 for up to a minute. That is
  waking, not broken.
- **APK:** `frontend/FraudSafe.apk` is **committed on purpose** and served at
  **`https://fraudsafe-app.onrender.com/static/FraudSafe.apk`** — `backend/main.py` mounts
  `frontend/` at `/static`. A family member opens that link on the phone and taps it; no cable,
  no adb, no developer mode. **Pushing a new APK to that path IS the update channel.**
  - `.gitignore` still ignores `*.apk` and negates exactly that one path. Two costs are written
    there: ~5 MB of git history per push of it, permanently, and `/static` is unauthenticated so
    the file is public to anyone with the link. Dated local builds stay ignored.
  - The debug build shares its signing certificate (`3c4a478d…`) with the previously installed
    APK, so it updates **in place** — device registration and history survive. Verify with
    `apksigner verify --print-certs` before ever changing keys.
  - Rebuild: `cd android-app && npm run apk`.
- **PWA:** network-first for navigations, so a deploy reaches users on next load. `sw.js` `CACHE`
  is at **v23**.

---

## What shipped 2026-07-26

- **`localScan` runs the SSOT engine.** The offline path was ~15 hand-written regexes with their
  own thresholds; it now delegates to `frontend/detection/engine.js` (50 families, 10 rails,
  14 tactics, 7 dampers, fitted thresholds — all generated). The nine `ls*` reason strings are
  gone from both language dicts; reasons come from the SSOT `en`/`he` fields. Engine missing ⇒
  `localScan` returns `null` and the UI shows the honest "can't check" state, deliberately —
  a second hand-maintained ruleset is exactly the drift this removed.
- **Call screening — three real bugs**, all found by reading, none by a phone:
  1. **Crash on Android 7–9.** `Details.getCallDirection()` is API 29+ against `minSdk 24`, and
     it throws `NoSuchMethodError` — an **`Error`**, which `catch (Exception)` does not catch.
     The screener died before `respondToCall` on exactly the ageing phones these users hold.
     Now `SDK_INT`-guarded with `Throwable` catches.
  2. **A blocked call warned nobody.** The old path fed a synthesised English sentence back
     through `Scanner.scan()` as if it were an incoming message; the server scored *that
     sentence*, returned safe, `should_alert` was false — the rejection was silent.
     `screenNumber()` now returns the verdict it already fetched.
  3. **4 s main-thread block per incoming call** (ANR risk). Now async with a 3 s fail-open
     watchdog and an `AtomicBoolean` guaranteeing exactly one `respondToCall`.
- **Live warnings were English-only.** `Scanner.post()` never sent `lang`, so notifications
  raised while the app is closed ignored the user's language. `lang` now rides in `Prefs`, set by
  `configure()` and a new `setLang()`; notification titles and the Android notification-channel
  label follow.
- **UI: app shell.** `app.html` was a scrolling document with a `position:fixed` nav and a
  hardcoded `padding-bottom:100px` reserve. The reserve never tracked the nav, so with a gesture
  bar (`env(safe-area-inset-bottom)`) the nav grew to ~127px and **the primary "Initiate scan"
  button sat behind the tab bar.** Now a flex shell at `100dvh` — header / scrolling `main` /
  nav in normal flow — so the nav *cannot* overlap content at any inset, text size or
  orientation. Touch targets raised to Android's 48dp. Verified by measuring visible geometry
  across 4 screens × EN/HE × 375×812, 360×640, 412×915 and landscape: 0 overlaps, 0 sub-48dp
  targets, 0 horizontal overflow.
  - `revealInPane()` replaces `scrollIntoView` for the verdict: any animated scroll advances only
    on animation frames, and a hidden/backgrounded WebView produces none, which would leave the
    verdict below the fold. It sets the position outright when motion is unavailable.
- **SC1 amended** (user decision) to the subset the parity gate defends: the on-device engine is
  compiled RULES only and a faithful subset of the server — equal-or-less confident, never more.
  The compact ML head stays server-side (a JS port costs ~0.5 MB per phone plus sklearn↔JS
  numeric skew, for a signal capped below the critical floor that can never floor DANGER alone).
  Recorded as a deferred sub-item in `ROADMAP.md`, not a silent gap.

---

## The audit finding worth carrying forward

The recurring failure mode in this repo is **a gate that exists but does not run.** Three
instances found in one pass, all of which read as coverage in the planning docs:

1. **16 of 35 test suites ran in no CI job** — the whole Phase-5 feed set, Phase-6 LLM governance
   and vision, compact-ML, schema contracts, and the F2/F3/F5/F7 security gate.
2. **`tests/test_security_hardening.py` had already broken.** Phase 8/9 moved the adaptive model
   to Postgres, so `_save()` returns before writing the encrypted file it asserted on — it could
   not pass in *either* configuration. F3 itself never regressed (`repository._enc` encrypts the
   row) but nothing proved it. It now asserts both the Postgres row and the file fallback.
3. **The OFFLINE-02 parity gate ran in no job**, while STATE and HANDOFF both called it
   "parity in CI — DONE". It is the entire basis of the on-device subset claim.

Two guards now make this loud: `tools/check_ci_coverage.py` (a CI step) fails the build if any
`tests/test_*.py` is named by no job — negative-tested with a planted orphan — and
`tools/parity_eval.mjs` runs in `detection-data-drift` on every push.

**⚠ Watch the first CI run.** Those 16 suites pass locally against real Postgres but have never
executed in CI's environment. Already checked, so don't re-derive: the three Redis-touching
suites (`test_redis_client`, `test_llm_governance`, `test_vision_governance`) are hermetic —
they `pop("REDIS_URL")` at import and inject an in-memory `FakeRedis` through the `gov._redis`
seam — and `detection-tests` checks out with `lfs: true`, which `test_ml_signal` needs. The only
untested dimension is **Linux/Python 3.12 vs local Windows/3.14**. `gh` is unauthenticated and
the repo is private, so CI could not be read from here.

**Branch protection: all five checks are required** — GitHub reports "5 of 5 required status
checks are expected" on every push. `CLAUDE.md` and `docs/branch-protection.md` said four until
corrected; the setting had been changed without the docs following. Note the limit: required
checks protect the *job*, never its contents.

**Suite status:** 34 pass, 1 skip (Redis, absent locally — CI has it), 1 fail — `audit_deps`, and
only locally: `onnxruntime-extensions==0.15.2` has no wheel for Python 3.14. CI runs 3.12.
Verify the runtime tier with `py -m pip_audit -r requirements.txt` → no known vulnerabilities.
The gate now prints pip-audit's stderr, so the run explains itself. ([[fraudsafe-audit-deps-local-314]])

**API auth surface audited clean:** every device-data endpoint calls `_auth`. The unauthenticated
set is intentional — register/challenge (PoW-hardened), health, static, signed feed bundles, the
k-anon community feed. `/api/refresh` authenticates by verifying the old token; `/api/metrics` is
constant-time admin-gated and returns **404**, not 401, so it never confirms it exists.

---

## Invariants (do not violate)

- Repo root = **`fraudsafe-app/`** (a subdir of the cwd); Windows, `py` launcher (3.14).
  ([[fraudsafe-repo-is-subdir]])
- **`tests/eval_harness.py` stays byte-identical** and its output must not drift. Verify after
  every detection change: `py tests/eval_harness.py` (FPR ≤4%/lang, critical recall ≥95%).
- **Never `git add -A` or `git add <dir>`** — `.planning/phases/03.1-.../03.1-SECURITY.md` is
  intentionally untracked. **Explicit file paths only.**
- Shared adaptive state is bypassed when `adaptive._MODEL_FILE` is rebound — that is what keeps
  `eval_harness._reset_adaptive()` pristine. Don't "simplify" it away.
- Detection dampers are DATA. Add new ones to `indicators.yaml`, never as `re.compile` literals.
- **No detection knowledge in `app.html`.** The offline verdict comes from the compiled SSOT via
  `FRAUDSAFE_ENGINE`; never reintroduce a regex or a threshold there. Recompiling
  `frontend/detection/**` requires bumping `sw.js` `CACHE` in the same commit.
- **A new gate is wired into a CI job in the SAME commit**, or it is not a gate. Enforced for
  suites by `tools/check_ci_coverage.py`; for a gate that is a *tool*, it is on you.
- **`.planning/` claims are not evidence.** Grep `.github/workflows/` before trusting a
  "gated"/"DONE". ([[fraudsafe-docs-overstate-enforcement]])
- Execute sequentially, no worktrees. ([[fraudsafe-execute-sequential-no-worktrees]])

---

## Local environment

- **PostgreSQL 16** installed (service `postgresql-x64-16`). Store tests need
  `FRAUDSAFE_DATABASE_URL=postgresql+asyncpg://postgres:fraudsafe_dev@localhost:5432/fraudsafe_test`
  (dev-only password, never deployed).
- **No Redis locally** — those suites skip loudly; CI runs `redis:7`.
- **Android build:** `JAVA_HOME` is not set globally. Use the Studio JBR:
  `export JAVA_HOME="/c/Program Files/Android/Android Studio/jbr"` and
  `ANDROID_HOME="$LOCALAPPDATA/Android/Sdk"`. Gradle occasionally fails to delete
  `node_modules/@capacitor/android/.../build/intermediates` on Windows/OneDrive — delete that
  directory and re-run; it is a file lock, not a code error.
- `adb` exists at `$LOCALAPPDATA/Android/Sdk/platform-tools/adb.exe` but is not on PATH.
- `gh` is installed but **not authenticated**; the repo is private, so the public API 404s.

---

## Open — human only

1. **Provision the backend** (§ START HERE) — re-sync the Render blueprint, then
   `alembic upgrade head`. Until this is done, production is offline-only.
2. **Feed keypair (URL-01/02)** → unblocks OFFLINE-03. `py tools/feed_keys.py gen`, private half
   to Render as `FEED_SIGNING_KEY`, re-pin `bundle.PINNED_PUBKEY_B64` as a source edit. Runbook:
   `docs/DEPLOY-FEEDS.md`. `/api/health` shows `feeds:"unconfigured"` until done.
3. **On-device pass** — install from `/static/FraudSafe.apk`, then verify: call screening
   (ideally on an **Android 7–9** handset, where the old build crashed), the offline verdict in
   airplane mode, the new layout (tab bar no longer covering the scan button), TalkBack and
   200% zoom for OFFLINE-05.
4. **Watch the first CI run** after `307a68f` (see above).
5. **Registration PoW** — defaults ON. The current APK solves it; the July build could not. Only
   set `FRAUDSAFE_REGISTER_POW=0` if a device still on the old build must register.
   ([[fraudsafe-pow-rollout-ordering]])

Everything else is in the committed `.planning/phases/0{8,9,10}-*` docs — especially
`10-FINDING-dampers-not-in-ssot.md`, RESOLVED but it explains why the design is shaped this way.
