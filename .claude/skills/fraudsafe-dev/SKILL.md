---
name: fraudsafe-dev
description: >
  Develop, test, build, and deploy the FraudSafe scam-detection app (FastAPI
  backend + PWA + Capacitor Android). Use for: running the server, running the
  detection tests / eval harness, improving the fraud engine, building the
  Android APK/AAB, Play Store prep, and Render deployment. Contains the exact
  commands, environment paths, and known gotchas for this repo so a fresh
  session needs no re-discovery.
---

# FraudSafe development

Repo root: `fraudsafe-app/`. Backend = FastAPI (`backend/`), detection engine =
`backend/detection/`, PWA = `frontend/app.html`, Android wrapper = `android-app/`.

## Environment (this machine)
- Python: use the **`py`** launcher (not `python`). Deps: `py -m pip install -r requirements.txt`.
- Java (for Android): `JAVA_HOME=%LOCALAPPDATA%\FraudSafe-build\jdk\jdk-21.0.11+10`
- Android SDK: `ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk`
- Node is available (for Capacitor).

## Run the server
```
cd fraudsafe-app
py -m uvicorn backend.main:app --host 0.0.0.0 --port 8000
```
Phone connects to `http://<PC-LAN-IP>:8000` (find with `ipconfig`). `--host 0.0.0.0`
is required for the phone to reach it. Health: `GET /api/health`.

## Test & measure the engine (do this after ANY detection change)
```
py tests/test_detection.py      # unit tests — must stay green
py tests/eval_harness.py        # precision/recall/FPR budget gate
py tests/test_verdict_quality.py# reading-level + jargon + imperative gate
```
Budgets (eval_harness): FPR ≤ 4%, danger-recall on CRITICAL_FAMILIES ≥ 95%
(per-family gate), other-scam flag-recall ≥ 85%, red-team ≥ 90%. A change that
raises recall but blows the FPR budget does NOT ship.

### Detection-improvement loop (the "training" method — it's rules + adaptive, not ML)
1. Add diverse, realistic cases to `tests/corpus.py` (scams AND hard negatives —
   legit messages that look scary) and evasions to `tests/red_team.py`.
2. Run `eval_harness.py`; it prints the exact misses and false alarms.
3. Fix with **general patterns** in `backend/detection/fraud_taxonomy.py`
   (families/rails/tactics) or `engine.py` (dampers/normalization) — never
   string-match the test text (that overfits).
4. Re-run all three gates; commit only when green.
Key files: `fraud_taxonomy.py` (families/rails/tactics), `engine.py` (fusion +
`_damp_false_positives` benign guards + anti-evasion via `normalize.py`),
`orchestrator.py` (verdict fusion, critical-weight danger floor, cloud-AI gate),
`adaptive.py` (learned indicators, corroboration gate), `conversation.py`
(multi-message pig-butchering arcs).

### Testing against an external dataset (CSV of LABEL,TEXT)
Run messages in-process (NOT per-message API calls) through
`orchestrator.analyze(AnalyzeRequest(channel="text", content=txt))`; compare
`v.risk_level != "safe"` to the label. FraudSafe is a FRAUD detector, not a spam
filter — measure `smishing` recall separately from marketing `spam`.

## Build the Android app
Frontend change → bump the `CACHE = "fraudsafe-vN"` const in `frontend/sw.js`, then:
```
cd android-app && node copy-www.js && npx cap sync android
cd android && ./gradlew.bat assembleDebug --no-daemon      # sideload APK
./gradlew.bat bundleRelease --no-daemon                     # Play AAB (signed)
```
Signed with `android-app/fraudsafe-upload.keystore` (config in
`android-app/android/keystore.properties`, gitignored — never commit it).
Copy outputs to repo-parent as `FraudSafe.apk` / `FraudSafe.aab`.

### GOTCHA: OneDrive file locks break release builds
The repo lives under OneDrive, which locks `build/intermediates` files mid-build
(`AccessDeniedException` / "Unable to delete directory"). Fixes, in order:
1. Delete the locked dir (e.g. `app/build/intermediates/dex_metadata_directory`
   or `app/build/outputs/apk/release`) and retry.
2. Or `-x compileReleaseArtProfile -x mergeReleaseArtProfile` (skips the
   baseline-profile task; AAB/APK still valid).
3. Or pause OneDrive for the build: `Stop-Process -Name OneDrive -Force`, build,
   then relaunch `%LOCALAPPDATA%\Microsoft\OneDrive\OneDrive.exe`.
Debug builds usually work regardless.

## Play Store (permission profile is already clean)
Shipped permissions: only `INTERNET` + `POST_NOTIFICATIONS`, plus Notification
access (special) and the call-screening role. **Do NOT re-add `RECEIVE_SMS`** —
SMS is read via Notification access; the restricted SMS permission causes
rejection. Publish flow + declaration wording: `PUBLISH-PLAY-STORE.md`. Privacy
policy: `PRIVACY-POLICY.md` (needs hosting at a public URL). APK fingerprints:
`VERIFY-APK.md`.

## Deploy 24/7 (Render)
`render.yaml` is configured (encrypted disk, auto `FRAUDSAFE_SECRET`, health
check, cloud-AI off by default). Steps in `DEPLOY.md`. Push to GitHub
(`github.com/Naftali2000/fraudsafe-app`) auto-redeploys. Cloud AI (LLM tier) is
OFF unless `FRAUDSAFE_CLOUD_AI=1` — the only path message content leaves the box.

## Git & token discipline
- Commit after each verified improvement; secrets (`.env`, `*.keystore`,
  `keystore.properties`, `backend/data/`, `*.apk/*.aab`) are gitignored — verify
  before pushing. Commit messages via `-F <file>` (bodies have quotes/newlines).
- This project's sessions get expensive when long. Prefer **short, focused
  sessions**; batch edits and only run the (slow) Android builds and full test
  sweeps at real checkpoints, not after every small edit.

## Known open items
- Old-style premium-rate / competition SMS smishing is under-covered (~40% on a
  2010s UK dataset) — add those patterns to lift recall.
- Romance/`trust_build` signals can false-flag genuine affection ("my love") with
  no money/link ask — require a hook before flagging.
- Corpus is rich but below the 500-case target; no on-device ML layer yet
  (needs a bigger corpus + train/holdout split to avoid overfit).
