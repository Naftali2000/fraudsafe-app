# FraudSafe — Session Handoff

**Written:** 2026-07-22 · **Repo:** `fraudsafe-app` (github.com/Naftali2000/fraudsafe-app, branch `master`)
**Read this + `.planning/STATE.md` and you resume cold. Everything is on disk and pushed (`origin/master == HEAD`, tip `9fd75a1`).**

---

## ▶ TL;DR — how to continue (do this next)

**Fresh session (the plans require it — heavy ML build on load-bearing code):**
```
/clear
/gsd:execute-phase 4
```
Phase 4 (Compact ML Signal) is fully planned + verified. Execution runs 6 plans in 5 waves and will **pause twice in Wave 1 for you**:
1. **Approve 9 new ML dependencies** (security package-legitimacy checkpoint — before install).
2. **Spot-check the external training-data labels** (CALIB-05: labels must be human-confirmed).
Then Waves 2–5 run automated, holding the FPR budget throughout.

**Second open thread (needs your phone, any time):** the Phase 3.1 on-device smoke test — 9 items in `.planning/phases/03.1-app-ux-detection-makeover/03.1-HUMAN-UAT.md`. Sideload `FraudSafe-03.1-smoketest.apk` (repo parent folder), point the app at `https://fraudsafe-app.onrender.com`, walk the checks.

---

## STATE — where we are

**Roadmap: 4 / 11 phases complete** (1 CI-gate, 2 knowledge-engine, 3 calibration+corpus, **3.1 app-UX+detection-makeover**). Phase **4 planned, not executed**. Phases 5–10 remain (all depend on 4).

### Phase 3.1 — SHIPPED + SECURED + DEPLOYED ✅ (this session)
- 8 plans executed, verified (12/12 automated truths), code-reviewed → **all 10 findings fixed** (incl. **HI-01**: advertisement-spam now reads *safe/quiet*, advance-fee prize **fraud** now alerts — EN+HE).
- **Security hardened — 9 findings** (details below), **deployed to Render and verified live-hardened** (HSTS/CSP present, `/api/health` 200).
- **1 open:** the on-device human smoke test (above). It's the last gate before 3.1 is fully signed off; the phase is marked delivered and this is tracked in `03.1-HUMAN-UAT.md`.

### Phase 4 — PLANNED + VERIFIED, ready to execute (this session)
Compact ML Signal. Reqs **CALIB-03, CALIB-04**. Artifacts in `.planning/phases/04-compact-ml-signal/`:
- `04-CONTEXT.md` (decisions **D-01…D-04**), `04-AI-SPEC.md` (the design contract — READ FIRST when executing), `04-PATTERNS.md` (codebase seams), `04-01…06-PLAN.md` (6 plans), `04-DISCUSSION-LOG.md`.
- Passed the plan-checker over **2 rounds** — it caught a real CI-breaking blocker (a two-writer SSOT conflict) + 4 warnings; all fixed + re-verified against live source. Decision-coverage 4/4.

---

## Phase 4 — execution guide (the part a fresh session needs)

**Goal:** one calibrated, **bounded, rule-corroborated** ML signal (`ml:scam_prob`) fused into the engine that **lifts recall without touching the FPR budget or eroding explainability**. It's a compact *classical* classifier — NOT an LLM.

**Locked decisions:**
- **D-01** — the model may reach **CAUTION alone but NEVER DANGER** (fitted `ml_cap < critical_weight` + an import-time assert; template is `engine.py:292-299`, the `struct:prize_call_to_claim` cap).
- **D-02** — train on the 560-case corpus **+ curated external** (Mendeley SMS + public phishing), human-confirmed labels, **leakage-safe holdout preserved** (external data must NOT enter the holdout).
- **D-03** — embedding model **`intfloat/multilingual-e5-small`** (MIT); priority was license → footprint → accuracy. Fallback: `paraphrase-multilingual-MiniLM-L12-v2` (Apache-2.0).
- **D-04** — **bundled offline ONNX**, in-process ONNX Runtime server-side, no runtime download, graceful fallback to rules on failure; portable for Phase 10 on-device.

**Stack:** runtime = `onnxruntime`(+`onnxruntime-extensions`) ONLY on the request path. Train-time (`tools/`, CI-only, never imported at request time) = `sentence-transformers`(+torch), `scikit-learn` `LogisticRegression`+`CalibratedClassifierCV(sigmoid)`, `skl2onnx`, `optimum[onnxruntime]` int8.

**Waves:**
1. `04-01` deps+schema *(CHECKPOINT: PyPI package legitimacy)* ‖ `04-02` external-data curation *(CHECKPOINT: label spot-check)*
2. `04-03` trainer → bundled int8 `.onnx` artifact
3. `04-04` fit bounded `ml_cap`/`ml_weight` + hash-pin the `.onnx` + CI drift gate
4. `04-05` runtime `ml_signal.py` + engine fusion (orchestrator is **verify-only** — no change needed)
5. `04-06` `eval_harness` ML gates (recall lift + per-language FPR + ML-alone-DANGER==0) + fault-injection tests

**Load-bearing invariants the executor must hold (already baked into the plans):**
- `py tools/fit_calibration.py --check` MUST stay byte-identical — `fit_calibration.py` is the **single SSOT renderer**, extended to pass `ml_cap`/`ml_weight` through; `train_ml_signal.py` injects the fitted values through that same seam (no second writer). This was the blocker the checker caught.
- The recall/DANGER gate lives **inside `eval_harness.run()`** (the bare-command CI path), NOT `run_holdout_report()` (report-only).
- `ml_signal.py` **guards its onnxruntime imports** (`try/except ImportError` + `_ORT_OK` sentinel, analog `backend/security.py:27-32`) so an absent dep degrades to rules-only instead of crashing the app.
- `ml:scam_prob` carries **empty user-facing evidence** (GATE-03 — no model score in a verdict reason).
- `.onnx` int8 is **not bit-reproducible** → hash-pin it in provenance; do NOT re-train it in `--check`.
- `torch`/`transformers` may drag HIGH/CRITICAL or UNKNOWN CVEs into the fail-closed `dependency-audit` gate — the Wave-1 checkpoint is where you vet/clean-pin them.

---

## Hard rules — never break (apply to ALL detection/calibration work)
- Every detection/calibration change holds **EN & HE FPR ≤ 4% and critical recall ≥ 95%** (`py tests/eval_harness.py`). **The budget is never a knob — fail loud on infeasible, never loosen it.**
- Detection/calibration data is edited in `detection-data/*.yaml` **only**, then `py tools/compile_detection.py`; generated `backend/detection/_generated/*.py` carry do-not-edit banners; the CI **drift gate** fails on staleness (`git diff` on `_generated/` must be empty; `fit_calibration --check` byte-identical).
- Fix with **general patterns**, never string-match test text (overfitting).
- Use the **`py`** launcher, not `python`.

---

## Security posture (current — this session)
**9 findings hardened + deployed live to Render.** Summary: F1 cleartext OTP/token → client defaults public hosts to `https://` + Android `network_security_config` denies cleartext except localhost/emulator; F2 one-request DoS → `ENGINE_MAX_CONTENT=4000` engine cap (8.7s→0.38s, eval byte-identical); F3 unauth `/api/coverage` → aggregate-only + adaptive model Fernet-encrypted at rest; F4 OTP-code scrub; F5 adaptive poisoning → ownership gate + volume caps (**deep cross-device corroboration deferred to Phase 7**); F6 `allowBackup="false"`; F7 HSTS; F8 registration throttle; F9 injection tag-neutralization.
- **⚠ `03.1-SECURITY.md` (the vuln report) is deliberately KEPT LOCAL / UNCOMMITTED — do NOT `git add` or push it.** The repo is public; it's an exploit map. Findings are fixed, but keep it local unless you consciously decide otherwise.
- Hardened APK: `FraudSafe-03.1-smoketest.apk` in the repo-parent folder (has the Android-side F1/F6 fixes; rebuild after any frontend/Android change).

---

## Environment / must-knows
- **Repo root is `fraudsafe-app/`** — a SUBDIR of the primary working dir `…\Fruad finder`. All commands run from `fraudsafe-app/`; git + `.planning/` live there.
- **`py` launcher** (Python 3.14 local, 3.12 CI). Gates: `py tests/test_detection.py`, `py tests/eval_harness.py`, `test_verdict_quality.py`, `test_calibration.py`, `test_compiler.py`, `test_capture_queue.py`, `test_alert_feedback.py`, `test_security_hardening.py`; drift: `py tools/compile_detection.py` then `git diff --quiet backend/detection/_generated/`.
- **Render backend:** `https://fraudsafe-app.onrender.com` (NOT `fraudsafe.onrender.com` — DEPLOY.md's URL is wrong). Live + hardened. Push to `master` auto-redeploys. **Free tier: spins down ~15 min idle → cold-start 30–60 s; during wake the whole origin can return 404 — it's waking, not dead.** The phone app must point at the **`https://`** URL for away-from-home use.
- **Android build:** `JAVA_HOME=%LOCALAPPDATA%\FraudSafe-build\jdk\jdk-21.0.11+10`, `ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk`. **OneDrive locks `build/intermediates` mid-build** → reliable fix is a **full clean** (`rm -rf app/build`) with **OneDrive paused** (`taskkill //IM OneDrive.exe //F`, build, then relaunch `…\Program Files\Microsoft OneDrive\OneDrive.exe`). Frontend change → bump `CACHE` in `frontend/sw.js`, then `node copy-www.js && npx cap sync android && ./gradlew.bat assembleDebug --no-daemon`.
- **Two environments:** work runs on **Windows via Claude Code** (Python + Android build both work here). A **GitHub Codespace** also exists and is **behind** — `git pull` there before touching it.
- GSD skill: `.claude/skills/fraudsafe-dev/SKILL.md` has all exact commands/gotchas.

---

## Open items (prioritized)
1. **Phase 4 execution** — fresh session, `/gsd:execute-phase 4` (2 Wave-1 human checkpoints). ← main thread
2. **Phase 3.1 on-device smoke test** — 9 items in `03.1-HUMAN-UAT.md` (phone + hardened APK + Render).
3. **Branch protection** — add `Detection-data drift gate (SSOT ↔ generated)` as the **5th required check** on `master` (human-only GitHub setting; currently 4/4).
4. **F5 residual** (deep cross-device poisoning defense) — folded into **Phase 7**.
5. Codespace is behind — `git pull` before use.

---

## Roadmap (v1.0 milestone)
✅ 1 CI Eval-Gate · ✅ 2 Fraud Knowledge Engine · ✅ 3 Calibration & Corpus · ✅ 3.1 App UX & Detection Makeover *(smoke test pending)* · **▶ 4 Compact ML Signal (planned)** · ⬜ 5 URL Threat Intel · ⬜ 6 LLM Tier Hardening · ⬜ 7 Learning Loop & Community Feed · ⬜ 8 Postgres & Multi-User · ⬜ 9 Stateless API & Ops · ⬜ 10 Offline-First & Accessibility.
