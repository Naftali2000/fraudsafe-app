# FraudSafe — Session Handoff

**Written:** 2026-07-21 · **Repo:** `fraudsafe-app` (github.com/Naftali2000/fraudsafe-app, branch `master`)
**Read this + `.planning/STATE.md` and you resume cold. Everything is on disk.**

**Repo sync:** origin synced **except 1 local commit `c710499`** ("begin phase execution", unpushed).

---

## STATE — where we are

Phase **3.1 (App UX & Detection-Context Makeover)** is **PLANNED + execution INITIALIZED, 0/8 plans done** (no plan SUMMARY yet, tree clean). Phases 1–3 complete before it.

**RESUME:** `/gsd:execute-phase 3.1` → **Wave 1 = `03.1-01`** (the live crypto-FP fix). execute-phase self-resumes from STATE + the plan files — nothing to re-supply.

---

## The anchor bug (Wave 1 fixes it — LIVE in production)

The token **`"crypto"` alone → DANGER 0.62** because `payment:crypto` (weight 0.38) clears the fitted `critical_weight` (0.37) critical floor (`backend/detection/orchestrator.py:65`, `any(weight >= critical_weight)`). The real LinkedIn/Fireblocks job email is SAFE on the full path — the false alarm comes from a **notification fragment** carrying "crypto". Almost certainly a **Phase-3 regression** (the fit lowered the floor 0.40→0.37, crossing the 0.38 rail); the 560-case corpus had no legit crypto-mention hard-negative to catch it.

**Fix (per RESEARCH):** a corroboration **damper in `engine._damp_false_positives`** (extend `_has_hook` / `_HOOK_REQUIRED_FAMILIES`, `engine.py:299-338`) so a lone `payment:crypto` (+ downstream `adaptive:emerging`) drops to SAFE — **not** a global `_critical_present` edit (riskier: un-floors otp/remote_access). Guarded by **D-15** crypto/LinkedIn benign hard-negatives that land **RED first**.

---

## Plans — 8 across 5 waves

`.planning/phases/03.1-app-ux-detection-makeover/03.1-01…08-PLAN.md`

1. **`03.1-01`** crypto damper + D-15 hard-negatives + re-fit — **first, ships the live fix**
2. **`03.1-02`** fitted/bounded/drift-gated `alert_floor` (expect non-identifiable → retain = danger_t; spam-tag is the real suppressor)
3. **`03.1-03`** server `should_alert` + spam-family "class" tag + guardian-alert honors `should_alert`
4. *(parallel)* **`03.1-04`** trusted-sender prior + intent(demand-vs-mention) · **`03.1-05`** Android listener (MessagingStyle delta, `sbn.getKey()` dedup/stable-id, `onNotificationRemoved` clear, deep-link) · **`03.1-06`** PWA `__fsVerdict` detail view + web-push
5. *(parallel)* **`03.1-07`** "call-to-claim" recall pattern · **`03.1-08`** `/api/alert-feedback` → LEARN-01 queue + feedback UI

**Reqs:** CORROB-01, NOTIF-01/02, SENDER-01, INTENT-01, RECALL-01, FEEDBACK-01 (in REQUIREMENTS.md + ROADMAP).

---

## Hard rules — never break

- Every detection/calibration change holds **EN & HE FPR ≤ 4%, critical recall ≥ 95%** (`py tests/eval_harness.py`). **The budget is never a knob — fail loud on infeasible.**
- Wave-0 guard tests land **RED before** the change they protect (D-15 hard-negatives, `should_alert` assertions, `alert_floor` bound, adaptive-untouched).
- Detection/calibration data edited in `detection-data/*.yaml` **only**, then `py tools/compile_detection.py`; generated files carry do-not-edit banners; CI drift gate fails on staleness (`fit_calibration --check` byte-identical).
- `alert_floor` fits through the `orchestrator.score()` seam — **never reimplement `_fuse_confidence`** (grep gate).
- Feedback = **new `POST /api/alert-feedback`** (NOT `/api/feedback`, which moves adaptive weights, `main.py:215`); `adaptive.py` stays untouched (git-diff-empty test). Consent = per-item (the submit tap IS the consent).
- Deep-link: `MainActivity.deliver()` was generalized so it no longer hardcodes `window.__fsShare(...)` — `__fsVerdict(json)` renders the detail view directly, no follow-up `/api/analyze`. (Plan-checker caught this; the fix is in `03.1-05` Task 3.)

---

## Artifacts on disk

`.planning/phases/03.1-app-ux-detection-makeover/`: `03.1-CONTEXT.md` (decisions **D-01…D-15, D-04b**), `03.1-RESEARCH.md` (impl guidance, Open Questions all RESOLVED), `03.1-VALIDATION.md` (per-decision test map + Wave-0 gaps), `03.1-01…08-PLAN.md`, `INTAKE.md`.
Live pointer: `.planning/STATE.md` "Resume Here".

---

## Environment

- **Runs on Windows via Claude Code** — `py` launcher for Python; Android JDK/SDK are set up (`JAVA_HOME`/`ANDROID_HOME` per `.claude/skills/fraudsafe-dev/SKILL.md`). This is where execution should happen (Python tests + Android build both work here).
- The **GitHub Codespace** (`/workspaces/fraudsafe-app`, Linux/bash, `gh` pre-authed) is a **separate clone** for git/CI only — **`git pull` first** if you touch it; it's behind. (My tools run on Windows, not the Codespace.)
- **Android device or emulator** needed for the end-of-phase manual notification smoke test (repeat-alert fixed, tap opens the right verdict, alert clears on read, web-push).

---

## Done 2026-07-21 · Open items

- ✅ `cryptography` 48.0.1 → **49.0.0** — CI-green on Python 3.12 (run 29783414944). HANDOFF item 1 closed.
- ✅ Phase 3.1: discussed → researched → **8 plans** → plan-checker PASSED (caught + fixed a real deep-link blocker before any code).
- ✅ `gh` installed on Windows (unauth'd) + confirmed pre-auth'd in the Codespace.
- ⏳ **1 local commit `c710499` unpushed** (begin-execution) + this HANDOFF — push when ready (planning/docs; CI is docs-only, will pass).
- ⚠ **Human step:** add `Detection-data drift gate (SSOT ↔ generated)` as a **required** check on `master` (GitHub → Settings → Branches). Claude can't; confirmed 4/4 required, not 5/5.

**Phase 4 signal (record):** `danger_t` is non-identifiable under the critical floor (every critical case floors via `critical_weight`); the ML head (Phase 4) is what makes danger-tier separation for non-critical scams data-driven.
