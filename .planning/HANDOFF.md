# FraudSafe — Handoff (2026-08-18)

## Where we are

**Ops dashboard is LIVE and same-origin: https://fraudsafe.onrender.com/ops**
- KPIs + a keyboard-driven **verification center** to hand-review incoming fraud, classify it,
  and stage labels that become training data (corpus export stays local CLI + git PR + CI).
- Backend `backend/admin.py` (`/api/admin/*`), constant-time `FRAUDSAFE_ADMIN_TOKEN` gate,
  one audited label write, append-only `label_audit`. Shipped: PR #45 (build) → #47
  (orphaned-row tolerance) → #48 (serve at `/ops`).
- **Served by the backend, NOT Vercel** — a same-origin `GET /ops` route (`backend/main.py`).
  This deleted the Vercel + CORS fragility that caused a full day of breakage. The old
  `fraudsafe-ops.vercel.app` is retired/broken — ignore it.

**Other done this session**
- **APK rebuilt** (`frontend/FraudSafe.apk`) — now includes the consent toggle; cert unchanged
  (`3c4a478df79a…`). Ready to hand to a small beta cohort.
- **Fundraising** — pitch deck (web artifact + PowerPoint), Fusion accelerator answers, and a
  video-pitch script. In the founder's hands; not in the repo.

## What needs doing next (priority order)

1. **Delete the duplicate Render service `fraudsafe-ni2e`** (name "fraudsafe", `srv-d9p5bn7…`).
   It double-burns deploy minutes and is the source of the orphaned DB rows.
   ⚠️ **ONE shared database (`fraudsafe-db`) for both services — delete the SERVICE ONLY,
   never the database or the Blueprint, or production data is lost.** No Render API delete
   tool exists; do it in the dashboard (Settings → Delete Service).
2. **⚠️ `fraudsafe-db` free tier expires 2026-09-03** with data loss — upgrade to a paid DB
   plan before then, or the fleet + review queue are wiped.
3. **Beta**: hand the APK to 5–15 trusted people (frame as "help us catch scams," not "trust
   this" — FPR is ~16%). Their corrections flow into the dashboard's review queue.
4. **Detection improvement** (the real product work; `.planning/research/DETECTION-IMPROVEMENT-RESEARCH.md`):
   **R10 first** — grow the held-out corpus from 100→~300 so the honest numbers
   (recall 61.9% · critical-DANGER 52.9% · FPR 16.2% · 6/32 evasions) become measurable; then
   R1/R2 (Hebrew family parity + OTP frames — best recall-per-effort); R3's two deferred pattern
   fixes; R4 (LLM tier, built + OFF, lab-gate first).

## Gotchas learned today (don't re-discover)

- **TWO Render services from one repo, both auto-deploy master.** Real production =
  `fraudsafe.onrender.com` (service "fraudsafe-app", `srv-d9op5lad…`, real fleet data, env set
  manually). Duplicate = `fraudsafe-ni2e.onrender.com` (service "fraudsafe", `srv-d9p5bn7…`,
  blueprint-managed; `render.yaml` `generateValue` fires HERE). Set env on the fraudsafe-app one.
- **Admin token** lives in the Render env of the production service; rotate it there to revoke
  dashboard access. The page holds no secrets (operator types the token).
- **Orphaned/undecryptable rows** (a past `FRAUDSAFE_SECRET` mismatch) exist in the shared DB;
  the dashboard's all-tenant reads skip + count them (`unreadable_rows`) instead of 500ing.
  The per-device app path stays fail-loud (BACKEND-06).
- **Squash-merges leave `staging` diverged** (it re-carries already-merged commits → PR
  conflicts). Fixes this session were branched off `master` directly (ops-orphan-fix,
  ops-serve-from-backend). **`staging` should be reset onto master** to stop this recurring.
- **The Vercel connector can't deploy a large file reliably** (content is inline, re-emit
  corrupts a 52KB file) — which is why the dashboard moved to backend-served. Don't retry the
  Vercel path.
- **Verification**: `curl https://fraudsafe.onrender.com/api/health`; `/ops` returns 200 and
  serves the dashboard; `py tests/test_admin_routes.py` (11 checks, needs an explicit
  `FRAUDSAFE_DATABASE_URL`); `py tests/eval_harness.py` (sacred FPR gate).
