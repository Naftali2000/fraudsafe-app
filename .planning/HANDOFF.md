# FraudSafe — Session Handoff

**Written:** 2026-07-21 · **Repo:** `fraudsafe-app` (github.com/Naftali2000/fraudsafe-app, branch `master`)
**State:** Phases **1, 2, 3 COMPLETE & verified**. Next = **Phase 3.1 (INSERTED): App UX & Detection-Context Makeover** — captured, not yet discussed/planned. Working tree clean; all gates green.
**⚠ 42 commits are LOCAL / UNPUSHED** (this whole session). Push is a pending decision — see §6.

Read this + `.planning/STATE.md` and you resume cold. Everything below is on disk; nothing lives only in chat.

---

## 1 · What this project is (unchanged)

Consumer anti-scam guardian: FastAPI backend + single-file bilingual EN/HE PWA + Capacitor Android. Analyzes texts/links/calls → calm plain-language verdict (risk level, one reason, one action). Built for vulnerable users, seniors especially.

**The one constraint that governs everything:** a defended false-positive budget — **EN & HE FPR ≤ 4%, critical-family recall ≥ 95%, red-team ≥ 90%**, per language. A false alarm destroys a senior's trust as badly as a miss. **A change that raises recall but blows FPR does not ship. Never renegotiate the budget — fix the change.**

---

## 2 · This session, compressed (2026-07-20 → 07-21)

Started with Phase 2 at 5/9 (per the old handoff). Ended with **Phases 2 AND 3 fully done**. The arc:

1. **Verified waves 1–5 of Phase 2**, then executed **waves 6–9** (Israeli signals `il_official_domain`/`sms_sender_id_untrust`/`il_toll_kvish6`, `fraud_variant`, `financial_sextortion_minor` crisis routing, `phantom_hacker`, LANDSCAPE.md). Phase 2 closed 9/9. A Phase-2 wave also **fixed a pre-existing DANGER-level FP**: `url_intel._registrable()` computed `israelpost.co.il`→`co.il`, flagging real `.co.il` bank sites as impersonating themselves.
2. **Restored `gsd-sdk`** (was missing all last session). Root cause: someone ran `npx get-shit-done-cc` which deploys the payload but never links the `gsd-sdk` shim (documented issue #2775). Found the full resolved install in the npx cache (`_npx/4db0de1f85c3165e`, v1.42.3), created the missing `C:\Users\nafta\AppData\Roaming\npm` (on Windows PATH but absent — also why `npm -g` errored), and wrote `gsd-sdk.cmd/.ps1/sh` shims there via GSD's own projector. **`gsd-sdk` now works in bash + PowerShell.** The shim targets the npx cache — `npm cache clean` would break it; a real `npm i -g get-shit-done-cc` would harden it.
3. **Added the `pip-audit` module fallback** (`tests/audit_deps.py` → `_resolve_pip_audit_cmd()`): prefers the executable, falls back to `python -m pip_audit`, still fails closed if neither exists. Killed the local-only "pip-audit not installed" false alarm; CI unchanged; fail-closed verified.
4. **Pushed Phase 2 + pip-audit** (commits up to `5d95e3a`). Everything after is unpushed.
5. **Planned + executed all of Phase 3** (8 plans, 4 waves) via sequential executors on `master`. See §3.

Model note: `gsd-sdk` verbs are the real surface; the older `node ~/.claude/get-shit-done/bin/gsd-tools.cjs` is the **deprecated** shim (no `query` subcommand). Executors were spawned **sequential-on-master** (not worktrees) because the workflow's `gsd-sdk query worktree.cleanup-wave` path isn't wired here; the plan-checker confirmed no same-wave file conflicts so this was safe.

---

## 3 · Phase 3 — COMPLETE ✓ (Calibration & Corpus)

Delivered CALIB-01, CALIB-02, CALIB-05, and **LEARN-01 (pulled forward)**. What Phase 3.1+ inherits:

- **Thresholds are now fitted, versioned data** in `detection-data/calibration.yaml` → compiled to `backend/detection/_generated/calibration.py`, read by `orchestrator.py` at runtime (the three module constants are GONE), under the CI drift gate. Fitted by `tools/fit_calibration.py` (stdlib, constrained max-margin operating-point selection over the shared `orchestrator.score()` seam — never reimplements `_fuse_confidence`).
  - **Fitted values:** `caution_t` 0.30→**0.29**, `critical_weight` 0.40→**0.37**, `danger_t` **0.62 RETAINED**, `fusion_scale` 1.0 held.
  - **`danger_t` is non-identifiable (KEY Phase-4 signal):** every critical case is floor-caught by `CRITICAL_WEIGHT` (`_critical_present` uses `>=`), so the floor carries **100% of critical recall** and `danger_t` gates nothing — a 239-point feasible plateau. Confirms Phase-2 D-ITEM-6. Fusion needs rework before `danger_t` means anything.
- **Every Verdict is version-stamped** (`ruleset_version` + `model_version`) at all THREE construction sites incl. `blocked_verdict()`; never shown in user copy (honesty gate). `MODEL_VERSION` now `cal_v2_22d3fa9b`.
- **Corpus at 560** (EN 496 / HE 64): provenance `curated 311` + `dataset:mendeley 249`. Leakage-safe **campaign/template-family split** (stdlib shingle-Jaccard + shared-indicator union-find) + time/novelty holdout slices. Labels human-confirmed, never engine-derived.
  - **EN growth = real licensed data.** Downloaded the **Mendeley SMS Phishing Dataset (CC BY 4.0)** into gitignored `data/datasets/` (raw data NOT committed; `NOTICE` + LANDSCAPE.md attribute it). Ingest via `tools/ingest_dataset.py` (engine SUGGESTS family, human CONFIRMS). Operator (Naftali) confirmed the batch. UCI SMS Spam auto-fetches.
  - **HE kept as-is (~64), by user decision** — "train as we go" via the capture pipeline; the ~80/80 hand-curation was dropped. HE calibration is thin (35 benigns) but holds; capture grows it.
- **LEARN-01 capture substrate built** (the "beta learning" the user asked for): consent-gated → encrypted review queue (`backend/detection/review_capture.py`, Fernet-at-rest, `CAPTURE_LIMITER`, capture-time PII scrub) → human confirm/export via **local CLI `tools/review_queue.py`** → corpus. `adaptive.py` is UNTOUCHED; no report auto-moves a weight or enters the corpus. Shaped for Phase-7 (salted hashes, pseudonym, cluster_id, capture_ts).

**Current harness:** EN FPR 0.0% [0/238] · EN critical-recall 100% [67/67] · HE FPR 0.0% [0/35] (gated) · flag recall 100% [205/205] · red-team 96.4% [27/28] · **PASS**. Full suite green: test_detection 78/78, test_corpus (560), test_calibration (5), test_capture_queue (7), test_review_export (5), test_compiler (8), test_schema (5), verdict_quality, js_artifact (50 families), drift CLEAN.

---

## 4 · Phase 3.1 (INSERTED) — App UX & Detection-Context Makeover — NEXT, the user's real priority

Driven by real beta bugs. Full root-cause analysis in **`.planning/phases/03.1-app-ux-detection-makeover/INTAKE.md`**. Five issues, three groups (Android hypotheses need confirming against `MsgNotificationListener.java` / `Scanner.java`):

- **A · Alert threshold (notification policy).** App alerts on caution OR danger → too noisy. Add a distinct alert threshold: log spam quietly, **push only for high-confidence fraud**. It's a calibration output. **OPEN DECISION (asked, unanswered): danger-only vs danger+confidence-floor.**
- **B1 · Stuck Telegram alert.** A message re-flags on every new Telegram notification until the channel is opened. Root cause (hypothesis): Telegram posts one *updating/summary* notification; the listener re-analyzes the stale text on each `onNotificationPosted`. Fix class: dedup by app+conversation, content-hash to skip re-posts, analyze only the new line, clear state on read/dismiss.
- **B2 · Tap-to-alert deep-link.** Tapping an alert opens the app front page, not that verdict. Fix: verdict id in the notification PendingIntent → route to the alert view.
- **C · Big-picture detection.** LinkedIn "payments analyst" JOB email flagged as a payment request — content-keyword matching over sender/channel/intent. **NOT reproduced:** a generic version scores SAFE today — **need the actual message/screenshot.** A regression guard (recruiter/finance hard-negatives) is already in the corpus. Deeper fix = sender reputation + intent + corroboration (a payment rail alone must not alert).
- **C3 · Real recall gaps (measured):** running real Mendeley data, the engine **misses ~88 real smishing** — 62/88 are UK-style *"call this number to claim your prize/cash"* premium-rate/lottery. Regenerable from the local CSV (see INTAKE). Concrete targets for the big-picture work.

**Start it with `/gsd:discuss-phase 3.1`** (needs: the alert-threshold cutoff, the real LinkedIn message, any other captured beta false-alarms).

---

## 5 · Non-obvious things learned this session — DO NOT re-derive

1. **`danger_t` is non-identifiable under the critical floor** (§3). Any threshold work must fix the `CRITICAL_WEIGHT >=` floor semantics first (also D-ITEM-6). Phase 4 concern.
2. **Real-data labels satisfy CALIB-05 cheaply:** Mendeley's ham/smishing/spam are *human* labels (dataset authors) — mapping ham/spam→benign, smishing→scam is not engine-derived; the engine only suggests the *family*, which the operator confirms.
3. **`adaptive._indicators` has a URL-tokenization bug:** it collapses every URL to `u:http:` (`url.split("/")[0]` grabs the scheme). `campaign_split` works around it read-only. Real latent bug worth fixing (makeover/Phase 7).
4. **Sequential-executor-on-master** is the working execution mode here (worktree cleanup tooling not wired). Verify each executor's claims independently — this session caught the `.co.il` FP, the URL-token bug, and the fit's non-identifiability by re-running, not trusting reports.
5. **Fit/serve skew defense:** the fitter and the runtime BOTH go through the single `orchestrator.score()` seam. Never reimplement `_fuse_confidence` — a grep gate enforces it.
6. **Licensing bar (user-set):** only datasets with **clear commercial permission or a genuinely open license** may be committed. Mendeley + UCI (both CC BY 4.0) kept; **SpamShield + Nazario dropped** (SpamShield aggregates unknown-licensed community data; Nazario states no commercial license). Raw data stays gitignored; only sampled+attributed cases enter the corpus.

---

## 6 · Open items (in priority order)

1. **⚠ `cryptography` bump — RECOMMENDED, do first, with CI validation.** CI's `dependency-audit` failed ~14h ago flagging `cryptography 48.0.1` with 2 CRITICAL (PYSEC-2026-36) + 1 HIGH (GHSA-537c-gmf6-5ccf). **This appears to be a transient advisory-data glitch, now cleared:** OSV.dev currently returns **0 vulns for 48.0.1**, the gate passes locally (2×), and GHSA-537c-gmf6-5ccf's own *fix* version IS 48.0.1. So a CI re-run should pass now. **BUT** `cryptography 49.0.0` (Jun 2026) has real newer fixes (CVE-2026-39892 buffer overflow, CVE-2026-34073 name-constraints, binary-curves, OpenSSL 3.5.6). **Recommend bumping `requirements.txt` 48.0.1→49.0.0** (defense-in-depth + future-proofs the gate), then update the CLAUDE.md version reference. NOT done this session: it's load-bearing (Fernet at-rest, `security.py`) and shouldn't be bumped blind — validate on CI (Python 3.12) and run the security tests. Uses abi3 wheels so it installs on local 3.14 too.
2. **⚠ Push the 42 local commits.** All of Phase 3 + the 3.1 intake + the gsd-sdk/pip-audit work is unpushed. Pushing triggers CI (should pass now; see item 1). Direct push to `master` works here (admin bypass; prior sessions did it).
3. **⚠ Branch-protection drift gate — a genuine OPEN human step (Claude can't do it, D-01).** Confirmed empirically on the 2026-07-20 push: GitHub reported "**4 of 4** required status checks" — so the 5th CI job, **`Detection-data drift gate (SSOT ↔ generated)`**, is NOT required. It runs on PRs but stays advisory; a hand-edited generated file could go red in CI yet still merge. Add it as a required check in GitHub branch-protection settings. (`docs/branch-protection.md` still lists only the 4 and was never updated.)
4. **Deferred detection items** live in `phases/02-*/deferred-items.md` (D-ITEM-1..9) — mostly reserved scoring/threshold work for Phase 3.1/4 (secrecy breadth, critical-floor calibration, IL final-demand damp, adult-sextortion HE patterns, etc.).

---

## 7 · How to work here

- **Windows:** `py` launcher locally (CI uses `python`); `node` for JS checks. `gsd-sdk` is on PATH now.
- **Tests (plain-assert, offline, deterministic):** `py tests/eval_harness.py` (the budget gate), `test_detection.py`, `test_corpus.py`, `test_calibration.py`, `test_capture_queue.py`, `test_review_export.py`, `test_compiler.py`, `test_schema_contracts.py`, `test_verdict_quality.py`, `node tools/check_js_artifact.mjs`.
- **Detection + calibration data** are edited in `detection-data/*.yaml` ONLY, then `py tools/compile_detection.py`. Generated files carry do-not-edit banners; the CI drift gate fails on staleness. Same discipline now covers `calibration.yaml`.
- **Never write `\b` next to Hebrew** (JS `\b` is ASCII-only; compiler rejects it). Use `url_intel.token_pattern(token)` for SSOT-token matching; a bare Hebrew substring matches attached ה/ב/ל/מ/ו prefixes for free.
- **The corpus** is `tests/corpus.py` (6-tuple: text, channel, sender, family_hint, lang, provenance). Grow scam cases only onto BUILT families (unbuilt = recall miss). Provenance allowlist excludes `engine*`.
- `.claude/skills/fraudsafe-dev/SKILL.md` has the repo's exact commands + gotchas. **`CLAUDE.md` sections are GENERATED** from `.planning/codebase/*.md` — fix the source, not just CLAUDE.md.
