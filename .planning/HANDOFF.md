# FraudSafe — Session Handoff

**Rewritten:** 2026-07-22 · **HEAD:** `f3d6bed` (== `origin/master`, clean) · **5/11 phases done (45%)**

One file to resume cold. Read this, then run the continue command.

---

## TL;DR + continue command

**Phase 4 (Compact ML Signal) is COMPLETE** — the recall-lift gap was closed by replacing the 118 MB
e5 embedder with a lightweight **word-TF-IDF** signal. **Phase 5 (URL Threat Intelligence) discuss is
DONE** (decisions D-01..08 locked in `05-CONTEXT.md`); planning is at "ready to spawn the researcher".

```
/clear  →  /gsd:plan-phase 5
```

That spawns `gsd-phase-researcher` (feed APIs/licenses, Ed25519 signing, `whodap` RDAP) → `gsd-planner`
→ `gsd-plan-checker`. **No RESEARCH.md exists yet** — the researcher was not spawned before this handoff.

---

## Environment (READ FIRST — one big change this session)

- **Repo root is `fraudsafe-app/`** (one level below the primary working dir). `git` + `.planning`
  live there. The Bash cwd drifts between it and its parent across calls — use the ABSOLUTE path:
  `cd "/c/Users/nafta/OneDrive/Documents/Claud projects/Fruad finder/fraudsafe-app"`.
- **`py` launcher** for Python (Windows). Default `py` is **3.14**; **`py -3.12`** also present.
- **★ ML now runs on Windows (changed this session).** Phase 4 switched to a word-TF-IDF ONNX that runs
  on plain `onnxruntime` (no `onnxruntime-extensions`). So the live ML path, `eval_harness`, and
  `tools/train_tfidf_signal.py` all run locally on Windows now. Only the **sidelined e5 embedder**
  (`ml_signal.int8.onnx` + `tools/train_ml_signal.py`) still needs Linux (`onnxruntime-extensions` has
  no Windows wheel) + the `requirements-train.txt` torch stack (no cp314). `py tests/audit_deps.py`
  still fails-closed on Windows (resolves the torch train tier); CI (Ubuntu) + Render (Linux) run it real.
- **Two envs:** Windows (my tools) + a GitHub Codespace the user opens in-browser (Linux, `gh`
  pre-authed). Give bash to the Codespace, PowerShell/`py` to Windows. Codespace is now only needed for
  the sidelined embedder or torch work — **Phase 5 is fully Windows-runnable.**
- **★ KEEP LOCAL-ONLY:** `.planning/phases/03.1-app-ux-detection-makeover/03.1-SECURITY.md` is untracked
  and **must NEVER be pushed**. Stage explicitly or `git add -u` (never `git add -A`).
- Line-ending warnings (LF↔CRLF) on commit are benign.

---

## Phase 4 outcome — what shipped (the live ML signal)

The engine now fuses a **word-TF-IDF scam signal**. Load-bearing facts a maintainer must hold:

- **Artifact:** `backend/detection/_models/ml_signal_tfidf.onnx` (~250 KB, **normal git, NOT LFS** —
  see `.gitattributes` exception). A `TfidfVectorizer(word,1-2)` + calibrated `LogisticRegression`
  exported by skl2onnx to plain `ai.onnx` ops. Trainer: `tools/train_tfidf_signal.py` (runs on Windows;
  fail-closed on Brier + the rule-missed value gate; ECE reported-not-gated w/ rationale).
- **Runtime:** `backend/detection/ml_signal.py` — loads it on plain onnxruntime; `scam_prob()` → P(scam);
  `signal()` returns a bounded Signal with a **generic bilingual reason** (`_ML_REASON_EN/HE`, never a
  score/jargon). Guarded import → `[]` if absent. `FRAUDSAFE_ML_DISABLED=1` forces a rules-only pass.
- **Fusion (fitted, in `calibration.yaml`/`_generated`):** `w = min(ml_cap, ml_weight*max(0, p-ML_ONSET))`,
  `ml_cap=0.33` (**< critical_weight 0.37**), `ml_weight=8.0`, `_ML_ONSET=0.62` (module const in
  ml_signal.py + train_tfidf_signal.py; must match — test asserts it). Thresholds (caution_t 0.29 /
  danger_t 0.62 / critical_weight 0.37) are UNCHANGED and **rules-only** (see clamp/decoupling below).
- **★ CALIB-04 structural clamp** (`orchestrator.py`, in `analyze()` after the critical floor): a verdict
  that would be DANGER *only* because of `ml:scam_prob` (rules-without-ml < danger_t, no critical rule,
  `not used_llm`) is **downgraded to CAUTION**. Enforces "no model-alone DANGER" for ANY model; can only
  downgrade → never adds a false positive.
- **★ Calibration decoupling:** `fit_calibration.py` sets `FRAUDSAFE_ML_DISABLED=1` around its threshold
  scoring, so thresholds stay rules-only and the `--check` drift gate stays byte-clean. If you touch the
  ML and see caution_t jump (e.g. 0.29→0.54), this decoupling regressed.
- **Proven value:** **69/99** real smishing the RULES MISS lifted to CAUTION+ (live engine); EN FPR 2.0%,
  HE FPR 2.9% (budget ≤4%); critical-recall 100%; ML-alone-DANGER 0. **Permanent merge-blocking gate:**
  `eval_harness.py` `MIN_RULE_MISSED_LIFT=20` on `detection-data/ml/rule_missed_testset.jsonl` (99 cases).
- **SC4 evolved (user-approved):** reasons may now be a generic ML caution, not only a rule token —
  plain-language, no score/jargon; DANGER stays rule-led via the clamp.
- **Data:** `detection-data/ml/training_external.jsonl` (305, training-only) + `rule_missed_testset.jsonl`
  (99, test-only) — both Mendeley CC BY 4.0, leakage-safe vs corpus+training, attributed in NOTICE.
- **Sidelined (kept, not live):** e5 embedder `ml_signal.int8.onnx` (LFS) + `tools/train_ml_signal.py`;
  its `onnxruntime-extensions` moved runtime→`requirements-train.txt`. It showed 0 measured lift and lost
  the ablation to TF-IDF — retained only as a future multilingual alternative.
- Full record: `.planning/phases/04-compact-ml-signal/04-VERIFICATION.md` (status: passed) + 6 SUMMARYs.

**Deviations to know:** 04-01 pinned `transformers==5.5.4` + `optimum[onnxruntime]==2.2.0` (the `<4.54`
window has no CVE-clean release); `audit_deps.py` uses a two-invocation driver.

---

## Phase 5 — URL Threat Intelligence (discuss DONE, ready to plan)

**Goal:** real signed URL feeds (URLhaus, OpenPhish, Safe Browsing v5) as weighted, freshness-decayed
signals from a signed local cache that never blocks the verdict, + RDAP domain-age. Requirements
**URL-01..05**. Extends the existing offline `backend/detection/url_intel.py`.

**Locked decisions (`05-CONTEXT.md`, D-01..08):**
- **D-01/02 Feeds:** BUNDLE URLhaus + OpenPhish (community) into the Ed25519-signed cache; integrate
  **Safe Browsing v5 as a cached, opt-in, off-critical-path LIVE-QUERY** (NOT redistributed — its terms
  restrict bundling; treat the API key like the cloud-AI tier, graceful degrade). Reconciles URL-01
  (integrate SB) with URL-05 (bundle license must permit redistribution).
- **D-03/04 Bundle:** the FastAPI/Render server builds → **Ed25519-signs** (via the `cryptography` dep,
  no new dep) → serves same-origin; consumer verifies before swap-in. Private key in a Render secret
  (mirror `FRAUDSAFE_SECRET`), public key pinned.
- **D-05/06/07 Freshness+weight:** a feed hit is ONE weighted **sub-`critical_weight`** signal with
  **exponential decay** (half-life ~1–2 wk, drop ~30–90 d), FITTED like calibration (SSOT/drift-gate,
  not hand-tuned); a hit on a shortener/CDN/shared host is capped so it can **never DANGER alone**;
  a high-trust-domain allowlist suppresses hits.
- **D-08 Licensing (hard gate):** Phase-3 discipline — bundle only feeds whose license clearly permits
  cache+redistribute; documented per-feed license summary REQUIRED (URL-05) or the feed is dropped.
  URLhaus = CC0 ✓. **Researcher must confirm:** OpenPhish community redistribution terms; SB v5 whether
  cache-query is even allowed.

**Reusable/integration (from 05-CONTEXT `<code_context>`):** `url_intel.analyze_url/find_urls/_host`
+ `SHORTENERS`/`SUSPICIOUS_TLDS` (seed the shared-host cap/allowlist); `cryptography` Ed25519 (sign/verify);
`store.py` persistent-disk pattern (`FRAUDSAFE_DATA_DIR`) for the cache; the cloud-AI opt-in + graceful
degrade pattern for SB-live-query + RDAP; signals fuse via noisy-OR under the `critical_weight` floor.

**Continue:** `/gsd:plan-phase 5`.

---

## Hard rules / invariants (never violate)

1. **FPR budget is sacred** — EN & HE FPR ≤ 4% per language, machine-enforced by `eval_harness.py`. Never
   a knob. A change improving recall that blows FPR does not ship.
2. **SSOT + drift discipline** — detection data lives in `detection-data/*.yaml`; `calibration.yaml` is
   machine-emitted by `fit_calibration.py` (never hand-edit values); `--check` must stay byte-clean;
   recompile `_generated` via `tools/compile_detection.py`.
3. **CALIB-04** — ML/feed signals stay below `critical_weight`; no model-alone DANGER (the clamp enforces it).
4. **GATE-03 evidence-grounding** — every DANGER/CAUTION shows a plain-language reason, never a raw score.
5. **Explainability + honesty + privacy** — per CLAUDE.md; no fabricated user-facing data.
6. **GSD workflow** — go through GSD commands (plan/execute) for repo edits; commit atomically; push only
   what's intended (never the local-only security md).

## Open items (not blockers)

- **Branch-protection:** add the `Detection-data drift gate (SSOT ↔ generated)` as a 5th required check
  on GitHub — human-only (Claude can't; confirmed 4/4 required, not 5/5).
- **Phase-3.1 on-device smoke test** — end-of-phase human gate, still open.
- **CI:** the Phase-4 commits are pushed; confirm CI green on Ubuntu (`gh run list` in the Codespace) —
  the live audit_deps + full harness run there for real.

## Roadmap (remaining)

✅ 1 CI gates · ✅ 2 SSOT engine · ✅ 3 Calibration+corpus · ✅ 3.1 App-UX makeover · ✅ 4 Compact ML signal
→ **▶ 5 URL Threat Intelligence** (planning) · 6 LLM tier hardening · 7 Learning loop + community feed ·
8 Postgres backend · 9 Stateless API tier · 10 Offline-first + WCAG 2.2 AA.
