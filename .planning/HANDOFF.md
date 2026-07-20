# FraudSafe — Session Handoff

**Written:** 2026-07-20 · **Repo:** `fraudsafe-app` (github.com/Naftali2000/fraudsafe-app, branch `master`, all work pushed/committed)
**State:** Phase 1 COMPLETE & verified. Phase 2 IN PROGRESS — **5 of 9 plans done**, paused cleanly. Working tree clean, all gates green.

Read this + `.planning/STATE.md` and you can resume cold. Everything below is already on disk; nothing lives only in chat.

---

## 1 · What this project is

FraudSafe is a consumer anti-scam guardian (FastAPI backend + single-file bilingual EN/HE PWA + Capacitor Android). It analyzes texts/links/calls and returns a calm plain-language verdict: risk level, one short reason, one action. Built for vulnerable users, seniors especially.

**The one constraint that governs everything:** a defended false-positive budget (EN FPR ≤ 4%, critical-family recall ≥ 95%, red-team ≥ 90%). For a senior, a false alarm destroys trust as badly as a miss. **A change that improves recall but blows FPR does not ship.** Never "renegotiate the budget" to make a change fit — fix the change.

---

## 2 · What GSD is doing here

The GSD framework was installed and initialized this session. `.planning/` now holds the full plan of record:

| File | What it is |
|---|---|
| `PROJECT.md` | Product context; Validated (shipped) vs Active (this milestone) requirements |
| `REQUIREMENTS.md` | 40 v1 requirements (GATE-01..04, DATA-01..06, CALIB, URL, LLM, LEARN, BACKEND, OFFLINE) + traceability |
| `ROADMAP.md` | 10 phases, dependency-ordered; per-phase goals + success criteria + plan checkboxes |
| `STATE.md` | Current position / resume pointer |
| `codebase/` | 7-doc map of the existing code (STACK, ARCHITECTURE, CONVENTIONS, TESTING, CONCERNS, …) |
| `research/` | 4 domain-research docs + SUMMARY (stack, features, architecture, pitfalls) |
| `research/scam-landscape/` | **The fraud catalog** — 4 domain docs + `00-CATALOG.md`, the reconciliation of record |
| `phases/01-*/`, `phases/02-*/` | CONTEXT (locked decisions), PLAN files, SUMMARY files, VERIFICATION |

**The roadmap's ordering insight** (from research, not obvious): the CI eval-gate had to come *first* — it's the safety net every later change depends on, and it was running manually. Then **data → logic → packaging**: SSOT → calibration → ML → feeds → learning → backend → offline.

---

## 3 · Phase 1 — COMPLETE ✓ (verified 13/13)

Made the false-positive safety net machine-enforced.

- `.github/workflows/ci.yml` split into independently-named blocking jobs (`detection-tests`, `eval-harness`, `verdict-quality`, `dependency-audit`, + `drift-gate` added in Phase 2)
- **Branch protection is ENABLED on `master`** — those checks are genuinely required; a failing gate blocks merge. (`docs/branch-protection.md`)
- Corpus gained an explicit `lang` field; harness reports **EN and HE independently**. EN is hard-gated; **HE is report-only until `HE_GATE_MIN_CASES = 50`**, then it auto-flips to blocking. (Currently 35/50 — 15 more HE cases and it gates automatically.)
- Evidence-grounding gate: any DANGER/CAUTION verdict with empty evidence fails the harness
- `tests/audit_deps.py` — CVE gate that **fails closed** (HIGH/CRITICAL *and* UNKNOWN severity block). Deliberate: a lookup failure must never let a real CVE through.

---

## 4 · Phase 2 — IN PROGRESS (5/9)

**Goal:** detection knowledge becomes both *authoritative* (one source, compiled to Python + JS, drift impossible) and *comprehensive* (covers the researched 2026 global scam landscape).

### The research that drives it

`research/scam-landscape/00-CATALOG.md` is the reference of record. It reconciled ~70 researched fraud families against the 47 already shipping: **65 unified families = 47 existing + 18 genuine gaps**, plus 9 cross-cutting additions and 10 high-precision rules. When docs and code disagree, that file wins.

### Locked decisions (in `phases/02-*/02-CONTEXT.md`, D-01..D-12)

- **D-01 scope:** Phase 2 = SSOT + migrate 47 + **3 P0 families** (`financial_sextortion_minor`, `phantom_hacker`, `il_toll_kvish6`) + the cross-cutting additions. The **other 15 gap families are deferred to Phase 3**, documented as `planned-P3` in `LANDSCAPE.md` — they need the ≥500-case corpus to stay FPR-safe.
- **D-02 governing:** every new family/indicator/tactic ships with corpus cases (with `lang`) AND the harness must still pass. If it can't hold the budget, lower the weight or defer the family — never touch `DANGER_T`/`CAUTION_T` (that's Phase 3's calibration).
- **D-03b:** **nothing** stays a hand-maintained Python literal — families, rails (weights + evidence), tactics, and brand lists all live in `detection-data/` and are *read from generated* at runtime. No write-only shadow copies.
- **D-04:** `schema.Channel` extended additively (`dm`/`web`/`physical`); **D-05:** optional `Verdict.fraud_variant`.
- **D-09:** `financial_sextortion_minor` routes to **crisis resources** (trusted adult, child-safety report channel), NOT a money verdict.
- **D-12 honesty:** no research statistic reaches a user; every `examples[]` carries provenance; reconstructed Hebrew examples are never shown as captured.

### Waves done

| Wave | Plan | Delivered |
|---|---|---|
| 1 | 02-01 | 4 JSON-Schema contracts; `Channel` +dm/web/physical; optional `Verdict.fraud_variant`; PyYAML + jsonschema pinned (build/CI-only) |
| 2 | 02-02 | `tools/compile_detection.py` (975 lines, 5 gates); Node parity check; **regex-portability lint**; `normalize.yaml`; CI drift gate |
| 3 | 02-03 | All 47 families + 10 rails (weight+evidence) + 8 tactics + both brand lists migrated into the SSOT; field-for-field equivalence proof |
| 4 | 02-04 | **The swap.** `fraud_taxonomy.py` 802 lines → 50-line shim; engine/url_intel read rails+brands from generated; explicit tie-break; harness **byte-identical** |
| 5 | 02-05 | 5 psychological levers (social_proof, reciprocity, sunk_cost, isolation, love_bombing) + `pay_to_withdraw`; supersedes semantics |

**Current harness:** EN FPR 0.0% [0/96] · EN critical-recall 100% [43/43] · HE FPR 0.0% [0/15] (report-only, 35/50) · flag recall 100% [58/58] · red-team 96.3% · 0 evidence violations · **PASS**

### Waves remaining

| Wave | Plan | Scope |
|---|---|---|
| 6 | 02-06 | `il_official_domain` (.gov.il trust anchor — the #1 Israeli tell), `sms_sender_id_untrust`, Israeli bank/card brands, Hebrew final-form normalization, **+ folded-in `il_tracking_format` & `bank_transfer_il`** |
| 7 | 02-07 | `il_toll_kvish6` (+ Carmel Tunnels/Pango variants) + `fraud_variant` reporting end-to-end |
| 8 | 02-08 | `financial_sextortion_minor` (crisis routing) + `phantom_hacker` (multi-stage arc) |
| 9 | 02-09 | `detection-data/LANDSCAPE.md` coverage map + machine-checked final gates (closes DATA-06) |

Plans are fully written and plan-checker-verified (0 blockers). **Resume with `/gsd:execute-phase 2`** — it continues from the first incomplete plan.

---

## 5 · Non-obvious things learned the hard way — DO NOT re-derive

1. **Python `\b` ≠ JS `\b` on Hebrew.** JS `\b` is ASCII-only, so `זכית\b` means the *opposite* thing across runtimes. A real shipping bug in `lottery_prize`, found by the lint. **Use `(?<![א-ת])…(?![א-ת])`.** The compiler now rejects `\b` adjacent to Hebrew — but note alternation is *not* transparent, so `\b(gift ?cards?)\b|כרטיס מתנה` is legitimately fine.
2. **Aggregate metrics cannot prove equivalence** — two errors that cancel leave FPR unmoved. Wave 4 diffed a **257-row per-case behavioural profile**; wave 5 used 1,803 rows. Both times the per-case profile caught things the green harness did not (wave 5 found two verdicts that would have *lied to the user* — claiming a payment demand that wasn't there, and claiming the user had already sent money when they hadn't).
3. **"Nothing broke" is not a fix.** The equal-score tie-break happened to agree by luck (authoring order vs id order). It was made explicit anyway: `key=(-score, family_id)`. Its first regression test *passed for the wrong reason* and had to be rewritten against a reversed copy — mutation-test your tests.
4. **A green tautology is worse than a missing check.** After the shim, `check_seed_fidelity` compared the generated module against itself (`x != x`) and passed while data was corrupted. Removed.
5. **`CLAUDE.md` sections are GENERATED** from `.planning/codebase/*.md` (see the `GSD:stack-start` markers). Editing `CLAUDE.md` alone gets silently reverted on the next `/gsd:map-codebase`. **Fix the `.planning/codebase/` source too.**
6. **Brand-list order is load-bearing** (first-match-wins loops, 0.6-vs-0.5 typosquat weighting) — compare element-by-element, never as sets.
7. **Supersedes must ride with the weights** into Python, JS *and* `parity.json` — it decides whether a lever contributes at all, so a runtime disagreement is a scoring divergence.

---

## 6 · Open items

**Deferred, logged in `phases/02-*/deferred-items.md` (D-ITEM-1..4):**
- D-ITEM-1 — cryptography CVE — **RESOLVED** (bumped 45.0.7 → 48.0.1; note 48.0.1 was required because the *HIGH* set the floor, not the CRITICAL)
- D-ITEM-2/3/4 — three **pre-existing** detection issues found while adding levers, deliberately unfixed so a plan wouldn't go red for something it didn't cause. Notably: `secrecy` cautions on *"don't tell Sarah about the surprise party"*. Worth a targeted fix.

**Environment:**
- `gsd-sdk` is **not on PATH**, so `/gsd:quick` hard-exits. Workaround used all session: call `node ~/.claude/get-shit-done/bin/gsd-tools.cjs <cmd>` directly. Fix properly with `npm install -g get-shit-done-cc`.
- `tests/audit_deps.py` shells out to the `pip-audit` *executable*; if the module is installed but Scripts isn't on PATH it fails closed with a scary-but-harmless "severity could not be determined". CI is fine (the job pip-installs it). A `python -m pip_audit` fallback would remove the local false alarm — **not done, wants your OK since it touches a security gate.**

**Ahead:** Phase 3 (Calibration & Corpus) needs the corpus to ≥500 cases with campaign/template-family splitting (not random — scam kits reuse templates, so a naive split leaks), plus the 15 deferred families. Getting HE from 35 → 50 auto-enables the Hebrew gate.

---

## 7 · How to work here

- Tests are plain-assert, offline, deterministic: `py tests/test_detection.py`, `py tests/eval_harness.py`, `py tests/test_verdict_quality.py`, `py tests/test_compiler.py`, `py tests/test_schema_contracts.py`, `node tools/check_js_artifact.mjs`
- Detection data is edited in **`detection-data/*.yaml` only**, then `py tools/compile_detection.py`. Generated files carry do-not-edit banners; the CI drift gate fails the build if they're stale.
- `.claude/skills/fraudsafe-dev/SKILL.md` has the repo's exact commands and gotchas.
- Windows dev uses the `py` launcher; CI (Ubuntu) uses `python`.
