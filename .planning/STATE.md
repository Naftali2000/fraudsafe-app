---
gsd_state_version: 1.0
milestone: v1.0
milestone_name: milestone
status: executing
stopped_at: Phase 03.1 plan 06 COMPLETE — PWA verdict-detail deep-link (window.__fsVerdict, D-08) + foreground should_alert push (D-04b); NOTIF-02 PWA half (Android listener = Plan 05, the closer)
last_updated: "2026-07-21T08:49:52.010Z"
last_activity: 2026-07-21
progress:
  total_phases: 11
  completed_phases: 3
  total_plans: 27
  completed_plans: 24
  percent: 27
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-19)

**Core value:** A frightened person facing a convincing scam gets an instant, correct, plain-language verdict they trust — under a defended false-positive budget (FPR ≤ 4%, per language) that cannot regress.
**Current focus:** Phase 03.1 — app-ux-detection-makeover

## Current Position

Phase: 03.1 (app-ux-detection-makeover) — EXECUTING
Plan: 03.1-06 COMPLETE (5 of 8 plans done: 01–04 + 06; 05, 07, 08 remain)
Status: Ready to execute — next: 03.1-05 (Android listener, NOTIF-02 closer)
Last activity: 2026-07-21

Progress: [█████████░] 89%

## Resume Here

**Full session handoff: `.planning/HANDOFF.md` (rewritten 2026-07-21 — read it first).**

**⚠ Immediate open items before new phase work (HANDOFF §6, priority order):**

1. ✅ **`cryptography` bump 48.0.1 → 49.0.0** — DONE 2026-07-21 (quick task `260721-1m0`). `requirements.txt` + `CLAUDE.md` + `.planning/codebase/STACK.md` bumped; full suite green under 49.0.0 (eval_harness PASS, test_capture_queue Fernet-at-rest ✓, audit_deps 0 vulns, raw `pip-audit -r requirements.txt` clean; abi3 wheel installs on local 3.14). **Pushed (14e4dc4); CI GREEN on Python 3.12 (run 29783414944, 39s).** Fully closed.
2. ✅ **Push** — the 42 commits (Phase 3 + 3.1 intake + gsd-sdk/pip-audit) were ALREADY pushed before this session (HANDOFF's "unpushed" note was stale); verified `HEAD == origin/master == d968752`. The cryptography commit is the only new local commit awaiting push.
3. ⚠ **Branch-protection: add the `Detection-data drift gate (SSOT ↔ generated)` required check** — STILL OPEN, human-only (Claude can't; D-01). Confirmed 4/4 required, not 5/5.

Next action (phase work): **Phase 3.1 EXECUTING — 03.1-01..04 + 06 done (CORROB-01, alert_floor, should_alert/NOTIF-01, sender/intent, PWA verdict-detail deep-link + should_alert push).** **Next: `/gsd:execute-phase 3.1` → `03.1-05` Android listener (NOTIF-02 closer), then `03.1-07` call-to-claim recall, `03.1-08` alert-feedback endpoint.** Wave map: ✅1 crypto-damper+D-15 → ✅2 alert_floor → ✅3 should_alert+spam-tag → ✅4-detection [sender/intent] → ▶ 4-client [Android listener ← next · ✅PWA verdict-detail] → 5 [recall pattern · feedback endpoint]. 7 req IDs (CORROB-01 ✅, NOTIF-01 ✅, SENDER-01 ✅, INTENT-01 ✅, NOTIF-02, RECALL-01, FEEDBACK-01). **03.1-04 shipped D-09 (trusted-sender prior, exact-domain email damper) + D-10 (demand-vs-mention generalization) — all budgets held, re-fit thresholds byte-identical.**

- **Phase 3.1 (INSERTED)** — App UX & Detection-Context Makeover. Decisions locked: (A) alert-threshold policy = push only on danger + fitted `alert_floor` + non-spam family (spam categories never push; caution/spam logged quietly in-app; decision server-side); (B) notification fixes = warn-once-per-message dedup + stable per-conversation id + verdict-detail deep-link (content in intent); (C) first-cut big-picture = trusted-sender prior + intent(demand-vs-mention) + corroboration gate + a budget-gated "call-to-claim" recall pattern; (NEW) per-alert feedback capture → human-gated LEARN-01 queue (no auto-learn; Phase 7 automates). **C1 root-caused live:** the LinkedIn/Fireblocks email is SAFE on the full path, but the token `"crypto"` alone → DANGER 0.62 because `payment:crypto` (0.38) crosses the fitted `critical_weight` (0.37) critical floor (`orchestrator.py:65`) — a likely Phase-3 regression (0.40→0.37) the corpus couldn't catch. Corroboration gate + a crypto-mention hard-negative are the fix. **It is live in production** — sequence that plan early.
- **Phase 4** — Compact ML Signal (CALIB-03/04): a calibrated, bounded, rule-corroborated ML head. This is where the noisy-OR score would become a probability (Platt/isotonic) — explicitly OUT of scope for Phase 3.

Phase-4 handoff signal from 03-08 (record it): at 560 cases the critical-weight floor (`_critical_present`, `>=`) catches EVERY critical-family case (min critical signal 0.45), so it carries 100% of critical recall on its own and **danger_t is non-identifiable from the corpus** — a plateau of danger_t values scores identically. The ML head (Phase 4) is what would make danger-tier separation for non-critical scams data-driven. The fit RETAINED danger_t at 0.62 rather than let an arbitrary tie-break push it to a degenerate extreme (1.0 would collapse the danger tier).
Full context handoff: `.planning/HANDOFF.md`

**Phase 2 outcome (what Phase 3 inherits):**

- **The SSOT engine is comprehensive and proven.** 50 compiled families (47 migrated + 3 P0 new: `il_toll_kvish6`, `financial_sextortion_minor`, `phantom_hacker`), the 9 cross-cutting additions, a deterministic compiler + drift gate, and now `detection-data/LANDSCAPE.md` (DATA-06) — which maps all 65 researched families (47 existing + 3 new-P2 + 15 planned-P3) with zero unmapped categories, machine-checked by `tests/test_landscape_coverage.py` against `FAMILY_BY_ID`.
- **The 15 `planned-P3` families are Phase 3's build list.** They are documented-but-not-built (asserted absent from the taxonomy); each needs the ≥500-case corpus to hold the per-language FPR budget (D-01/D-02). When Phase 3 promotes one, it MUST edit BOTH `LANDSCAPE.md` and the two ground-truth constants in `tests/test_landscape_coverage.py` — the coverage gate is built to force that update.
- **Honesty is enforced, not promised (D-12).** No research dollar/percentage figure is user-facing; `LANDSCAPE.md` states figures are AI-summarized/internal-only; reconstructed HE examples are never shown as captures.
- **Nine deferrals wait for Phase 3** (deferred-items.md): D-ITEM-1 (audit_deps PATH note; the local pip-audit executable is not on PATH — verify via `py -m pip_audit -r requirements.txt`, which is clean; CI runs the gate for real), D-ITEM-2..7 (secrecy breadth, _ASK_HOOK gap, HE isolation label, mizrahi URL, critical-floor calibration, IL final-demand damp), D-ITEM-8 (adult `sextortion` has no Hebrew patterns), D-ITEM-9 (phantom_hacker arc corroborates but cannot yet rescue a miss). All reserve scoring/threshold work per D-02.
- `url_intel.token_pattern(token)` remains the sanctioned way to match an SSOT token against Hebrew or English with cross-runtime-safe boundaries. Never write `\b` next to Hebrew — the compiler rejects it. For plain family regexes, a bare Hebrew substring is usually right: it matches the attached ה/ב/ל/מ/ו prefixes for free.

## Pending Human Step

- ✓ **GitHub branch protection enabled** (Phase 1, GATE-01 tail) — 2026-07-20. Confirmed empirically on the 2026-07-20 push: GitHub reported "4 of 4 required status checks are expected" on `master`, so `detection-tests`, `eval-harness`, `verdict-quality`, and `dependency-audit` genuinely block merge.
- ⚠ **OPEN — add the drift gate to required checks.** Those 4 are required; the 5th CI job, **`Detection-data drift gate (SSOT ↔ generated)`**, is NOT (confirmed 4/4, not 5/5). It runs on PRs but stays advisory — a hand-edited generated file or an un-recompiled `detection-data/*.yaml` change would go red in CI yet remain mergeable. This is the gate that enforces the whole SSOT premise (Phase 2 D-03b). `docs/branch-protection.md` was written in Phase 1 and never updated for the drift gate added in Phase 2. Claude cannot change GitHub settings (D-01) — the maintainer must add this required check.

## Quick Tasks Completed

| ID | Task | Date | Status |
|----|------|------|--------|
| 260721-1m0 | Bump `cryptography` 48.0.1 → 49.0.0 (defense-in-depth; Fernet at-rest) | 2026-07-21 | ✅ complete — pushed (14e4dc4); CI green on Python 3.12 (run 29783414944) |

## Performance Metrics

**Velocity:**

- Total plans completed: 18 (Phase 1: 2, Phase 2: 9, Phase 3: 7)
- Average duration: ~1.7h per plan (measured over the plans that recorded one)
- Total execution time: not tracked for 02-01..02-05; 02-06 1h, 02-07 2h, 02-08 2.5h, 02-09 ~1.4h

**By Phase:**

| Phase | Plans | Total | Avg/Plan |
|-------|-------|-------|----------|
| 2 | 9 | ≥6.9h recorded | ~1.7h |

**Recent Trend:**

- Last 3 plans: 02-06 1h / 3 tasks, 02-07 2h / 2 tasks, 02-08 2.5h / 3 tasks
- Trend: fewer, larger tasks as the plans move from scaffolding to detection data; 02-08 the heaviest (two critical families + a conversation-arc signal + mutation-testing two families)

*Updated after each plan completion*
| Phase 2 P06 | 1h | 3 tasks | 12 files |
| Phase 2 P07 | 2h | 2 tasks | 10 files |
| Phase 2 P8 | 2.5h | 3 tasks | 10 files |
| Phase 3 P01 | 25min | 2 tasks | 6 files |
| Phase 3 P02 | ~30min | 3 tasks | 6 files |
| Phase 3 P03 | ~40min | 3 tasks | 3 files |
| Phase 3 P04 | ~25min | 2 tasks | 3 files |
| Phase 3 P05 | ~30min | 2 tasks | 2 files |
| Phase 3 P06 | ~20min | 2 tasks | 1 file |
| Phase 3 P07 | ~55min | 3 tasks (1 human) | 5 files |
| Phase 3 P08 | ~1.5h | 3 tasks | 6 files |
| Phase 03.1 P01 | ~35min | 2 tasks | 4 files |
| Phase 03.1 P02 | ~14min | 2 tasks | 6 files |
| Phase 03.1 P03 | ~15min | 2 tasks | 9 files |
| Phase 03.1 P04 | 40min | 3 tasks | 9 files |
| Phase 03.1 P06 | ~20min | 2 tasks | 2 files |

## Accumulated Context

### Decisions

Decisions are logged in PROJECT.md Key Decisions table.
Recent decisions affecting current work:

- Roadmap: Eval-gate sequenced FIRST (Phase 1) — the FPR safety net currently runs manually; every risky change this milestone depends on it as merge-blocking CI.
- Roadmap: Build order is data → logic → packaging (SSOT → calibration/ML → feeds → LLM → learning → backend → offline), per research dependency chain.
- Roadmap: CALIB split into Calibration & Corpus (P3) then Compact ML Signal (P4); BACKEND split into Postgres & Isolation (P8) then Stateless Ops (P9) for tighter, harness-verifiable phase goals.
- [Phase ?]: 02-06: mizrahi kept OUT of the sender brand list - sender:brand_mismatch weighs 0.40 == CRITICAL_WEIGHT, so an ordinary email from a common Israeli surname measured danger/0.62
- [Phase ?]: 02-06: Hebrew final-form canonicalization applies MID-WORD only - a blanket rewrite would mark every Hebrew message as evaded (+0.2), a per-language FPR regression the aggregate harness would not have caught
- [Phase ?]: 02-06: heuristic indicators carry token LISTS in params, never regexes - the compiler lints regex: for Python-vs-JS portability but cannot lint a string buried in params
- [Phase 2]: 02-07: il_toll_kvish6 patterns require a THIRD component (a same-day deadline or an enforcement threat) beyond toll+debt — measured, not assumed: toll+debt alone scored DANGER/0.620 on a GENUINE Derech Eretz overdue notice linking to the real kvish6.co.il. base_weight 0.46 is above CRITICAL_WEIGHT, so every pattern is a potential unaided DANGER verdict
- [Phase 2]: 02-07: a variant's patterns are FOLDED into its parent family, so every variant pattern must be self-sufficient evidence for that family — a folded pattern that matched alone would carry the family at full weight; each variant therefore names its own brand instead of leaning on the family for context
- [Phase 2]: 02-07: the HE corpus reached 53 cases, so the Hebrew slice crossed HE_GATE_MIN_CASES and is now MERGE-BLOCKING — checked deliberately before committing: HE FPR 0.0% [0/27], HE critical-recall 100% [12/12], every HE critical family at 100%
- [Phase 2]: 02-08: financial_sextortion_minor gets a DISTINCT crisis action (crisis:sextortion_minor), not the adult extortion relabel — for a minor the offender genuinely holds the image, so 'these threats are almost always empty' is a lie the child can disprove, and disproving it makes him distrust the rest of the advice. Routes to a trusted adult + NCMEC CyberTipline (EN) / מוקד 105 (HE).
- [Phase 2]: 02-08: no compiler change was needed for the new action key — _known_actions() already resolves 'action' against i18n.ACTIONS['en'] with an en-minus-he completeness gate, strictly stronger than the union the plan proposed (a union would accept a he-only key and silently fall an EN reader back to the generic line).
- [Phase 2]: 02-08: phantom_hacker patterns require the MONEY stage BETWEEN the compromised device and the government body, and a PROTECTIVE framing word beside the government word (a real breach notice has stages 1+3 but no money; a real Federal Credit Union receipt has transfer+federal+account without a protective word). The conversation:phantom_hacker arc (0.30, below CRITICAL_WEIGHT) changes no verdict — every hand-off family already floors to DANGER — so it is an EXPLANATION signal that names the hand-off, not a conviction signal.
- [Phase 2]: 02-08: financial_sextortion_minor and phantom_hacker patterns are THREE-part conjunctions because both base_weights (0.55, 0.50) exceed CRITICAL_WEIGHT (0.40), so any single pattern is an unaided DANGER verdict and the vocabulary (photos/school/computer/bank) overlaps ordinary speech. Mutation testing caught two of my own tests passing for the wrong reason (an arc negative early-returning before the tested condition; a pattern with no money gate under test).
- [Phase 2]: 02-09: DATA-06 comprehensiveness is made machine-checkable, not asserted — LANDSCAPE.md carries HTML-comment COVERAGE:* block markers so test_landscape_coverage.py parses it by fixed column and cross-checks every id+status against the compiled FAMILY_BY_ID. The strongest honesty check is a set-equality: built(existing ∪ new-P2) == set(FAMILY_BY_ID) catches both a claimed-but-unbuilt family AND a built-but-unmapped one. Mutation-tested 6/6 so the gate cannot pass vacuously.
- [Phase 2]: 02-09: the four-value status vocabulary (existing/new-P2/planned-P3/deliberate-exclusion) makes 'documented but deliberately not built' a first-class testable state, so comprehensiveness has zero gaps without over-building the phase. The 15 planned-P3 slots are reserved strictly for the families D-01 defers to Phase 3; N9 non_standard_hebrew is mapped 'planned' (LLM phase, Phase 6), not conflated with them.
- [Phase 2]: 02-09: the coverage test hardcodes the 3 new-P2 and 15 planned-P3 ground-truth sets on purpose — a future phase that promotes a family must consciously edit BOTH LANDSCAPE.md and the constants. A coverage gate that must be updated when coverage changes IS the honesty mechanism, not brittleness.
- [Phase 2]: 02-09: audit_deps.py FAILS LOCALLY only (the pip-audit executable is not on this machine's PATH → fail-closed UNKNOWN), NOT on a real CVE. The real check `py -m pip_audit -r requirements.txt` is clean; CI installs pip-audit and runs the gate for real. The gate was left unmodified (deliberately fail-closed, parked pending user OK).
- [Phase 3]: 03-01: `critical_weight` lives under `fitted` (not `held`) in calibration.yaml — it is a THIRD load-bearing threshold (measured: carries 9/64 critical-family detections via the danger floor), actively re-fit in 03-08 per D-07; only `fusion_scale` is truly held. This is the plan-checker's C4 fix and the honest key placement (RESEARCH Pattern 4's example had it under `held`).
- [Phase 3]: 03-01: version stamps are non-circular by construction — RULESET_VERSION = rs_+sha256(parity.json bytes)[:12] (changes iff detection-data changes, so it can never be forgotten); MODEL_VERSION = cal_v<ver>_+sha256(canonical fitted+held VALUES)[:8] (hashing the generated file's own bytes would be circular since it contains MODEL_VERSION). emit_parity runs before emit_calibration so the same parity bytes are written and hashed.
- [Phase 3]: 03-01: calibration bootstrap is seeded byte-equal to today's constants (0.62/0.30/0.40/1.0, fusion_scale 1.0) so the 03-04 orchestrator swap is provably behavior-preserving (zero verdict change); the real re-fit is 03-08. CALIB-01/CALIB-02 remain PENDING — this plan shipped only the artifact half (CALIB-01) and the emitter half (CALIB-02); runtime stamping is 03-04, the fit is 03-08. Not marked complete (honesty gate).
- [Phase 3]: 03-02: capture writes ONLY to an encrypted `review_queue.json` as `review_status=pending`, BESIDE (never through) the untouched `adaptive.py` path — proven by a git-diff-empty on adaptive.py + a model-state snapshot in the test. Two controls, both required: the human review gate (03-05) defends the corpus from poisoning, `CAPTURE_LIMITER` (6/min) defends against DoS. Recipient PII is scrubbed AT CAPTURE (greeting name/email/long-ID out) while an overlap guard against adaptive's u:/w:/h:/p: regexes structurally guarantees the scam artifact survives; ambiguous → remove (fail safe). The queue FAILS CLOSED on encryption (holds message content) and refuses at cap (a full queue is a flood signal).
- [Phase 3]: 03-02: the review-queue record retains the raw `device_id` INSIDE the encrypted, human-review-only queue solely so consent revocation can purge that device's pending captures (Rule 2 add over the RESEARCH shape); the salted `reporter_pseudonym` — not device_id — is the Phase-7 aggregate identity. `set_training_consent` had to UPSERT (not the plan's literal `_update_device`) or consent on a bare device id was silently lost and the consented capture could never fire.
- [Phase 3]: 03-02: LEARN-01 left PENDING — this plan is the ingress half; the human review + export CLI (03-05, also tagged LEARN-01) is the sanctioned path OUT of the queue into the corpus. Marking it complete now would be a false status (honesty gate).
- [Phase 3]: 03-01: adding calibration.yaml as a 5th REQUIRED SSOT doc broke test_compiler.py's temp-SSOT harness (build_model now loads+validates it), forcing lockstep updates to test_compiler.py (stage calibration.yaml in `_compile_with`) and test_schema_contracts.py (add it to EXPECTED so the 5th schema is covered by the Draft-2020-12 legality gate). SSOT-doc-set consumers must update together.
- [Phase 3]: 03-03: the 6-tuple provenance refactor is a PURE re-serialization — all 265 founding cases tagged "curated" and eval_harness output is BYTE-IDENTICAL before/after (proven by diff, not inferred from the aggregate; two errors can cancel in aggregate). ALLOWED_PROVENANCE + test_no_engine_derived_labels are the machine-checkable form of CALIB-05 (no "engine*" provenance ever).
- [Phase 3]: 03-03: adaptive._indicators collapses every scheme-prefixed URL to the useless token u:http: (its url.split("/")[0] grabs the scheme before the host is stripped), which falsely merged 29 unrelated cases into one campaign. adaptive.py is read-only (D-06/constraint), so campaign_split re-derives the host from adaptive's OWN _URL_RE — a Rule 1 fix in the reuser, not the engine. Result: 261 campaigns; the one genuine 2-case campaign is the EN+HE parcel pair sharing the exact bit.ly scam URL.
- [Phase 3]: 03-03: campaign_id = smallest member index of the union-find component, so cluster labels are independent of union order (the determinism the drift gate needs). split() reserves time (recency proxy = append order, no date field added) + novelty (unseen-family scam singletons) holdouts, campaign-grouped K-fold (k=5) on the rest, and asserts no campaign_id straddles fit/holdout — that assertion IS the CALIB-05 leakage test (fit/time/novelty = 212/39/10 campaigns, disjoint).
- [Phase 3]: 03-03: CALIB-05 left PENDING (mechanism half only). test_corpus_size (>=500) is honestly RED and deliberately NOT wired into CI by this plan; it is EN-carried (NO HE-benign floor — HE stays ~thin and grows via LEARN-01 capture), turns green in 03-06/03-07, and the fit is 03-08. Marking CALIB-05 complete now would be a false status (honesty gate, same as 03-01 CALIB-01/02 and 03-02 LEARN-01).
- [Phase 3]: 03-04: the runtime calibration swap is behavior-preserving PROVEN not asserted — eval_harness output is BYTE-IDENTICAL before/after (empty diff), because 03-01 seeded calibration byte-equal to the deleted 0.62/0.30/0.40 constants. orchestrator now reads CALIBRATION["danger_t"/"caution_t"/"critical_weight"] with no shadow constant (test asserts DANGER_T/CAUTION_T/CRITICAL_WEIGHT attributes are gone from the module).
- [Phase 3]: 03-04: a SINGLE threshold-free score(signals)->(conf,critical) seam is the structural fit/serve-skew defense (T-03-04b) — analyze AND analyze_image route their fusion through it (not just the 03-08 fitter), so runtime and fitter share ONE noisy-OR implementation; _fuse_confidence stays private, score() is the public contract the fitter imports. Routing the runtime through it too is behavior-identical (score wraps the same two functions already called) and is the strongest form of the mitigation.
- [Phase 3]: 03-04: CALIB-02 marked COMPLETE — every verdict is now stamped with ruleset_version+model_version at ALL THREE sites (analyze, blocked_verdict via main.py:143, analyze_image), deterministic, riding into audit_log via LogEntry.model_dump(), and gated out of user copy by the check_versions_absent honesty test (D-09/D-12). CALIB-01 stays PENDING: the constants are gone and read from the versioned source, but the values are still the 03-01 bootstrap — the "fitted against the corpus" clause is 03-08. Marking CALIB-01 complete now would be a false status (honesty gate). The two scalar version fields are ADDITIVE and DISTINCT from the existing model_versions dict.
- [Phase 3]: 03-05: review + export is a LOCAL operator CLI (`tools/review_queue.py`), NOT an HTTP endpoint — review/export WRITE ground truth (privileged), so a CLI avoids adding an admin-authz surface to a consumer app and the export is a git-committed change reviewed in CI anyway (RESEARCH Open-Q 4 / V4). No `/api` route added; `backend/main.py` untouched.
- [Phase 3]: 03-05: engine SUGGESTS, human CONFIRMS — `confirm` writes a distinct `label` key (validated against taxonomy∪corpus families; a critical family is in CRITICAL_FAMILIES), NEVER auto-accepting `engine_suggestion` (CALIB-05, proven by confirming a family DIFFERENT from the suggestion). `export` is deliberate + append-only, refuses non-confirmed records, re-runs the SAME `review_capture.scrub_recipient_pii` at the git boundary (defense-in-depth over 03-02's capture-time scrub — scam URL/phone kept, recipient greeting-name stripped), writes `provenance=beta-confirmed` 6-tuples, and flips confirmed→exported so a re-run never double-appends. No live beta traffic yet, so `tests/corpus.py` is NOT edited this plan (substrate only).
- [Phase 3]: 03-05: LEARN-01 marked COMPLETE — ingress (03-02 encrypted consent-gated queue) + export CLI (03-05 human-gated PII-scrubbed export) together satisfy "reports land in a review queue; no report auto-updates the shipping model" (proven: `test_capture_queue` adaptive-untouched + `test_review_export` no-auto-export). CALIB-05 stays PENDING (>=500 growth is 03-06/03-07, fit is 03-08) — marking it complete now would be a false status (honesty gate).
- [Phase 3]: 03-06: Hebrew kept AS-IS (~64: 35 benign / 29 scam); the planned ~80/~80 hand-curation is DROPPED per the user decision (2026-07-20: "keep what we have for the Hebrew, it will have to do, and we will train it as we go"). HE growth is now the LEARN-01 beta-capture pipeline (03-02 ingress + 03-05 export), not up-front curation; the >=500 corpus target is EN-carried (03-07); the EN:HE imbalance is a deliberate, user-accepted deferral. Documented in the `tests/corpus.py` header with the greppable phrase "train as we go". Docs-only change — no case text/label touched, eval_harness byte-identical.
- [Phase 3]: 03-06: the HE FPR knife-edge was assessed by MEASURING benign fused confidences against the live `score()` seam, NOT by reading the aggregate 0.0% (at n=35 the 4% budget tolerates exactly one FP, so a bare 0.0% can hide a case balancing on the caution line — here it does not). 34/35 HE benigns fuse to 0.000; the single non-zero (a love-bombing hard-negative) sits at 0.180 — a 0.120 margin below caution (0.30). EN (top benign ~0.28) is the language that binds caution_t, not HE, so HE is comfortably clear → NO fit-insurance buffer added (the plan default; buffer cap would have been HE benign <= ~50, provenance="reconstructed"). The budget is never a knob (03-08 owns the fit; must hold HE FPR <= 4% at n=35 or grow HE via capture, never loosen the gate).
- [Phase 3]: 03-07: the corpus crossed ≥500 (265→560; EN 201→496, HE 64 unchanged) via `tools/ingest_dataset.py` — a stdlib suggest→human-confirm→export CLI mirroring 03-05's review_queue: analyze() SUGGESTS a family, a human CONFIRMS every label, export() appends 6-tuples and REFUSES any confirmed!=true case (proven by an unconfirmed-export no-op). The engine never assigned ground truth (CALIB-05/D-04). Only directly-verified CC BY 4.0 sources committed (Mendeley + UCI); raw datasets gitignored under data/datasets/, only sampled+attributed cases in the repo (NOTICE + LANDSCAPE.md §7).
- [Phase 3]: 03-07: 249 of 340 confirmed Mendeley rows were exported (86 benign + 163 scam); the other 91 (real smishing the engine MISSES) were deliberately NOT added — adding undetected scams would breach the recall budget, so they are detection-gap work (a future detection plan / Phase 3.1 — old-style premium-rate/competition SMS), NEVER traded for a loosened threshold (T-03-07b; the budget is not a knob). Zero of the 249 dropped: all held the budget (EN FPR 0/238, HE 0/35, critical-recall 67/67 & 15/15, flag 205/205).
- [Phase 3]: 03-07: the 46-case curated EN hard-negative floor targets the user's REAL false-positive class — a LinkedIn "Payments Analyst" job email where the word "payment(s)" tripped a payment detector with no regard for sender/channel/intent. It is a REGRESSION GUARD: only cases that already score SAFE were added (7 trigger-heavy candidates — a "Wire Transfer Analyst" digest, a "held/redelivery" courier line, a Coinbase OTP — were dropped/reworded, never threshold-tuned). The deeper sender/channel/intent "big-picture" engine fix is a Phase 3.1 APP-MAKEOVER concern, not this phase.
- [Phase 3]: 03-07: CALIB-05 left PENDING despite the >=500 gate flipping GREEN — the corpus half is done but the FIT (03-08) is what closes the requirement; marking it complete before the re-fit would be a false status (same honesty gate as 03-01 CALIB-01/02, 03-03 mechanism, 03-06 HE). REQUIREMENTS.md CALIB-05 stays unchecked by deliberate coordinator instruction.
- [Phase 3]: 03-08: **danger_t is NON-IDENTIFIABLE from the 560-case corpus** and was RETAINED at 0.62 (not fit). Measured against the live `score()` seam: every critical-family case (67 EN + 15 HE) carries a single signal >= 0.45, and `_critical_present` uses `>=`, so the critical_weight floor (any cw <= 0.45) floors ALL of them to danger — the floor carries 100% of critical recall by itself. danger_t therefore gates NOTHING (a plateau of 136 candidate values in (0.3055, 1.0] all score identically on every budget), and there is no danger-vs-caution ground truth for non-critical scams. Retaining the incumbent 0.62 (proven in the feasible plateau) is the honest choice; the literal "highest danger_t" tie-break (RESEARCH Pattern 2) is degenerate here — it would push danger_t→1.0 and collapse the danger tier for every non-critical scam. This is a real Phase-4 signal (the ML head is what would make danger-tier separation data-driven).
- [Phase 3]: 03-08: caution_t and critical_weight ARE fitted from data. caution_t 0.30→0.29 = the lowest feasible cutpoint = the max-separation midpoint of the razor-thin benign/scam window (top benign fused score 0.28, lowest scam 0.30) — behaviourally identical to 0.30 (no case lies between). critical_weight 0.40→0.37 = the max-separation midpoint between the strongest benign signal (0.28) and the weakest critical signal (0.45), improving the floor's robustness margin from 0.05 to 0.08. The whole feasible set sits at the theoretical-max budget margin 0.09 (FPR 0, critical recall 100%, both languages) across a 239-point plateau — the corpus does not uniquely determine the operating point via the budget alone, so the tie-breaks are data-driven separation, not a knife-edge.
- [Phase 3]: 03-08: the fit SHARES the runtime `orchestrator.score()` seam (the fit/serve-skew defense, T-03-08b) — proven, not asserted: the fitter's offline `level()` reproduces `orchestrator.analyze()`'s risk_level on all 560 cases (0 mismatches), so a threshold fitted here means at serve time exactly what it meant when fit. The grep gate (imports score, no `_fuse_confidence`) holds. Behavioural-diff before/after re-fit is NON-REGRESSING: only 2 cases change (health_insurance scams caution→danger, from the critical_weight 0.40→0.37 floor move — STRONGER, not weaker); 0 scams unflagged, 0 benign flips. The budget was never a knob — fail-loud on infeasible (FitError, non-zero) verified.
- [Phase 3]: 03-08: DETERMINISM for the drift gate — the fit runs `analyze()` over `all_cases()` with a fresh `FRAUDSAFE_DATA_DIR` + popped API key (adaptive starts empty, exactly as eval_harness runs), sorts every collection, rounds thresholds, uses round-trip repr floats, LF endings, and an AUTHORED `fit_date` constant (never a runtime timestamp). Re-running emits a byte-identical `calibration.yaml` (`--check`). CI folds `fit_calibration --check` (corpus→yaml) + `test_calibration` into the existing detection-data-drift job, closing the chain corpus→yaml→_generated/calibration.py; the four required status checks are unchanged.
- [Phase 03.1]: 03.1-01: the live crypto FP fix is a MEASURED narrowing of the D-11 damper to crypto-only. The RESEARCH six-rail bare-mention set regressed eval_harness (2 flag + 2 red-team misses) — the sub-0.37 rails (wire/p2p_app/prepaid/bank_details) never caused the danger-floor FP so dropping them only lost caution-level recall, and a lone gift_card is scam-prone (buy Google Play cards, send codes). crypto is the one topic word that appears benignly (crypto-firm job posts, Fireblocks/Base), so it is the only rail whose lone appearance is a false alarm. Narrowing was explicitly sanctioned by the plan; the budget was never loosened.
- [Phase 03.1]: 03.1-01: the damper guard fires only when top_family is None, which STRUCTURALLY cannot touch a critical-family case (every critical scam matches a family -> top_family set; STATE 03-08 min critical signal 0.45 is a family signal, not a rail), so critical recall is untouched by construction and proven 100% EN+HE. The corroboration floor is read from CALIBRATION['critical_weight'] not hard-coded, so a future re-fit moves it in lockstep. Re-fit on the grown 563-case corpus left thresholds unchanged (0.29/0.62/0.37 — the 3 D-15 benigns score 0.0); only corpus_sha256/corpus_n changed and generated calibration.py is byte-identical.
- [Phase 03.1]: 03.1-02: **alert_floor (D-02) is NON-IDENTIFIABLE at this corpus and RETAINED = danger_t (0.62), exactly like danger_t** — every DANGER verdict is floored to confidence >= danger_t (orchestrator.py:141-143), so any alert_floor <= danger_t keeps 100% of the 82 critical-family dangers (67 EN + 15 HE) above the alert line; _report_alert_floor_plateau proves a 31-value feasible plateau in (0.3055, 0.62]. The fit operates on the RAW fused confidence via score() (never the post-floor value), exempts CRITICAL_FAMILIES, and the bound alert_floor <= danger_t is MEASURED from data (min serve-time crit-danger conf = danger_t), not asserted — _select_alert_floor raises FitError if a critical danger would fall below the line (T-03.1-02a). The spam tag (Plan 03) is the operative suppressor this milestone; alert_floor becomes a live trim once Phase-4 makes non-critical danger separation identifiable. CAL_VERSION 2->3, MODEL_VERSION cal_v2_22d3fa9b->cal_v3_d473b041; schema additionalProperties:false forces alert_floor to be declared; eval_harness byte-identical (additive — orchestrator does not read it yet). NOTIF-01 stays PENDING (partial): alert_floor half only, should_alert compute + spam tag is 03.1-03 (honesty gate, same as CALIB-01/02/LEARN-01).
- [Phase 03.1]: 03.1-03: NOTIF-01 CLOSED — should_alert = (danger AND family class != spam AND confidence >= alert_floor) computed server-side at all 3 verdict sites (blocked_verdict=>True); the guardian family-alert (store.add_log) gates on should_alert not risk_level==danger (D-04 single-source). Clients read verdict.should_alert instead of re-deciding. This is the designated closer (NOTIF-01 in 03.1-03 frontmatter only).
- [Phase 03.1]: 03.1-03: the fraud/spam class tag is level-neutral by construction (eval_harness BYTE-IDENTICAL) — it mirrors risk_tier, which is excluded from the parity manifest, so parity.json/RULESET_VERSION correctly did NOT bump (a stronger level-neutrality proof than a bump). alert_floor clause is always-true for dangers (<= danger_t), so the spam tag is the operative suppressor until Phase 4. should_alert is additive/back-compat (old log entries load as False).
- [Phase 03.1]: 03.1-04: SENDER-01 CLOSED — the trusted-sender prior (D-09) is a curated EXACT-registrable-domain email allow-list authored in the SSOT (indicators.yaml `trusted_senders`, read by engine._is_trusted_sender exactly like sms_sender_id_untrust) that damps ONLY sub-critical content signals — NEVER a signal >= critical_weight, a url_intel:*, or a sender:* — so a typosquat (linkedln.com), a spoofed brand, or a compromised-account critical ask STILL flags. Channel-gated to email (host==d OR host endswith "."+d on label boundaries — evil-linkedin.com / linkedin.com.evil.top rejected); the SMS alpha-sender stays untrusted (T-02-06a preserved). It does NOT flip _SENDER_MAY_REDUCE_RISK: it removes weak CONTENT, it is not a negative sender signal. 0 corpus scams use an email sender, so the list can't damp an existing scam.
- [Phase 03.1]: 03.1-04: INTENT-01 CLOSED — demand-vs-mention (D-10) GENERALIZES the 03.1-01 crypto guard from "no family at all" (top_family is None) to "no CRITICAL corroboration": a bare crypto MENTION riding a WEAK sub-critical family (subscription/newsletter naming crypto) no longer floors to danger (PROVEN old=danger vs new=safe via a subscription_trap+crypto probe), while _has_hook stays the DEMAND proxy and every CRITICAL_FAMILIES signal (>= 0.45 >= critical_weight) corroborates so critical recall is untouched BY CONSTRUCTION. Rail set stays crypto-only (a wider set regressed, per 03.1-01). Single re-fit (563→567 cases): thresholds BYTE-IDENTICAL 0.29/0.62/0.37/0.62, only corpus_sha256/corpus_n move, generated calibration.py unchanged, fit --check clean. All budgets held (EN/HE FPR 0%, crit 100% [68/15], flag 100% [206], red-team 96.4% [27/28]).
- [Phase 03.1]: 03.1-06: NOTIF-02 PWA HALF shipped (requirement stays PENDING) — `window.__fsVerdict(json)` renders a tapped-alert's verdict-detail view DIRECTLY via `verdictHTML` (no server lookup, no `runScan/runShared/__fsShare`, no `/api/analyze` — D-08; verified the only such tokens in the body are the comment forbidding them), and the `liveVerdict` listener opens the SAME view (legacy-toast fallback for the old 5-field emit). The boolean return is the native WebView-booted probe ONLY, never fed back into a scan. NOTIF-02 in REQUIREMENTS.md is a TWO-plan requirement — its Android-listener half (MessagingStyle delta / dedup / stable id / onNotificationRemoved / PendingIntent-extras deep-link, D-05/06/07/08) is `03.1-05`, which executes NEXT and is the closer; marking NOTIF-02 complete now would be a false status (honesty gate, same as NOTIF-01/CALIB-01/02/LEARN-01 partials).
- [Phase 03.1]: 03.1-06: the PWA foreground `Notification` is gated on the SERVER `should_alert` single source (strict `=== true`) mirroring Android (D-04b) — spam/caution/safe NEVER push and the client never re-derives policy (T-03.1-06b). Feature-detected + permission-gated; permission requested on a click GESTURE at protection-enable (`toggleLive`/`grantNotifPost`), never on load. Background Web Push/VAPID is OUT of scope (in-app log is the floor). `sw.js` CACHE → `fraudsafe-v16`. Rule 2 security: `chChip` label `esc()`-hardened so `verdictHTML` is fully escape-based for the untrusted verdict JSON (T-03.1-06a). `localScan`'s `.40` offline floor left untouched (offline-phase anti-pattern).

### Pending Todos

None yet.

### Blockers/Concerns

- Cross-phase dependency: LLM cache/budget (Phase 6) introduces Redis, which Phase 9 then extends to the rate-limiter/adaptive-model singletons. Ensure Redis setup in Phase 6 is reused, not duplicated.
- Governing constraint for every detection phase (2–5, 7, 10): a change that raises recall but blows the per-language FPR budget does not ship.

## Deferred Items

Logged in `.planning/phases/02-.../deferred-items.md` for Phase 3 (all reserve scoring/threshold work per D-02):

| Category | Item | Status | Deferred At |
|----------|------|--------|-------------|
| HE detection surface | D-ITEM-8: adult `sextortion` has no Hebrew patterns — a HE webcam bluff scores SAFE (or mislabels as family_emergency) | open | 02-08 |
| Arc scoring | D-ITEM-9: phantom_hacker arc corroborates but cannot rescue a miss; escalation-lift + distinct-caller-per-stage needs sender-threaded corpus | open | 02-08 |
| Fusion/threshold | D-ITEM-1..7 (02-01..02-07): pip-audit env, secrecy breadth, _ASK_HOOK gap, HE isolation label, mizrahi URL, critical-floor calibration, IL final-demand damp | open | 02-01..02-07 |

## Session Continuity

Last session: 2026-07-21T08:49:51.996Z
Stopped at: Phase 03.1 plan 06 COMPLETE — PWA verdict-detail deep-link (window.__fsVerdict, D-08) + foreground should_alert push (D-04b); NOTIF-02 PWA half (Android listener = Plan 05, the closer)
Resume file: None
