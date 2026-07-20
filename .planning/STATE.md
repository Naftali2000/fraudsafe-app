---
gsd_state_version: 1.0
milestone: v1.0
milestone_name: milestone
status: executing
stopped_at: Phase 3 plan 03-07 Task 1 executed — PAUSED at Task 2 (blocking human-action checkpoint). Task 1 (autonomous): built tools/ingest_dataset.py (stdlib suggest→human-confirm→export, sampled/balanced, synthetic-excluded, UCI auto-fetch), added NOTICE + LANDSCAPE.md §7 CC BY 4.0 attribution (Mendeley + UCI; SpamShield/Nazario dropped), gitignored data/datasets/, and added a 46-case CURATED EN benign hard-negative floor (recruiter/finance FP class + genuine alerts) — all SAFE. Corpus 265→311 (EN 201→247; HE 64). eval_harness green (EN FPR 0/152, HE 0/35, crit 100%/100%, red-team 96.4%). >=500 size gate RED by design (flips in Task 3 after the human confirms + exports licensed rows). CALIB-05 stays PENDING.
last_updated: "2026-07-20T21:40:00.000Z"
last_activity: 2026-07-20 — plan 03-07 Task 1 executed (committed b12564a), PAUSED at Task 2 human-action checkpoint. Ingest CLI + curated EN floor + CC BY 4.0 attribution landed; LinkedIn "Payments Analyst" email → SAFE (the user's real FP class, now a regression guard). eval_harness green (EN FPR 0/152, HE 0/35; crit 100%/100%; red-team 96.4%), test_detection 78/78, test_corpus mechanism green (>=500 RED by design), landscape coverage green, SSOT drift clean. Next: operator downloads Mendeley to data/datasets/, runs the ingest tool, confirms labels (or chooses curated-only), then Task 3 exports to ≥500.
progress:
  total_phases: 11
  completed_phases: 2
  total_plans: 19
  completed_plans: 17
  percent: 18
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-19)

**Core value:** A frightened person facing a convincing scam gets an instant, correct, plain-language verdict they trust — under a defended false-positive budget (FPR ≤ 4%, per language) that cannot regress.
**Current focus:** Phase 3 EXECUTING (6/8). 03-06 settled the Hebrew slice: kept AS-IS (~64), the ~80/~80 hand-curation DROPPED (user: "train as we go"), capture-driven growth documented in corpus.py, and the HE FPR budget verified holding at n=35 with a measured margin (no fit-insurance buffer needed). Next is 03-07 (EN corpus growth to >=500).

## Current Position

Phase: 3 of 11 (Calibration & Corpus) — 🔨 IN PROGRESS
Plan: 6 of 8 complete (03-01..03-06 done); 03-07 IN PROGRESS — Task 1 done, PAUSED at Task 2 (blocking human-action checkpoint); 03-08 pending
Status: Phase 3 executing; 03-07 Task 1 (autonomous) executed and committed (b12564a). Built the licensed-dataset ingest CLI (tools/ingest_dataset.py — stdlib suggest→human-confirm→export, sampled/balanced per D-02, synthetic-excluded, best-effort UCI auto-fetch), recorded CC BY 4.0 attribution (NOTICE + LANDSCAPE.md §7 for Mendeley + UCI; SpamShield/Nazario dropped for commercial-licensing), gitignored data/datasets/, and added a 46-case CURATED EN benign hard-negative floor (provenance=curated) covering the recruiter/finance false-positive class the user hit (LinkedIn "Payments Analyst" → SAFE), genuine bank/courier/OTP alerts, and legitimate finance statements — every case scores SAFE today (a regression guard defending the FPR budget). Corpus 265→311 (EN 201→247; HE 64). PAUSED at Task 2: the operator must download the licensed Mendeley set and human-confirm sampled labels (the engine only SUGGESTS — CALIB-05); Task 3 then exports to reach ≥500. The >=500 size gate is RED by design until Task 3.
Last activity: 2026-07-20 — plan 03-07 Task 1 executed + committed (b12564a); PAUSED at Task 2 human-action checkpoint. eval_harness green (EN FPR 0/152, HE 0/35; critical-recall 100%/100%; flag-recall 100%; red-team 96.4%; PASS), test_detection 78/78, test_corpus mechanism green (>=500 RED by design), landscape coverage green, SSOT drift clean

Progress: [██████░░] 6 of 8 Phase-3 plans complete; 03-07 in progress (Task 1/3 done, paused at Task 2). Phases 1–2 fully delivered (2 of 11 phases).

## Resume Here

Next action: RESOLVE the 03-07 Task 2 human-action checkpoint (execution is PAUSED there). Task 1 is done + committed (b12564a): the ingest CLI, attribution, gitignore, and the curated EN hard-negative floor are in place and the harness is green. The operator must now either:
  (1) DOWNLOAD the Mendeley SMS Phishing Dataset (CC BY 4.0) from data.mendeley.com/datasets/f45bkkt8pr/1 into `data/datasets/` (gitignored), run `py tools/ingest_dataset.py fetch-uci` then `py tools/ingest_dataset.py ingest --source mendeley --csv <file> --sample <N>` to produce a review-batch JSON, HUMAN-CONFIRM each sampled label (the engine only SUGGESTS — CALIB-05/D-04), and reply "confirmed <batch.json>"; OR
  (2) reply "curated-only" to reach ≥500 via an expanded Task-1-style curated floor instead.
Then Task 3 exports the confirmed/curated cases via `ingest_dataset.export(...)` (provenance=dataset:<source>) and proves the corpus is ≥500 with the budget still holding. The >=500 size gate is RED by design until that export.
Phase 3 plans 03-01..03-06 are complete; 03-06 settled the Hebrew slice: kept AS-IS (~64: 35 benign / 29 scam), the planned ~80/~80 hand-curation DROPPED per user decision (2026-07-20: "keep what we have for the Hebrew, train as we go"). HE now grows via the LEARN-01 beta-capture pipeline (03-02 ingress + 03-05 export) as real HE beta traffic arrives; the EN:HE imbalance is a documented, user-accepted deferral. The HE FPR knife-edge was assessed by MEASUREMENT (34/35 benigns fuse to 0.000; the one non-zero at 0.180, a 0.12 margin below caution; EN binds caution_t, not HE) → no fit-insurance buffer added. CALIB-05 stays PENDING: the >=500 growth is 03-07 and the FIT (CALIB-01) is 03-08 — honesty gate. HE is now a gated (merge-blocking) slice (64 >= HE_GATE_MIN_CASES=50).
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

## Performance Metrics

**Velocity:**

- Total plans completed: 17 (Phase 1: 2, Phase 2: 9, Phase 3: 6)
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

Last session: 2026-07-20T21:40:00.000Z
Stopped at: Phase 3 plan 03-07 Task 1 executed + committed (b12564a) — PAUSED at Task 2 (blocking human-action checkpoint: licensed dataset download + human label confirmation, which the engine cannot do — CALIB-05). Task 1 shipped tools/ingest_dataset.py (stdlib suggest→confirm→export, sampled, synthetic-excluded, UCI auto-fetch), NOTICE + LANDSCAPE.md §7 CC BY 4.0 attribution (Mendeley + UCI), data/datasets/ gitignore, and a 46-case curated EN benign hard-negative floor (recruiter/finance FP class + genuine alerts) — all SAFE. Corpus 265→311 (EN 247/HE 64). eval_harness green (EN FPR 0/152, HE 0/35, crit 100%/100%, red-team 96.4%). No SUMMARY written yet — the plan is incomplete at the checkpoint (Task 3 export + ≥500 proof remain). >=500 size gate RED by design; CALIB-05 stays PENDING.
Resume file: .planning/phases/03-calibration-corpus/03-07-PLAN.md (resume at Task 2)
