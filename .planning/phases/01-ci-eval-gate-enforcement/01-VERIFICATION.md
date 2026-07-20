---
phase: 01-ci-eval-gate-enforcement
verified: 2026-07-20T00:00:00Z
status: passed
score: 13/13 must-haves verified
overrides_applied: 0
---

# Phase 1: CI Eval-Gate Enforcement Verification Report

**Phase Goal:** The false-positive safety net becomes machine-enforced — the three harness gates block every merge (via CI checks + documented branch protection), the eval harness reports FPR/recall per-language EN/HE, every DANGER/CAUTION verdict is evidence-grounded, and the dependency audit is enforced on HIGH/CRITICAL. Does NOT change detection behavior.
**Verified:** 2026-07-20
**Status:** passed
**Re-verification:** No — initial verification

## Goal Achievement

### Observable Truths

| # | Truth | Status | Evidence |
|---|-------|--------|----------|
| 1 | `ci.yml` runs the three detection gates as three separately-named, non-swallowed CI jobs (GATE-01) | VERIFIED | `detection-tests`, `eval-harness`, `verdict-quality` job keys present exactly once each; PyYAML parse confirms 4 total jobs; `grep -c "\|\| true"`→0, `grep -c "continue-on-error"`→0 |
| 2 | A repo doc names the exact required status-check strings for the maintainer to enable, and states enabling protection is a manual step (GATE-01 / D-01) | VERIFIED | `docs/branch-protection.md` (63 lines) quotes all 4 job `name:` values verbatim, includes "Require branches to be up to date before merging", and opens with "This is a manual maintainer step. Claude cannot and will not change GitHub repository settings from code" |
| 3 | Actual GitHub branch-protection toggle (making checks required in Settings) — locked decision D-01 scope boundary | **Documented human step (not a gap, not code-testable)** | `docs/branch-protection.md` step-by-step section exists; SUMMARY confirms "One manual maintainer step remains ... Until this is done the gates run but do not yet block merges." This is the explicit, intentional phase boundary per `01-CONTEXT.md` D-01 — Claude must not mutate repo settings. Confirmed no code anywhere attempts this (`grep` for branch-protection API mutation returns only a comment reference). |
| 4 | The dependency audit runs in CI with visible pass/fail, fails on HIGH/CRITICAL, fails closed on UNKNOWN, non-blocking on LOW/MODERATE (GATE-04 / D-06) | VERIFIED | Ran `py tests/audit_deps.py --from-json` against all 3 fixtures: `audit_high.json`→exit 1, `audit_low.json`→exit 0, `audit_unknown.json`→exit 1 (fail-closed). `gate_exit_code()` pure function confirmed offline-testable. |
| 5 | Dependency audit is stdlib-only HTTP, adds no new dependency | VERIFIED | `grep -Ec "import (requests\|httpx)" tests/audit_deps.py` → 0; uses `urllib.request`/`urllib.error` only; `requirements.txt` unchanged (5 pinned packages, no pip-audit entry, git history shows no new commits to it) |
| 6 | `ci.yml` dependency-audit job invokes the severity-gate script | VERIFIED | `grep -c "python tests/audit_deps.py" .github/workflows/ci.yml` → 1 |
| 7 | Every corpus case carries an explicit `en`/`he` `lang` label, set deliberately (not Unicode-detected) (GATE-02 / D-03) | VERIFIED | `all_cases()` → 196 cases, all with `lang` in `{en,he}` (29 he / 167 en); `RED_TEAM` back-compat constant untouched (4-tuple arity confirmed) |
| 8 | The harness reports FPR and critical-family recall for EN and HE independently (four labeled lines) (GATE-02) | VERIFIED | Live run of `py tests/eval_harness.py` prints `EN FPR`, `EN critical-recall`, `HE FPR`, `HE critical-recall` each with counts and budget |
| 9 | EN is hard-gated now; HE is report-only until `HE_GATE_MIN_CASES` (named constant), then auto-blocking (GATE-02 / D-04) | VERIFIED | `HE_GATE_MIN_CASES = 50` defined with rationale comment, referenced in gating logic (`grep -c` → 4 occurrences); live output shows `(gated)` for EN and `(report-only — 29/50 HE cases; needs 50 to gate)` for HE; `eval_harness.py`'s `slice_fails("he")` only evaluated `if he_gated` |
| 10 | Any DANGER/CAUTION verdict with empty evidence fails the harness (GATE-03 / D-05) | VERIFIED | `evidence_ok()` predicate tested directly: empty-evidence DANGER → `False`; evidenced CAUTION → `True`; safe with no evidence → `True`. Wired into `run()`'s exit logic via `evidence_violations` list feeding `ok = ... and not evidence_violations` |
| 11 | Evidence-grounding is evaluated in a single corpus pass (no double-run) | VERIFIED | `grep -c "for c in all_cases" tests/eval_harness.py` → 1; loop reuses one `analyze()` call for both risk accounting and `evidence_ok()` |
| 12 | No detection-behavior regression introduced by this phase | VERIFIED | Ran all three gates live: `py tests/test_detection.py` → 35/35 passed, exit 0; `py tests/eval_harness.py` → RESULT PASS, exit 0, 0 evidence violations; `py tests/test_verdict_quality.py` → "62 user-facing strings pass", exit 0 |
| 13 | Corresponding task commits exist in git history for both plans | VERIFIED | `ebbb50f`, `7a1234f`, `9f1bf54` (plan 01-01) and `1339fd1`, `c416218`, `d287eef` (plan 01-02) all resolve via `git show` |

**Score:** 13/13 truths verified (item 3 is a locked, intentionally-out-of-code decision documented per D-01 — treated as satisfied-by-documentation per phase scope, not a gap)

### Required Artifacts

| Artifact | Expected | Status | Details |
|----------|----------|--------|---------|
| `.github/workflows/ci.yml` | 4 independently-named jobs, no swallowed failures | ✓ VERIFIED | 4 job keys (`detection-tests`, `eval-harness`, `verdict-quality`, `dependency-audit`), PyYAML-parsed, 0 `\|\| true`, 0 `continue-on-error` |
| `tests/audit_deps.py` | HIGH/CRITICAL severity gate, fail-closed on UNKNOWN, stdlib-only HTTP, ≥40 lines | ✓ VERIFIED | 297 lines; `gate_exit_code()` present; behavior confirmed live against all 3 fixtures |
| `tests/fixtures/audit_high.json` / `audit_low.json` / `audit_unknown.json` | Exercise the pure gate decision offline | ✓ VERIFIED | All three present and produce exit 1 / 0 / 1 respectively |
| `docs/branch-protection.md` | Exact required-check names + enable steps, ≥20 lines | ✓ VERIFIED | 63 lines; all 4 names verbatim; step-by-step present |
| `tests/corpus.py` | lang-labeled SCAMS/BENIGN; `all_cases()` yields `lang` | ✓ VERIFIED | 196 cases labeled; docstring updated; `RED_TEAM` untouched |
| `tests/eval_harness.py` | Per-language FPR/recall accounting, `HE_GATE_MIN_CASES`, evidence-grounding assertion | ✓ VERIFIED | All three present and behaviorally confirmed via live run |

### Key Link Verification

| From | To | Via | Status | Details |
|------|-----|-----|--------|---------|
| `.github/workflows/ci.yml` | `tests/audit_deps.py` | `dependency-audit` job runs the script | ✓ WIRED | `python tests/audit_deps.py` appears exactly once, inside the `dependency-audit` job |
| `docs/branch-protection.md` | `.github/workflows/ci.yml` | doc lists job `name:` values verbatim | ✓ WIRED | All 4 names match ci.yml character-for-character (confirmed by grep) |
| `tests/eval_harness.py` | `tests/corpus.py` | per-language accounting reads `c["lang"]` | ✓ WIRED | `lang = c["lang"] if c["lang"] in LANGS else "en"` at line 88 |
| `tests/eval_harness.py` | `backend/schema.py Verdict.evidence` | evidence-grounding check over the full verdict | ✓ WIRED | `evidence_ok(verdict)` inspects `verdict.evidence`; called once per case on the live `Verdict` object returned by `analyze()` |

### Behavioral Spot-Checks

| Behavior | Command | Result | Status |
|----------|---------|--------|--------|
| Audit gate blocks on HIGH | `py tests/audit_deps.py --from-json tests/fixtures/audit_high.json` | exit 1 | ✓ PASS |
| Audit gate passes on LOW/MODERATE only | `py tests/audit_deps.py --from-json tests/fixtures/audit_low.json` | exit 0 | ✓ PASS |
| Audit gate fails closed on UNKNOWN | `py tests/audit_deps.py --from-json tests/fixtures/audit_unknown.json` | exit 1 | ✓ PASS |
| Eval harness exits clean on current corpus | `py tests/eval_harness.py` | RESULT: PASS ✓, exit 0, 0 evidence violations, EN/HE lines present | ✓ PASS |
| Detection test suite | `py tests/test_detection.py` | 35/35 passed, exit 0 | ✓ PASS |
| Verdict quality gate | `py tests/test_verdict_quality.py` | "62 user-facing strings pass", exit 0 | ✓ PASS |
| `evidence_ok()` predicate | direct `py -c` invocation | empty-evidence DANGER → False; evidenced CAUTION → True; safe → True | ✓ PASS |
| `gate_exit_code()` predicate | direct `py -c` invocation | UNKNOWN → 1, LOW → 0 | ✓ PASS |
| YAML structural validity of `ci.yml` | `py -c "import yaml..."` | 4 jobs: `detection-tests`, `eval-harness`, `verdict-quality`, `dependency-audit` | ✓ PASS |

### Requirements Coverage

| Requirement | Source Plan | Description | Status | Evidence |
|-------------|------------|-------------|--------|----------|
| GATE-01 | 01-01-PLAN.md | Three detection gates run as hard, merge-blocking CI checks on every PR | ✓ SATISFIED | 3 separately-named, non-swallowed jobs run on `pull_request`; `docs/branch-protection.md` documents the required-check names and the one remaining manual maintainer step (D-01 boundary honored) |
| GATE-02 | 01-02-PLAN.md | Harness enforces FPR ≤4% and critical-family recall ≥95% independently for EN/HE | ✓ SATISFIED | Live run confirms EN gated (0.0% FPR, 100% critical-recall) and HE report-only at 29/50 cases; explicit `lang` label drives the split |
| GATE-03 | 01-02-PLAN.md | Harness fails any DANGER/CAUTION verdict with no evidence token | ✓ SATISFIED | `evidence_ok()` predicate proven correct; 0 violations on live corpus; wired into exit code |
| GATE-04 | 01-01-PLAN.md | `pip-audit` runs in CI, visible pass/fail, no silent `\|\| true` | ✓ SATISFIED | `tests/audit_deps.py` prints per-vuln table + summary; `\|\| true` count is 0 repo-wide in `ci.yml`; fail-closed on UNKNOWN confirmed live |

No orphaned requirements — REQUIREMENTS.md maps only GATE-01..04 to Phase 1, and all four appear in the two plans' `requirements:` frontmatter.

**Note (informational, not a gap):** REQUIREMENTS.md checkboxes for GATE-01..04 remain unchecked (`[ ]`) and the traceability table still shows "Pending". This is expected — checkbox/status updates to REQUIREMENTS.md are typically applied during milestone-level bookkeeping (e.g. `/gsd:audit-milestone`), not by the phase verifier.

### Anti-Patterns Found

| File | Line | Pattern | Severity | Impact |
|------|------|---------|----------|--------|
| — | — | None found | — | Scanned `ci.yml`, `audit_deps.py`, `corpus.py`, `eval_harness.py`, `branch-protection.md` for TBD/FIXME/XXX/TODO/HACK/PLACEHOLDER/"not yet implemented". One incidental substring match ("phantom-**hack**er") in `corpus.py` is scam-corpus text content, not a debt marker. |

### Human Verification Required

None. This phase is CI/test infrastructure with no UI surface. The single outstanding action — enabling GitHub branch protection and marking the four checks required — is a **known, pre-documented, one-time maintainer action** explicitly scoped out of code by locked decision D-01, already surfaced in `docs/branch-protection.md` and the plan's `user_setup:` field. It is not a verification uncertainty (nothing to test or judge) — it is a pending operational step for the repo owner to perform in GitHub Settings.

**Action for the maintainer (naftaliatz@gmail.com):** Follow `docs/branch-protection.md` — enable branch protection on `master` and `main`, requiring the four status checks: `Detection & security tests`, `Eval harness — FPR & per-language recall budgets`, `Verdict quality gate`, `Dependency audit (HIGH/CRITICAL CVEs)`, plus "Require branches to be up to date before merging". Check names only appear in GitHub's picker after `ci.yml` has run at least once on a PR/branch.

### Gaps Summary

No gaps found. All four requirements (GATE-01, GATE-02, GATE-03, GATE-04) are implemented, wired, and behaviorally confirmed by direct execution (not just SUMMARY claims): the four-job CI structure has zero failure-swallowing constructs, the dependency audit fails closed on HIGH/CRITICAL/UNKNOWN and passes on LOW/MODERATE (proven against all three fixtures), the eval harness reports and gates FPR/recall per-language with HE auto-activating at a named threshold, and the evidence-grounding predicate correctly rejects empty-evidence DANGER/CAUTION verdicts. No detection-behavior regression: 35/35 detection tests, harness RESULT PASS, verdict-quality gate green. The only remaining action is the intentionally-out-of-code GitHub branch-protection toggle, which is fully documented for the maintainer per locked decision D-01 and is not a code deliverable of this phase.

---

_Verified: 2026-07-20_
_Verifier: Claude (gsd-verifier)_
