# Phase 1: CI Eval-Gate Enforcement - Context

**Gathered:** 2026-07-20
**Status:** Ready for planning

<domain>
## Phase Boundary

Make the false-positive safety net machine-enforced. The three detection gates (`tests/test_detection.py`, `tests/eval_harness.py`, `tests/test_verdict_quality.py`) must block every merge, the eval harness must report FPR and recall per-language (EN/HE), every DANGER/CAUTION verdict must be provably evidence-grounded, and the dependency audit must be visible and enforced on high/critical CVEs.

This phase is the scaffolding every downstream phase depends on — it does NOT change detection behavior, add ML, or touch the engine's verdicts. It only strengthens how CI measures and enforces them.

**In scope:** GATE-01, GATE-02, GATE-03, GATE-04 — CI wiring, harness per-language reporting, an evidence-grounding assertion, corpus language tagging, and the pip-audit severity change.
**Out of scope:** growing the corpus to 500 cases (Phase 3), calibration/thresholds (Phase 3), any change to detection scoring, and enabling GitHub branch protection itself (a repo-settings action documented here for the maintainer to perform).
</domain>

<decisions>
## Implementation Decisions

### GATE-01 — Merge-blocking enforcement
- **D-01:** Ship both halves. Ensure the three gates run on every `pull_request` and that a failing gate fails the check (the existing `ci.yml` already runs them on PRs — verify each is a distinct, non-swallowed step). Then **document** the exact GitHub branch-protection "required status checks" settings (which check names to mark required on `master`/`main`) in a repo doc for the maintainer to enable in Settings. Do NOT attempt to change repo settings from code.
- **D-02:** The CI job/step names must be stable and human-legible, because they are what the maintainer will select as required checks (e.g. "detection tests", "eval harness", "verdict quality").

### GATE-02 — Per-language EN/HE budgets
- **D-03:** Add an explicit `lang` field to each corpus case (e.g. `"en"` / `"he"`) rather than auto-detecting by Unicode range — mixed-script and transliterated cases must be labeled deliberately, not guessed.
- **D-04:** The harness reports FPR and critical-recall for EN and HE **independently**. Hard-gate English now (it has statistical power). Report Hebrew separately and gate it only once the HE case count is large enough to be meaningful — do not fail CI on a noisy 3-case Hebrew slice. Encode the HE-gate threshold (minimum case count before HE becomes blocking) explicitly so it flips on automatically as the corpus grows in Phase 3. This is the honest reading of pitfall #3 (multilingual quietly monolingual) without manufacturing false confidence from tiny samples.

### GATE-03 — Evidence-grounding gate
- **D-05:** Add the assertion to `tests/eval_harness.py` (not the verdict-quality test) so it runs over the whole corpus alongside FPR/recall. Every verdict at DANGER or CAUTION must carry at least one non-empty, human-readable evidence token (`Verdict.evidence` is a `list[str]` in `backend/schema.py`). A DANGER/CAUTION verdict with an empty evidence list fails the harness. This structurally enforces pitfall #5 (ML must not become the black-box reason) before the ML layer even lands.

### GATE-04 — Dependency audit severity
- **D-06:** Change `pip-audit` from `|| true` to **fail on high/critical CVEs only**; lower severities are reported but do not fail the build. This makes the audit both visible and enforced without blocking every merge on a minor transitive advisory (avoids extending the "reports, doesn't block" culture flagged in pitfall #14 while staying practical).

### Claude's Discretion
- Exact harness output format for the per-language breakdown, the mechanism for the high/critical pip-audit filter (parse `--format json` vs. a severity flag), and how the `lang` field is threaded through `tests/corpus.py`'s case tuples/helpers are left to the planner — provided the four success criteria hold.
</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Requirements & roadmap
- `.planning/REQUIREMENTS.md` — GATE-01..04 exact wording and acceptance
- `.planning/ROADMAP.md` §"Phase 1" — goal + success criteria

### Research (this milestone)
- `.planning/research/PITFALLS.md` §"Pitfall 14" — eval-gate unenforced (why this phase is first); §"Pitfall 3" — multilingual monolingual (per-language budgets); §"Pitfall 5" — ML eats explainability (evidence-grounding rationale)
- `.planning/research/SUMMARY.md` §"Roadmap Implications" — every new detection surface gets a harness budget line

### Existing code (the things this phase edits)
- `.github/workflows/ci.yml` — current CI; already runs the 3 gates on PR + push; `pip-audit` currently `|| true`
- `tests/eval_harness.py` — budgets `MAX_FPR=0.04`, `MIN_RECALL_DANGER=0.95`, `MIN_CRIT_FAMILY=0.95`, `MIN_REDTEAM=0.90`; add per-language reporting + evidence-grounding assertion here
- `tests/corpus.py` — case tuples `(text, channel, sender, family)`; add a `lang` field; `CRITICAL_FAMILIES` defined here
- `tests/test_detection.py`, `tests/test_verdict_quality.py` — the other two gates (invoked, not necessarily changed)
- `backend/schema.py` — `Verdict.evidence: list[str]` and the `Evidence` model (the token the gate checks)

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `tests/eval_harness.py` already computes FPR and per-critical-family danger recall and returns a non-zero exit on budget breach — extend its accounting with a `lang` dimension rather than writing a new harness.
- `Verdict.evidence` already exists and is populated by detectors — the evidence-grounding gate is an assertion over existing data, not a schema change.
- `.github/workflows/ci.yml` already invokes all three gates as separate steps — GATE-01 is largely "verify + name + document branch protection," not new CI plumbing.

### Established Patterns
- Tests are plain-assert, pytest-optional, run as `py tests/<name>.py`, deterministic and offline (`ANTHROPIC_API_KEY` popped, temp data dir). New checks must keep this offline/deterministic property so they run in CI unchanged.
- The harness prints a human-readable report and exits non-zero on failure — keep that contract so CI legibility is preserved.

### Integration Points
- Corpus `lang` field flows into the harness's per-language accounting; the harness stays the single place budgets live (keeps calibration in Phase 3 pointed at one file).
</code_context>

<specifics>
## Specific Ideas

- Branch-protection documentation should list the exact CI check names to mark as required, so the maintainer can enable them in one pass in GitHub Settings → Branches.
- The HE-gate threshold should be a named constant in the harness with a comment explaining it flips HE from report-only to blocking once the corpus reaches that count — so Phase 3's corpus growth automatically activates it.
</specifics>

<deferred>
## Deferred Ideas

- Growing the corpus to ≥500 cases with campaign/template-family split and time-based/novelty holdout slices → **Phase 3 (Calibration & Corpus)**. Phase 1 only adds the `lang` field and the per-language *machinery*; it does not add cases.
- Fitting fusion weights/thresholds against the harness and version-stamping verdicts → **Phase 3**.
- Cross-engine (Python↔JS) parity as a harness budget line → **Phase 10 (Offline-First)**, though the harness structure built here should leave room for it.

None of these are in Phase 1 scope — the phase stays purely about enforcement machinery over the existing corpus.
</deferred>

---

*Phase: 1-CI Eval-Gate Enforcement*
*Context gathered: 2026-07-20*
