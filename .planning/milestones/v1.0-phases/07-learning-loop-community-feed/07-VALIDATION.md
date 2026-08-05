---
phase: 7
slug: learning-loop-community-feed
status: draft
nyquist_compliant: false
wave_0_complete: false
created: 2026-07-23
---

# Phase 7 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.
> Detailed validation architecture (per-behavior test design) lives in `07-RESEARCH.md` §Validation Architecture.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Plain-Python standalone test scripts (no pytest dependency), run via the `py` (3.14) launcher |
| **Config file** | none — each `tests/test_*.py` is self-contained (sys.path insert + `FRAUDSAFE_DATA_DIR` tempdir isolation) |
| **Quick run command** | `py tests/<the-task's-test>.py` (e.g. corroboration / promotion / community-feed) |
| **Full suite command** | `py tests/eval_harness.py && py tests/test_detection.py && py tests/test_verdict_quality.py && py tools/fit_calibration.py --check && py tests/<new phase-7 tests>.py` |
| **Estimated runtime** | ~30–60 seconds (eval_harness dominates) |

---

## Sampling Rate

- **After every task commit:** Run the task's own `py tests/<file>.py`
- **After every plan wave:** Run the full suite (incl. `eval_harness.py` — must stay PASS / byte-identical)
- **Before `/gsd:verify-work`:** Full suite must be green; `eval_harness` PASS (FPR ≤4%/lang, critical recall ≥95%)
- **Max feedback latency:** ~60 seconds

---

## Per-Task Verification Map

> Back-filled during execution (per-plan), the same pattern used for `06-VALIDATION.md`.
> Test design per behavior is specified in `07-RESEARCH.md` §Validation Architecture.

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| _(back-filled from plans)_ | | | LEARN-02..05 | T-07-* | see RESEARCH §Validation Architecture | unit | `py tests/…` | W0 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

Anticipated (exact names finalized by the planner — no framework install; plain-Python, run via `py`):
- [ ] Corroboration test — k=5 distinct-device gate; a single device reporting 5× counts once; all indicator types gated (LEARN-03)
- [ ] Promotion test — `promote` refuses + reverts on an eval_harness FPR regression; `rollback` restores the prior version (LEARN-02)
- [ ] Community-feed test — no raw text stored (salted hashes only); a trend surfaces only at ≥k=5; "not enough data yet" below k; honest freshness (LEARN-04/05)

*The sacred `tests/eval_harness.py` is NOT modified — it is the promotion gate and must stay byte-identical.*

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| Human `promote` confirmation | LEARN-02 | Promotion is deliberately human-gated (no auto-ship, D-03) | Operator runs the promote CLI, reviews the candidate delta + eval result, confirms; verify a versioned entry + a revertable prior version exist |
| Live feed on real beta traffic | LEARN-04 | Needs ≥5 distinct real devices to cross k | After deploy, confirm the feed shows "not enough data yet" until ≥5 distinct reporters, then real family/tactic counts with freshness |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 60s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
