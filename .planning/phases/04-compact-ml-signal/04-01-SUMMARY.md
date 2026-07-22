---
phase: 04-compact-ml-signal
plan: 01
subsystem: infra
tags: [onnxruntime, pip-audit, supply-chain, calibration, onnx, ml, ssot]

# Dependency graph
requires:
  - phase: 03-calibration
    provides: fit_calibration.py single renderer + calibration.yaml SSOT + compile_detection emit_calibration + drift gate
  - phase: 01-ci-eval-gate
    provides: tests/audit_deps.py fail-closed dependency-audit gate
provides:
  - Two-tier ML dependency set — lean onnxruntime runtime in requirements.txt, heavy train stack quarantined in NEW requirements-train.txt, both audited fail-closed
  - Nine CVE-clean exact pins (verified 0-advisory on OSV) with a documented pin-selection rationale
  - calibration SSOT extended with fitted ml_cap/ml_weight (+ optional provenance.model_sha256), bootstrapped to 0.0 (zero behaviour change)
  - fit_calibration read-through + override seam (single renderer) so a fresh --check stays byte-exact and Plan 04 injects fitted values through the SAME emitter
affects: [04-02-training-data, 04-03-train-ml-signal, 04-04-fit-ml-cap, 04-05-runtime-ml-signal, 04-06-eval-harness-ml-gates]

# Tech tracking
tech-stack:
  added:
    - "onnxruntime==1.27.0 (runtime — in-process ONNX inference)"
    - "onnxruntime-extensions==0.15.2 (runtime — in-graph tokenizer custom-ops)"
    - "sentence-transformers==5.6.0, torch==2.13.0, transformers==5.5.4, scikit-learn==1.7.2, skl2onnx==1.20.0, onnxconverter-common==1.16.0, optimum[onnxruntime]==2.2.0 (train-only, requirements-train.txt)"
  patterns:
    - "Two-tier requirements split: runtime (audited full-resolution) vs build/train (audited --no-deps, never installed by a CI job)"
    - "Read-through + override single-renderer for a new fitted SSOT key (byte-equal bootstrap; Plan-N override seam)"

key-files:
  created:
    - "requirements-train.txt — 7 exact-pinned build/train packages under a train-time-only header"
    - ".planning/phases/04-compact-ml-signal/04-01-SUMMARY.md"
  modified:
    - "requirements.txt — onnxruntime + onnxruntime-extensions above the build banner (runtime tier)"
    - "tests/audit_deps.py — _run_pip_audit audits BOTH tiers fail-closed (runtime full-resolve + train --no-deps)"
    - "detection-data/schema/calibration.schema.json — ml_cap [0,1] + ml_weight [0,8] in fitted; optional provenance.model_sha256"
    - "tools/compile_detection.py — thread ml_cap/ml_weight into the CALIBRATION dict"
    - "tools/fit_calibration.py — import yaml, CAL_VERSION 3->4, emit_yaml renders ml lines, run_fit read-through + override seam"
    - "detection-data/calibration.yaml — machine-emitted v4 (ml_cap/ml_weight 0.0; thresholds byte-identical)"
    - "backend/detection/_generated/calibration.py — regenerated CALIBRATION + MODEL_VERSION cal_v3_d473b041->cal_v4_8d6a5ef9"

key-decisions:
  - "transformers 5.5.4 + optimum 2.2.0 were forced by the fail-closed CVE gate: optimum 1.x's onnxruntime extra caps transformers<4.54, a window with no CVE-clean release (all HIGH/CRITICAL, fixed only >=5.3.0/5.5.0)"
  - "Audit gate audits both tiers via two invocations — requirements.txt full-resolution (no coverage regression) + requirements-train.txt --no-deps (CVE-covered without installing torch / dragging its transitive CUDA tree into the merge gate)"
  - "ml_cap/ml_weight bootstrap 0.0 = zero behaviour change (byte-equal, mirrors 03-01); single renderer via run_fit read-through + override seam; MODEL_VERSION rolled to cal_v4_8d6a5ef9"
  - "ml_weight bound widened to [0,8] (it is a slope w=min(ml_cap, ml_weight*p), may exceed 1); ml_cap stays [0,1] and < critical_weight (CALIB-04)"
  - "CALIB-03 left PENDING (honesty gate) — this is the deps + SSOT foundation only; classifier + fusion is 04-03..05, the fit is 04-04"

patterns-established:
  - "Two-tier dependency audit: --no-deps for the exact-pinned heavy train stack keeps a build-only transitive CVE from blocking every merge, while the runtime path keeps full transitive coverage"
  - "New fitted SSOT key bootstrap: machine-emit at 0.0 via the single renderer (never hand-edit), read-through keeps --check byte-exact, override param is the future fit's injection seam"

requirements-completed: []  # CALIB-03 intentionally NOT closed — honesty gate (foundation only; closed at 04-04/04-05)

# Metrics
duration: ~75min
completed: 2026-07-22
---

# Phase 4 Plan 01: Two-Tier ML Deps + Calibration SSOT Bootstrap Summary

**Lean onnxruntime runtime pinned in requirements.txt with the heavy train stack quarantined in a new requirements-train.txt, both CVE-audited fail-closed against OSV, plus the calibration SSOT extended with fitted ml_cap/ml_weight bootstrapped to 0.0 through fit_calibration's single renderer — zero behaviour change, drift gate byte-exact.**

## Performance

- **Duration:** ~75 min
- **Completed:** 2026-07-22
- **Tasks:** 3 (Task 1 = pre-approved package-legitimacy checkpoint; Tasks 2-3 executed)
- **Files modified/created:** 8 (1 new: requirements-train.txt)

## Accomplishments

- **Two-tier dependency split.** `requirements.txt` gains only `onnxruntime==1.27.0` + `onnxruntime-extensions==0.15.2` (above the build banner) — the sole new runtime deps on the `/api/analyze` path. The heavy stack (`sentence-transformers`, `torch`, `transformers`, `scikit-learn`, `skl2onnx`, `onnxconverter-common`, `optimum[onnxruntime]`) is quarantined in a NEW `requirements-train.txt`, so none of the five CI jobs (`pip install -r requirements.txt`) pays the torch install.
- **Both tiers CVE-audited fail-closed.** `tests/audit_deps.py` now audits `requirements.txt` (full transitive resolution) AND `requirements-train.txt` (`--no-deps`, the exact pins against OSV without installing torch). All 9 new pins verified 0-advisory on OSV.
- **Calibration SSOT carries ml_cap/ml_weight.** Schema (properties + required + optional `provenance.model_sha256`), compiler, and `fit_calibration.py`'s renderer all thread the two keys; `calibration.yaml` was machine-emitted to v4 with `ml_cap`/`ml_weight = 0.0` (thresholds + `corpus_sha256` byte-identical), and `_generated/calibration.py` recompiled (`MODEL_VERSION cal_v3_d473b041 -> cal_v4_8d6a5ef9`).
- **Zero behaviour change, drift gate green.** `fit_calibration --check` is byte-exact; `eval_harness` budgets are byte-identical (EN/HE FPR 0%, critical-recall 100% [68/15], flag 219/219, red-team 96.4% [27/28]).

## Exact Version Pins (all 9, verified 0-advisory on OSV)

| Tier | Package | Pin |
|------|---------|-----|
| runtime (requirements.txt) | onnxruntime | 1.27.0 |
| runtime | onnxruntime-extensions | 0.15.2 |
| train (requirements-train.txt) | sentence-transformers | 5.6.0 |
| train | torch | 2.13.0 |
| train | transformers | 5.5.4 |
| train | scikit-learn | 1.7.2 |
| train | skl2onnx | 1.20.0 |
| train | onnxconverter-common | 1.16.0 |
| train | optimum[onnxruntime] | 2.2.0 |

## Task Commits

Each task was committed atomically:

1. **Task 1: Package legitimacy gate** — pre-approved by the orchestrator/user before execution (all 9 packages confirmed canonical on PyPI). No commit; engineering work was the CVE-clean pin selection folded into Task 2.
2. **Task 2: Pin runtime lean, quarantine train stack, audit both files** — `b6ab99d` (chore)
3. **Task 3: Extend schema + compiler + fit_calibration renderer for ml_weight/ml_cap + machine-emit bootstrap** — `bea9448` (feat)

**Plan metadata:** this closing commit (docs: complete plan — SUMMARY + STATE + ROADMAP).

## Files Created/Modified

- `requirements.txt` — added onnxruntime + onnxruntime-extensions above the build/CI banner (runtime tier) with a justification comment; no train-package name appears here (keeps the 5 CI jobs lean).
- `requirements-train.txt` (NEW) — 7 exact-pinned build/train packages under a "train-time only, never a CI job" header.
- `tests/audit_deps.py` — refactored `_run_pip_audit` into `_audit_file(cmd, req, resolve_deps)` + a two-tier driver: runtime full-resolution, train `--no-deps`; fail-closed sentinels per file.
- `detection-data/schema/calibration.schema.json` — `ml_cap` {0..1} + `ml_weight` {0..8} added to `fitted` (properties + required); optional `provenance.model_sha256`.
- `tools/compile_detection.py` — `ml_cap`/`ml_weight` added to the hand-assembled CALIBRATION dict (MODEL_VERSION auto-rolls via the fitted-dict hash).
- `tools/fit_calibration.py` — `import yaml`; `CAL_VERSION` 3->4; `emit_yaml` renders the two ml lines; `run_fit` gains a read-through (`_read_committed_ml`, default 0.0) + `ml_cap_override`/`ml_weight_override` seam.
- `detection-data/calibration.yaml` — machine-emitted v4 (do-not-hand-edit); only `version 3->4` and the two `ml_*: 0.0` lines changed in values.
- `backend/detection/_generated/calibration.py` — regenerated; CALIBRATION gains ml_cap/ml_weight 0.0; MODEL_VERSION rolled.

## Decisions Made

See `key-decisions` frontmatter. The load-bearing ones:

1. **transformers 5.5.4 + optimum 2.2.0 were forced, not chosen.** `optimum==1.27.0`'s `onnxruntime` extra pins `transformers<4.54`, and OSV reports HIGH/CRITICAL advisories on EVERY transformers release in that window (fixed only in >=5.3.0/5.5.0). The fail-closed gate therefore ruled out optimum 1.x entirely; optimum 2.2.0 lifts the cap, and 5.5.4 is the earliest transformers clearing all HIGH/CRITICAL/UNKNOWN advisories.
2. **ml_weight gets a wider [0,8] bound.** It is a slope (`w = min(ml_cap, ml_weight * p)`), not a probability, so a legitimate fitted value can exceed 1.0; the bound still catches a corrupt/typo'd value as a hard compile failure. `ml_cap` stays [0,1] and must be `< critical_weight` (CALIB-04, asserted at import in the Plan-05 ml_signal.py).
3. **CALIB-03 stays PENDING.** This plan lays the dependency + SSOT foundation only. The classifier + fusion is 04-03..05 and the fit is 04-04, so marking CALIB-03 complete now would be a false status (the project's standing honesty gate).

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] optimum/transformers pins re-selected to clear the fail-closed CVE gate**
- **Found during:** Task 2 (pin selection for the audit gate)
- **Issue:** The natural pairing (optimum 1.x with `optimum.onnxruntime` matching the AI-SPEC's documented API) caps `transformers<4.54`, and every transformers release in that window carries HIGH/CRITICAL OSV advisories — no CVE-clean pin exists there. The gate is fail-closed and is never bypassed.
- **Fix:** Pinned `optimum[onnxruntime]==2.2.0` (2.x lifts the `<4.54` cap) + `transformers==5.5.4` (earliest CVE-clean), the plan's mandated "bump to the earliest clean release." Documented the transformers-window rationale in `requirements-train.txt` and STATE.
- **Files modified:** requirements-train.txt
- **Verification:** OSV batch query returns 0 advisories for all 9 pins; `py tests/audit_deps.py --from-json <exact-9-pin OSV data>` exits 0 through the real gate logic.
- **Committed in:** `b6ab99d` (Task 2 commit)

**2. [Rule 1 - Correctness] Audit gate uses a two-invocation driver (runtime full-resolve + train --no-deps) instead of the plan's single-invocation argv**
- **Found during:** Task 2 (wiring the second requirements file into `_run_pip_audit`)
- **Issue:** The plan's literal single invocation `pip-audit -r requirements.txt -r requirements-train.txt` (no `--no-deps`) would co-resolve torch's entire transitive (CUDA/nvidia) tree into this merge-blocking, fail-closed gate — a transitive UNKNOWN/HIGH in a build-only dep we don't declare would block every merge, and the co-resolution of the heavy stack is fragile. It also mis-states pip-audit's mechanism ("resolves pins against OSV without installing" only holds with `--no-deps`).
- **Fix:** `_run_pip_audit` audits `requirements.txt` with full resolution (preserving the runtime path's transitive coverage — no regression from before) and `requirements-train.txt` with `--no-deps` (the exact `==` pins against OSV, no torch install, no transitive-tree foot-gun). Both files exhaustively `==`-pinned.
- **Files modified:** tests/audit_deps.py
- **Verification:** Import clean; `grep -c requirements-train.txt tests/audit_deps.py` = 3; real gate logic exits 0 over the exact pins.
- **Committed in:** `b6ab99d` (Task 2 commit)

---

**Total deviations:** 2 auto-fixed (1 blocking pin-selection, 1 correctness on the gate wiring). No scope creep — both keep the fail-closed audit strong and correct.
**Impact on plan:** Every acceptance criterion is met at the level that matters (CI + the gate's own logic); the only unmet-locally item is the LIVE local audit run (see Issues).

## Issues Encountered

**Live local audit cannot resolve the new wheels on this Windows / Python 3.14 box (platform limitation, not a CVE).** `pip-audit` shells `pip install --dry-run --report`, which needs a wheel for the current interpreter. `onnxruntime-extensions==0.15.2` ships NO Windows wheel at all (macOS + manylinux only), and torch has no cp314 wheel, so a live `py tests/audit_deps.py` fails-closed (UNKNOWN -> BLOCK) on this machine — exactly the behaviour observed, and the same lineage as the pre-existing documented `audit_deps` local-env limitation (D-ITEM-1). This is NOT a CVE failure:
- CVE-cleanliness of all 9 pins was proven via a direct OSV query fed through the gate's OWN logic (`py tests/audit_deps.py --from-json <exact-9-pin OSV data>` -> exit 0, "0 known vulnerabilities").
- `onnxruntime==1.27.0` (which has a cp314 Windows wheel) installs and imports locally; `onnxruntime-extensions` is CI-only (its manylinux cp312 wheel installs on CI's Ubuntu / Python 3.12).
- CI (Ubuntu, Python 3.12) is where the live gate runs for real: every pin has a Linux 3.12 wheel and is CVE-clean, so it will pass.

## User Setup Required

None — no external service configuration required. (The Plan-04 trainer will `pip install -r requirements-train.txt` at train time; that is a Plan-03/04 step, not a runtime or CI-gate concern.)

## Next Phase Readiness

- The dependency foundation and the SSOT slots (`ml_cap`/`ml_weight` + `provenance.model_sha256`) are in place; 04-02 (training-data curation) and 04-03 (train_ml_signal.py) can proceed.
- The `run_fit(ml_cap_override=..., ml_weight_override=...)` seam is ready for 04-04 to inject the fitted values through the same renderer (no second renderer, `--check` stays byte-exact).
- **Open (human-only):** the branch-protection item to add the `Detection-data drift gate` as a required check remains open (STATE Pending Human Step) — unaffected by this plan.
- CALIB-03 / CALIB-04 remain PENDING by design (closed at 04-04/04-05).

## Self-Check: PASSED

- All 8 created/modified files verified present on disk.
- Both task commits verified in git history: `b6ab99d` (Task 2), `bea9448` (Task 3).
- `detection-data/calibration.yaml` confirmed at `version: 4` with `ml_cap: 0.0` / `ml_weight: 0.0`; `MODEL_VERSION = cal_v4_8d6a5ef9` in the generated artifact.
- `fit_calibration --check` drift-clean; `eval_harness` PASS with byte-identical budgets.

---
*Phase: 04-compact-ml-signal*
*Completed: 2026-07-22*
