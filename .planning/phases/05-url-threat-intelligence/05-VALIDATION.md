---
phase: 05
slug: url-threat-intelligence
status: draft
nyquist_compliant: false
wave_0_complete: false
created: 2026-07-22
---

# Phase 05 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.
> Populated from `05-RESEARCH.md` §Validation Architecture. Task IDs are assigned by the planner;
> the requirement→test targets below are fixed.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Plain-Python test scripts (no `pytest` dep in `requirements.txt`); runnable standalone or via pytest |
| **Config file** | none — scripts self-bootstrap `FRAUDSAFE_DATA_DIR` to a tempdir + pop `ANTHROPIC_API_KEY` (see `eval_harness.py`) |
| **Quick run command** | `py tests/test_detection.py` |
| **Full suite command** | `py tests/eval_harness.py && py tests/test_detection.py && py tests/test_verdict_quality.py && py tools/compile_detection.py && py tools/fit_calibration.py --check` |
| **Estimated runtime** | quick ~5 s · full suite ~60 s (estimate — refine after Wave 0) |

---

## Sampling Rate

- **After every task commit:** Run `py tests/test_detection.py` + the new `test_feed_intel.py` / `test_feed_bundle.py`
- **After every plan wave:** Run the full suite (eval_harness + detection + verdict_quality + compile + fit `--check`)
- **Before `/gsd:verify-work`:** Full suite must be green — **the FPR ≤4%/lang budget is never a knob** (governing invariant)
- **Max feedback latency:** ~60 seconds

---

## Per-Task Verification Map

> Task IDs (`05-NN-NN`), Plan, and Wave are assigned by the planner. Requirement, Test Type,
> Automated Command, and File-Exists are fixed by research and MUST be preserved.

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| planner | — | — | URL-02 | T-05 tamper/rollback | Ed25519 sign→verify round-trips; tampered bundle fails verify; lower/equal version refused (downgrade) | unit | `py tests/test_feed_bundle.py` | ❌ W0 | ⬜ pending |
| planner | — | — | URL-02 | T-05 never-block | Verdict path reads in-memory cache only — no file read / no network (monkeypatch open/httpx to raise) | unit | `py tests/test_feed_intel.py::never_block` | ❌ W0 | ⬜ pending |
| planner | — | — | URL-03 | T-05 feed-poison | Lone fresh feed hit → ≤ CAUTION (never DANGER); import-time assert `feed_weight < critical_weight` | unit | `py tests/test_feed_intel.py::sub_critical` | ❌ W0 | ⬜ pending |
| planner | — | — | URL-03 | — | Feed hit on shortener/CDN/shared host is capped; allowlisted host is suppressed (SAFE) | unit | `py tests/test_feed_intel.py::sharedhost_and_allowlist` | ❌ W0 | ⬜ pending |
| planner | — | — | URL-03 | — | Feed hit + corroborating rule signal → DANGER (intended escalation still works) | unit | `py tests/test_feed_intel.py::corroborated_escalates` | ❌ W0 | ⬜ pending |
| planner | — | — | D-06 | — | Decay: weight halves at the half-life, zero past max-age | unit | `py tests/test_feed_intel.py::decay` | ❌ W0 | ⬜ pending |
| planner | — | — | URL-04 | T-05 RDAP-DoS | RDAP young-domain fires on `.xyz`/`.top`; **`.il` returns no signal and does not raise**; timeout returns `[]` | unit | `py tests/test_rdap_intel.py` | ❌ W0 | ⬜ pending |
| planner | — | — | URL-05 | — | `NOTICE` contains a license summary block for every integrated feed (machine-check, mirrors `test_landscape_coverage.py`) | unit | `py tests/test_feed_licenses.py` | ❌ W0 | ⬜ pending |
| planner | — | — | all | — | FPR ≤ 4% EN & HE, critical recall ≥ 95% still hold with the feed layer live (additive, gated) | integration | `py tests/eval_harness.py` | ✅ extend | ⬜ pending |
| planner | — | — | D-06 | — | New `calibration.yaml` feed keys are schema-valid + drift-gated (byte-identical `--check`) | integration | `py tools/fit_calibration.py --check` | ✅ extend | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

- [ ] `tests/test_feed_intel.py` — sub-critical weight, decay, shared-host cap, allowlist, never-block, corroboration (URL-02/03)
- [ ] `tests/test_feed_bundle.py` — Ed25519 sign/verify, tamper detection, downgrade refusal (URL-02)
- [ ] `tests/test_rdap_intel.py` — gTLD hit, `.il` no-signal-no-raise, timeout fallback (URL-04)
- [ ] `tests/test_feed_licenses.py` — `NOTICE` has a summary per integrated feed (URL-05)
- [ ] `detection-data/calibration.yaml` + `schema/calibration.schema.json` — add `feed_weight`, `feed_half_life_days`, `feed_max_age_days`, `feed_sharedhost_cap`, `rdap_weight`, `rdap_young_days` under `fitted:` (drift-gated)
- [ ] `detection-data/indicators.yaml` — `shared_hosts` + `high_trust_allowlist` lists (DATA → reaches the JS engine)
- [ ] `whodap==0.1.16` in `requirements.txt` — **behind the package-legitimacy `checkpoint:human-verify` (slopcheck + fail-closed pip-audit)**

*(Existing eval_harness/drift-gate infra is reused; the gaps above are the net-new test surface.)*

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| `whodap` package legitimacy | URL-04 | slopcheck could not run on 3.14 (installed to 3.12); package is `[ASSUMED]` | Run slopcheck + `py tests/audit_deps.py` against `whodap==0.1.16`; approve the `checkpoint:human-verify` before the dep lands |
| URLhaus free Auth-Key fair-use | URL-01/URL-05 | Ops/business confirmation of server-side fetch volume vs the free tier | Confirm the free Auth-Key tier covers FraudSafe's refresh cadence (CC0 redistribution right is unaffected either way) |

*All engine behaviors have automated verification; the two rows above are external/ops confirmations.*

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 60s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
