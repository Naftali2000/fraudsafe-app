"""Calibration gates for CALIB-01 / CALIB-02 (the fitted fusion operating point).

This file is the behavioural half of the calibration SSOT — it proves the values in
detection-data/calibration.yaml are genuinely fitted, versioned, reproducible, and did
not quietly break detection when they moved off the bootstrap:

  • test_no_shadow_thresholds     — orchestrator.py carries NO DANGER_T / CAUTION_T /
    CRITICAL_WEIGHT constant; the three thresholds are read from the compiled
    _generated/calibration.py (CALIB-01, no hand-maintained shadow constant).
  • test_drift_determinism        — re-running tools/fit_calibration.py --check on the
    committed corpus re-emits a byte-identical calibration.yaml (fail-closed on drift).
    corpus -> yaml reproducibility, distinct from the compiler's yaml -> py drift gate.
  • test_version_stamping         — a representative analyze() verdict carries non-null
    ruleset_version + model_version, deterministic across two identical calls (CALIB-02).
  • test_fit_set_budget          — EN & HE FPR <= 4% and critical-family recall >= 95%
    on the leakage-safe FIT SET (the ship-gate half — the budget is a hard constraint).
  • test_behavioural_diff_non_regressing — the equivalence proof (handoff lesson #2).
    Aggregate metrics can't prove a scoring change is safe, so this diffs every corpus
    case's risk_level BEFORE (bootstrap 0.30/0.62/0.40) vs AFTER (the fitted thresholds)
    and asserts the diff is NON-REGRESSING: no scam that was flagged (caution/danger)
    becomes safe, and benign flips stay within the FPR budget.

Dual-entry, plain-assert (no pytest dependency), mirroring tests/test_corpus.py: each
check is an individually-invokable test_*() that raises on failure, and run() aggregates
them for one pass/fail.

Run:  py tests/test_calibration.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

# Hermetic + offline, BEFORE importing the engine (mirror tests/eval_harness.py): a fresh
# data dir means the adaptive model starts empty (deterministic), and popping the API key
# forces the offline path — the same path the harness, the fitter and the device take.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-testcal-")
os.environ.pop("ANTHROPIC_API_KEY", None)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from backend.schema import AnalyzeRequest                            # noqa: E402
from backend.detection import orchestrator                          # noqa: E402
from backend.detection.orchestrator import analyze, score           # noqa: E402
from backend.detection._generated.calibration import (              # noqa: E402
    CALIBRATION, RULESET_VERSION, MODEL_VERSION)
from tools.campaign_split import campaigns, split                   # noqa: E402
from tests.corpus import all_cases                                  # noqa: E402

# The budget (identical to tests/eval_harness.py — the same numbers gate here).
MAX_FPR = 0.04
MIN_CRIT_RECALL = 0.95
# The pre-fit hand-tuned constants, the BEFORE side of the behavioural diff.
BOOTSTRAP = {"caution_t": 0.30, "danger_t": 0.62, "critical_weight": 0.40}
LANGS = ("en", "he")

_SCORED: list[dict] | None = None


def _level(conf: float, max_weight: float, caution_t: float, danger_t: float,
           critical_weight: float) -> str:
    """The offline form of orchestrator._risk_level + the critical floor (>=). This is
    the exact mapping analyze() applies on the offline path; test_behavioural_diff
    asserts it reproduces the live risk_level case-for-case."""
    if max_weight >= critical_weight:
        return "danger"
    if conf >= danger_t:
        return "danger"
    if conf >= caution_t:
        return "caution"
    return "safe"


def _scored() -> list[dict]:
    """Score every corpus case ONCE through the shared seam, in corpus order (matching
    eval_harness so the adaptive/conversation state evolves identically). Cached."""
    global _SCORED
    if _SCORED is None:
        rows = []
        for c in all_cases():
            v = analyze(AnalyzeRequest(channel=c["channel"], content=c["text"], sender=c["sender"]))
            conf, _critical = score(v.signals)              # shared fusion seam, not re-derived
            rows.append({
                "label": c["label"], "critical": c["critical"],
                "lang": c["lang"] if c["lang"] in LANGS else "en",
                "conf": round(conf, 3),
                "max_weight": round(max((s.weight for s in v.signals), default=0.0), 3),
                "risk_level": v.risk_level,
            })
        _SCORED = rows
    return _SCORED


# ---- CALIB-01: no shadow constant -----------------------------------------

def test_no_shadow_thresholds() -> None:
    for name in ("DANGER_T", "CAUTION_T", "CRITICAL_WEIGHT"):
        assert not hasattr(orchestrator, name), (
            f"orchestrator.{name} still exists — a hand-tuned shadow constant defeats "
            "CALIB-01. The three thresholds must be read from _generated/calibration.py.")
    assert orchestrator.CALIBRATION is CALIBRATION, (
        "orchestrator does not read the compiled CALIBRATION object")
    for key in ("caution_t", "danger_t", "critical_weight"):
        assert key in CALIBRATION and 0.0 <= CALIBRATION[key] <= 1.0, (
            f"CALIBRATION[{key!r}] missing or out of [0,1]")


# ---- CALIB-01: the fit is reproducible from the committed corpus ----------

def test_drift_determinism() -> None:
    """Re-fit --check must exit 0: a fresh fit on the committed corpus re-emits a
    byte-identical calibration.yaml. This is the corpus->yaml reproducibility gate,
    distinct from (and stronger than) the compiler's yaml->py drift gate."""
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "fit_calibration.py"), "--check"],
        cwd=str(ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, (
        "fit_calibration.py --check reported calibration drift (the committed values are "
        f"not reproducible from the committed corpus):\n{proc.stdout}\n{proc.stderr}")


# ---- CALIB-02: every verdict is version-stamped, deterministically --------

def test_version_stamping() -> None:
    req = AnalyzeRequest(channel="text",
                         content="Send me the one-time code you just received to verify.")
    v1 = analyze(req)
    v2 = analyze(req)
    assert v1.ruleset_version and v1.model_version, "verdict is missing a version stamp"
    assert v1.ruleset_version == v2.ruleset_version == RULESET_VERSION, "ruleset_version not deterministic"
    assert v1.model_version == v2.model_version == MODEL_VERSION, "model_version not deterministic"
    assert v1.ruleset_version.startswith("rs_") and v1.model_version.startswith("cal_v"), (
        "version stamps do not carry their content-hash prefixes (D-09)")


# ---- the ship gate (half 1): the fit-set budget ---------------------------

def test_fit_set_budget() -> None:
    """EN & HE FPR <= 4% and critical recall >= 95% on the leakage-safe FIT SET, under
    the fitted thresholds. The budget is a hard constraint (never loosened)."""
    rows = _scored()
    cases = list(all_cases())
    fit_idx = set(split(cases, campaigns(cases))["fit"])
    fit = [rows[i] for i in range(len(rows)) if i in fit_idx]
    ct, dt, cw = CALIBRATION["caution_t"], CALIBRATION["danger_t"], CALIBRATION["critical_weight"]
    for lang in LANGS:
        L = [r for r in fit if r["lang"] == lang]
        benign = [r for r in L if r["label"] == "benign"]
        crit = [r for r in L if r["critical"]]
        if benign:
            fpr = sum(_level(r["conf"], r["max_weight"], ct, dt, cw) != "safe" for r in benign) / len(benign)
            assert fpr <= MAX_FPR, f"{lang} fit-set FPR {fpr:.3f} > {MAX_FPR} — budget breached"
        if crit:
            crec = sum(_level(r["conf"], r["max_weight"], ct, dt, cw) == "danger" for r in crit) / len(crit)
            assert crec >= MIN_CRIT_RECALL, f"{lang} fit-set critical recall {crec:.3f} < {MIN_CRIT_RECALL}"


# ---- the ship gate (half 2): the per-case behavioural diff -----------------

def _diff() -> dict:
    """before_level (bootstrap thresholds) vs after_level (fitted runtime risk_level),
    per corpus case. Returns the change table + regression/flip tallies."""
    rows = _scored()
    fit = {k: CALIBRATION[k] for k in ("caution_t", "danger_t", "critical_weight")}
    changes: dict[tuple, int] = {}
    scam_unflagged = 0                       # a flagged scam becoming safe = a REGRESSION
    benign_new_fp = {l: 0 for l in LANGS}    # benign safe -> flagged (must stay within budget)
    benign_total = {l: 0 for l in LANGS}
    reproduces = True
    for r in rows:
        before = _level(r["conf"], r["max_weight"], **BOOTSTRAP)
        after = r["risk_level"]
        # the offline mapping must reproduce the live verdict under the fitted thresholds
        if _level(r["conf"], r["max_weight"], **fit) != after:
            reproduces = False
        if before != after:
            changes[(before, after)] = changes.get((before, after), 0) + 1
            if r["label"] == "scam" and before in ("caution", "danger") and after == "safe":
                scam_unflagged += 1
        if r["label"] == "benign":
            benign_total[r["lang"]] += 1
            if before == "safe" and after != "safe":
                benign_new_fp[r["lang"]] += 1
    return {"changes": changes, "scam_unflagged": scam_unflagged,
            "benign_new_fp": benign_new_fp, "benign_total": benign_total, "reproduces": reproduces}


def test_behavioural_diff_non_regressing() -> None:
    d = _diff()
    order = {"safe": 0, "caution": 1, "danger": 2}
    total = sum(d["changes"].values())
    print(f"    behavioural diff (bootstrap -> fitted): {total} case(s) changed risk_level")
    for (before, after), n in sorted(d["changes"].items()):
        arrow = "STRONGER" if order[after] > order[before] else "WEAKER"
        print(f"      {before} -> {after} [{arrow}]: {n}")
    assert d["reproduces"], (
        "the offline level mapping does not reproduce the live risk_level — the "
        "behavioural diff would be measuring the wrong thing (possible fit/serve skew)")
    assert d["scam_unflagged"] == 0, (
        f"{d['scam_unflagged']} scam(s) that were flagged under the bootstrap became SAFE "
        "under the fitted thresholds — that is a detection regression, not allowed")
    for lang in LANGS:
        nb = d["benign_total"][lang]
        if nb:
            flip_rate = d["benign_new_fp"][lang] / nb
            assert flip_rate <= MAX_FPR, (
                f"{lang} benign flips (safe -> flagged) {d['benign_new_fp'][lang]}/{nb} = "
                f"{flip_rate:.3f} exceed the {MAX_FPR} FPR budget")


# ---- dual-entry runner (mirrors tests/test_corpus.py) ---------------------
CHECKS = [
    ("no-shadow thresholds (CALIB-01)", test_no_shadow_thresholds),
    ("drift determinism — re-fit byte-identical (CALIB-01)", test_drift_determinism),
    ("version stamping deterministic (CALIB-02)", test_version_stamping),
    ("fit-set budget (EN/HE FPR<=4%, critical-recall>=95%)", test_fit_set_budget),
    ("behavioural diff non-regressing (equivalence proof)", test_behavioural_diff_non_regressing),
]


def run() -> int:
    fails: list[str] = []
    for name, check in CHECKS:
        try:
            check()
            print(f"  ok    {name}")
        except AssertionError as exc:
            fails.append(f"{name}: {exc}")
            print(f"  FAIL  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print("  x " + f)
        return 1
    print(f"\nCalibration gates OK — {len(CHECKS)} checks "
          f"(caution_t={CALIBRATION['caution_t']}, danger_t={CALIBRATION['danger_t']}, "
          f"critical_weight={CALIBRATION['critical_weight']}, model={MODEL_VERSION}).")
    return 0


if __name__ == "__main__":
    sys.exit(run())
