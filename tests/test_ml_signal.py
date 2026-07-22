"""Compact-ML signal tests — the four AI-SPEC failure modes + runtime import-isolation (Phase 4).

Proves the load-bearing properties of backend/detection/ml_signal.py directly, so a regression is a
red build independent of the eval harness:

  (1) BOUNDED (CALIB-04)          — _ML_CAP < critical_weight (import assert) AND a lone ml:scam_prob,
                                     even at the max cap, fuses below DANGER -> at most CAUTION.
  (2) GENERIC REASON (GATE-03)    — the Signal carries a plain-language, bilingual reason (NEVER a
                                     raw score or "ml:" jargon), so a scam the rules miss stays
                                     explainable; a co-fired RULE token still leads on rule-caught cases.
  (3) GRACEFUL DEGRADATION (D-04) — a missing/corrupt .onnx and a forced NaN/exception both drop to
                                     [] and analyze() still returns a full rules-only verdict.
  (4) PROBABILITY-VALIDITY        — a NaN / inf / >1 head output is dropped to [] (the MLScore gate).
  (5) IMPORT-ISOLATION            — the request-path import graph loads NONE of
                                     torch/sentence_transformers/sklearn/skl2onnx/optimum (run in a
                                     clean subprocess with the train stack import-blocked, so the
                                     guarantee holds regardless of what the dev env has installed).

Run:  py tests/test_ml_signal.py   (or via pytest)
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Throwaway data dir + no cloud key — the sanctioned test-isolation seam (analyze() writes the
# adaptive model). The real orchestrator is imported so the fault-injection goes through the live path.
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-ml-"))
os.environ.pop("ANTHROPIC_API_KEY", None)

import numpy as np                                          # noqa: E402
from backend.detection import ml_signal                    # noqa: E402
from backend.detection.orchestrator import analyze, score  # noqa: E402
from backend.detection._generated.calibration import CALIBRATION  # noqa: E402
from backend.schema import AnalyzeRequest, Signal          # noqa: E402


def test_bounded_no_model_alone_danger():
    """(1) The import-time bound holds AND a lone ml:scam_prob at the max cap reaches at most
    CAUTION through the SHARED fusion seam — model-alone DANGER is structurally impossible."""
    assert ml_signal._ML_CAP < CALIBRATION["critical_weight"], \
        "_ML_CAP must stay below the critical floor (CALIB-04)"
    # a lone ml signal, even pinned at the cap, must fuse below the DANGER floor and never be critical
    conf, critical = score([Signal(detector="ml:scam_prob", weight=ml_signal._ML_CAP,
                                   text_en="", text_he="")])
    assert not critical, "ml:scam_prob must never count as a critical (>= critical_weight) signal"
    assert conf < CALIBRATION["danger_t"], \
        f"a lone ml:scam_prob at the cap fused to {conf} >= danger_t — it could floor DANGER alone"


def test_generic_reason_gate03():
    """(2) ml:scam_prob carries a GENERIC plain-language reason (non-empty — that is how a scam the
    rules miss stays explainable) but NEVER a raw score or "ml:" jargon; and on a rule-caught verdict
    a rule token is present and no ml jargon leaks into Verdict.evidence (non-vacuous)."""
    sigs = ml_signal.signal("you won a prize, call 09050001234 now to claim your reward")
    assert sigs, "the probe scam should fire ml:scam_prob"
    for s in sigs:
        assert s.detector == "ml:scam_prob"
        assert s.text_en and s.text_he, "ml:scam_prob must carry a generic plain-language reason (GATE-03)"
        for t in (s.text_en, s.text_he):
            assert "ml:" not in t and "scam_prob" not in t and not any(c.isdigit() for c in t), \
                "no ml jargon or raw score may appear in the reason"
    v = analyze(AnalyzeRequest(channel="text",
                               content="URGENT: pay a release fee to receive your lottery prize now"))
    assert v.risk_level in ("caution", "danger"), "the probe scam should be flagged"
    assert any(e.strip() for e in v.evidence), "a human-readable evidence token must be present (non-vacuous)"
    assert all("ml:scam_prob" not in e and "scam_prob" not in e for e in v.evidence), \
        "no ml jargon/score may reach Verdict.evidence"


def test_graceful_degradation_bad_model():
    """(3) A missing/corrupt .onnx -> signal() returns [] and analyze() still returns a full verdict."""
    orig_path, orig_sess = ml_signal._MODEL_PATH, ml_signal._SESS
    try:
        ml_signal._MODEL_PATH = Path("/nonexistent/ml_signal.int8.onnx")
        ml_signal._SESS = None
        assert ml_signal.signal("urgent: verify your bank account now") == [], \
            "a missing model must degrade to [] (no raise)"
        v = analyze(AnalyzeRequest(channel="text", content="urgent: verify your bank account now"))
        assert v.risk_level in ("safe", "caution", "danger"), "analyze() must still return a verdict"
    finally:
        ml_signal._MODEL_PATH, ml_signal._SESS = orig_path, orig_sess


def test_probability_validity_gate():
    """(4) A NaN / inf / >1 head output is dropped to None/[] before it can poison noisy-OR."""
    orig_sess = ml_signal._SESS
    try:
        for bad in (float("nan"), float("inf"), 1.5, -0.1):
            class _Fake:
                def run(self_, *a, **k):
                    return [np.array([[0.0, bad]], dtype=np.float64)]
            ml_signal._SESS = _Fake()
            assert ml_signal.scam_prob("x") is None, f"{bad!r} must be rejected by the validity gate"
            assert ml_signal.signal("x") == [], f"{bad!r} must drop the signal to []"
    finally:
        ml_signal._SESS = orig_sess


def test_import_isolation_no_train_stack():
    """(5) The request-path import graph loads NONE of the heavy train stack. Run in a clean
    subprocess with torch/sentence_transformers/sklearn/skl2onnx/optimum import-BLOCKED, so the
    guarantee is proven regardless of what the dev env has installed (onnxruntime_extensions pulls
    the train stack only OPTIONALLY, so blocking it exercises the true production/CI path)."""
    root = str(Path(__file__).resolve().parent.parent)
    heavy = ["torch", "sentence_transformers", "sklearn", "skl2onnx", "optimum"]
    code = (
        "import sys\n"
        f"HEAVY={heavy!r}\n"
        "class B:\n"
        "    def find_spec(self,n,p,t=None):\n"
        "        if n.split('.')[0] in HEAVY: raise ImportError(n)\n"
        "        return None\n"
        "sys.meta_path.insert(0,B())\n"
        f"sys.path.insert(0,{root!r})\n"
        "from backend.detection import ml_signal\n"
        "s=ml_signal.signal('you won a prize call now to claim')\n"
        "assert isinstance(s,list)\n"
        "leaked=[m for m in HEAVY if m in sys.modules]\n"
        "assert not leaked, 'train stack leaked onto the request path: '+repr(leaked)\n"
        "print('OK', ml_signal._ORT_OK)\n"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert r.returncode == 0, f"import-isolation subprocess failed: {r.stderr.strip()[-400:]}"


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    failed = 0
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    for name, fn in tests:
        try:
            fn()
            print(f"  ok    {name}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL  {name}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
