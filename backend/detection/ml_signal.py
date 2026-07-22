"""Compact-ML scam-probability signal — the live `ml:scam_prob` fusion input (Phase 4, CALIB-03/04).

This is the RUNTIME half of the compact ML classifier: it loads the bundled, offline
`_models/ml_signal.int8.onnx` (tokenizer + int8 multilingual-e5-small embedder + sigmoid-calibrated
logistic head, all folded into ONE graph — see tools/train_ml_signal.py) and turns a message into a
single, bounded, additive `Signal` the fusion engine consumes. It runs fully in-process on CPU: no
network, no per-message call, no runtime model download (D-04 — the privacy + latency model).

DELIBERATE DIVERGENCE from url_intel.py's "every finding becomes a human-readable Signal": this
module emits EMPTY evidence (text_en/text_he = ""). The ML moves the SCORE only; the shown reason
ALWAYS stays a rule token (GATE-03 evidence-grounding). The orchestrator's evidence loop skips the
empty line, so no model score or "ml:" jargon can ever reach a user.

BOUNDED — model-alone DANGER is structurally impossible (CALIB-04). The fused weight is
`min(_ML_CAP, _ML_WEIGHT * max(0, p - _ML_ONSET))`, and `_ML_CAP < critical_weight` is asserted at
IMPORT (mirrors engine.py's `struct:prize_call_to_claim` guard). So a message firing only
`ml:scam_prob` fuses to a confidence below the critical floor -> it can independently lift to
CAUTION but can NEVER floor DANGER without a corroborating explainable rule.

THE ONSET HINGE (`_ML_ONSET`) — byte-identical to tools/train_ml_signal.ML_ONSET. The model
contributes NOTHING until it is highly confident (p > 0.85); below that the weight is 0. This is
load-bearing, not a tunable nicety: the fitted caution_t sits at the zero-headroom benign
fused-score ceiling, so a bare linear contribution would tip near-ceiling benign over caution and
breach the FPR budget. Gating to the high-P region (where no benign hard-negative scores) is what
lets the signal be additive at all (see 04-04-SUMMARY). `_PREFIX` + the `_MAX` truncation are the
other shared-with-train constants; together they are the fit/serve-skew guard (the pooling +
L2-normalize live INSIDE the graph and cannot drift).

GRACEFUL DEGRADATION (D-04 — never block). The onnxruntime imports are GUARDED behind an
availability sentinel (mirrors backend/security.py's cryptography guard): if the runtime dep is
absent the module still imports and every entry point returns None/[] — engine.py's plain
`from . import ml_signal` can never crash the app. On ANY model-load failure, inference error,
timeout, or a NaN/inf/out-of-range head output (the probability-validity gate), `signal()` returns
`[]` and the caller proceeds rules-only. The engine never blocks on this layer.

Runtime leanness: this module imports ONLY onnxruntime(+extensions) + numpy — never
torch/transformers/sklearn/skl2onnx (the heavy train stack stays in tools/, verified by
tests/test_ml_signal.py's import-isolation check).
"""
from __future__ import annotations

import logging
import math
from pathlib import Path

import numpy as np

from ..schema import Signal
from ._generated.calibration import CALIBRATION, MODEL_VERSION

# ---- guarded optional runtime import (D-04 — degrade, never crash the app) ----
# Mirrors backend/security.py:27-32 (the cryptography guard). engine.py does a PLAIN
# `from . import ml_signal`, so an unguarded ImportError here would crash the whole app instead of
# degrading to rules-only. When onnxruntime(+extensions) is absent, `_ORT_OK` is False and every
# entry point short-circuits to None/[] with no session build.
try:
    import onnxruntime as ort
    from onnxruntime_extensions import get_library_path
    _ORT_OK = True
except ImportError:  # pragma: no cover - exercised via import-block in tests/test_ml_signal.py
    ort = None
    get_library_path = None
    _ORT_OK = False

_log = logging.getLogger("fraudsafe.ml_signal")

# ---- shared-with-train preprocessing constants (the fit/serve-skew contract) ----
# These MUST match tools/train_ml_signal.py byte-for-byte; tests/test_ml_signal.py asserts the
# equalities (_MAX == engine.ENGINE_MAX_CONTENT, _ML_ONSET == train's ML_ONSET) so they cannot drift.
_PREFIX = "query: "        # e5 linear-probing prefix — applied at SERVE, matching TRAIN
_MAX = 4_000               # == engine.ENGINE_MAX_CONTENT: the SAME text the rules scan
_ML_ONSET = 0.85           # == tools/train_ml_signal.ML_ONSET: the onset hinge (contribute above this p)

# ---- the fitted, bounded, versioned fusion parameters (from the drift-gated SSOT) ----
_ML_CAP = CALIBRATION["ml_cap"]        # fitted on the leakage-safe holdout (D-01/CALIB-04)
_ML_WEIGHT = CALIBRATION["ml_weight"]  # fitted P(scam)->contribution slope (through the onset hinge)
assert _ML_CAP < CALIBRATION["critical_weight"], \
    "ml:scam_prob must stay below the critical floor (CALIB-04: no model-alone DANGER)"

# Package-relative (NOT a CWD-relative literal — that breaks under uvicorn/pytest/Render).
_MODEL_PATH = Path(__file__).resolve().parent / "_models" / "ml_signal.int8.onnx"

_SESS = None            # the one ORT session, loaded once (like adaptive.MODEL) — never per request
_drops = 0              # count of probability-validity drops (a model-health signal; NEVER user-facing)


def _session() -> "ort.InferenceSession":
    """Lazily build the singleton ONNX Runtime session: register the onnxruntime-extensions
    custom-op library (the in-graph SentencePiece tokenizer), bound to a single CPU thread so one
    inference can't starve the sync workers (the F2 GIL lesson). Loaded ONCE, offline."""
    global _SESS
    if _SESS is None:
        so = ort.SessionOptions()
        so.register_custom_ops_library(get_library_path())
        so.intra_op_num_threads = 1
        _SESS = ort.InferenceSession(str(_MODEL_PATH), sess_options=so,
                                     providers=["CPUExecutionProvider"])
    return _SESS


def scam_prob(text: str) -> float | None:
    """Calibrated P(scam) in [0,1], or None on ANY failure -> the caller degrades to rules-only.

    Preprocessing is byte-identical to train: the "query: " prefix + `_MAX` truncation (the pooling
    + L2-normalize are folded into the graph). The probability-validity gate rejects NaN/inf/
    out-of-range head outputs (a corrupt/badly-quantized head fused via noisy-OR would poison every
    verdict) — the classical analog of "the LLM must emit valid JSON or drop it"."""
    global _drops
    if not _ORT_OK:
        return None                                          # runtime dep absent -> rules-only (D-04)
    try:
        s = _PREFIX + (text or "")[:_MAX]
        out = _session().run(None, {"text": np.array([s])})  # tokenizer+embedder+head folded
        p = float(out[-1][0][1])                             # positive-class column (zipmap off)
        if math.isnan(p) or math.isinf(p) or not (0.0 <= p <= 1.0):
            _drops += 1
            _log.debug("ml:scam_prob dropped invalid score %r (model=%s, drops=%d)",
                       p, MODEL_VERSION, _drops)             # never surfaced to the user
            return None
        return p
    except Exception:
        return None                                          # D-04: NEVER block; fall to rules


def signal(text: str) -> list[Signal]:
    """The one public aggregator the engine calls once: a single bounded, EMPTY-evidence
    `ml:scam_prob` Signal, or `[]` on any failure / below-onset / non-positive weight.

    Bounded weight = min(_ML_CAP, _ML_WEIGHT * max(0, p - _ML_ONSET)) — the SAME onset hinge the cap
    was fitted against (tools/train_ml_signal._ml_fused_weight), so serve cannot skew from fit."""
    p = scam_prob(text)
    if p is None:
        return []
    w = min(_ML_CAP, _ML_WEIGHT * max(0.0, p - _ML_ONSET))
    if w <= 0.0:
        return []                                            # below the onset -> the model stays silent
    # EMPTY evidence (GATE-03): the orchestrator's evidence loop skips the empty line, so the ML
    # moves the score only — the shown reason stays a rule token.
    return [Signal(detector="ml:scam_prob", weight=round(w, 3), text_en="", text_he="")]
