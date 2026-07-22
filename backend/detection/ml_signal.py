"""Compact-ML scam-probability signal — the live `ml:scam_prob` fusion input (Phase 4, CALIB-03/04).

This is the RUNTIME half of the compact ML classifier: it loads the bundled, offline
`_models/ml_signal_tfidf.onnx` (a word-TF-IDF vectorizer + sigmoid-calibrated logistic head, exported
by skl2onnx into ONE graph of PLAIN ai.onnx ops — see tools/train_tfidf_signal.py) and turns a
message into a single, bounded, additive `Signal` the fusion engine consumes. It runs fully
in-process on lean onnxruntime (NO onnxruntime-extensions): no network, no per-message call, no
runtime model download, a ~250 KB artifact, cross-platform (D-04 — the privacy + latency model).
(The 118 MB e5 embedder ml_signal.int8.onnx is retained as a sidelined alternative — the Phase-4
gap-closure chose word-TF-IDF: it proved the recall lift the embedder never did, and is far lighter.)

GENERIC PLAIN-LANGUAGE REASON (GATE-03). The signal EARNS its keep by catching scams the RULES miss —
which by definition carry no rule evidence — so it supplies a generic, bilingual, jargon-free reason
(_ML_REASON_EN/HE; never a raw score, never "ml:") to keep the verdict explainable. On a
rule-corroborated verdict the higher-weight rule signal sorts first, so the specific reason still
leads; a scam the rules miss shows the generic line.

BOUNDED — model-alone DANGER is structurally impossible (CALIB-04). The fused weight is
`min(_ML_CAP, _ML_WEIGHT * max(0, p - _ML_ONSET))` with `_ML_CAP < critical_weight` asserted at
IMPORT; AND the orchestrator applies a structural clamp — a verdict that would be DANGER only because
of this signal (rules-without-ml < danger_t, no critical rule) is downgraded to CAUTION. So a message
firing only `ml:scam_prob` can independently lift to CAUTION but can NEVER floor DANGER.

THE ONSET HINGE (`_ML_ONSET`) — byte-identical to tools/train_tfidf_signal.ML_ONSET (0.62, re-fit for
TF-IDF; the embedder used 0.85). The model contributes NOTHING until P(scam) > the onset (a steep
`_ML_WEIGHT` makes the contribution near-step above it), so only the confident tail — where the
per-language benign FPR budget still holds — reaches fusion. The `_MAX` truncation is the shared-with-
train constant (no e5 "query: " prefix now); it is the fit/serve-skew guard (lowercasing / idf /
tokenization live INSIDE the graph and cannot drift).

GRACEFUL DEGRADATION (D-04 — never block). The onnxruntime import is GUARDED behind an availability
sentinel (mirrors backend/security.py's cryptography guard): if it is absent the module still imports
and every entry point returns None/[] — engine.py's plain `from . import ml_signal` can never crash
the app. On ANY model-load failure, inference error, or a NaN/inf/out-of-range head output (the
probability-validity gate), `signal()` returns `[]` and the caller proceeds rules-only. A rules-only
pass can also be forced with FRAUDSAFE_ML_DISABLED=1 (the calibration threshold fit uses it, so the
rules-only thresholds never couple to this layer).

Runtime leanness: this module imports ONLY onnxruntime + numpy — never
torch/transformers/sklearn/skl2onnx/onnxruntime-extensions (the heavy train stack stays in tools/,
verified by tests/test_ml_signal.py's import-isolation check).
"""
from __future__ import annotations

import logging
import math
import os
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
    _ORT_OK = True
except ImportError:  # pragma: no cover - exercised via import-block in tests/test_ml_signal.py
    ort = None
    _ORT_OK = False

_log = logging.getLogger("fraudsafe.ml_signal")

# ---- shared-with-train preprocessing constants (the fit/serve-skew contract) ----
# These MUST match tools/train_ml_signal.py byte-for-byte; tests/test_ml_signal.py asserts the
# equalities (_MAX == engine.ENGINE_MAX_CONTENT, _ML_ONSET == train's ML_ONSET) so they cannot drift.
_MAX = 4_000               # == engine.ENGINE_MAX_CONTENT: the SAME text the rules scan (skew guard)
_ML_ONSET = 0.62           # == tools/train_tfidf_signal.ML_ONSET: fitted onset for the word-TF-IDF
                           # signal — the P(scam) above which it contributes (below it, weight 0).
                           # Re-fit for TF-IDF (Phase 4 gap-closure); the embedder used 0.85.

# Generic, plain-language CAUTION reason (Phase 4 gap-closure). The compact-ML signal EARNS its
# keep by catching scams the RULES miss — which, by definition, carry no rule evidence to show. So
# instead of empty evidence, an ml-flagged verdict shows this honest, bilingual, jargon-free line
# (never a raw score, never "ml:") — it satisfies evidence-grounding (GATE-03) and keeps the verdict
# explainable. The orchestrator clamp holds ml-alone at CAUTION, so this only ever appears on a
# CAUTION; a DANGER always carries a corroborating rule and shows that rule's specific reason first.
_ML_REASON_EN = "The wording matches patterns common in scam messages."
_ML_REASON_HE = "הניסוח תואם דפוסים נפוצים בהודעות הונאה."

# ---- the fitted, bounded, versioned fusion parameters (from the drift-gated SSOT) ----
_ML_CAP = CALIBRATION["ml_cap"]        # fitted on the leakage-safe holdout (D-01/CALIB-04)
_ML_WEIGHT = CALIBRATION["ml_weight"]  # fitted P(scam)->contribution slope (through the onset hinge)
assert _ML_CAP < CALIBRATION["critical_weight"], \
    "ml:scam_prob must stay below the critical floor (CALIB-04: no model-alone DANGER)"

# Package-relative (NOT a CWD-relative literal — that breaks under uvicorn/pytest/Render).
_MODEL_PATH = Path(__file__).resolve().parent / "_models" / "ml_signal_tfidf.onnx"

_SESS = None            # the one ORT session, loaded once (like adaptive.MODEL) — never per request
_drops = 0              # count of probability-validity drops (a model-health signal; NEVER user-facing)


def _session() -> "ort.InferenceSession":
    """Lazily build the singleton ONNX Runtime session for the word-TF-IDF graph (skl2onnx
    exported the vectorizer + calibrated LogReg into one graph of PLAIN ai.onnx ops — NO
    onnxruntime-extensions needed), bound to a single CPU thread so one inference can't starve the
    sync workers (the F2 GIL lesson). Loaded ONCE, offline, cross-platform."""
    global _SESS
    if _SESS is None:
        so = ort.SessionOptions()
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
    if not _ORT_OK or os.environ.get("FRAUDSAFE_ML_DISABLED") == "1":
        return None      # runtime dep absent, OR a rules-only pass (calibration threshold fit) -> D-04
    try:
        s = (text or "")[:_MAX]                              # same truncation as train (no e5 prefix)
        sess = _session()
        out = sess.run(None, {sess.get_inputs()[0].name: np.array([[s]], dtype=object)})  # vectorizer+head folded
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
    """The one public aggregator the engine calls once: a single bounded `ml:scam_prob` Signal
    carrying a generic plain-language reason, or `[]` on any failure / below-onset / non-positive weight.

    Bounded weight = min(_ML_CAP, _ML_WEIGHT * max(0, p - _ML_ONSET)) — the SAME onset hinge the cap
    was fitted against (tools/train_tfidf_signal), so serve cannot skew from fit."""
    p = scam_prob(text)
    if p is None:
        return []
    w = min(_ML_CAP, _ML_WEIGHT * max(0.0, p - _ML_ONSET))
    if w <= 0.0:
        return []                                            # below the onset -> the model stays silent
    # Generic plain-language reason (GATE-03): a scam the rules miss has NO rule evidence to show, so
    # the ml signal supplies this honest, jargon-free line (never a raw score) to keep the verdict
    # explainable. On a rule-corroborated verdict the higher-weight rule signal sorts first, so the
    # specific reason still leads; the orchestrator clamp keeps ml-alone at CAUTION (never DANGER).
    return [Signal(detector="ml:scam_prob", weight=round(w, 3),
                   text_en=_ML_REASON_EN, text_he=_ML_REASON_HE)]
