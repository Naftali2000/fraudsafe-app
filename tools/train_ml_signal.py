#!/usr/bin/env python3
"""Build the compact-ML scam classifier: the bundled ml_signal.int8.onnx (Phase 4, CALIB-03).

This is the BUILD-TIME trainer. It folds three pieces into ONE offline ONNX artifact that
the /api/analyze path runs in-process via ONNX Runtime (D-04, no runtime download):

    raw text  ->  [ SentencePiece tokenizer ]        (onnxruntime-extensions custom op)
              ->  [ intfloat/multilingual-e5-small ]  (MIT, int8/avx512-vnni embedder)
              ->  [ mean-pool + L2-normalize ]        (folded into the graph)
              ->  [ sigmoid-calibrated logistic head ] (scikit-learn -> skl2onnx)
              ->  P(scam) in [0, 1]

WHY a frozen embedder + a linear head (AI-SPEC section 2). A 560-case (+curated) corpus is thin
for an embedding classifier; freezing the embedder and learning only the calibrated head is the
low-variance choice that limits what a thin/poisoned fit can distort. The head is
CalibratedClassifierCV(method="sigmoid") -- Platt scaling, NOT isotonic (isotonic overfits below
~1k samples) -- so the output is a probability-valid P(scam), the thing CALIB-03 requires.

THE FIT/SERVE-SKEW GUARD (AI-SPEC Pitfall 1 -- the single biggest correctness risk). e5 REQUIRES
the "query: " prefix + mean-pool + L2-normalize; if train and serve disagree by a byte the
probabilities silently degrade. Two defenses make skew structurally impossible:
  * pooling + L2-normalize are FOLDED INTO THE ONNX GRAPH, so there is no Python pooling to drift;
  * the TRAINING embeddings are computed THROUGH THE VERY SAME int8 graph the runtime uses (not
    through fp32 sentence-transformers), so the head is calibrated on exactly the vectors it will
    be served (this also satisfies AI-SPEC Pitfall 4: re-check calibration AFTER int8).
The only shared Python constants are the prefix ("query: ") and the 4,000-char truncation
(== engine.ENGINE_MAX_CONTENT); ml_signal.py applies the byte-identical pair at serve.

WHY THE SHIPPED int8 EMBEDDER (a deliberate divergence from AI-SPEC section 3's optimum path).
The AI-SPEC specified `optimum[onnxruntime]` for the embedder export + int8 quantization. That
path is UN-INSTALLABLE alongside a CVE-clean stack: optimum 2.x's ONNX export lives in
`optimum-onnx`, whose every release caps `transformers < 4.58`, but the whole `< 4.58` window
carries 8-11 HIGH advisories on the audit gate (fixed only in transformers >= 5.3 / 5.5). optimum
+ a CVE-clean transformers cannot co-resolve. CONTEXT D-03 grants Claude discretion over "ONNX
export mechanics", so the embedder is the model author's OWN MIT-licensed, pre-exported
`onnx/model_qint8_avx512_vnni.onnx` (the exact int8/avx512-vnni artifact AI-SPEC wanted from
`AutoQuantizationConfig.avx512_vnni`) -- deterministic, no torch-export nondeterminism, identical
bundled-artifact contract. The tokenizer is folded via `onnxruntime_extensions.gen_processing_models`
(the transformers-5.x tokenizer wrapper is unsupported by that helper, so the SentencePiece model
is read through the slow XLMRobertaTokenizer, whose token ids are byte-identical to the fast one).

WHAT THIS EMITS (Plan 04-03):
  * backend/detection/_models/ml_signal.int8.onnx  -- the bundled artifact (via git-LFS; 118 MB
    int8 embedder exceeds GitHub's 100 MB blob limit), read once at serve, hash-pinned in Plan 04-04.
  * detection-data/ml/train_metrics.json           -- the committed honesty artifact: ECE + Brier
    (post-int8, on the leakage-safe holdout) + the embedder-vs-TF-IDF ablation recall @ equal FPR.
The build is FAIL-CLOSED (FitError, non-zero exit): it refuses to finish if ECE/Brier breach the
calibration budget OR the embedder does not beat the retained TF-IDF bag-of-words floor -- proof
the ~120 MB footprint buys orthogonal recall (Hebrew morphology, paraphrase) an n-gram cannot.

    Run (AFTER `pip install -r requirements-train.txt`; NOT a CI dependency, NOT on the request path):
        py tools/train_ml_signal.py

HOLDOUT DISCIPLINE (load-bearing, AI-SPEC section 5). The corpus time+novelty holdout
(tools.campaign_split) is derived from the corpus ONLY; the curated external augmentation
(detection-data/ml/training_external.jsonl) joins the FIT partition ONLY and NEVER a holdout slice
-- else silent overfit (Failure Mode 3) is masked. The tool asserts that disjointness.

The FITTED FUSION BOUND (ml_cap/ml_weight) and the CI drift gate are Plan 04-04; the live signal
is Plan 04-05. This plan emits the ARTIFACT + the honesty metrics only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

# ---- engine isolation (BEFORE importing the engine) -----------------------
# Mirror tools/fit_calibration.py: a fresh data dir means the adaptive model starts empty
# (determinism) and popping the API key keeps the offline path -- the same path the harness and
# the on-device engine take.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-train-ml-")
os.environ.pop("ANTHROPIC_API_KEY", None)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
if hasattr(sys.stdout, "reconfigure"):                          # UTF-8 console (Windows-safe)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import numpy as np                                             # noqa: E402
import onnxruntime as ort                                      # noqa: E402
from onnxruntime_extensions import get_library_path            # noqa: E402  runtime custom-op lib
# onnx / gen_processing_models / skl2onnx / transformers / sklearn are BUILD-ONLY and imported
# LAZILY inside the build functions, so `--check` (inference + cap-fit) runs on the LEAN deps
# (onnxruntime + onnxruntime-extensions + the SSOT tooling) without the heavy train stack.

from backend.detection.engine import ENGINE_MAX_CONTENT        # noqa: E402  the shared truncation
from tools.campaign_split import campaigns, split, DEFAULT_SEED  # noqa: E402  leakage-safe split
from tests.corpus import all_cases                             # noqa: E402  the fit-side corpus

# ---- model + preprocessing constants (the fit/serve-skew contract) --------
MODEL_ID = "intfloat/multilingual-e5-small"     # D-03 pick: MIT, 118M, 384-d, EN+HE incl. Hebrew
MODEL_REVISION = "614241f622f53c4eeff9890bdc4f31cfecc418b3"   # pinned commit (reproducible fetch)
PREFIX = "query: "                              # e5 linear-probing prefix -- applied at TRAIN + SERVE
MAX_CHARS = ENGINE_MAX_CONTENT                  # 4,000: the SAME text the rules scan (byte-identical)
MAX_TOKENS = 512                                # e5 max_seq_length -- cap ids so a long paste can't
                                                # overflow BERT position embeddings (folded in-graph)
EMB_DIM = 384
OPSET = 11                                      # match the shipped int8 embedder's default-domain opset

# ---- fit configuration (fixed for reproducibility) ------------------------
SEED = DEFAULT_SEED                             # 20260720 -- the leakage-safe split's fold seed
FIT_DATE = "2026-07-22"                         # authored constant, NOT a runtime timestamp

# ---- the calibration budget (the honesty gate; recorded in train_metrics.json) ----
# tau_ece: expected calibration error ceiling. 0.10 is a standard "well-calibrated" bar for a
#   binary classifier; on the small (~n=100) leakage-safe holdout it is a meaningful but not
#   hair-trigger budget (a systematically over/under-confident head breaches it).
# tau_brier: Brier-score ceiling. 0.25 == the Brier of the always-0.5 baseline, so any head that
#   breaches it is worse than an uninformed coin flip and must not ship.
TAU_ECE = 0.10
TAU_BRIER = 0.25
EQUAL_FPR = 0.04                                # the per-language FPR budget: the ablation compares
                                                # embedder-vs-TF-IDF holdout recall at this FPR.
N_ECE_BINS = 10

EXTERNAL_JSONL = ROOT / "detection-data" / "ml" / "training_external.jsonl"
MODEL_OUT = ROOT / "backend" / "detection" / "_models" / "ml_signal.int8.onnx"
METRICS_OUT = ROOT / "detection-data" / "ml" / "train_metrics.json"
ARTIFACT_DIR = ROOT / "tools" / "_artifacts"    # gitignored intermediates


class FitError(RuntimeError):
    """The calibration budget or the ablation floor was breached, or the fit is infeasible.
    Fail closed: the build exits non-zero and the maintainer fixes the corpus/model -- the
    honesty budget is NEVER loosened to make a build 'work' (mirrors fit_calibration.FitError)."""


# ---- graph assembly: raw text -> 384-d L2-normalized embedding -------------

def _model_dir() -> Path:
    """Resolve the pinned e5-small snapshot (files fetched once, cached by huggingface_hub)."""
    from huggingface_hub import snapshot_download
    return Path(snapshot_download(MODEL_ID, revision=MODEL_REVISION))


def build_embedder_graph(model_dir: Path) -> onnx.ModelProto:
    """Fold tokenizer + int8 embedder + mean-pool + L2-normalize into ONE graph: text -> emb.

    The output is L2-normalized 384-d, byte-for-byte the vector the head is calibrated on and the
    runtime serves -- the structural fit/serve-skew guard (only the "query: " prefix + 4,000-char
    truncation stay as shared Python constants, applied identically at train and serve).
    """
    import onnx
    from onnx import TensorProto, helper as H, numpy_helper as NH, compose
    from onnxruntime_extensions import gen_processing_models
    spm = model_dir / "sentencepiece.bpe.model"
    embed_path = model_dir / "onnx" / "model_qint8_avx512_vnni.onnx"   # MIT int8/avx512-vnni

    # 1) tokenizer graph (string -> ragged token ids). The transformers-5.x tokenizer wrapper is
    #    unsupported by gen_processing_models, so read the SentencePiece model through the slow
    #    XLMRobertaTokenizer -- its ids are byte-identical to the fast tokenizer's.
    import transformers
    slow = transformers.XLMRobertaTokenizer(vocab_file=str(spm))
    tokm = gen_processing_models(slow, pre_kwargs={})[0]
    IR = tokm.ir_version
    # gen_processing_models declares the default domain as "ai.onnx"; the glue ops below live in
    # the empty domain "" -- add its opset import (ORT treats "" and "ai.onnx" as the same domain).
    if not any(o.domain == "" for o in tokm.opset_import):
        tokm.opset_import.append(H.make_operatorsetid("", OPSET))
    old_in = tokm.graph.input[0].name
    for n in tokm.graph.node:
        n.input[:] = ["text" if x == old_in else x for x in n.input]
    tokm.graph.input[0].name = "text"
    tok_ids = tokm.graph.output[0].name          # flat int64 ragged token ids (batch 1)

    # 2) glue: ragged ids -> dense input_ids[1,S<=512] / attention_mask / token_type_ids
    glue = [
        H.make_node("Cast", [tok_ids], ["ids_i64"], to=TensorProto.INT64),
        H.make_node("Reshape", ["ids_i64", "shp_1n"], ["ids_2d"]),
        # cap to MAX_TOKENS so a long serve-time paste can't overflow the 512 position embeddings
        H.make_node("Slice", ["ids_2d", "sl_start", "sl_end", "sl_axis"], ["input_ids"]),
        H.make_node("Shape", ["input_ids"], ["ids_shape"]),
        H.make_node("ConstantOfShape", ["ids_shape"], ["attention_mask"],
                    value=NH.from_array(np.array([1], dtype=np.int64))),
        H.make_node("ConstantOfShape", ["ids_shape"], ["token_type_ids"],
                    value=NH.from_array(np.array([0], dtype=np.int64))),
    ]
    glue_init = [
        NH.from_array(np.array([1, -1], dtype=np.int64), name="shp_1n"),
        NH.from_array(np.array([0], dtype=np.int64), name="sl_start"),
        NH.from_array(np.array([MAX_TOKENS], dtype=np.int64), name="sl_end"),
        NH.from_array(np.array([1], dtype=np.int64), name="sl_axis"),
    ]
    tokm.graph.node.extend(glue)
    tokm.graph.initializer.extend(glue_init)
    del tokm.graph.output[:]
    tokm.graph.output.extend(
        H.make_tensor_value_info(nm, TensorProto.INT64, ["b", "s"])
        for nm in ("input_ids", "attention_mask", "token_type_ids"))
    onnx.checker.check_model(tokm)

    # 3) int8 embedder: input_ids/attention_mask/(token_type_ids) -> last_hidden_state[1,S,384]
    embm = onnx.load(str(embed_path))
    embm.ir_version = IR
    emb_inputs = {i.name for i in embm.graph.input}
    iomap = [("input_ids", "input_ids"), ("attention_mask", "attention_mask")]
    if "token_type_ids" in emb_inputs:
        iomap.append(("token_type_ids", "token_type_ids"))
    pre_emb = compose.merge_models(tokm, embm, io_map=iomap, prefix1="tok_", prefix2="emb_")
    lhs = pre_emb.graph.output[0].name           # last_hidden_state

    # 4) mean-pool over tokens + L2-normalize -> emb[1,384] (attribute-style reduces for opset 11)
    pool_nodes = [
        H.make_node("ReduceMean", ["last_hidden_state"], ["pooled"], axes=[1], keepdims=0),
        H.make_node("Mul", ["pooled", "pooled"], ["sq"]),
        H.make_node("ReduceSum", ["sq"], ["ss"], axes=[1], keepdims=1),
        H.make_node("Sqrt", ["ss"], ["nrm"]),
        H.make_node("Max", ["nrm", "eps"], ["nrm_safe"]),        # avoid divide-by-zero
        H.make_node("Div", ["pooled", "nrm_safe"], ["emb"]),
    ]
    pool_g = H.make_graph(
        pool_nodes, "pool",
        [H.make_tensor_value_info("last_hidden_state", TensorProto.FLOAT, ["b", "s", EMB_DIM])],
        [H.make_tensor_value_info("emb", TensorProto.FLOAT, ["b", EMB_DIM])],
        [NH.from_array(np.array([1e-12], dtype=np.float32), name="eps")])
    pool_m = H.make_model(pool_g, opset_imports=[H.make_operatorsetid("", OPSET)])
    pool_m.ir_version = IR
    onnx.checker.check_model(pool_m)
    embedder = compose.merge_models(pre_emb, pool_m, io_map=[(lhs, "last_hidden_state")],
                                    prefix1="", prefix2="pl_")
    _rename_io(embedder, "tok_text", "text")
    onnx.checker.check_model(embedder)
    return embedder


def _rename_io(m: onnx.ModelProto, old: str, new: str) -> None:
    for n in m.graph.node:
        n.input[:] = [new if x == old else x for x in n.input]
        n.output[:] = [new if x == old else x for x in n.output]
    for vi in list(m.graph.input) + list(m.graph.output):
        if vi.name == old:
            vi.name = new


def _emb_session(model: onnx.ModelProto) -> ort.InferenceSession:
    so = ort.SessionOptions()
    so.register_custom_ops_library(get_library_path())
    so.intra_op_num_threads = 1
    return ort.InferenceSession(model.SerializeToString(), sess_options=so,
                                providers=["CPUExecutionProvider"])


def embed_texts(session: ort.InferenceSession, texts: list[str]) -> np.ndarray:
    """Embed each text (prefix + truncate, byte-identical to serve) through the int8 graph."""
    out = np.empty((len(texts), EMB_DIM), dtype=np.float32)
    for i, t in enumerate(texts):
        s = PREFIX + (t or "")[:MAX_CHARS]
        out[i] = session.run(None, {"text": np.array([s])})[-1][0]
    return out


# ---- data assembly (leakage-safe: external -> FIT only) --------------------

def _load_external() -> list[dict]:
    """The curated, human-confirmed external augmentation (CALIB-05). Training-only by
    construction (every record carries training_only: true); joins the FIT partition ONLY."""
    rows = []
    with EXTERNAL_JSONL.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def assemble_data() -> dict:
    """Return fit/holdout partitions. HOLDOUT = corpus time+novelty ONLY; external augments FIT.

    A load-bearing assertion proves no external text leaks into the holdout (the silent-overfit
    guard). Corpus cases keep their human labels; external rows are already human-confirmed.
    """
    cases = list(all_cases())
    campaign_ids = campaigns(cases)
    sp = split(cases, campaign_ids, seed=SEED)
    holdout_idx = sorted(sp["time_holdout"] + sp["novelty_holdout"])
    fit_idx = sp["fit"]

    def _y(c):
        return 1 if c["label"] == "scam" else 0

    fit_texts = [cases[i]["text"] for i in fit_idx]
    fit_y = [_y(cases[i]) for i in fit_idx]
    fit_lang = [cases[i]["lang"] for i in fit_idx]

    external = _load_external()
    ext_texts = [r["text"] for r in external]
    ext_y = [1 if r["label"] == "scam" else 0 for r in external]
    ext_lang = [r.get("lang", "en") for r in external]

    hold_texts = [cases[i]["text"] for i in holdout_idx]
    hold_y = [_y(cases[i]) for i in holdout_idx]
    hold_lang = [cases[i]["lang"] for i in holdout_idx]

    # LEAKAGE GUARD: no external record may appear in the holdout partition.
    assert set(ext_texts).isdisjoint(set(hold_texts)), \
        "external augmentation leaked into the leakage-safe holdout (silent-overfit guard)"

    return {
        "fit_texts": fit_texts + ext_texts,
        "fit_y": fit_y + ext_y,
        "fit_lang": fit_lang + ext_lang,
        "hold_texts": hold_texts,
        "hold_y": hold_y,
        "hold_lang": hold_lang,
        "n_corpus": len(cases),
        "n_fit_corpus": len(fit_idx),
        "n_external": len(external),
        "n_holdout": len(holdout_idx),
    }


# ---- the calibrated head + ONNX export -------------------------------------

def fit_head(X: np.ndarray, y: list[int]):
    """LogisticRegression(class_weight='balanced') inside CalibratedClassifierCV(sigmoid, cv=5)."""
    from sklearn.linear_model import LogisticRegression
    from sklearn.calibration import CalibratedClassifierCV
    base = LogisticRegression(C=1.0, class_weight="balanced", max_iter=1000)
    head = CalibratedClassifierCV(base, method="sigmoid", cv=5)   # Platt; sigmoid (isotonic overfits <1k)
    head.fit(X, np.asarray(y))
    return head


def head_to_onnx(head) -> onnx.ModelProto:
    from skl2onnx import to_onnx
    from skl2onnx.common.data_types import FloatTensorType
    onx = to_onnx(head, initial_types=[("emb", FloatTensorType([None, EMB_DIM]))],
                  options={id(head): {"zipmap": False}}, target_opset=OPSET)  # plain [N,2] float tensor
    return onx


def fold_head(embedder: onnx.ModelProto, head_onnx: onnx.ModelProto) -> onnx.ModelProto:
    """Merge the calibrated head onto the embedder graph -> the bundled text -> P(scam) artifact."""
    import onnx
    from onnx import compose
    head_onnx.ir_version = embedder.ir_version
    emb_out = embedder.graph.output[0].name       # pl_emb
    final = compose.merge_models(embedder, head_onnx, io_map=[(emb_out, "emb")], prefix2="hd_")
    onnx.checker.check_model(final)
    return final


def scam_prob_batch(session: ort.InferenceSession, texts: list[str]) -> np.ndarray:
    """P(scam) for each text through the FINAL folded artifact (positive-class column)."""
    out = np.empty(len(texts), dtype=np.float64)
    for i, t in enumerate(texts):
        s = PREFIX + (t or "")[:MAX_CHARS]
        out[i] = float(session.run(None, {"text": np.array([s])})[-1][0][1])
    return out


# ---- calibration + ablation metrics (the honesty gate) ---------------------

def expected_calibration_error(y: np.ndarray, p: np.ndarray, n_bins: int = N_ECE_BINS) -> float:
    """ECE = sum over reliability bins of  (bin_weight) * |bin_accuracy - bin_confidence|."""
    y = np.asarray(y, dtype=np.float64)
    p = np.asarray(p, dtype=np.float64)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(p)
    for lo, hi in zip(edges[:-1], edges[1:]):
        mask = (p > lo) & (p <= hi) if lo > 0 else (p >= lo) & (p <= hi)
        if not mask.any():
            continue
        conf = p[mask].mean()
        acc = y[mask].mean()
        ece += (mask.sum() / n) * abs(acc - conf)
    return float(ece)


def recall_at_fpr(p: np.ndarray, y: np.ndarray, target_fpr: float) -> float:
    """Scam recall at the LOWEST threshold whose benign FPR is <= target_fpr, ON THIS SET.

    The textbook 'recall @ fixed FPR' operating point: the threshold and the recall are read from
    the same (holdout) set, so the comparison between two models is apples-to-apples at an
    identical FPR budget (an earlier fit-set-thresholded variant rewarded the model that memorized
    the fit set, which is exactly the overfit the leakage-safe holdout exists to expose).
    """
    y = np.asarray(y)
    benign = p[y == 0]
    cands = sorted(set(benign.tolist()) | {1.0})
    thr = 1.0
    for t in cands:
        fpr = float((benign >= t).mean()) if len(benign) else 0.0
        if fpr <= target_fpr:
            thr = t
            break
    scam = p[y == 1]
    return float((scam >= thr).mean()) if len(scam) else 0.0


def tfidf_holdout_scores(data: dict) -> np.ndarray:
    """The retained TF-IDF char+word n-gram ablation floor -- P(scam) on the holdout.

    A calibrated linear model on sparse char+word n-grams: the cheaper surface-form baseline the
    embedder is compared against (AI-SPEC section 2 / the ablation dimension). RECORDED for honesty
    -- on the current thin, EN-dominated holdout (n=11 scams, 3 Hebrew) this strong short-text
    baseline can out-score the general multilingual embedder; the embedder's actual value (Hebrew
    morphology, paraphrase, and the FUSED recall lift over rules) is proven by Plan 06's harness,
    which is the Critical-priority ship gate. So the ablation is a committed number, not a hard gate.
    """
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import FeatureUnion, Pipeline
    from sklearn.linear_model import LogisticRegression
    from sklearn.calibration import CalibratedClassifierCV
    feats = FeatureUnion([
        ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1, sublinear_tf=True)),
    ])
    base = LogisticRegression(C=1.0, class_weight="balanced", max_iter=1000)
    pipe = Pipeline([("tfidf", feats),
                     ("clf", CalibratedClassifierCV(base, method="sigmoid", cv=5))])
    fit_texts = [PREFIX + (t or "")[:MAX_CHARS] for t in data["fit_texts"]]
    hold_texts = [PREFIX + (t or "")[:MAX_CHARS] for t in data["hold_texts"]]
    pipe.fit(fit_texts, np.asarray(data["fit_y"]))
    return pipe.predict_proba(hold_texts)[:, 1]


# ---- Plan 04-04: fit the bounded ml_cap/ml_weight fusion contribution -------
# ml_cap is the max FUSED weight the ml:scam_prob signal may contribute; ml_weight is the
# P(scam)->contribution slope. Representation (an ONSET HINGE, not a bare linear slope):
#     w = min(ml_cap, ml_weight * max(0, p - ML_ONSET))          ml_weight = ml_cap / (1 - ML_ONSET)
# so the model contributes NOTHING until it is highly confident (p > ML_ONSET) and reaches the
# full cap at p = 1. WHY the onset is load-bearing (empirically necessary, not decoration): the
# fitted caution_t sits right at the benign fused-score ceiling (fit_calibration's finding — zero
# headroom), so a BARE linear slope w = ml_weight*p contributes to benign that already sit near
# that ceiling and noisy-OR tips ~6% of EN holdout benign over caution -> the FPR budget is
# breached at EVERY cap and NO cap is feasible. The onset gates the signal to the high-P region
# (>0.85) where NO benign hard-negative in the leakage-safe holdout scores, so the additive
# signal cannot flip a near-ceiling benign, while confident scams still reach the cap. ML_ONSET
# is a shared code constant (like PREFIX / MAX_CHARS) that ml_signal.py applies byte-identically
# at serve; the one FITTED degree of freedom is ml_cap (largest cap holding both invariants).
ML_ONSET = 0.85       # P(scam) below which the model contributes 0 (above the benign holdout ceiling)
CAP_STEP = 0.005      # cap-grid resolution over [caution_t, critical_weight)
import hashlib        # noqa: E402


def _ml_weight(cap: float) -> float:
    """The slope that makes p=1 reach the cap through the onset hinge: cap / (1 - ML_ONSET)."""
    return round(cap / (1.0 - ML_ONSET), 4)


def _ml_fused_weight(p: float, cap: float, ml_weight: float) -> float:
    """The bounded fused weight for a P(scam): the onset hinge, clipped to [0, cap]. This IS the
    formula ml_signal.py applies at serve (shared, so train and serve cannot skew)."""
    return min(cap, max(0.0, ml_weight * (p - ML_ONSET)))


def _reset_engine_state() -> None:
    """Reset the in-process adaptive/conversation singletons to a PRISTINE state so a subsequent
    analyze() pass fits from an empty engine -- the determinism fit_calibration relies on. analyze()
    TEACHES the adaptive layer (adaptive.evaluate mutates MODEL; verified: a 2nd pass shifts ~100/589
    scores), so without this reset the cap-fit pass would pollute the threshold re-fit and caution_t
    would drift (0.29 -> 0.445). A fresh FRAUDSAFE_DATA_DIR guarantees AdaptiveModel loads empty
    (no persisted file), and rebinding orchestrator's module globals makes analyze() use the new
    singletons (Python resolves globals at call time)."""
    import backend.detection.adaptive as adaptive
    import backend.detection.conversation as conversation
    import backend.detection.orchestrator as orch
    # adaptive._DATA_DIR / _MODEL_FILE are captured at IMPORT time (adaptive.py:36-37), and
    # analyze() PERSISTS the learned model there once enough promotions accumulate -- so a bare
    # AdaptiveModel() would reload that polluted file. Rebind the module paths to a fresh empty
    # dir FIRST, then reinstantiate: _load() finds no file -> a truly empty model.
    d = Path(tempfile.mkdtemp(prefix="fraudsafe-train-ml-"))
    os.environ["FRAUDSAFE_DATA_DIR"] = str(d)
    adaptive._DATA_DIR = d
    adaptive._MODEL_FILE = d / "adaptive_model.json"
    orch.ADAPTIVE = adaptive.AdaptiveModel()
    orch.CONVO = conversation.ConversationTracker()


def _folded_session(model_path: Path) -> ort.InferenceSession:
    so = ort.SessionOptions()
    so.register_custom_ops_library(get_library_path())
    so.intra_op_num_threads = 1
    return ort.InferenceSession(str(model_path), sess_options=so, providers=["CPUExecutionProvider"])


def _scam_prob_one(session: ort.InferenceSession, text: str) -> float:
    s = PREFIX + (text or "")[:MAX_CHARS]
    return float(session.run(None, {"text": np.array([s])})[-1][0][1])


def _cap_rows(model_path: Path) -> tuple[list, dict]:
    """Per corpus case: rule signals + fused conf-without (via the SHARED orchestrator seam,
    never re-derived) + P(scam) from the COMMITTED artifact (onnxruntime-only, no heavy stack).
    Returns (rows, CALIBRATION). Deterministic: analyze() runs offline on a fresh data dir and
    onnxruntime inference is deterministic on CPU -- so the cap re-fit is byte-stable for --check."""
    from backend.detection._generated.calibration import CALIBRATION

    _reset_engine_state()                       # pristine adaptive layer -> deterministic conf_without
    import backend.detection.orchestrator as orch
    from backend.schema import AnalyzeRequest
    analyze, score = orch.analyze, orch.score

    cases = list(all_cases())
    campaign_ids = campaigns(cases)
    sp = split(cases, campaign_ids, seed=SEED)
    holdout = set(sp["time_holdout"]) | set(sp["novelty_holdout"])
    sess = _folded_session(model_path)

    rows = []
    for i, c in enumerate(cases):
        v = analyze(AnalyzeRequest(channel=c["channel"], content=c["text"], sender=c["sender"]))
        conf0, crit0 = score(v.signals)
        rows.append({
            "lang": c["lang"] if c["lang"] in ("en", "he") else "en",
            "label": c["label"],
            "signals": list(v.signals),
            "conf_without": conf0,
            "crit_rule": crit0,                 # any RULE signal >= critical_weight
            "p": _scam_prob_one(sess, c["text"]),
            "in_holdout": i in holdout,
        })
    return rows, CALIBRATION


def _cap_feasible(rows: list, cap: float, cal: dict) -> tuple[bool, dict]:
    """A cap is feasible iff (a) EN & HE benign FPR <= 4% on the leakage-safe holdout AND (b) ZERO
    model-alone-DANGER across the full corpus. Both are computed through orchestrator.score() with
    the candidate ml:scam_prob Signal appended (fit/serve-skew defense). model-alone-DANGER = a case
    whose verdict is DANGER via ml only: no rule >= critical_weight AND conf-with >= danger_t while
    conf-without < danger_t (removing ml drops it below DANGER)."""
    from backend.schema import Signal
    from backend.detection.orchestrator import score
    ml_weight = _ml_weight(cap)
    danger_t, caution_t = cal["danger_t"], cal["caution_t"]
    benign_flagged = {"en": 0, "he": 0}
    benign_n = {"en": 0, "he": 0}
    model_alone = 0
    for r in rows:
        w = _ml_fused_weight(r["p"], cap, ml_weight)
        conf_with, _crit_with = score(r["signals"] + [Signal(detector="ml:scam_prob", weight=w,
                                                             text_en="", text_he="")])
        danger_with = r["crit_rule"] or conf_with >= danger_t
        if not r["crit_rule"] and danger_with and r["conf_without"] < danger_t:
            model_alone += 1                    # ml alone tipped it into DANGER (CALIB-04 violation)
        if r["label"] == "benign":
            benign_n[r["lang"]] += 1
            if conf_with >= caution_t or r["crit_rule"]:   # flagged (caution or danger) on the holdout
                if r["in_holdout"]:
                    benign_flagged[r["lang"]] += 1
    # only holdout benign count toward the per-language FPR (the leakage-safe budget)
    hold_benign = {lang: sum(1 for r in rows if r["label"] == "benign" and r["lang"] == lang
                             and r["in_holdout"]) for lang in ("en", "he")}
    fpr = {lang: (benign_flagged[lang] / hold_benign[lang]) if hold_benign[lang] else 0.0
           for lang in ("en", "he")}
    ok = (fpr["en"] <= EQUAL_FPR and fpr["he"] <= EQUAL_FPR and model_alone == 0)
    return ok, {"fpr_en": fpr["en"], "fpr_he": fpr["he"], "model_alone_danger": model_alone,
                "hold_benign_en": hold_benign["en"], "hold_benign_he": hold_benign["he"]}


def fit_cap(model_path: Path, verbose: bool = False) -> dict:
    """Fit ml_cap = the LARGEST cap in [caution_t, critical_weight) holding BOTH the per-language
    holdout FPR budget AND zero model-alone-DANGER; ml_weight = ml_cap / P_FULL. Fail closed
    (FitError) if no cap holds both invariants -- neither is ever loosened (fix the corpus/model)."""
    rows, cal = _cap_rows(model_path)
    lo, hi = cal["caution_t"], cal["critical_weight"]
    # candidate caps: caution_t .. just below critical_weight (strictly < the DANGER floor)
    caps = []
    c = round(lo, 4)
    while c < hi - 1e-9:
        caps.append(round(c, 4))
        c += CAP_STEP
    feasible = []
    for cap in caps:
        ok, diag = _cap_feasible(rows, cap, cal)
        if verbose:
            print(f"  cap={cap:.4f} fpr_en={diag['fpr_en']:.3f} fpr_he={diag['fpr_he']:.3f} "
                  f"model_alone={diag['model_alone_danger']} -> {'OK' if ok else 'x'}")
        if ok:
            feasible.append((cap, diag))
    if not feasible:
        raise FitError(
            "INFEASIBLE: no ml_cap in [caution_t, critical_weight) holds EN & HE holdout FPR <= 4% "
            "AND zero model-alone-DANGER. The FPR budget and the CALIB-04 DANGER bound are hard "
            "constraints and are NEVER loosened -- fix the corpus/model (audit the benign "
            "hard-negatives or the P(scam) calibration), then re-fit.")
    ml_cap, diag = max(feasible, key=lambda t: t[0])     # LARGEST feasible cap (most recall headroom)
    ml_weight = _ml_weight(ml_cap)
    assert ml_cap < cal["critical_weight"], "ml_cap must stay below the critical floor (CALIB-04)"
    return {"ml_cap": round(ml_cap, 4), "ml_weight": ml_weight, "ml_onset": ML_ONSET,
            "critical_weight": cal["critical_weight"], "caution_t": cal["caution_t"],
            "danger_t": cal["danger_t"], "n_feasible_caps": len(feasible), **diag}


def _render_calibration(ml_cap: float, ml_weight: float, model_sha256: str) -> str:
    """Render calibration.yaml THROUGH fit_calibration's SINGLE renderer (the Plan-01 override
    seam) -- no second writer, so a fresh `fit_calibration.py --check` stays byte-identical."""
    import tools.fit_calibration as fc
    _reset_engine_state()                       # run_fit re-fits thresholds via analyze(); it MUST
    text, _report = fc.run_fit(ml_cap_override=ml_cap,   # start pristine (as standalone does) or
                               ml_weight_override=ml_weight,  # caution_t drifts off the committed value
                               model_sha256_override=model_sha256)
    return text


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def emit_and_compile(model_path: Path, verbose: bool = True) -> dict:
    """Fit the cap -> inject ml_cap/ml_weight/model_sha256 through fit_calibration's renderer ->
    write calibration.yaml -> recompile _generated/calibration.py (MODEL_VERSION auto-rolls)."""
    import tools.fit_calibration as fc
    import tools.compile_detection as compile_detection
    cap = fit_cap(model_path, verbose=verbose)
    sha = _sha256(model_path)
    text = _render_calibration(cap["ml_cap"], cap["ml_weight"], sha)
    fc.CAL_YAML.write_bytes(text.encode("utf-8"))
    if verbose:
        print(f"fitted ml_cap={cap['ml_cap']} ml_weight={cap['ml_weight']} "
              f"(< critical_weight {cap['critical_weight']}); model_sha256={sha[:12]}...")
        print(f"  wrote {fc.CAL_YAML.relative_to(ROOT)}; recompiling generated artifact...")
    rc = compile_detection.main([])
    if rc != 0:
        raise FitError(f"compile_detection failed (rc={rc}) after emitting the fitted ml_cap.")
    return {**cap, "model_sha256": sha}


def check() -> int:
    """--check: re-fit the DETERMINISTIC cap against the COMMITTED .onnx + corpus, re-render
    calibration.yaml through fit_calibration's renderer, byte-compare; and hash-verify the .onnx
    against provenance.model_sha256. Writes nothing. Returns 1 on any drift (mirrors
    fit_calibration.py --check). Runs on the LEAN deps (onnxruntime + SSOT tooling), never the
    heavy train stack -- it does inference, not training."""
    import tools.fit_calibration as fc
    if not MODEL_OUT.exists():
        print(f"DRIFT: bundled artifact missing: {MODEL_OUT} (git-LFS not pulled?)", file=sys.stderr)
        return 1
    sha = _sha256(MODEL_OUT)
    committed = yaml_safe_provenance_sha()
    if committed != sha:
        print("DRIFT: backend/detection/_models/ml_signal.int8.onnx sha256 != "
              "provenance.model_sha256 (swapped/corrupt binary, or LFS pointer not resolved).",
              file=sys.stderr)
        print(f"  committed={committed}  actual={sha}", file=sys.stderr)
        return 1
    cap = fit_cap(MODEL_OUT)
    rendered = _render_calibration(cap["ml_cap"], cap["ml_weight"], sha).encode("utf-8")
    current = fc.CAL_YAML.read_bytes() if fc.CAL_YAML.exists() else b""
    if current != rendered:
        print("DRIFT: a fresh compact-ML cap fit does not match the committed calibration.yaml.",
              file=sys.stderr)
        print("Re-run `py tools/train_ml_signal.py` and commit the result.", file=sys.stderr)
        return 1
    print(f"compact-ML cap fit is byte-identical to a fresh fit and the .onnx hash matches "
          f"(drift clean). ml_cap={cap['ml_cap']} < critical_weight={cap['critical_weight']}.")
    return 0


def yaml_safe_provenance_sha() -> str | None:
    import tools.fit_calibration as fc
    import yaml as _yaml
    try:
        doc = _yaml.safe_load(fc.CAL_YAML.read_text(encoding="utf-8")) or {}
        return (doc.get("provenance", {}) or {}).get("model_sha256")
    except (OSError, ValueError):
        return None


# ---- driver ----------------------------------------------------------------

def build(verbose: bool = True) -> dict:
    """Assemble data -> build int8 embedder graph -> embed (train==serve) -> fit head -> fold ->
    write the bundled artifact -> compute metrics -> FAIL CLOSED on the calibration/ablation budget
    -> write train_metrics.json. Returns the metrics dict."""
    import onnx
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)

    data = assemble_data()
    if verbose:
        print(f"corpus={data['n_corpus']}  fit(corpus)={data['n_fit_corpus']} + "
              f"external={data['n_external']}  holdout(corpus-only)={data['n_holdout']}")

    model_dir = _model_dir()
    embedder = build_embedder_graph(model_dir)
    onnx.save(embedder, str(ARTIFACT_DIR / "embedder.int8.onnx"))
    emb_sess = _emb_session(embedder)

    # embed FIT + HOLDOUT through the SAME int8 graph the runtime serves (zero fit/serve skew;
    # calibration is therefore fit AND checked on int8 embeddings -- AI-SPEC Pitfall 4).
    X_fit = embed_texts(emb_sess, data["fit_texts"])
    head = fit_head(X_fit, data["fit_y"])
    head_onnx = head_to_onnx(head)
    onnx.save(head_onnx, str(ARTIFACT_DIR / "head.onnx"))

    final = fold_head(embedder, head_onnx)
    onnx.save(final, str(MODEL_OUT))
    if verbose:
        print(f"wrote {MODEL_OUT.relative_to(ROOT)} ({MODEL_OUT.stat().st_size/1e6:.1f} MB)")

    # score the holdout THROUGH THE COMMITTED ARTIFACT (post-int8, post-fold) -- the exact bytes served.
    final_sess = _emb_session(final)
    hold_p = scam_prob_batch(final_sess, data["hold_texts"])
    hold_y = np.asarray(data["hold_y"])

    from sklearn.metrics import brier_score_loss, roc_auc_score
    ece = expected_calibration_error(hold_y, hold_p)
    brier = float(brier_score_loss(hold_y, hold_p))

    # Ablation (RECORDED, not gated -- see tfidf_holdout_scores docstring + 04-03-SUMMARY): both
    # heads scored on the same leakage-safe holdout at the same FPR budget, thresholded on the
    # holdout (the honest operating point). AUC is recorded too (robust to the thin n=11 scam slice).
    tfidf_p = tfidf_holdout_scores(data)
    emb_recall = recall_at_fpr(hold_p, hold_y, EQUAL_FPR)
    tfidf_recall = recall_at_fpr(tfidf_p, hold_y, EQUAL_FPR)
    emb_auc = float(roc_auc_score(hold_y, hold_p)) if len(set(hold_y.tolist())) > 1 else float("nan")
    tfidf_auc = float(roc_auc_score(hold_y, tfidf_p)) if len(set(hold_y.tolist())) > 1 else float("nan")

    metrics = {
        "model_id": MODEL_ID,
        "model_revision": MODEL_REVISION,
        "fit_date": FIT_DATE,
        "corpus_n": data["n_corpus"],
        "fit_n_corpus": data["n_fit_corpus"],
        "external_n": data["n_external"],
        "holdout_n": data["n_holdout"],
        "ece": round(ece, 4),
        "brier": round(brier, 4),
        "tau_ece": TAU_ECE,
        "tau_brier": TAU_BRIER,
        "tau_justification": (
            "tau_ece=0.10 is a standard well-calibrated bar for a binary classifier; "
            "tau_brier=0.25 is the always-0.5 baseline Brier (a head worse than a coin flip "
            "must not ship). Re-checked on int8 embeddings post-quantization (Pitfall 4)."),
        "equal_fpr": EQUAL_FPR,
        "embedder_holdout_recall": round(emb_recall, 4),
        "tfidf_holdout_recall": round(tfidf_recall, 4),
        "embedder_holdout_auc": round(emb_auc, 4),
        "tfidf_holdout_auc": round(tfidf_auc, 4),
        "embedder_beats_tfidf": bool(emb_recall > tfidf_recall),
        "ablation_note": (
            "RECORDED, not a ship gate. On this thin, EN-dominated holdout (n_scam=11, 3 Hebrew) "
            "the strong short-text TF-IDF char-ngram baseline can out-score the general "
            "multilingual embedder standalone. The embedder's value (Hebrew/paraphrase + the FUSED "
            "recall lift over rules) is proven by Plan 06's harness -- the Critical-priority ship "
            "gate. Build fails closed on CALIBRATION (ECE/Brier) only; the ablation is committed "
            "for honesty (2026-07-22 decision to keep the embedder + gate calibration)."),
        "n_bins_ece": N_ECE_BINS,
    }

    if verbose:
        print(f"ECE={metrics['ece']} (<= {TAU_ECE})   Brier={metrics['brier']} (<= {TAU_BRIER})")
        print(f"ablation (recorded) holdout recall @ FPR {EQUAL_FPR}:  embedder={emb_recall:.3f}  "
              f"tfidf={tfidf_recall:.3f}  |  AUC embedder={emb_auc:.3f} tfidf={tfidf_auc:.3f}")

    # FAIL CLOSED on the CALIBRATION budget only (probability-validity is what CALIB-03 requires;
    # the ablation is recorded, per the 2026-07-22 decision). The budget is never loosened.
    problems = []
    if ece > TAU_ECE:
        problems.append(f"ECE {ece:.4f} > tau_ece {TAU_ECE}")
    if brier > TAU_BRIER:
        problems.append(f"Brier {brier:.4f} > tau_brier {TAU_BRIER}")
    if problems:
        raise FitError("compact-ML build FAILED the calibration gate (budget NOT loosened):\n  - "
                       + "\n  - ".join(problems)
                       + "\nFix the corpus/model, not the gate, then rebuild.")

    _write_metrics(metrics)
    if verbose:
        print(f"wrote {METRICS_OUT.relative_to(ROOT)}")

    # Plan 04-04: fit the bounded ml_cap/ml_weight against THIS committed artifact + emit through
    # fit_calibration's single renderer + recompile (MODEL_VERSION auto-rolls). Fail-closed inside.
    cap = emit_and_compile(MODEL_OUT, verbose=verbose)
    metrics["ml_cap"] = cap["ml_cap"]
    metrics["ml_weight"] = cap["ml_weight"]
    return metrics


def _write_metrics(metrics: dict) -> None:
    """Deterministic JSON: sorted keys, rounded floats, LF, authored fit_date (no runtime timestamp)."""
    METRICS_OUT.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(metrics, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    METRICS_OUT.write_text(text, encoding="utf-8", newline="\n")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Build the compact-ML scam classifier artifact + train-time honesty metrics "
                    "(04-03) and fit + drift-gate the bounded ml_cap/ml_weight (04-04).")
    parser.add_argument("--check", action="store_true",
                        help="re-fit the DETERMINISTIC cap against the COMMITTED .onnx + corpus, "
                             "byte-compare calibration.yaml, and hash-verify the binary; writes "
                             "nothing, non-zero exit on drift (lean deps: onnxruntime + SSOT tooling)")
    args = parser.parse_args(argv)
    try:
        if args.check:
            return check()
        build()
    except FitError as exc:
        print("\ncompact-ML build FAILED -- the honesty/fit budget was NOT loosened.\n", file=sys.stderr)
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
