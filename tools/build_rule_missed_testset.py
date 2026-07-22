"""FraudSafe rule-missed test set — the population where an ML signal can EARN its keep.

Phase 4's `recall_delta` measured 0 because it scored the ML on the eval-corpus
holdout, where the RULES already flag every scam (no headroom). This tool builds the
missing measurement substrate: a leakage-safe set of real smishing the RULES MISS
(the engine scores them SAFE rules-only), so we can finally ask the ML's real
question — "of the scams the rules miss, how many does rules+ML lift to a warning?"

How a case qualifies (all four):
  1. It is real smishing (Mendeley SMS Phishing Dataset, CC BY 4.0 — the researcher
     LABEL is the ground truth, never engine-derived; same source the 04-02 spot-check
     validated).
  2. The offline RULES engine scores it SAFE (rule-missed). Scoring runs in an ISOLATED
     FRAUDSAFE_DATA_DIR so the ambient adaptive `observe()` never mutates real state, and
     on this box the ML tier is absent (graceful-degrade) so `analyze()` IS rules-only.
  3. It is NOT in `tests/corpus.py` and NOT in `detection-data/ml/training_external.jsonl`
     — EXACT plus >=40-char substring near-dup (reuses the 04-02 leakage guard). A test
     case that leaked from training would inflate any measured lift.
  4. Recipient PII scrubbed at the write boundary (the 03-05 control); scam artifact kept.

Output: `detection-data/ml/rule_missed_testset.jsonl`, one record per line:
    {text, label:"scam", lang, source, license, rule_missed:true, rules_risk:"safe"}

This is TEST-ONLY: it must never enter training or the fit partition (the mirror of the
04-02 discipline). Its purpose is a permanent honesty gate (Step 1 of the Phase-4 gap
plan) that any future ML signal — embedder or TF-IDF — is measured against, and that the
Phase-7 learning loop grows over time.

Run (offline, stdlib + repo seams only):
    py tools/build_rule_missed_testset.py            # build + write + report
    py tools/build_rule_missed_testset.py --limit 0  # all smishing rows (default: all)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

# ISOLATION preamble (mirrors fit_calibration.py): a throwaway data dir so per-row
# analyze() cannot mutate the real adaptive model / state, and no cloud tier.
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fs_rulemissed_"))
os.environ.pop("ANTHROPIC_API_KEY", None)

from backend.schema import AnalyzeRequest                              # noqa: E402
from backend.detection.orchestrator import analyze                    # noqa: E402
from backend.detection.review_capture import scrub_recipient_pii      # noqa: E402
from tools.ingest_dataset import read_dataset, is_synthetic, map_verdict  # noqa: E402
# Reuse the 04-02 leakage guard verbatim (exact + >=40-char near-dup).
from tools.ingest_ml_training import (                                # noqa: E402
    corpus_keys, corpus_keys_list, _dedup_key, _is_corpus_leak, _existing_keys,
)

MENDELEY_CSV = _ROOT / "data" / "datasets" / "Dataset_5971.csv"
TRAINING_JSONL = _ROOT / "detection-data" / "ml" / "training_external.jsonl"
OUT_PATH = _ROOT / "detection-data" / "ml" / "rule_missed_testset.jsonl"
DEFAULT_LICENSE = "CC BY 4.0"
SOURCE = "mendeley_sms_phishing"


def _training_keys_and_list() -> tuple[set[str], list[str]]:
    """Exact-key set + ordered list of every training record's text (for near-dup).

    A rule-missed case that duplicates a TRAINING case is not a fair test (the model
    was fit on it) — so training is an exclusion source exactly like the corpus."""
    keys = _existing_keys(TRAINING_JSONL)
    lst: list[str] = []
    if TRAINING_JSONL.exists():
        for line in TRAINING_JSONL.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                lst.append(_dedup_key(json.loads(line).get("text", "")))
            except json.JSONDecodeError:
                continue
    return keys, lst


def build(limit: int = 0) -> dict:
    """Score Mendeley smishing rules-only; keep the SAFE, leakage-free, deduped cases."""
    rows = [r for r in read_dataset(str(MENDELEY_CSV))
            if map_verdict(r.get("label", "")) == "scam" and not is_synthetic(r)]
    if limit and limit > 0:
        rows = rows[:limit]

    # Exclusion = eval corpus UNION training set (exact + near-dup).
    exact = set(corpus_keys())
    near = list(corpus_keys_list())
    tkeys, tlist = _training_keys_and_list()
    exact |= tkeys
    near += tlist

    out: list[dict] = []
    seen: set[str] = set()
    n_rows = n_notsafe = n_leak = n_dup = 0
    for r in rows:
        n_rows += 1
        text = (r.get("text") or "").strip()
        if not text:
            continue
        scrubbed = scrub_recipient_pii(text)
        raw_key = _dedup_key(text)                    # vs corpus (unscrubbed): raw-vs-raw
        out_key = _dedup_key(scrubbed)                # vs training (scrubbed) + the stored form
        # Exclude if EITHER form leaks — a candidate can collide with a scrubbed training
        # record only AFTER its own recipient name is scrubbed (the 04-02 raw/scrub bug).
        if _is_corpus_leak(raw_key, exact, near) or _is_corpus_leak(out_key, exact, near):
            n_leak += 1
            continue
        v = analyze(AnalyzeRequest(channel="text", content=text))
        if v.risk_level != "safe":                   # rules already flag it — not rule-missed
            n_notsafe += 1
            continue
        if out_key in seen:                          # post-scrub twin
            n_dup += 1
            continue
        seen.add(out_key)
        out.append({
            "text": scrubbed,
            "label": "scam",
            "lang": "en",
            "source": SOURCE,
            "license": DEFAULT_LICENSE,
            "rule_missed": True,
            "rules_risk": "safe",
        })
    return {
        "records": out,
        "counts": {"smishing_rows": n_rows, "skipped_corpus_or_training_leak": n_leak,
                   "skipped_rules_flagged": n_notsafe, "skipped_postscrub_dup": n_dup,
                   "kept_rule_missed": len(out)},
    }


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="build_rule_missed_testset",
                                description="Curate a leakage-safe test set of smishing the RULES MISS.")
    p.add_argument("--limit", type=int, default=0, help="cap smishing rows scanned (0 = all)")
    p.add_argument("--out", default=str(OUT_PATH), help="output JSONL path")
    args = p.parse_args(argv)

    res = build(limit=args.limit)
    recs = res["records"]
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="\n") as fh:
        for rec in recs:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    c = res["counts"]
    print("rule-missed test set: %d smishing rows -> -%d corpus/training-leak, "
          "-%d rules-flagged, -%d post-scrub-dup -> %d kept"
          % (c["smishing_rows"], c["skipped_corpus_or_training_leak"],
             c["skipped_rules_flagged"], c["skipped_postscrub_dup"], c["kept_rule_missed"]))
    print("wrote -> %s" % target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
