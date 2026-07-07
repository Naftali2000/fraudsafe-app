"""FraudSafe evaluation harness (UPGRADE-PROMPT Phase 1, step 1).

Runs the offline detection engine over the labeled corpus and reports:
  • precision / recall / F1 on the "flag it" decision (scam vs benign)
  • false-positive rate (benign wrongly flagged) — the trust-critical metric
  • per-family recall (which scam families we catch)
  • the specific misses, so regressions are actionable

Enforces a budget so a change that raises recall but blows the false-positive
rate does NOT pass. Run:  py tests/eval_harness.py

The engine is exercised OFFLINE (no LLM) so results are deterministic and CI-safe.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-eval-")
os.environ.pop("ANTHROPIC_API_KEY", None)     # force the deterministic on-device path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from backend.schema import AnalyzeRequest          # noqa: E402
from backend.detection.orchestrator import analyze  # noqa: E402
from tests.corpus import all_cases                  # noqa: E402

# ---- budget (tighten as the corpus and engine improve) --------------------
MAX_FPR = 0.15          # at most 15% of benign messages may be flagged
MIN_RECALL = 0.85       # at least 85% of scams must be flagged
MIN_PRECISION = 0.85    # at least 85% of flags must be real scams


def run() -> int:
    tp = fp = tn = fn = 0
    fam_total: dict[str, int] = {}
    fam_hit: dict[str, int] = {}
    false_pos, false_neg = [], []

    for c in all_cases():
        v = analyze(AnalyzeRequest(channel=c["channel"], content=c["text"], sender=c["sender"]))
        flagged = v.risk_level != "safe"
        if c["label"] == "scam":
            fam = c["family"] or "?"
            fam_total[fam] = fam_total.get(fam, 0) + 1
            if flagged:
                tp += 1
                fam_hit[fam] = fam_hit.get(fam, 0) + 1
            else:
                fn += 1
                false_neg.append((c["text"], v.risk_level))
        else:
            if flagged:
                fp += 1
                false_pos.append((c["text"], v.risk_level, v.fraud_family_name or ""))
            else:
                tn += 1

    scams = tp + fn
    benign = tn + fp
    recall = tp / scams if scams else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    fpr = fp / benign if benign else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    print("=" * 58)
    print(f"  FraudSafe evaluation — {scams} scams, {benign} benign")
    print("=" * 58)
    print(f"  Recall (scams caught):     {recall:6.1%}   (budget >= {MIN_RECALL:.0%})")
    print(f"  Precision (flags correct): {precision:6.1%}   (budget >= {MIN_PRECISION:.0%})")
    print(f"  False-positive rate:       {fpr:6.1%}   (budget <= {MAX_FPR:.0%})")
    print(f"  F1 score:                  {f1:6.1%}")
    print("-" * 58)

    weak = [f for f in fam_total if fam_hit.get(f, 0) < fam_total[f]]
    if weak:
        print("  Per-family recall gaps:")
        for f in sorted(weak):
            print(f"    {f:26} {fam_hit.get(f,0)}/{fam_total[f]}")
    if false_neg:
        print(f"\n  MISSED SCAMS ({len(false_neg)}):")
        for txt, lvl in false_neg:
            print(f"    [{lvl}] {txt[:70]}")
    if false_pos:
        print(f"\n  FALSE ALARMS ({len(false_pos)}):")
        for txt, lvl, fam in false_pos:
            print(f"    [{lvl}] {txt[:60]}  -> {fam}")
    print("=" * 58)

    ok = recall >= MIN_RECALL and precision >= MIN_PRECISION and fpr <= MAX_FPR
    print("  RESULT:", "PASS ✓" if ok else "FAIL ✗ (budget exceeded)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(run())
