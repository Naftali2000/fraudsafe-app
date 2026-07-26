"""Export the shared corpus with PYTHON-engine tiers, for the JS parity check (OFFLINE-02).

The parity harness must compare the two engines on the SAME cases with the SAME ground truth, so the
Python side is the one that produces the reference tier — re-deriving it in JS would compare JS to
itself. Writes `tests/_parity_cases.json`, which `tools/parity_eval.mjs` consumes.

Deterministic and offline: the adaptive layer is reset to a pristine model (the eval-harness idiom)
and no network tier is consulted, so the exported tiers depend only on the compiled rules.

    py tools/export_parity_cases.py            # writes tests/_parity_cases.json
    node tools/parity_eval.mjs                 # compares
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Isolation BEFORE importing the backend: a throwaway data dir and no API key, so this export can
# never touch real data or make a live LLM call.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-parity-")
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.setdefault("FRAUDSAFE_RDAP_DISABLED", "1")
os.environ.pop("FRAUDSAFE_DATABASE_URL", None)      # rules only — no shared adaptive state

OUT = ROOT / "tests" / "_parity_cases.json"


def main() -> int:
    from tests.corpus import all_cases
    from backend.detection import orchestrator, adaptive, conversation

    # Pristine adaptive model + tracker, mirroring eval_harness._reset_adaptive, so an exported tier
    # reflects the COMPILED rules and never a locally learned weight.
    d = Path(tempfile.mkdtemp(prefix="fraudsafe-parity-model-"))
    adaptive._DATA_DIR = d
    adaptive._MODEL_FILE = d / "adaptive_model.json"
    orchestrator.ADAPTIVE = adaptive.AdaptiveModel()
    orchestrator.CONVO = conversation.ConversationTracker()

    from backend.schema import AnalyzeRequest

    rows = []
    for case in all_cases():
        verdict = orchestrator.analyze(AnalyzeRequest(
            channel=case["channel"], content=case["text"],
            sender=case.get("sender"), lang=case.get("lang") or "en"))
        rows.append({
            "text": case["text"],
            "channel": case["channel"],
            "lang": case.get("lang") or "en",
            "label": case["label"],
            "python_tier": verdict.risk_level,
            "python_confidence": verdict.confidence,
        })
        # Keep each case independent: the arc tracker must not let case N influence case N+1.
        orchestrator.CONVO = conversation.ConversationTracker()

    OUT.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    tiers = {}
    for r in rows:
        tiers[r["python_tier"]] = tiers.get(r["python_tier"], 0) + 1
    print(f"wrote {OUT.relative_to(ROOT)}  ({len(rows)} cases)  tiers={tiers}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
