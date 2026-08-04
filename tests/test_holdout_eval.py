"""Held-out evaluation on a corpus the ruleset was never fitted against (FIX-5).

WHY THIS EXISTS, stated plainly because the number it reports is unflattering.

`tests/eval_harness.py` reports ~100% recall and a 2% false-positive rate, and every gate is
green. An independent red-team measured the same engine on 102 fresh cases and got 59.4%
recall and an 18.4% false-positive rate. Both numbers are correct. The gap is not a bug in the
harness — it is what the harness is measuring: roughly 56% of its corpus was authored
alongside the rules through an add-case-then-edit-the-taxonomy loop, and 41 of 99 cases in the
ML holdout have near-duplicates in that model's own training data. An exam written with the
answer key measures self-consistency, not skill.

So this suite is deliberately NOT a second copy of the budget gate:

  • It runs a corpus written by someone who had not read the rules, imported verbatim with
    its attribution intact (tests/holdout/adversarial_corpus.py).
  • It RATCHETS against a recorded baseline (tests/holdout/baseline.json) instead of asserting
    an absolute budget. The honest starting line is committed, bad numbers and all, and the
    build fails only if a change makes it WORSE. Asserting 4% here would fail on day one and
    the first person to see red would delete the suite.
  • The held-out number must never become a tuning target. Fit against this set and it stops
    being held out, and the project is back where it started with a prettier number. The
    baseline file exists to be improved by real detection work, not edited to match.

The tuning corpus keeps its own budget in eval_harness.py, which stays sacred and untouched.

    py tests/test_holdout_eval.py            # report + ratchet check
    py tests/test_holdout_eval.py --record   # rewrite the baseline after a genuine improvement
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-holdout-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.setdefault("FRAUDSAFE_RDAP_DISABLED", "1")     # no network on the eval path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "holdout"))

BASELINE = Path(__file__).resolve().parent / "holdout" / "baseline.json"

# How much a metric may drift the wrong way before the build fails. Small but non-zero: the
# adaptive layer and campaign clustering make a single run very slightly path-dependent, and a
# gate that trips on noise gets disabled by the third person who sees it go red for nothing.
TOLERANCE = 0.02


def _analyze(case):
    from backend.schema import AnalyzeRequest
    from backend.detection.orchestrator import analyze
    return analyze(AnalyzeRequest(channel=case.get("channel", "text"),
                                  content=case["text"],
                                  sender=case.get("sender"),
                                  lang=case.get("lang", "en")))


def measure() -> dict:
    """Run the whole held-out set and return the metric block."""
    import adversarial_corpus as ac

    scams = [c for c in ac.CASES if c.get("label") == "scam"]
    benign = [c for c in ac.CASES if c.get("label") == "benign"]

    def slice_metrics(cases, lang=None):
        s = [c for c in cases if lang is None or c.get("lang", "en") == lang]
        return s

    out = {}
    flagged = crit_total = crit_danger = 0
    misses = []
    for c in scams:
        v = _analyze(c)
        if v.risk_level in ("caution", "danger"):
            flagged += 1
        else:
            misses.append(c["id"])
        if c.get("critical"):
            crit_total += 1
            if v.risk_level == "danger":
                crit_danger += 1
    false_alarms = []
    for c in benign:
        v = _analyze(c)
        if v.risk_level in ("caution", "danger"):
            false_alarms.append(c["id"])

    out["scams"] = len(scams)
    out["benign"] = len(benign)
    out["recall"] = round(flagged / max(1, len(scams)), 4)
    out["critical_danger_recall"] = round(crit_danger / max(1, crit_total), 4)
    out["fpr"] = round(len(false_alarms) / max(1, len(benign)), 4)
    out["misses"] = sorted(misses)
    out["false_alarms"] = sorted(false_alarms)

    for lang in ("en", "he"):
        s = slice_metrics(scams, lang)
        b = slice_metrics(benign, lang)
        fl = sum(1 for c in s if _analyze(c).risk_level in ("caution", "danger"))
        fa = sum(1 for c in b if _analyze(c).risk_level in ("caution", "danger"))
        out[f"recall_{lang}"] = round(fl / max(1, len(s)), 4)
        out[f"fpr_{lang}"] = round(fa / max(1, len(b)), 4)

    # Evasions are measured against their own control, so a mutation is only counted as an
    # evasion when the plain form IS caught — otherwise a family we simply do not detect would
    # be scored as a successful obfuscation, which flatters the attacker and tells us nothing.
    evaded = []
    for e in ac.EVASIONS:
        base_v = _analyze({"text": e["base"], "channel": "text"})
        if base_v.risk_level == "safe":
            continue
        mut_v = _analyze({"text": e["text"], "channel": "text"})
        if mut_v.risk_level == "safe":
            evaded.append(e.get("id") or e.get("tech"))
    out["evasions_tested"] = len(ac.EVASIONS)
    out["evasions_working"] = len(evaded)
    out["evaded"] = sorted(evaded)
    return out


# Higher is better for these; lower is better for the rest.
HIGHER_BETTER = ("recall", "critical_danger_recall", "recall_en", "recall_he")
LOWER_BETTER = ("fpr", "fpr_en", "fpr_he")


def run(record: bool = False) -> int:
    m = measure()

    print("  held-out corpus (never fitted against)")
    print(f"    scams {m['scams']}   benign {m['benign']}")
    print(f"    recall                 {m['recall']:.1%}   (EN {m['recall_en']:.1%}  HE {m['recall_he']:.1%})")
    print(f"    critical DANGER recall {m['critical_danger_recall']:.1%}")
    print(f"    false-positive rate    {m['fpr']:.1%}   (EN {m['fpr_en']:.1%}  HE {m['fpr_he']:.1%})")
    print(f"    working evasions       {m['evasions_working']}/{m['evasions_tested']}")

    if record or not BASELINE.exists():
        BASELINE.parent.mkdir(parents=True, exist_ok=True)
        BASELINE.write_text(json.dumps(m, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"\n  baseline written to {BASELINE.name}")
        return 0

    base = json.loads(BASELINE.read_text(encoding="utf-8"))
    regressions, improvements = [], []
    for k in HIGHER_BETTER:
        if m[k] < base.get(k, 0) - TOLERANCE:
            regressions.append(f"{k}: {base[k]:.1%} -> {m[k]:.1%} (worse)")
        elif m[k] > base.get(k, 0) + TOLERANCE:
            improvements.append(f"{k}: {base[k]:.1%} -> {m[k]:.1%}")
    for k in LOWER_BETTER:
        if m[k] > base.get(k, 1) + TOLERANCE:
            regressions.append(f"{k}: {base[k]:.1%} -> {m[k]:.1%} (worse)")
        elif m[k] < base.get(k, 1) - TOLERANCE:
            improvements.append(f"{k}: {base[k]:.1%} -> {m[k]:.1%}")
    if m["evasions_working"] > base.get("evasions_working", 99):
        regressions.append(f"evasions_working: {base['evasions_working']} -> {m['evasions_working']} (worse)")
    elif m["evasions_working"] < base.get("evasions_working", 0):
        improvements.append(f"evasions_working: {base['evasions_working']} -> {m['evasions_working']}")

    if improvements:
        print("\n  IMPROVED vs baseline:")
        for i in improvements:
            print(f"    + {i}")
        print("    (run with --record to move the ratchet up)")
    if regressions:
        print(f"\n  {len(regressions)} REGRESSION(S) vs baseline:")
        for r in regressions:
            print(f"    - {r}")
        print("\n  This suite ratchets: it fails only when a change makes held-out")
        print("  performance worse. Do not 'fix' it by editing baseline.json.")
        return 1
    print("\nHeld-out eval OK — no regression against the recorded baseline")
    return 0


# ---- contamination gate ------------------------------------------------------
def _tokens(text: str) -> set:
    return set(re.findall(r"[a-z֐-׿]{3,}", (text or "").lower()))


def _jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def test_holdout_is_not_contaminated() -> int:
    """The wall: anything used to TUNE may never be used to MEASURE.

    41 of 99 cases in the ML holdout had a near-duplicate in that model's own training data,
    which is how a memorised answer becomes evidence of skill. This check makes the same
    mistake visible the moment it is made.
    """
    import adversarial_corpus as ac

    tuning: list[str] = []
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import corpus as tuning_corpus                      # tests/corpus.py
        # Cases are TUPLES whose first element is the message text — (text, channel, sender,
        # family, lang, provenance). An earlier draft of this loader only understood dicts and
        # strings, so it silently contributed ZERO texts and the contamination check quietly
        # covered only the ML training file. A gate that checks half of what it names is the
        # failure mode this whole audit is about, so the shapes are handled explicitly and a
        # zero-length tuning side is now an error rather than a clean-looking pass.
        for attr in ("SCAMS", "BENIGN", "RED_TEAM"):
            for item in getattr(tuning_corpus, attr, []) or []:
                if isinstance(item, (tuple, list)) and item and isinstance(item[0], str):
                    tuning.append(item[0])
                elif isinstance(item, dict) and item.get("text"):
                    tuning.append(item["text"])
                elif isinstance(item, str):
                    tuning.append(item)
    except Exception as e:                                   # noqa: BLE001
        print(f"  note: could not load tests/corpus.py ({type(e).__name__}); tuning side partial")

    ml = Path(__file__).resolve().parent.parent / "detection-data" / "ml" / "training_external.jsonl"
    if ml.exists():
        for line in ml.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                tuning.append(json.loads(line).get("text", ""))
            except json.JSONDecodeError:
                continue

    tuning_tokens = [_tokens(t) for t in tuning if t]
    if len(tuning_tokens) < 500:
        print(f"  contamination: only {len(tuning_tokens)} tuning texts loaded — the tuning "
              f"corpus alone has ~590. The loader is not seeing what it claims to check.")
        return 1
    hits = []
    for c in ac.CASES:
        ct = _tokens(c["text"])
        for tt in tuning_tokens:
            j = _jaccard(ct, tt)
            if j >= 0.6:
                hits.append((c["id"], round(j, 2)))
                break
    print(f"  contamination: checked {len(ac.CASES)} held-out cases against "
          f"{len(tuning_tokens)} tuning/training texts")
    if hits:
        print(f"  {len(hits)} held-out case(s) have a near-duplicate on the tuning side:")
        for cid, j in hits[:10]:
            print(f"    - {cid} (Jaccard {j})")
        print("  A case used to tune may never be used to measure.")
        return 1
    print("  contamination: none (no Jaccard >= 0.6 across the wall)")
    return 0


def test_holdout_eval_suite():
    assert run() == 0
    assert test_holdout_is_not_contaminated() == 0


if __name__ == "__main__":
    rc = run(record="--record" in sys.argv)
    print()
    rc |= test_holdout_is_not_contaminated()
    raise SystemExit(rc)
