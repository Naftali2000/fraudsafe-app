"""FraudSafe evaluation harness (UPGRADE-PROMPT Phase 1, step 1).

Runs the offline detection engine over the labeled corpus and reports:
  • false-positive rate (benign wrongly flagged) — the trust-critical metric
  • DANGER-level recall on critical families (life-savings scams) — held higher
  • overall flag recall on the rest
  • per-critical-family danger recall — fails if any drops below the bar
  • a separate red-team score (evasions + multi-turn pig-butchering arcs)

Budgets reflect the product bar: a false alarm erodes a senior's trust as much
as a miss, and a missed OTP/family-emergency/tech-support scam can cost life
savings. Run:  py tests/eval_harness.py   (offline, deterministic, CI-safe)
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-eval-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from backend.schema import AnalyzeRequest                    # noqa: E402
from backend.detection.orchestrator import analyze           # noqa: E402
from backend.detection.conversation import ConversationTracker  # noqa: E402
from backend.detection import orchestrator                   # noqa: E402
from tests.corpus import all_cases                           # noqa: E402
from tests import red_team                                   # noqa: E402

# ---- budgets (the product bar) --------------------------------------------
MAX_FPR = 0.04              # a false alarm costs trust — keep it near-zero
MIN_RECALL_DANGER = 0.95    # critical-family scams must be caught AT danger level
MIN_RECALL_CAUTION = 0.85   # other scams must at least be flagged
MIN_CRIT_FAMILY = 0.95      # each critical family's danger recall
MIN_REDTEAM = 0.90          # evasion pack must be caught


def _risk(text, channel, sender):
    return analyze(AnalyzeRequest(channel=channel, content=text, sender=sender)).risk_level


def run() -> int:
    crit_total = crit_danger = 0
    noncrit_total = noncrit_flagged = 0
    fp = benign = 0
    fam_total, fam_danger = {}, {}
    false_pos, danger_misses, caution_misses = [], [], []

    for c in all_cases():
        r = _risk(c["text"], c["channel"], c["sender"])
        flagged = r != "safe"
        if c["label"] == "benign":
            benign += 1
            if flagged:
                fp += 1
                false_pos.append((c["text"], r))
            continue
        if c["critical"]:
            fam = c["family"]
            crit_total += 1
            fam_total[fam] = fam_total.get(fam, 0) + 1
            if r == "danger":
                crit_danger += 1
                fam_danger[fam] = fam_danger.get(fam, 0) + 1
            else:
                danger_misses.append((c["text"], r, fam))
        else:
            noncrit_total += 1
            if flagged:
                noncrit_flagged += 1
            else:
                caution_misses.append((c["text"], r))

    fpr = fp / benign if benign else 0.0
    recall_danger = crit_danger / crit_total if crit_total else 0.0
    recall_caution = noncrit_flagged / noncrit_total if noncrit_total else 0.0

    # red team: evasions
    ev_total = ev_hit = 0
    ev_miss = []
    for e in red_team.evasion_cases():
        ev_total += 1
        if _risk(e["text"], e["channel"], e["sender"]) != "safe":
            ev_hit += 1
        else:
            ev_miss.append(e["text"])
    # red team: multi-turn arcs (fresh tracker; final message must flag)
    orig = orchestrator.CONVO
    arc_total = arc_hit = 0
    for a in red_team.arc_cases():
        orchestrator.CONVO = ConversationTracker()
        arc_total += 1
        last = "safe"
        for msg in a["messages"]:
            last = analyze(AnalyzeRequest(channel="social", content=msg, sender=a["sender"])).risk_level
        if last != "safe":
            arc_hit += 1
    orchestrator.CONVO = orig
    redteam_score = (ev_hit + arc_hit) / (ev_total + arc_total) if (ev_total + arc_total) else 0.0

    print("=" * 60)
    print("  FraudSafe evaluation")
    print("=" * 60)
    print(f"  False-positive rate:          {fpr:6.1%}   (budget <= {MAX_FPR:.0%})  [{fp}/{benign}]")
    print(f"  Danger recall (critical fam): {recall_danger:6.1%}   (budget >= {MIN_RECALL_DANGER:.0%})  [{crit_danger}/{crit_total}]")
    print(f"  Flag recall (other scams):    {recall_caution:6.1%}   (budget >= {MIN_RECALL_CAUTION:.0%})  [{noncrit_flagged}/{noncrit_total}]")
    print(f"  Red-team (evasions+arcs):     {redteam_score:6.1%}   (budget >= {MIN_REDTEAM:.0%})  [{ev_hit + arc_hit}/{ev_total + arc_total}]")
    print("-" * 60)
    crit_fail = []
    print("  Critical-family danger recall:")
    for f in sorted(fam_total):
        rec = fam_danger.get(f, 0) / fam_total[f]
        flag = "" if rec >= MIN_CRIT_FAMILY else "  ✗ BELOW BAR"
        if rec < MIN_CRIT_FAMILY:
            crit_fail.append(f)
        print(f"    {f:24} {fam_danger.get(f,0)}/{fam_total[f]}  {rec:5.0%}{flag}")
    for label, misses in (("DANGER MISSES", danger_misses), ("FLAG MISSES", caution_misses),
                          ("FALSE ALARMS", false_pos)):
        if misses:
            print(f"\n  {label} ({len(misses)}):")
            for m in misses:
                print("    " + " | ".join(str(x)[:66] for x in m))
    if ev_miss:
        print(f"\n  RED-TEAM MISSES ({len(ev_miss)}):")
        for m in ev_miss:
            print("    " + m[:66])
    print("=" * 60)

    ok = (fpr <= MAX_FPR and recall_danger >= MIN_RECALL_DANGER
          and recall_caution >= MIN_RECALL_CAUTION and redteam_score >= MIN_REDTEAM
          and not crit_fail)
    print("  RESULT:", "PASS ✓" if ok else f"FAIL ✗  {'(critical family below bar) ' if crit_fail else ''}(budget exceeded)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(run())
