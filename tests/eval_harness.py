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

import argparse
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
from tools.campaign_split import campaigns, split            # noqa: E402

# ---- budgets (the product bar) --------------------------------------------
MAX_FPR = 0.04              # a false alarm costs trust — keep it near-zero
MIN_RECALL_DANGER = 0.95    # critical-family scams must be caught AT danger level
MIN_RECALL_CAUTION = 0.85   # other scams must at least be flagged
MIN_CRIT_FAMILY = 0.95      # each critical family's danger recall
MIN_REDTEAM = 0.90          # evasion pack must be caught

# Hebrew slice is REPORT-ONLY until it reaches this many cases, then it becomes
# merge-blocking automatically — no code change needed. Rationale (GATE-02 /
# D-04): English has the statistical power to gate today; a 3-case Hebrew slice
# does not, so failing CI on it would manufacture false confidence. Encoding the
# threshold here means Phase 3's corpus growth flips HE from report-only to
# blocking the moment the Hebrew corpus is large enough to be meaningful. Bump
# this only with a deliberate decision about what sample size is trustworthy.
HE_GATE_MIN_CASES = 50


def _risk(text, channel, sender):
    return analyze(AnalyzeRequest(channel=channel, content=text, sender=sender)).risk_level


def evidence_ok(verdict) -> bool:
    """Evidence-grounding predicate (GATE-03 / D-05).

    Every DANGER or CAUTION verdict must carry at least one non-empty,
    human-readable evidence token; a high-risk verdict with an empty (or
    whitespace-only) evidence list is a scoreless "our AI thinks so" reason and
    is rejected. SAFE verdicts need no evidence. Pure and side-effect free so it
    is unit-testable against a fabricated Verdict.
    """
    if verdict.risk_level in ("danger", "caution"):
        return any(e.strip() for e in verdict.evidence)
    return True


def run() -> int:
    LANGS = ("en", "he")
    # Per-language accounting (GATE-02 / D-04): FPR, danger recall, and each
    # critical family's danger recall are tracked for EN and HE independently so
    # a quietly-monolingual regression can't hide inside an EN-dominated total.
    benign = {l: 0 for l in LANGS}
    fp = {l: 0 for l in LANGS}
    crit_total = {l: 0 for l in LANGS}
    crit_danger = {l: 0 for l in LANGS}
    fam_total = {l: {} for l in LANGS}
    fam_danger = {l: {} for l in LANGS}
    lang_count = {l: 0 for l in LANGS}
    # Non-critical flag recall stays an aggregate budget (unchanged).
    noncrit_total = noncrit_flagged = 0
    false_pos, danger_misses, caution_misses = [], [], []
    # Evidence-grounding (GATE-03 / D-05): any DANGER/CAUTION verdict produced
    # anywhere in the corpus — scam or benign — must carry real evidence.
    evidence_violations = []

    for c in all_cases():
        lang = c["lang"] if c["lang"] in LANGS else "en"
        lang_count[lang] += 1
        # One analyze() per case: reuse the full verdict for both the risk-level
        # accounting and the evidence-grounding check (single pass, no re-run).
        v = analyze(AnalyzeRequest(channel=c["channel"], content=c["text"], sender=c["sender"]))
        r = v.risk_level
        if not evidence_ok(v):
            evidence_violations.append((lang, r, c["text"]))
        flagged = r != "safe"
        if c["label"] == "benign":
            benign[lang] += 1
            if flagged:
                fp[lang] += 1
                false_pos.append((lang, c["text"], r))
            continue
        if c["critical"]:
            fam = c["family"]
            crit_total[lang] += 1
            fam_total[lang][fam] = fam_total[lang].get(fam, 0) + 1
            if r == "danger":
                crit_danger[lang] += 1
                fam_danger[lang][fam] = fam_danger[lang].get(fam, 0) + 1
            else:
                danger_misses.append((lang, c["text"], r, fam))
        else:
            noncrit_total += 1
            if flagged:
                noncrit_flagged += 1
            else:
                caution_misses.append((lang, c["text"], r))

    def fpr(l):
        return fp[l] / benign[l] if benign[l] else 0.0

    def drecall(l):
        return crit_danger[l] / crit_total[l] if crit_total[l] else 0.0

    def crit_fam_fails(l):
        return [f for f, tot in fam_total[l].items()
                if fam_danger[l].get(f, 0) / tot < MIN_CRIT_FAMILY]

    def slice_fails(l):
        """Budget breaches for one language slice (empty => passes)."""
        fails = []
        if benign[l] and fpr(l) > MAX_FPR:
            fails.append("FPR")
        if crit_total[l] and drecall(l) < MIN_RECALL_DANGER:
            fails.append("danger-recall")
        if crit_fam_fails(l):
            fails.append("critical-family")
        return fails

    recall_caution = noncrit_flagged / noncrit_total if noncrit_total else 0.0
    he_gated = lang_count["he"] >= HE_GATE_MIN_CASES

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
    # EN is hard-gated now; HE is report-only until HE_GATE_MIN_CASES, then gated.
    for l, name in (("en", "EN"), ("he", "HE")):
        gated = (l == "en") or he_gated
        if gated:
            note = "(gated)"
        else:
            note = f"(report-only — {lang_count['he']}/{HE_GATE_MIN_CASES} HE cases; needs {HE_GATE_MIN_CASES} to gate)"
        print(f"  {name} FPR:             {fpr(l):6.1%}   (budget <= {MAX_FPR:.0%})  [{fp[l]}/{benign[l]}]  {note}")
        print(f"  {name} critical-recall: {drecall(l):6.1%}   (budget >= {MIN_RECALL_DANGER:.0%})  [{crit_danger[l]}/{crit_total[l]}]  {note}")
    print(f"  Flag recall (other scams):    {recall_caution:6.1%}   (budget >= {MIN_RECALL_CAUTION:.0%})  [{noncrit_flagged}/{noncrit_total}]")
    print(f"  Red-team (evasions+arcs):     {redteam_score:6.1%}   (budget >= {MIN_REDTEAM:.0%})  [{ev_hit + arc_hit}/{ev_total + arc_total}]")
    print("-" * 60)
    print(f"  Critical-family danger recall  (EN gated; HE {'gated' if he_gated else 'report-only'}):")
    for l, name in (("en", "EN"), ("he", "HE")):
        for f in sorted(fam_total[l]):
            rec = fam_danger[l].get(f, 0) / fam_total[l][f]
            flag = "" if rec >= MIN_CRIT_FAMILY else "  ✗ BELOW BAR"
            print(f"    [{name}] {f:22} {fam_danger[l].get(f,0)}/{fam_total[l][f]}  {rec:5.0%}{flag}")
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
    print(f"\n  EVIDENCE-GROUNDING VIOLATIONS ({len(evidence_violations)})"
          "  — DANGER/CAUTION with empty evidence:")
    for lang, r, text in evidence_violations:
        print(f"    [{lang}/{r}] {text[:60]}")
    print("=" * 60)

    en_fails = slice_fails("en")                       # EN always hard-gated
    he_fails = slice_fails("he") if he_gated else []   # HE gates only at threshold
    ok = (not en_fails and not he_fails
          and recall_caution >= MIN_RECALL_CAUTION and redteam_score >= MIN_REDTEAM
          and not evidence_violations)
    reasons = []
    if en_fails:
        reasons.append("EN " + "/".join(en_fails))
    if he_fails:
        reasons.append("HE " + "/".join(he_fails))
    if recall_caution < MIN_RECALL_CAUTION:
        reasons.append("flag-recall")
    if redteam_score < MIN_REDTEAM:
        reasons.append("red-team")
    if evidence_violations:
        reasons.append(f"evidence-grounding ({len(evidence_violations)})")
    print("  RESULT:", "PASS ✓" if ok else "FAIL ✗  (" + ", ".join(reasons) + ")")
    return 0 if ok else 1


def run_holdout_report() -> int:
    """REPORT-ONLY (D-05 / CALIB-05, `--split holdout`): measure the per-language budget
    on the reserved time+novelty HOLDOUT slice — the leakage-safe generalisation check.

    This is NEVER a merge gate. A 560-case corpus split three ways (campaign-grouped fit
    / time holdout / novelty holdout) leaves per-critical-family recall measured on a
    handful of cases, so "95%" there is a coin toss (RESEARCH Pitfall 3) — exactly why
    the HE slice stays report-only below HE_GATE_MIN_CASES. So the holdout is measured
    and PRINTED for evidence, the fit-set budget + behavioural diff are the ship gate
    (locked assumption #4). The default full-corpus gate (run()) is left untouched, and
    this function always returns 0: it reports, it does not fail CI.
    """
    cases = list(all_cases())
    holdout_idx = (lambda sp: sp["time_holdout"] + sp["novelty_holdout"])(
        split(cases, campaigns(cases)))
    LANGS = ("en", "he")
    benign = {l: 0 for l in LANGS}
    fp = {l: 0 for l in LANGS}
    crit_total = {l: 0 for l in LANGS}
    crit_danger = {l: 0 for l in LANGS}
    for i in holdout_idx:
        c = cases[i]
        lang = c["lang"] if c["lang"] in LANGS else "en"
        r = analyze(AnalyzeRequest(channel=c["channel"], content=c["text"], sender=c["sender"])).risk_level
        if c["label"] == "benign":
            benign[lang] += 1
            if r != "safe":
                fp[lang] += 1
        elif c["critical"]:
            crit_total[lang] += 1
            if r == "danger":
                crit_danger[lang] += 1

    print("=" * 60)
    print("  FraudSafe evaluation — HELD-OUT slice (report-only)")
    print("=" * 60)
    print(f"  holdout cases: {len(holdout_idx)}  (leakage-safe: whole campaigns reserved)")
    for l, name in (("en", "EN"), ("he", "HE")):
        fpr = fp[l] / benign[l] if benign[l] else 0.0
        crec = crit_danger[l] / crit_total[l] if crit_total[l] else 1.0
        print(f"  {name} holdout FPR:             {fpr:6.1%}   [{fp[l]}/{benign[l]}]  (report-only)")
        print(f"  {name} holdout critical-recall: {crec:6.1%}   [{crit_danger[l]}/{crit_total[l]}]  (report-only)")
    print("-" * 60)
    print("  NOTE: report-only (D-05) — the fit-set budget + behavioural diff are the")
    print("  ship gate; this slice is too coarse per family to fail CI on (Pitfall 3).")
    print("=" * 60)
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="FraudSafe evaluation harness.")
    parser.add_argument("--split", choices=["holdout"], default=None,
                        help="'holdout': REPORT the per-language budget on the reserved "
                             "time+novelty holdout slice (report-only, never a gate). "
                             "Omit for the default full-corpus merge-blocking budget gate.")
    ns = parser.parse_args()
    sys.exit(run_holdout_report() if ns.split == "holdout" else run())
