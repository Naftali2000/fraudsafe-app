#!/usr/bin/env python3
"""Fit the fusion operating point against the labeled corpus (CALIB-01, 03-08).

This is the crux of Phase 3: it turns the bootstrap `detection-data/calibration.yaml`
(03-01, values byte-equal to the old hand-tuned constants) into genuinely FITTED,
versioned data — the last thing that makes "the thresholds are fitted, not hand-tuned
constants" true end to end.

WHAT IS FITTED (D-07). Three decision thresholds live in the calibration SSOT:
`caution_t` / `danger_t` (the risk-tier cutpoints) and `critical_weight` (the
single-signal danger floor). The fused score is a noisy-OR of hand-authored signal
weights, NOT a probability, so Platt/isotonic calibration does not apply here (that
is the Phase 4 ML head). The right tool is CONSTRAINED OPERATING-POINT SELECTION: the
corpus yields a finite set of distinct fused scores, so an exhaustive stdlib grid over
their midpoints finds every achievable operating point. `fusion_scale` stays HELD at
1.0 (per-signal weight fitting is deferred).

THE SACRED CONSTRAINT (never a knob). After re-fitting, EN & HE FPR <= 4% AND
critical-family recall >= 95% must still hold, PER LANGUAGE. The fit treats these as
HARD CONSTRAINTS and optimizes the safety margin only among feasible points. If NO
operating point holds the budget, the fit FAILS LOUDLY (`FitError`, non-zero exit) and
tells the maintainer to fix the corpus or the weights — it NEVER loosens the budget to
make a fit "work" (03-CONTEXT governing rule; T-03-08a).

FIT/SERVE-SKEW DEFENSE (the sharpest risk; T-03-08b / RESEARCH Pitfall 1). The fitter
imports and calls the SAME threshold-free `orchestrator.score()` seam the runtime uses
(the noisy-OR confidence + whether a critical-weight signal is present). It NEVER
re-implements the fusion. A fitted threshold therefore means at serve time exactly what
it meant when it was fit — proven here: `level()` below reproduces `orchestrator.analyze()`
case-for-case on the offline path.

WHAT THE GROWN CORPUS REVEALS (a real Phase-4 signal, recorded in 03-08-SUMMARY). At
560 cases EVERY critical-family case carries a single signal at or above the weakest
critical weight (0.45), so `_critical_present` (`>=`) floors all of them to DANGER —
the critical floor carries 100% of critical recall by itself. Consequences:
  * `caution_t` is pinned by the benign ceiling: it must sit just above the highest
    benign fused score (0.28) so no hard-negative is flagged (FPR = 0) while catching
    the lowest scam (0.30). The fit places it at the midpoint of that razor-thin window.
  * `critical_weight` is pinned by the benign/critical SIGNAL separation: it must sit
    above the strongest benign signal (0.28) and below the weakest critical signal
    (0.45). The fit places it at the maximum-separation midpoint (most robust floor).
  * `danger_t` is NON-IDENTIFIABLE from this corpus: because the floor already carries
    critical recall, and there is no danger-vs-caution ground truth for non-critical
    scams, `danger_t` gates NOTHING — a whole plateau of danger_t values scores
    identically on every budget. The fit RETAINS the incumbent 0.62 (it sits squarely
    in the feasible plateau) rather than let an arbitrary tie-break push it to a
    degenerate extreme (e.g. 1.0, which would collapse the danger tier for every
    non-critical scam). This is reported, not hidden — see `_report_danger_plateau`.

LEAKAGE-SAFE SPLIT (CALIB-05 / D-08). Cases are clustered into campaigns and split by
whole campaign (`tools/campaign_split`) so a scam-kit template never straddles the
fit/holdout boundary. The budget is proven on the FIT SET (the ship-gate half) and the
time + novelty holdout metrics are computed and REPORTED (per-family recall at 560 is
too coarse to gate — RESEARCH Pitfall 3 / locked assumption #4).

DETERMINISM (the drift gate depends on it; T-03-08c / Pitfall 2). A fresh data dir and
no API key isolate the engine (ADAPTIVE starts empty, exactly as `eval_harness` runs);
every collection is sorted; thresholds round to a fixed precision; floats emit with
round-trip repr; the fit_date is an authored constant, not a runtime timestamp; LF
endings. Re-running on the committed corpus emits a byte-identical `calibration.yaml`.

    Run:     py tools/fit_calibration.py            # fit -> write yaml -> recompile
    Verify:  py tools/fit_calibration.py --check     # re-fit; fail on any drift

STDLIB ONLY (RESEARCH Standard Stack): no numpy / sklearn / scipy / pandas / datasketch.
Build-time only — this module is never imported by the /api/analyze request path.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

import yaml  # PyYAML — the build-tier dep compile_detection already relies on; used to
             # read the committed ml_cap/ml_weight back through the renderer (Phase 4).

# ---- engine isolation (BEFORE importing the engine) -----------------------
# Mirror tests/eval_harness.py: a fresh data dir means the adaptive model starts
# empty and the fit is a pure function of the committed corpus (determinism), and
# popping the API key keeps the offline path (no cloud escalation) — the same path
# the harness and the on-device engine take.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-fit-")
os.environ.pop("ANTHROPIC_API_KEY", None)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
if hasattr(sys.stdout, "reconfigure"):                          # UTF-8 console (Windows-safe)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from backend.schema import AnalyzeRequest                       # noqa: E402
from backend.detection.orchestrator import analyze, score      # noqa: E402  <-- the shared seam
from tools.campaign_split import campaigns, split, DEFAULT_SEED  # noqa: E402
from tests.corpus import all_cases, CRITICAL_FAMILIES           # noqa: E402
import tools.compile_detection as compile_detection             # noqa: E402

# ---- the budget (a governing invariant — NEVER loosened) ------------------
MAX_FPR = 0.04              # a false alarm costs a senior's trust as much as a miss
MIN_CRIT_RECALL = 0.95     # critical-family scams must be caught AT danger level
MIN_FLAG_RECALL = 0.85     # other scams must at least be flagged (harness parity)
LANGS = ("en", "he")

# ---- fit configuration (fixed for reproducibility) ------------------------
SEED = DEFAULT_SEED         # 20260720 — the leakage-safe split's fold seed
FIT_DATE = "2026-07-21"     # authored constant, NOT a runtime timestamp (Pitfall 2)
CAL_VERSION = 6             # bump on every re-fit -> feeds MODEL_VERSION (D-09); v6 = Phase-5
                            # feed/rdap principled-bound params (feed_weight, feed_half_life_days,
                            # feed_max_age_days, feed_sharedhost_cap, rdap_weight, rdap_young_days)
PRECISION = 4              # thresholds rounded to this many decimals (byte-stability)

# danger_t is NON-IDENTIFIABLE under the critical-weight floor (see module docstring):
# it gates no budget, so a whole plateau of values scores identically. Rather than let
# an arbitrary tie-break push it to a degenerate extreme, the fit RETAINS the incumbent
# operating value and PROVES it lies in the feasible plateau (_report_danger_plateau).
RETAINED_DANGER_T = 0.62

# alert_floor (D-02) is the notification-alert gate the should_alert policy reads (Plan 03):
# "is this danger confident enough to interrupt the human?" — a SEPARATE gate from the
# safe/caution/danger risk level. It is fitted on the RAW fused confidence (pre-floor, via
# the SAME score() seam), bounded strictly in (caution_t, danger_t], with CRITICAL_FAMILIES
# EXEMPT. Because every DANGER verdict is floored to confidence >= danger_t
# (orchestrator.py:141-143), any alert_floor <= danger_t keeps EVERY critical-family danger
# above the line — so alert_floor is NON-IDENTIFIABLE exactly like danger_t and is RETAINED
# = danger_t (the top of a proven feasible plateau; it suppresses nothing at serve time).
# The spam tag (Plan 03) is the operative suppressor this milestone; alert_floor becomes a
# live trim once Phase-4 makes non-critical danger separation identifiable. See RESEARCH
# Pitfall 3 / Code Examples 3. The bound <= danger_t is a HARD constraint (fail LOUD).
RETAINED_ALERT_FLOOR = RETAINED_DANGER_T   # == danger_t by construction (the D-02 bound)

# ---- Phase 5 feed/RDAP params (PRINCIPLED BOUNDS, not corpus-fit) ----------
# These six are NOT identifiable from the static corpus: tests/corpus.py is message
# text with no live feed-cache membership, so there is nothing to fit feed_weight or
# the decay curve against (RESEARCH Pitfall 4 — a fit over all_cases() with 0 feed hits
# is vacuous). They are set exactly as danger_t/alert_floor were retained: by the DESIGN
# bound (feed/rdap weights < critical_weight) and the feed's own freshness half-life,
# then additivity-verified — the empty-cache eval is byte-identical (a hit is additive,
# not yet consumed). They are AUTHORED here (not read-through like ml_cap/ml_weight),
# so a fresh fit is byte-identical and the drift gate stays green. Emitted under fitted:
# because they are versioned, schema-validated, drift-gated SSOT data — never hand-tuned
# code constants (D-06). The downstream feed layer (05-04) imports them from
# _generated/calibration.py and asserts feed_weight < critical_weight at import (URL-03).
FEED_WEIGHT = 0.33          # < critical_weight (0.37): a lone fresh feed hit = CAUTION, never
                            # DANGER alone (URL-03). Mirrors ml_cap/struct:prize_call_to_claim (0.33).
FEED_HALF_LIFE_DAYS = 10.0  # D-06 exponential half-life ~1-2 weeks: weight halves every 10 days.
FEED_MAX_AGE_DAYS = 60.0    # D-06 drop the hit past ~30-90 days (60 = mid-range); > half-life.
FEED_SHAREDHOST_CAP = 0.5   # D-07 shortener/CDN/shared-host discount — halves the hit so it sits
                            # below caution alone (a high_trust_allowlist domain suppresses entirely).
RDAP_WEIGHT = 0.25          # < critical_weight: a young-domain age is a sub-critical corroborator
                            # (URL-04), never an unaided DANGER.
RDAP_YOUNG_DAYS = 30.0      # URL-04 threshold: a domain registered within 30 days counts as young.
BARE_HOST_CAP = 0.7         # FIX-7: discount for a signal derived from a SCHEMELESS host recovered
                            # from running text rather than a written-out link. The seventh member of
                            # this principled-bound family and non-identifiable for the same reason —
                            # the corpus carries no "was the scheme omitted" label to fit against, and
                            # the widened extractor is verified the way the feed params were: the
                            # tuning-corpus eval is byte-identical (EN FPR 2.0%, HE FPR 2.9%,
                            # critical recall 100/100 unchanged), so the discount is additivity-
                            # verified, NOT corpus-budget-fitted. It only ever scales a weight DOWN,
                            # so no import-time bound is needed: a capped signal that was below
                            # critical_weight stays below it.

METHOD = ("grouped-kfold leakage-safe split + constrained max-margin operating-point "
          "selection; caution_t and critical_weight fitted to the corpus, danger_t and "
          "alert_floor retained (both non-identifiable — danger_t under the critical-weight "
          "floor, alert_floor under the danger-confidence floor, bounded <= danger_t); the "
          "six Phase-5 feed/rdap params are PRINCIPLED BOUNDS (feed/rdap weights < "
          "critical_weight), non-identifiable from the static corpus (no live-cache "
          "membership) and additivity-verified only — the empty-cache eval is byte-identical "
          "— explicitly NOT corpus-budget-verified under live feed hits (no labeled feed-hit "
          "corpus; the danger_t/alert_floor precedent)")

CAL_YAML = ROOT / "detection-data" / "calibration.yaml"


class FitError(RuntimeError):
    """No operating point holds the budget. Fail closed: the fit exits non-zero and
    the maintainer fixes the corpus or the weights — the budget is never loosened."""


# ---- score the corpus through the SHARED seam -----------------------------

def _scored_rows(cases: list[dict]) -> list[dict]:
    """One row per case: its fused confidence and strongest signal weight.

    The confidence comes from `orchestrator.score()` — the SAME noisy-OR the runtime
    verdict uses — so a threshold fitted against it means at serve time exactly what it
    meant here (fit/serve-skew defense). `max_weight` is the strongest single signal;
    `_critical_present` floors a case to danger when `max_weight >= critical_weight`,
    so recording it lets the grid vary the critical floor without re-scoring.
    """
    rows = []
    for c in cases:
        v = analyze(AnalyzeRequest(channel=c["channel"], content=c["text"], sender=c["sender"]))
        conf, _critical = score(v.signals)             # <-- shared fusion seam, not re-implemented
        max_weight = max((s.weight for s in v.signals), default=0.0)
        rows.append({
            "label": c["label"],
            "lang": c["lang"] if c["lang"] in LANGS else "en",
            "critical": c["critical"],                  # family in CRITICAL_FAMILIES (human label)
            "family": c["family"],
            "conf": round(conf, 3),
            "max_weight": round(max_weight, 3),
        })
    return rows


# ---- the operating point: one level function, identical to the runtime ----

def level(row: dict, caution_t: float, danger_t: float, critical_weight: float) -> str:
    """The risk level for a case under a candidate operating point.

    This is the offline form of `orchestrator._risk_level` + the critical floor: a
    single signal at/above `critical_weight` floors to danger (mirroring
    `_critical_present`, which uses `>=`); otherwise the fused confidence maps through
    the two tier cutpoints. Proven to reproduce `orchestrator.analyze()` case-for-case
    on the offline path (see tests/test_calibration.py behavioural diff).
    """
    if row["max_weight"] >= critical_weight:
        return "danger"
    if row["conf"] >= danger_t:
        return "danger"
    if row["conf"] >= caution_t:
        return "caution"
    return "safe"


def metrics(rows: list[dict], caution_t: float, danger_t: float, critical_weight: float) -> dict:
    """Per-language FPR + critical-family danger recall, plus aggregate flag recall —
    the SAME accounting tests/eval_harness.py uses (a false alarm and a critical miss
    are counted identically here and in the gate)."""
    out = {}
    for lang in LANGS:
        L = [r for r in rows if r["lang"] == lang]
        benign = [r for r in L if r["label"] == "benign"]
        crit = [r for r in L if r["critical"]]
        fpr = (sum(level(r, caution_t, danger_t, critical_weight) != "safe" for r in benign)
               / len(benign)) if benign else 0.0
        crec = (sum(level(r, caution_t, danger_t, critical_weight) == "danger" for r in crit)
                / len(crit)) if crit else 1.0
        out[lang] = {"fpr": fpr, "crit_recall": crec, "n_benign": len(benign), "n_crit": len(crit)}
    noncrit = [r for r in rows if r["label"] == "scam" and not r["critical"]]
    out["flag_recall"] = ((sum(level(r, caution_t, danger_t, critical_weight) != "safe"
                               for r in noncrit) / len(noncrit)) if noncrit else 1.0)
    return out


def feasible(fit_rows: list[dict], full_rows: list[dict],
             caution_t: float, danger_t: float, critical_weight: float) -> bool:
    """True iff the budget holds on BOTH the fit set (the ship-gate half, must-have #4)
    and the full corpus (eval_harness parity). Requiring both means the selected point
    cannot pass the fit set yet fail the harness."""
    for rows in (fit_rows, full_rows):
        m = metrics(rows, caution_t, danger_t, critical_weight)
        for lang in LANGS:
            if m[lang]["n_benign"] and m[lang]["fpr"] > MAX_FPR:
                return False
            if m[lang]["n_crit"] and m[lang]["crit_recall"] < MIN_CRIT_RECALL:
                return False
        if m["flag_recall"] < MIN_FLAG_RECALL:
            return False
    return True


def budget_margin(rows: list[dict], caution_t: float, danger_t: float, critical_weight: float) -> float:
    """The safety margin maximized among feasible points (RESEARCH Pattern 2): the
    summed worst-case headroom to the two binding ceilings. 0.04 (FPR) + 0.05 (recall)
    = 0.09 is the theoretical ceiling (FPR 0, critical recall 100%, both languages)."""
    m = metrics(rows, caution_t, danger_t, critical_weight)
    fpr_head = min(MAX_FPR - m[l]["fpr"] for l in LANGS)
    rec_head = min(m[l]["crit_recall"] - MIN_CRIT_RECALL for l in LANGS)
    return round(fpr_head + rec_head, 4)


# ---- candidate cutpoints (the achievable operating points) ----------------

def _midpoints(values: set[float]) -> list[float]:
    xs = sorted(values)
    return [round((a + b) / 2, PRECISION) for a, b in zip(xs, xs[1:])]


def _conf_candidates(rows: list[dict]) -> list[float]:
    """Threshold candidates for caution_t/danger_t: the midpoints between adjacent
    observed fused scores, plus the 0/1 extremes. A threshold only changes an outcome
    when it crosses a data point, so these midpoints are every achievable cutpoint."""
    return [0.0] + _midpoints({r["conf"] for r in rows}) + [1.0]


def _weight_candidates(rows: list[dict]) -> list[float]:
    """Critical-floor candidates: the midpoints between adjacent observed signal
    weights. The floor only re-labels a case when it crosses that case's strongest
    signal weight, so these are every achievable floor position."""
    return _midpoints({r["max_weight"] for r in rows})


# ---- selection (constrained max-margin, then data-driven tie-breaks) -------

def _select(fit_rows: list[dict], full_rows: list[dict]) -> dict:
    """Select the fitted operating point.

    Search the operating-point grid (caution_t x critical_weight) at the retained
    danger_t; keep only budget-feasible points; among the max-margin plateau pick the
    most robust, data-driven corner:
      * critical_weight -> the maximum-separation midpoint between the strongest benign
        signal and the weakest critical signal (furthest from BOTH, so a corpus/weight
        drift is least likely to un-floor a critical case or floor a benign one).
      * caution_t       -> the lowest feasible cutpoint (catches the most scams while
        holding FPR = 0), which for this corpus is the midpoint of the razor-thin
        benign/scam window.
    danger_t is retained (non-identifiable) and its feasibility + plateau are proven
    separately. Fail closed with a FitError if nothing holds the budget.
    """
    benign_sig_ceiling = max((r["max_weight"] for r in full_rows if r["label"] == "benign"),
                             default=0.0)
    crit_sig_floor = min((r["max_weight"] for r in full_rows if r["critical"]), default=1.0)

    ct_cands = _conf_candidates(full_rows)
    cw_cands = _weight_candidates(full_rows)
    dt = RETAINED_DANGER_T

    # Exhaustive grid over the achievable (caution_t, critical_weight) operating points.
    feas = []
    for cw in cw_cands:
        for ct in ct_cands:
            if not (ct < dt):                          # a caution tier must exist below danger
                continue
            if feasible(fit_rows, full_rows, ct, dt, cw):
                feas.append((budget_margin(full_rows, ct, dt, cw), ct, cw))
    if not feas:
        raise FitError(
            "INFEASIBLE: no (caution_t, critical_weight) operating point holds EN & HE "
            "FPR <= 4% at critical-recall >= 95% on both the fit set and the full corpus. "
            "The budget is a hard constraint and is NEVER loosened — fix the corpus "
            "(add benign hard-negatives / audit mislabels) or the signal weights, then "
            "re-fit. See 03-CONTEXT governing rule and eval_harness.py (do NOT edit it)."
        )

    max_margin = max(f[0] for f in feas)
    plateau = [(ct, cw) for margin, ct, cw in feas if abs(margin - max_margin) < 1e-9]

    def separation(cw: float) -> float:
        # Distance from the floor to the nearest opposing signal cloud (benign below,
        # critical above). Positive only inside the benign/critical gap; the argmax is
        # the most robust floor placement.
        return round(min(cw - benign_sig_ceiling, crit_sig_floor - cw), PRECISION)

    plateau_cws = sorted({cw for _ct, cw in plateau})
    # max separation; deterministic tie-break: closest to the balanced midpoint, then lowest.
    balanced = round((benign_sig_ceiling + crit_sig_floor) / 2, PRECISION)
    critical_weight = max(plateau_cws, key=lambda cw: (separation(cw), -abs(cw - balanced), -cw))
    caution_t = min(ct for ct, cw in plateau if cw == critical_weight)

    # Fail-closed guard: the selected triple must actually hold the budget.
    if not feasible(fit_rows, full_rows, caution_t, RETAINED_DANGER_T, critical_weight):
        raise FitError("INTERNAL: selected operating point is not feasible — refusing to emit.")

    return {
        "caution_t": round(caution_t, PRECISION),
        "danger_t": round(RETAINED_DANGER_T, PRECISION),
        "critical_weight": round(critical_weight, PRECISION),
        "max_margin": max_margin,
        "plateau_size": len(plateau),
        "benign_sig_ceiling": benign_sig_ceiling,
        "crit_sig_floor": crit_sig_floor,
        "separation": separation(critical_weight),
        "boot_separation": round(min(0.40 - benign_sig_ceiling, crit_sig_floor - 0.40), PRECISION),
    }


def _report_danger_plateau(full_rows: list[dict], caution_t: float, critical_weight: float) -> tuple:
    """Prove danger_t is non-identifiable: sweep it across every candidate above
    caution_t and report the feasible range whose budget margin equals the maximum.
    A wide range that all scores identically IS the non-identifiability finding."""
    dts = [d for d in _conf_candidates(full_rows) if d > caution_t]
    top = max(budget_margin(full_rows, caution_t, d, critical_weight) for d in dts)
    ok = [d for d in dts if abs(budget_margin(full_rows, caution_t, d, critical_weight) - top) < 1e-9
          and feasible(full_rows, full_rows, caution_t, d, critical_weight)]
    return (min(ok), max(ok), len(ok)) if ok else (None, None, 0)


# ---- alert_floor (D-02): the notification-interrupt gate -------------------

def alert_critical_retention(rows: list[dict], caution_t: float, danger_t: float,
                             critical_weight: float, alert_floor: float) -> tuple[float, int]:
    """Fraction of critical-family DANGERS whose serve-time confidence >= alert_floor.

    should_alert (Plan 03) can only fire on a danger, so a critical-family case that
    fails to reach danger is a RECALL problem (caught by the main fit), not an
    alert_floor suppression — only critical-family dangers are counted here. Their
    serve-time confidence is floored to >= danger_t (orchestrator.py:141-143), so any
    alert_floor <= danger_t retains 100% of them. This is measured, not asserted: it is
    the D-02 safety budget — the floor must NEVER drop a critical-family danger below the
    alert line."""
    crit_dangers = [r for r in rows if r["critical"]
                    and level(r, caution_t, danger_t, critical_weight) == "danger"]
    if not crit_dangers:
        return 1.0, 0
    kept = sum(1 for r in crit_dangers if max(r["conf"], danger_t) >= alert_floor)
    return kept / len(crit_dangers), len(crit_dangers)


def _report_alert_floor_plateau(full_rows: list[dict], caution_t: float, danger_t: float,
                                critical_weight: float) -> tuple:
    """Prove alert_floor is non-identifiable: sweep it across every candidate floor in
    (caution_t, danger_t] and report the feasible range that keeps 100% of critical-family
    dangers above the line. A wide range that all retain every critical danger IS the
    non-identifiability finding — there is no false-alert ground truth to pick a single
    value, so the fit retains danger_t and the spam tag (Plan 03) does the real
    suppression. Mirrors _report_danger_plateau (which sweeps danger_t)."""
    dt = round(danger_t, PRECISION)
    cands = [c for c in _conf_candidates(full_rows) if caution_t < c <= dt]
    if dt not in cands:                                 # guarantee the retained value is swept
        cands.append(dt)
    ok = [c for c in sorted(set(cands))
          if alert_critical_retention(full_rows, caution_t, danger_t, critical_weight, c)[0] >= 1.0]
    return (min(ok), max(ok), len(ok)) if ok else (None, None, 0)


def _select_alert_floor(full_rows: list[dict], caution_t: float, danger_t: float,
                        critical_weight: float) -> dict:
    """Fit + bound alert_floor (D-02), operating on the RAW fused confidence.

    Bounded strictly in (caution_t, danger_t] with CRITICAL_FAMILIES exempt. Because every
    critical-family danger is floored to serve-time confidence >= danger_t, any floor
    <= danger_t retains 100% of them — a WIDE plateau — so alert_floor is NON-IDENTIFIABLE
    exactly like danger_t. The fit RETAINS alert_floor = danger_t (the top of the feasible
    plateau; it suppresses nothing at serve time — the spam tag is the operative suppressor
    this milestone) and PROVES the plateau. Fails LOUD (FitError) if the bound cannot hold:
    the D-02 guarantee that a critical danger is never silenced is a hard constraint."""
    alert_floor = round(danger_t, PRECISION)            # RETAINED = danger_t (top of the bound)
    if not (caution_t < alert_floor <= danger_t):
        raise FitError(
            f"alert_floor {alert_floor} violates its bound (caution_t {caution_t} < "
            f"alert_floor <= danger_t {danger_t}). The bound is a hard D-02 constraint.")
    retention, n_crit = alert_critical_retention(
        full_rows, caution_t, danger_t, critical_weight, alert_floor)
    if retention < 1.0:
        raise FitError(
            f"alert_floor {alert_floor} would drop a critical-family danger below the alert "
            f"line (retention {retention:.3f} < 1.0 over {n_crit} critical-family dangers). "
            "D-02 FORBIDS ever silencing a critical danger — the bound alert_floor <= "
            "danger_t must keep every one above the line. Fix the corpus or the weights.")
    plo, phi, pn = _report_alert_floor_plateau(full_rows, caution_t, danger_t, critical_weight)
    return {
        "alert_floor": alert_floor,
        "alert_floor_plateau": (plo, phi, pn),
        "alert_crit_dangers": n_crit,
        "alert_crit_retention": round(retention, PRECISION),
    }


# ---- provenance + holdout metrics -----------------------------------------

def corpus_sha256(cases: list[dict]) -> str:
    """A deterministic hash of the committed corpus cases — pins the exact corpus the
    values were derived from (D-09 reproducibility). Order and fields are fixed, so the
    hash changes iff the corpus changes."""
    serial = [[c["text"], c["channel"], c["sender"], c["label"], c["family"],
               bool(c["critical"]), c["lang"], c["provenance"]] for c in cases]
    blob = json.dumps(serial, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def holdout_metrics(rows: list[dict], holdout_idx: list[int],
                    caution_t: float, danger_t: float, critical_weight: float) -> dict:
    """Per-language FPR + critical recall on the reserved time+novelty holdout —
    REPORTED, never gated (locked assumption #4 / Pitfall 3: per-family recall at 560
    is too coarse to gate)."""
    hold = [rows[i] for i in holdout_idx]
    m = metrics(hold, caution_t, danger_t, critical_weight)
    return {lang: {"fpr": round(m[lang]["fpr"], 3), "critical_recall": round(m[lang]["crit_recall"], 3)}
            for lang in LANGS}


# ---- deterministic emit ----------------------------------------------------

def _f(x: float) -> str:
    """Round-trip repr of a rounded float — byte-stable across runs."""
    return repr(round(float(x), PRECISION))


def emit_yaml(sel: dict, sha: str, corpus_n: int, hold: dict) -> str:
    """Render detection-data/calibration.yaml deterministically (LF endings, fixed
    float formatting, no timestamp). This text is the drift-gated source of truth."""
    return (
        "# detection-data/calibration.yaml - fitted fusion operating point (SSOT).\n"
        "#\n"
        "# THIS FILE IS THE SINGLE SOURCE OF TRUTH for the fusion decision thresholds.\n"
        "# tools/compile_detection.py reads it and emits the dependency-free\n"
        "# backend/detection/_generated/calibration.py that orchestrator.py imports at\n"
        "# runtime (CALIB-01) — the yaml itself NEVER touches the /api/analyze path.\n"
        "#\n"
        "# The VALUES here are MACHINE-EMITTED by tools/fit_calibration.py — a constrained\n"
        "# operating-point search over the labeled corpus. Do NOT hand-edit values; re-fit\n"
        "# to change them. A hand-edit desynchronizes the committed corpus from the fit and\n"
        "# is exactly what the drift gate exists to catch.\n"
        "#\n"
        "# FITTED (03-08) against the >=500-case corpus. caution_t sits just above the\n"
        "# highest benign fused score (FPR budget); critical_weight sits at the maximum-\n"
        "# separation midpoint between the strongest benign signal and the weakest critical\n"
        "# signal (robust danger floor). danger_t is RETAINED at the incumbent 0.62: under\n"
        "# the critical-weight floor every critical-family case is floored to danger, so\n"
        "# danger_t gates no budget (a plateau of values scores identically) — it is not\n"
        "# identifiable from this corpus and is held rather than pushed to a degenerate\n"
        "# extreme. See tools/fit_calibration.py and 03-08-SUMMARY.md.\n"
        "#\n"
        "# alert_floor (D-02, added v3) is the notification-interrupt gate should_alert reads\n"
        "# (Plan 03) — a SEPARATE question from the risk level: is this danger confident enough\n"
        "# to interrupt the human? It is fitted on the RAW fused confidence, bounded in\n"
        "# (caution_t, danger_t], critical-family EXEMPT. Every danger is floored to confidence\n"
        "# >= danger_t, so alert_floor <= danger_t keeps every critical-family danger alerting —\n"
        "# alert_floor is non-identifiable (like danger_t) and RETAINED = danger_t; the spam tag\n"
        "# is the operative suppressor this milestone.\n"
        "#\n"
        "# ml_cap / ml_weight (Phase 4 compact-ML signal, added v4) bound the fused ml:scam_prob\n"
        "# contribution (w = min(ml_cap, ml_weight * p)): ml_cap is the max fused weight, kept\n"
        "# < critical_weight so the model can lift to CAUTION but never DANGER alone (CALIB-04);\n"
        "# ml_weight is the P(scam)->contribution slope. BOOTSTRAP 0.0 (no fused ML, zero\n"
        "# behaviour change) until the Plan-04 fit replaces them THROUGH this same renderer.\n"
        "#\n"
        "# feed_weight / feed_half_life_days / feed_max_age_days / feed_sharedhost_cap /\n"
        "# rdap_weight / rdap_young_days (Phase 5 URL threat-intelligence, added v6) bound the\n"
        "# live-feed + RDAP signals. They are PRINCIPLED BOUNDS, not corpus-fit: the static\n"
        "# corpus has no live-cache membership to fit against (the danger_t/alert_floor\n"
        "# precedent), so feed_weight/rdap_weight are authored < critical_weight (a feed hit or a\n"
        "# young-domain age can never DANGER alone — URL-03/04) and the *_days/cap set the D-06\n"
        "# freshness decay + D-07 shared-host discount. Additivity-verified only (the empty-cache\n"
        "# eval is byte-identical — the signals are not yet consumed), explicitly NOT corpus-\n"
        "# budget-verified under live feed hits (no labeled feed-hit corpus exists).\n"
        "#\n"
        "# Contract: detection-data/schema/calibration.schema.json\n"
        f"version: {CAL_VERSION}\n"
        "\n"
        "# Decision thresholds (D-07) + the alert gate (D-02). caution_t/danger_t are the\n"
        "# risk-tier cutpoints; critical_weight is the single-signal danger floor; alert_floor\n"
        "# is the notification-interrupt gate (should_alert reads it — Plan 03), retained =\n"
        "# danger_t so it never silences a critical-family danger (bound <= danger_t).\n"
        "# ml_cap/ml_weight (Phase 4, v4) bound the compact-ML fusion signal — bootstrap 0.0\n"
        "# (no fused ML until Plan 04; ml_cap < critical_weight keeps ml:scam_prob sub-DANGER).\n"
        "fitted:\n"
        f"  caution_t: {_f(sel['caution_t'])}\n"
        f"  danger_t: {_f(sel['danger_t'])}\n"
        f"  critical_weight: {_f(sel['critical_weight'])}\n"
        f"  alert_floor: {_f(sel['alert_floor'])}\n"
        f"  ml_cap: {_f(sel['ml_cap'])}\n"
        f"  ml_weight: {_f(sel['ml_weight'])}\n"
        "  # Phase 5 feed/RDAP params (URL-03/04, D-06/D-07): PRINCIPLED BOUNDS (feed/rdap\n"
        "  # weights < critical_weight), additivity-verified (empty-cache eval byte-identical),\n"
        "  # NOT corpus-budget-verified under live feed hits — the danger_t/alert_floor precedent.\n"
        f"  feed_weight: {_f(sel['feed_weight'])}\n"
        f"  feed_half_life_days: {_f(sel['feed_half_life_days'])}\n"
        f"  feed_max_age_days: {_f(sel['feed_max_age_days'])}\n"
        f"  feed_sharedhost_cap: {_f(sel['feed_sharedhost_cap'])}\n"
        f"  rdap_weight: {_f(sel['rdap_weight'])}\n"
        f"  rdap_young_days: {_f(sel['rdap_young_days'])}\n"
        "  # FIX-7: multiplicative discount applied to every signal derived from a\n"
        "  # SCHEMELESS host recovered from running text (\"pay at leumi-verify.click/il\")\n"
        "  # rather than an explicit http:// or www. link. A bare host is a weaker\n"
        "  # observation than a written-out link on two counts: the extraction itself is\n"
        "  # inferred (no scheme said \"this is a URL\"), and a person cannot tap it, so it\n"
        "  # is one step further from the harm. It is still evidence — this is a discount,\n"
        "  # not a veto. Same shape and the same reasoning as feed_sharedhost_cap above.\n"
        f"  bare_host_cap: {_f(sel['bare_host_cap'])}\n"
        "\n"
        "# Versioned here so it is fit-able later WITHOUT a schema change; only fusion_scale\n"
        "# is truly held this milestone (satisfies CALIB-01's fusion-weights clause without\n"
        "# per-signal fitting, per the small-corpus / sacred-budget logic).\n"
        "held:\n"
        "  fusion_scale: 1.0\n"
        "\n"
        "# The per-language budget the fit is proven against. A governing invariant — never\n"
        "# loosened to make a fit \"work\" (fix the corpus or the weights instead).\n"
        "constraints:\n"
        f"  max_fpr: {_f(MAX_FPR)}\n"
        f"  min_critical_recall: {_f(MIN_CRIT_RECALL)}\n"
        "  per_language: [en, he]\n"
        "\n"
        "# Honesty + reproducibility (D-09, D-12). corpus_sha256 pins the exact corpus the\n"
        "# values were derived from; a re-fit on a changed corpus changes this hash.\n"
        "provenance:\n"
        f"  corpus_sha256: \"{sha}\"\n"
        f"  corpus_n: {corpus_n}\n"
        f"  seed: {SEED}\n"
        f"  method: \"{METHOD}\"\n"
        f"  fit_date: \"{FIT_DATE}\"\n"
        # model_sha256 (Phase 4, v5+, OPTIONAL) hash-pins the bundled compact-ML .onnx to this
        # calibration. Fixed position (after fit_date); OMITTED when absent so the pre-Plan-04
        # bootstrap file round-trips byte-identically. The int8 export is not bit-reproducible, so
        # the binary is drift-gated by HASH (train_ml_signal.py --check), not by re-training in CI.
        + (f"  model_sha256: \"{sel['model_sha256']}\"\n" if sel.get("model_sha256") else "")
        + "\n"
        "# INTERNAL ONLY — never user-facing (D-12). Measured on the reserved time+novelty\n"
        "# holdout (REPORTED, not gated — per-family recall at n=560 is too coarse to gate).\n"
        "holdout_metrics:\n"
        f"  en: {{ fpr: {_f(hold['en']['fpr'])}, critical_recall: {_f(hold['en']['critical_recall'])} }}\n"
        f"  he: {{ fpr: {_f(hold['he']['fpr'])}, critical_recall: {_f(hold['he']['critical_recall'])} }}\n"
    )


# ---- driver ----------------------------------------------------------------

def _read_committed_ml() -> tuple[float, float, str | None]:
    """Read the committed fitted ml_cap/ml_weight + provenance.model_sha256 from calibration.yaml
    (the SSOT), or (0.0, 0.0, None) when the file or the keys are absent — the bootstrap-safe read
    that keeps a fresh `--check` byte-identical (the renderer passes the committed values straight
    through). The Plan-04 trainer overrides these via run_fit(ml_cap_override=..., ...,
    model_sha256_override=...) to inject the FITTED values through the SAME renderer — one
    renderer, one version."""
    try:
        doc = yaml.safe_load(CAL_YAML.read_text(encoding="utf-8")) or {}
        fitted = doc.get("fitted", {}) or {}
        prov = doc.get("provenance", {}) or {}
        return (float(fitted.get("ml_cap", 0.0)), float(fitted.get("ml_weight", 0.0)),
                prov.get("model_sha256"))
    except (OSError, ValueError, yaml.YAMLError):
        return 0.0, 0.0, None


def run_fit(ml_cap_override: float | None = None,
            ml_weight_override: float | None = None,
            model_sha256_override: str | None = None) -> tuple[str, dict]:
    """Score -> cluster -> split -> grid -> select -> render. Returns (yaml_text, report)
    WITHOUT writing anything (so --check can compare in memory). Raises FitError if
    infeasible.

    ml_cap_override / ml_weight_override / model_sha256_override (Phase 4): when None (the default
    — what `--check` and the bootstrap use) the compact-ML cap/slope + the artifact hash are READ
    THROUGH from the committed calibration.yaml (0.0 / omitted when absent), so a fresh fit is
    byte-identical. The Plan-04 trainer passes the FITTED values here so the SAME renderer emits
    them — no second renderer, no duplicated fitted block."""
    # The calibration thresholds are a RULES-ONLY operating point — the compact-ML signal is a
    # SEPARATE additive layer with its own fitted bound (ml_cap/ml_weight/onset). Score the corpus
    # with the ML disabled so a more-active classifier (e.g. the word-TF-IDF signal at a low onset)
    # cannot shift caution_t/critical_weight. The --check drift gate re-fits through this same path,
    # so disabling here keeps the committed thresholds and a fresh re-fit byte-identical.
    _ml_prev = os.environ.get("FRAUDSAFE_ML_DISABLED")
    os.environ["FRAUDSAFE_ML_DISABLED"] = "1"
    try:
        cases = list(all_cases())
        rows = _scored_rows(cases)
    finally:
        if _ml_prev is None:
            os.environ.pop("FRAUDSAFE_ML_DISABLED", None)
        else:
            os.environ["FRAUDSAFE_ML_DISABLED"] = _ml_prev

    campaign_ids = campaigns(cases)                    # leakage-safe clustering (CALIB-05)
    sp = split(cases, campaign_ids, seed=SEED)          # whole-campaign fit/holdout split
    fit_rows = [rows[i] for i in sp["fit"]]
    holdout_idx = sp["time_holdout"] + sp["novelty_holdout"]

    sel = _select(fit_rows, rows)
    dlo, dhi, dn = _report_danger_plateau(rows, sel["caution_t"], sel["critical_weight"])
    sel["danger_plateau"] = (dlo, dhi, dn)

    # alert_floor (D-02): fit + bound the notification-interrupt gate on the RAW fused
    # confidence, retained = danger_t (non-identifiable), critical-family exempt. Proven
    # on the FULL corpus (same rows the budget is proven against).
    sel.update(_select_alert_floor(rows, sel["caution_t"], sel["danger_t"], sel["critical_weight"]))

    # ml_cap/ml_weight (Phase 4 compact-ML signal): read-through from the committed SSOT
    # (default 0.0 = no fused ML, the byte-equal bootstrap) unless the Plan-04 trainer
    # injects the fitted values via the override params. Rendered through this SAME emitter.
    committed_cap, committed_weight, committed_sha = _read_committed_ml()
    sel["ml_cap"] = round(
        float(committed_cap if ml_cap_override is None else ml_cap_override), PRECISION)
    sel["ml_weight"] = round(
        float(committed_weight if ml_weight_override is None else ml_weight_override), PRECISION)
    sel["model_sha256"] = committed_sha if model_sha256_override is None else model_sha256_override

    # feed/rdap params (Phase 5): AUTHORED principled bounds, not corpus-fit and not
    # read-through — they are deterministic module constants, so a fresh fit is
    # byte-identical (the drift gate stays green). feed_weight/rdap_weight < critical_weight
    # is what URL-03/04 rely on; the downstream feed layer asserts it at import.
    sel["feed_weight"] = round(FEED_WEIGHT, PRECISION)
    sel["feed_half_life_days"] = round(FEED_HALF_LIFE_DAYS, PRECISION)
    sel["feed_max_age_days"] = round(FEED_MAX_AGE_DAYS, PRECISION)
    sel["feed_sharedhost_cap"] = round(FEED_SHAREDHOST_CAP, PRECISION)
    sel["rdap_weight"] = round(RDAP_WEIGHT, PRECISION)
    sel["rdap_young_days"] = round(RDAP_YOUNG_DAYS, PRECISION)
    sel["bare_host_cap"] = round(BARE_HOST_CAP, PRECISION)

    sha = corpus_sha256(cases)
    hold = holdout_metrics(rows, holdout_idx, sel["caution_t"], sel["danger_t"], sel["critical_weight"])
    text = emit_yaml(sel, sha, len(cases), hold)

    report = dict(sel)
    report.update({"corpus_n": len(cases), "corpus_sha256": sha, "holdout": hold,
                   "fit_n": len(fit_rows), "holdout_n": len(holdout_idx),
                   "fit_metrics": metrics(fit_rows, sel["caution_t"], sel["danger_t"], sel["critical_weight"]),
                   "full_metrics": metrics(rows, sel["caution_t"], sel["danger_t"], sel["critical_weight"])})
    return text, report


def _print_report(rep: dict) -> None:
    print("=" * 66)
    print("  FraudSafe calibration fit")
    print("=" * 66)
    print(f"  corpus: {rep['corpus_n']} cases  (fit {rep['fit_n']} / holdout {rep['holdout_n']})")
    print(f"  fitted operating point (was bootstrap 0.30 / 0.62 / 0.40):")
    print(f"    caution_t       = {rep['caution_t']}   (was 0.30) — just above benign ceiling "
          f"{rep['benign_sig_ceiling']}")
    print(f"    danger_t        = {rep['danger_t']}   (was 0.62) — RETAINED (non-identifiable; "
          f"floor gates critical recall)")
    print(f"    critical_weight = {rep['critical_weight']}   (was 0.40) — max-separation floor "
          f"(robustness {rep['separation']} vs {rep['boot_separation']} at 0.40)")
    print(f"    alert_floor     = {rep['alert_floor']}   (NEW v3, = danger_t) — RETAINED alert "
          f"gate (bound <= danger_t; {rep['alert_crit_dangers']} critical dangers all above the line)")
    print(f"    ml_cap          = {rep['ml_cap']}   (NEW v4) — compact-ML fusion bound (bootstrap "
          f"0.0 = no fused ML until Plan 04; ml_cap < critical_weight)")
    print(f"    ml_weight       = {rep['ml_weight']}   (NEW v4) — P(scam)->contribution slope (bootstrap 0.0)")
    print(f"    feed_weight     = {rep['feed_weight']}   (NEW v6) — principled bound < critical_weight "
          f"(hl {rep['feed_half_life_days']}d / max {rep['feed_max_age_days']}d / sharedhost cap "
          f"{rep['feed_sharedhost_cap']})")
    print(f"    rdap_weight     = {rep['rdap_weight']}   (NEW v6) — young-domain corroborator "
          f"< critical_weight (young <= {rep['rdap_young_days']}d)")
    print(f"  budget margin   = {rep['max_margin']}  (ceiling 0.09; plateau size {rep['plateau_size']})")
    dlo, dhi, dn = rep["danger_plateau"]
    print(f"  danger_t plateau: {dn} candidate values in ({dlo}, {dhi}] all score identically "
          f"-> danger_t is free; 0.62 retained")
    alo, ahi, an = rep["alert_floor_plateau"]
    print(f"  alert_floor plateau: {an} candidate floors in ({alo}, {ahi}] keep 100% of critical "
          f"dangers alerting -> non-identifiable; spam tag is the operative suppressor")
    for name, m in (("FIT", rep["fit_metrics"]), ("FULL", rep["full_metrics"])):
        print(f"  {name:4} budget: "
              f"EN fpr {m['en']['fpr']:.3f} crit {m['en']['crit_recall']:.3f} "
              f"[{m['en']['n_crit']}] | HE fpr {m['he']['fpr']:.3f} crit {m['he']['crit_recall']:.3f} "
              f"[{m['he']['n_crit']}] | flag {m['flag_recall']:.3f}")
    print(f"  holdout (report-only): EN {rep['holdout']['en']} | HE {rep['holdout']['he']}")
    print(f"  corpus_sha256 = {rep['corpus_sha256']}")
    print("=" * 66)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Fit the fusion operating point (CALIB-01).")
    parser.add_argument("--check", action="store_true",
                        help="re-fit and assert the committed calibration.yaml is byte-identical "
                             "(non-zero exit on drift); writes nothing")
    args = parser.parse_args(argv)

    try:
        text, report = run_fit()
    except FitError as exc:
        print("calibration fit FAILED — the budget was NOT loosened.\n", file=sys.stderr)
        print(str(exc), file=sys.stderr)
        return 2

    if args.check:
        current = CAL_YAML.read_bytes() if CAL_YAML.exists() else b""
        if current != text.encode("utf-8"):
            print("DRIFT: a fresh fit does not match the committed detection-data/calibration.yaml.",
                  file=sys.stderr)
            print("The committed values are not reproducible from the committed corpus — "
                  "re-run `py tools/fit_calibration.py` and commit the result.", file=sys.stderr)
            return 1
        print("calibration.yaml is byte-identical to a fresh fit (drift clean).")
        _print_report(report)
        return 0

    # Normal mode: write the fitted SSOT, then recompile the generated artifact so
    # backend/detection/_generated/calibration.py is regenerated from the new values.
    CAL_YAML.parent.mkdir(parents=True, exist_ok=True)
    with CAL_YAML.open("wb") as fh:
        fh.write(text.encode("utf-8"))
    _print_report(report)
    print("  wrote detection-data/calibration.yaml; recompiling generated artifact...")
    rc = compile_detection.main([])
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
