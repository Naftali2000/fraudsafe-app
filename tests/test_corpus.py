"""Corpus mechanism gates for CALIB-05 (leakage-safe, provenance-honest growth).

This file encodes the machine-checkable half of CALIB-05 — the mechanism that
must hold for the corpus to be a trustworthy fit/holdout source, independent of
how big it is yet:

  • test_provenance_allowlist   — every case's label carries an allowlisted
    provenance (tests/corpus.py ALLOWED_PROVENANCE).
  • test_no_engine_derived_labels — no case is engine-derived. This is the
    machine-checkable form of "labels never derived solely from the current
    engine": any "engine*" provenance is forbidden.
  • test_bilingual_present      — both EN and HE cases exist, and HE benign
    hard-negatives exist (the scarce FPR-headroom slice).
  • test_split_leakage          — cluster the whole corpus into campaigns and
    split by WHOLE campaign; fit and holdout campaign_id sets must be DISJOINT so
    a scam kit's template cannot straddle the train/holdout boundary (D-08).
  • test_holdout_slices_exist   — the split reserves a time-based holdout and
    permits a novelty holdout, and produces grouped CV folds.
  • test_corpus_size            — the >=500 GROWTH TARGET. EN-carried and RED
    until 03-06/03-07 land the growth (see the function for why there is no HE
    floor). This is honest, not a failure of this plan.

Dual-entry, plain-assert (no pytest dependency), mirroring tests/test_compiler.py:
each check is an individually-invokable `test_*()` that raises on failure (so a
mid-phase plan can run the mechanism subset before the corpus reaches 500), and
`run()` aggregates all of them for a single pass/fail. `run()` is RED until the
growth target is met — the growth plans and the fit (03-08) gate on the full green.

Run:  py tests/test_corpus.py        (mechanism green now; size RED until growth)
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

# Isolate the data dir before importing anything that pulls in adaptive.py (its
# module-level MODEL reads data/adaptive_model.json). Mirrors eval_harness.py.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-corpus-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests.corpus import all_cases, ALLOWED_PROVENANCE   # noqa: E402
import tools.campaign_split as campaign_split            # noqa: E402

# The CALIB-05 growth target. EN-carried (see test_corpus_size for why).
TARGET_CORPUS_SIZE = 500


# ---- provenance gates (the anti-poisoning / honesty half) -----------------
def test_provenance_allowlist() -> None:
    """Every case's provenance is one of the allowlisted tags (CALIB-05 / D-12)."""
    bad = [(c["provenance"], c["text"][:40])
           for c in all_cases() if c["provenance"] not in ALLOWED_PROVENANCE]
    assert not bad, f"{len(bad)} case(s) outside ALLOWED_PROVENANCE: {bad[:3]}"


def test_no_engine_derived_labels() -> None:
    """No case is engine-derived — the machine-checkable form of CALIB-05.

    A ground-truth label must be human-confirmed, never assigned by the current
    engine, so any provenance beginning with "engine" is forbidden.
    """
    bad = sorted({str(c["provenance"]) for c in all_cases()
                  if str(c["provenance"]).startswith("engine")})
    assert not bad, f"engine-derived provenance found (CALIB-05 violation): {bad}"


def test_bilingual_present() -> None:
    """Both languages are present, and HE carries benign hard-negatives."""
    cases = list(all_cases())
    langs = {c["lang"] for c in cases}
    assert "en" in langs, "no English cases in the corpus"
    assert "he" in langs, "no Hebrew cases in the corpus"
    he_benign = [c for c in cases if c["lang"] == "he" and c["label"] == "benign"]
    assert he_benign, "no Hebrew benign hard-negatives (the FPR-headroom slice)"


# ---- leakage-safe split gates (the statistical-honesty half) --------------
def test_split_leakage() -> None:
    """The CALIB-05 leakage test (D-08).

    Cluster the whole corpus into campaigns (shared strong-indicator + near-dup
    text) and split by WHOLE campaign. The fit and holdout campaign_id sets must
    be DISJOINT, and no campaign may appear in two CV folds — that is what stops a
    reused scam-kit template from inflating the held-out FPR/recall.
    """
    cases = list(all_cases())
    cid = campaign_split.campaigns(cases)
    sp = campaign_split.split(cases, cid)
    fit_cids = {cid[i] for i in sp["fit"]}
    hold_cids = {cid[i] for i in (sp["time_holdout"] + sp["novelty_holdout"])}
    assert fit_cids.isdisjoint(hold_cids), \
        "a campaign straddles the fit/holdout split (leakage)"
    for a in range(len(sp["folds"])):
        for b in range(a + 1, len(sp["folds"])):
            ca = {cid[i] for i in sp["folds"][a]}
            cb = {cid[i] for i in sp["folds"][b]}
            assert ca.isdisjoint(cb), "a campaign straddles two CV folds (leakage)"


def test_holdout_slices_exist() -> None:
    """The split reserves a time-based holdout and permits a novelty holdout.

    time_holdout is always populated (the newest whole campaigns by the append-
    order recency proxy). The novelty holdout is a slice the machinery produces —
    it may be empty on a corpus with no genuinely unseen family, but the key must
    exist and be a valid list, and grouped CV folds must be produced.
    """
    cases = list(all_cases())
    cid = campaign_split.campaigns(cases)
    sp = campaign_split.split(cases, cid)
    assert sp["time_holdout"], "time-based holdout is empty — no recency slice reserved"
    assert isinstance(sp["novelty_holdout"], list), "novelty-holdout machinery missing"
    assert sp["folds"] and all(isinstance(f, list) for f in sp["folds"]), \
        "no campaign-grouped CV folds produced"


# ---- growth target (honestly RED until 03-06/03-07) -----------------------
def test_corpus_size() -> None:
    """>=500 human-confirmed cases — the CALIB-05 growth target.

    EN-CARRIED, by deliberate decision: Hebrew has no off-the-shelf dataset
    anywhere, so HE stays at its current ~thin slice (~35 benign) and grows via
    the LEARN-01 beta-capture pipeline as real HE traffic arrives ("keep what we
    have for the Hebrew, train as we go" — user, 2026-07-20). There is therefore
    deliberately NO HE-benign floor here; the >=500 is reached by EN growth in
    03-06/03-07. This check is RED until then — that is honest and expected, not a
    failure of the mechanism this plan delivers.
    """
    n = len(list(all_cases()))
    assert n >= TARGET_CORPUS_SIZE, (
        f"corpus has {n} cases; the >=500 target is EN-carried and lands in "
        f"03-06/03-07 (RED until then, by design)")


# ---- dual-entry runner (mirrors tests/test_compiler.py) -------------------
CHECKS = [
    ("provenance allowlist", test_provenance_allowlist),
    ("no engine-derived labels (CALIB-05)", test_no_engine_derived_labels),
    ("bilingual present (EN + HE + HE-benign)", test_bilingual_present),
    ("leakage-safe disjoint split (CALIB-05 / D-08)", test_split_leakage),
    ("time + novelty holdout slices", test_holdout_slices_exist),
    ("corpus size >= 500 (EN-carried; RED until 03-07)", test_corpus_size),
]


def run() -> int:
    fails: list[str] = []
    for name, check in CHECKS:
        try:
            check()
            print(f"  ok    {name}")
        except AssertionError as exc:
            fails.append(f"{name}: {exc}")
            print(f"  FAIL  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print("  x " + f)
        return 1
    print(f"\nCorpus gates OK — {len(CHECKS)} checks, {len(list(all_cases()))} cases.")
    return 0


if __name__ == "__main__":
    sys.exit(run())
