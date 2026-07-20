"""Leakage-safe campaign clustering + group-aware corpus split (CALIB-05 / D-08).

Scam kits reuse templates. A naive random train/holdout split drops near-identical
messages on both sides, so the holdout "generalisation" is really memorisation and
the FPR/recall look better than reality (the Phase 2 handoff lesson; 03-RESEARCH
Pitfall 5). This module is the defense: it clusters the corpus into *campaigns*
— connected components over two edge types — and then splits by WHOLE campaign so
a template family can never straddle the fit/holdout boundary.

    campaigns(cases)            -> a campaign_id per case (union-find root)
    split(cases, campaign_ids)  -> {time_holdout, novelty_holdout, fit, folds}

Two edges make two cases the same campaign:
  (a) a shared STRONG indicator — a URL host / crypto wallet / handle / phone that
      `adaptive._indicators` already extracts (u:/w:/h:/p:). A shared scam artifact
      means the same kit.
  (b) near-duplicate normalized text — shingle-Jaccard >= tau over 4-grams of
      `normalize.for_matching(text)`, the SAME normalization the engine sees, so a
      cluster matches detection reality.

Both reuse existing repo pieces rather than hand-rolling regexes or a normalizer.
The split reserves a TIME holdout (the newest whole campaigns, by a deterministic
recency proxy = append order in `cases`) and a NOVELTY holdout (standalone scam
cases whose fraud family the fit never sees), then runs campaign-grouped K-fold on
the remainder. `split()` itself asserts the post-condition that no campaign_id lands
on both sides — that assertion IS the CALIB-05 leakage guarantee.

STDLIB ONLY (03-RESEARCH Standard Stack): no numpy / sklearn / scipy / pandas /
datasketch. At n≈500 exact shingle-Jaccard + union-find is faster to write, fully
deterministic, and dependency-free; LSH/MinHash is for millions of docs (Phase 7+).

Determinism discipline (mirrors tools/compile_detection.py): every collection is
sorted before iteration, the fold assignment uses random.Random(SEED) over SORTED
campaign ids, and no timestamp or host detail is ever read — so two runs on the
same corpus produce identical campaigns and an identical split.
"""
from __future__ import annotations

import random
import sys
from pathlib import Path

# Importable whether loaded as `tools.campaign_split` from the repo root or run as
# a script — mirrors tests/eval_harness.py's path bootstrap.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.detection.adaptive import _indicators, _URL_RE  # fingerprints + url regex
from backend.detection.normalize import for_matching          # NFKC + homoglyph fold

# The subset of `_indicators` that marks a SHARED SCAM ARTIFACT (not just shared
# vocabulary): a crypto wallet, @handle, or phone number. Two messages carrying
# the same one are the same kit. URL hosts (u:) are handled separately below —
# see _strong() for why they cannot be taken straight from _indicators.
_ARTIFACT_PREFIXES = ("w:", "h:", "p:")

DEFAULT_SEED = 20260720   # fixed — the drift-safe fold assignment depends on it
SHINGLE_K = 4             # 4-gram word shingles for near-duplicate detection
KFOLD_K = 5               # campaign-grouped folds over the fit remainder
TIME_HOLDOUT_FRAC = 0.15  # newest ~15% of whole campaigns reserved by recency


# ---- feature extraction (reuse the engine's own seams) --------------------
def _shingles(text: str, k: int = SHINGLE_K) -> set[str]:
    """Word k-gram shingles of the normalized text (for near-duplicate Jaccard)."""
    toks = for_matching(text).lower().split()
    if not toks:
        return set()
    if len(toks) < k:
        return {" ".join(toks)}
    return {" ".join(toks[i:i + k]) for i in range(len(toks) - k + 1)}


def _url_host(url: str) -> str:
    """Registrable authority of a URL: scheme + a leading www. stripped, lowercased."""
    rest = url.split("://", 1)[-1]        # drop the scheme if present
    host = rest.split("/", 1)[0].lower()  # authority up to the first path slash
    return host[4:] if host.startswith("www.") else host


def _strong(text: str) -> set[str]:
    """The strong (shared-artifact) indicators of a message: URL host / wallet /
    handle / phone.

    NOTE: `_indicators` collapses every scheme-prefixed URL to the useless token
    `u:http:` — its `url.split("/")[0]` grabs the scheme before the host can be
    stripped — so taking `u:` straight from it would merge every message that
    merely contains an http link into one giant false campaign. adaptive.py is
    read-only (out of scope here), so we keep its correct w:/h:/p: artifacts and
    re-derive the real URL host ourselves from adaptive's OWN `_URL_RE` (reuse of
    the engine's url matcher, not a hand-rolled regex).
    """
    text = text or ""
    strong = {i for i in _indicators(text) if i[:2] in _ARTIFACT_PREFIXES}
    for url in _URL_RE.findall(text):
        host = _url_host(url)
        if host and host not in ("http:", "https:"):
            strong.add("u:" + host)
    return strong


# ---- clustering (union-find over the two edge types) ----------------------
def campaigns(cases: list[dict], jaccard_tau: float = 0.6) -> list[int]:
    """Return a campaign_id per case — the union-find root of its component.

    Root = the SMALLEST member index in the component, so the labelling is
    independent of union order and identical across runs (determinism).
    """
    n = len(cases)
    parent = list(range(n))

    def find(x: int) -> int:
        root = x
        while parent[root] != root:
            root = parent[root]
        while parent[x] != root:          # path compression
            parent[x], x = root, parent[x]
        return root

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra == rb:
            return
        lo, hi = (ra, rb) if ra < rb else (rb, ra)
        parent[hi] = lo                   # always attach to the smaller-index root

    sh = [_shingles(c["text"]) for c in cases]
    st = [_strong(c["text"]) for c in cases]
    for i in range(n):
        for j in range(i + 1, n):
            if st[i] & st[j]:                       # (a) shared scam artifact
                union(i, j)
                continue
            inter = len(sh[i] & sh[j])              # (b) near-duplicate template
            if inter:
                uni = len(sh[i] | sh[j])
                if uni and inter / uni >= jaccard_tau:
                    union(i, j)
    return [find(i) for i in range(n)]


# ---- leakage-safe group split ---------------------------------------------
def split(cases: list[dict], campaign_ids: list[int], seed: int = DEFAULT_SEED) -> dict:
    """Reserve time + novelty holdouts, then campaign-grouped K-fold the rest.

    Returns index lists (into `cases`) under keys:
      time_holdout    — every case of the newest ~15% of whole campaigns
      novelty_holdout — standalone scam cases whose family the fit never sees
      fit             — the remainder used for fitting/cross-validation
      folds           — KFOLD_K grouped test partitions of `fit` (no campaign
                        appears in two folds)

    The function asserts, as a post-condition, that no campaign_id is on both the
    fit side and any holdout side — the machine-checkable CALIB-05 leakage rule.
    """
    members: dict[int, list[int]] = {}
    for i, cid in enumerate(campaign_ids):
        members.setdefault(cid, []).append(i)
    all_campaigns = sorted(members)

    # --- TIME holdout: newest whole campaigns by recency proxy = append order ---
    # A campaign's recency is its MAX member index (later-appended = newer). Rank
    # ascending, then reserve the newest ~15% (with a floor of one campaign).
    ranked = sorted(all_campaigns, key=lambda c: (max(members[c]), c))
    n_time = max(1, round(TIME_HOLDOUT_FRAC * len(all_campaigns)))
    time_campaigns = set(ranked[-n_time:])
    remainder = [c for c in all_campaigns if c not in time_campaigns]

    # --- NOVELTY holdout: standalone scam cases with a family unseen elsewhere ---
    # A singleton campaign shares no strong indicator and no near-dup template with
    # anything (that is WHY it is a singleton), so the only thing left to test is a
    # family the fit has never met. We reserve scam singletons whose family appears
    # in no OTHER remainder campaign — a genuine "unseen family" generalisation test.
    novelty_campaigns: set[int] = set()
    novelty_holdout: list[int] = []
    for c in remainder:
        if len(members[c]) != 1:
            continue
        idx = members[c][0]
        case = cases[idx]
        if case.get("label") != "scam":
            continue
        fam = case.get("family")
        if not fam:
            continue
        seen_elsewhere = any(
            cases[oi].get("family") == fam
            for oc in remainder if oc != c
            for oi in members[oc]
        )
        if not seen_elsewhere:
            novelty_campaigns.add(c)
            novelty_holdout.append(idx)

    fit_campaigns = [c for c in remainder if c not in novelty_campaigns]

    # --- campaign-grouped K-fold over the fit remainder (seeded, sorted) ---
    rng = random.Random(seed)
    shuffled = sorted(fit_campaigns)
    rng.shuffle(shuffled)                 # deterministic for a fixed seed + input
    fold_of = {c: pos % KFOLD_K for pos, c in enumerate(shuffled)}
    folds: list[list[int]] = [[] for _ in range(KFOLD_K)]
    for c in fit_campaigns:
        for i in members[c]:
            folds[fold_of[c]].append(i)
    folds = [sorted(f) for f in folds]

    fit = sorted(i for c in fit_campaigns for i in members[c])
    time_holdout = sorted(i for c in time_campaigns for i in members[c])
    novelty_holdout = sorted(novelty_holdout)

    # ---- post-conditions: the leakage guarantee (CALIB-05) ----
    fit_cids = {campaign_ids[i] for i in fit}
    hold_cids = {campaign_ids[i] for i in (time_holdout + novelty_holdout)}
    assert fit_cids.isdisjoint(hold_cids), "campaign straddles the fit/holdout split"
    assert sorted(i for f in folds for i in f) == fit, "folds must partition the fit set"
    for a in range(KFOLD_K):
        for b in range(a + 1, KFOLD_K):
            ca = {campaign_ids[i] for i in folds[a]}
            cb = {campaign_ids[i] for i in folds[b]}
            assert ca.isdisjoint(cb), "campaign straddles two folds"

    return {
        "time_holdout": time_holdout,
        "novelty_holdout": novelty_holdout,
        "fit": fit,
        "folds": folds,
    }


# ---- manual inspection ----------------------------------------------------
def _summary() -> int:
    from tests.corpus import all_cases
    cases = list(all_cases())
    cid = campaigns(cases)
    n_campaigns = len(set(cid))
    sp = split(cases, cid)
    print(f"cases={len(cases)}  campaigns={n_campaigns}  "
          f"(largest={max(cid.count(r) for r in set(cid))})")
    print(f"  fit={len(sp['fit'])}  time_holdout={len(sp['time_holdout'])}  "
          f"novelty_holdout={len(sp['novelty_holdout'])}  "
          f"folds={[len(f) for f in sp['folds']]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_summary())
