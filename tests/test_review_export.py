"""Export-gate invariants for the operator review CLI (LEARN-01 export half / CALIB-05).

The value of tools/review_queue.py rests on a few invariants a TEST — not a
promise — must hold, because this is the boundary where an untrusted beta
capture can become eval ground truth:

  • NO-AUTO-EXPORT: `export` refuses any record that is not `confirmed`. A queue
    of only-pending captures exports NOTHING — a human must confirm each case
    first (the corpus-poisoning defense, T-03-05a).
  • SUGGESTION-ONLY: a pending record carries the engine verdict only as
    `engine_suggestion`; it has no human `label` until `confirm` sets one, and the
    engine's suggested family is NEVER used as the exported label (CALIB-05 /
    T-03-05b). We confirm a family DIFFERENT from the suggestion and prove the
    export used the human's.
  • FAMILY VALIDATION: `confirm` rejects a family that does not resolve against
    the taxonomy — a label must be a real family, not free text.
  • EXPORT-BOUNDARY PII-SCRUB: a RAW (unscrubbed) capture, confirmed and exported,
    comes out with the scammer's URL kept but the recipient's greeting-name
    removed — proving the scrub re-runs at the git boundary (defense-in-depth over
    the capture-time scrub, T-03-05c).
  • PROVENANCE: an exported case carries provenance == "beta-confirmed" (in
    ALLOWED_PROVENANCE, never "engine*") and a family that resolves.

Every export runs against a TEMP corpus file — the real tests/corpus.py is never
touched. Plain-assert, dual-entry (run() + def test_*), DATA_DIR-isolated before
importing backend.store, mirroring tests/test_capture_queue.py.

Run standalone:   py tests/test_review_export.py
Or with pytest:   py -m pytest tests/test_review_export.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

# Isolation seam — MUST run before importing backend.store (DATA_DIR is read at
# import time), and no stray API key can turn an analyze into a live LLM call.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-export-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Phase 8 (BACKEND-01): this suite exercises REAL store operations, which are now
# Postgres-backed. It skips loudly without FRAUDSAFE_DATABASE_URL; CI always sets one.
import dbtest                                          # noqa: E402

from backend import store                              # noqa: E402
import tools.review_queue as rq                         # noqa: E402
from tests.corpus import ALLOWED_PROVENANCE            # noqa: E402


# ---- helpers ---------------------------------------------------------------
def _pending(content: str, suggestion: dict, channel: str = "text", lang: str = "en") -> dict:
    """A pending review-queue record with the engine verdict as a SUGGESTION only
    (no human label yet) — the shape review_capture.enqueue persists."""
    return {
        "review_status": "pending",
        "content": content,
        "engine_suggestion": dict(suggestion),
        "channel": channel,
        "lang": lang,
        "sender": None,
        "capture_ts": time.time(),
    }


def _fresh_corpus() -> str:
    """A throwaway corpus target with empty SCAMS/BENIGN lists — export appends to
    it, so the real tests/corpus.py is never mutated by this test."""
    fd, path = tempfile.mkstemp(prefix="fraudsafe-corpus-target-", suffix=".py")
    os.close(fd)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("SCAMS = []\nBENIGN = []\n")
    return path


def _load_corpus(path: str) -> dict:
    ns: dict = {}
    exec(compile(open(path, encoding="utf-8").read(), path, "exec"), ns)  # noqa: S102 (test-owned file)
    return ns


# ---- the invariants --------------------------------------------------------
def check_no_auto_export(fails: list[str]) -> None:
    # Only-pending records must export NOTHING — export is a deliberate, human-
    # gated step, never automatic (T-03-05a).
    queue = [
        _pending("Pending scam, verify at http://noexport-a.example",
                 {"family": "phishing_bank", "risk": "danger"}),
        _pending("Pending benign-ish: your table for 2 is booked Friday 7pm",
                 {"family": None, "risk": "safe"}),
    ]
    target = _fresh_corpus()
    rows = rq.export(target=target, queue=queue)
    ns = _load_corpus(target)
    if rows or ns["SCAMS"] or ns["BENIGN"]:
        fails.append("export wrote un-confirmed (pending) records — no-auto-export gate failed")
    if any(r.get("review_status") != "pending" for r in queue):
        fails.append("export mutated a pending record it was required to refuse")


def check_suggestion_only(fails: list[str]) -> None:
    # (a) The REAL encrypted queue carries the engine verdict as a suggestion with
    #     NO human label until confirm — proven against store.read_review_queue.
    rec = _pending("Verify your bank account at http://sugg-bank.example now",
                   {"family": "phishing_bank", "risk": "danger"})
    if not store.enqueue_review(rec):
        fails.append("could not seed the encrypted review queue (encryption unavailable?)")
        return
    back = [r for r in store.read_review_queue()
            if "sugg-bank.example" in r.get("content", "")][-1]
    if back.get("engine_suggestion", {}).get("family") != "phishing_bank":
        fails.append("the pending record lost its engine suggestion")
    if "label" in back:
        fails.append("a pending record carries a human label before confirm (must be suggestion-only)")
    if back.get("review_status") != "pending":
        fails.append("the seeded capture is not pending")

    # (b) The engine's SUGGESTED family is never used as the exported label: the
    #     human confirms a DIFFERENT family and export must carry the human's.
    queue = [_pending("Verify your bank account at http://sugg-bank.example now",
                      {"family": "phishing_bank", "risk": "danger"})]
    if "label" in queue[0]:
        fails.append("a fresh pending record already carries a label")
    rq.confirm(0, "smishing_delivery", "text", "en", "scam", queue=queue)   # human picks a DIFFERENT family
    if "label" not in queue[0] or queue[0]["label"].get("family") != "smishing_delivery":
        fails.append("confirm did not record the human label distinct from the engine suggestion")
    target = _fresh_corpus()
    rq.export(target=target, queue=queue)
    fam = _load_corpus(target)["SCAMS"][-1][3]
    if fam == "phishing_bank":
        fails.append("exported family is the ENGINE suggestion, not the human label (CALIB-05 violated)")
    if fam != "smishing_delivery":
        fails.append("exported family is not the human-confirmed family")


def check_family_validation(fails: list[str]) -> None:
    # A confirmed family must RESOLVE against the taxonomy — garbage is rejected,
    # so the human cannot fat-finger a case into a non-existent family (T-03-05b).
    queue = [_pending("x http://valid.example", {"family": "phishing_bank", "risk": "danger"})]
    try:
        rq.confirm(0, "totally_not_a_real_family_zzz", "text", "en", "scam", queue=queue)
        fails.append("confirm accepted a family that does not resolve against the taxonomy")
    except ValueError:
        pass   # expected: the label must be a real family


def check_export_boundary_scrub(fails: list[str]) -> None:
    # Seed a RAW, unscrubbed capture so the EXPORT-boundary scrub is what removes
    # the recipient PII (defense-in-depth over the capture-time scrub, T-03-05c).
    raw = ("Hi Margaret Cohen, your DHL parcel is held: pay the release fee at "
           "http://dhl-fees.top/pay or call 052-987-6543")
    queue = [_pending(raw, {"family": "phishing_bank", "risk": "danger"})]
    rq.confirm(0, "smishing_delivery", "text", "en", "scam", queue=queue)
    target = _fresh_corpus()
    rq.export(target=target, queue=queue)
    text = _load_corpus(target)["SCAMS"][-1][0]
    if "dhl-fees.top" not in text:
        fails.append("export-boundary scrub removed the scam artifact (the URL must survive)")
    if "Margaret Cohen" in text:
        fails.append("export-boundary scrub left the recipient greeting-name in the git-committed corpus")


def check_provenance(fails: list[str]) -> None:
    queue = [_pending("Your parcel fee is due: http://prov-parcel.example",
                      {"family": "phishing_bank", "risk": "danger"})]
    rq.confirm(0, "smishing_delivery", "text", "en", "scam", queue=queue)
    target = _fresh_corpus()
    rq.export(target=target, queue=queue)
    row = _load_corpus(target)["SCAMS"][-1]
    prov, fam = row[5], row[3]
    if prov != "beta-confirmed":
        fails.append(f"exported provenance is {prov!r}, expected 'beta-confirmed'")
    if prov not in ALLOWED_PROVENANCE:
        fails.append("exported provenance is not in ALLOWED_PROVENANCE")
    if prov.startswith("engine"):
        fails.append("exported provenance starts with 'engine' (engine-derived label forbidden)")
    if fam not in rq._valid_families():
        fails.append("exported family does not resolve against the taxonomy/corpus")


# ---- runner ----------------------------------------------------------------
CHECKS = [
    ("no-auto-export (export refuses un-confirmed)", check_no_auto_export),
    ("engine verdict is a suggestion only (never the label)", check_suggestion_only),
    ("confirm validates the family against the taxonomy", check_family_validation),
    ("export-boundary PII scrub keeps artifact, strips PII", check_export_boundary_scrub),
    ("exported case is beta-confirmed with a valid family", check_provenance),
]


def run() -> int:
    # Loud skip without Postgres, matching every other store-touching suite (Phase 8 / D-02). This
    # suite drives the REAL review queue, so it needs a database — but it used to CRASH with
    # DatabaseNotConfigured instead of skipping, which made it the one permanent red in a local
    # full-suite run and trained the eye to ignore a failing test. Its own docstring already says it
    # mirrors tests/test_capture_queue.py; this is the part that was missing.
    if not dbtest.available():
        return dbtest.skip("test_review_export")
    dbtest.reset_schema()
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        check(fails)
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print("  x " + f)
        return 1
    print(f"\nExport-gate invariants OK - {len(CHECKS)} checks (LEARN-01 export half, CALIB-05).")
    return 0


# pytest entry points
def test_no_auto_export():
    f: list[str] = []
    check_no_auto_export(f)
    assert f == []


def test_suggestion_only():
    f: list[str] = []
    check_suggestion_only(f)
    assert f == []


def test_family_validation():
    f: list[str] = []
    check_family_validation(f)
    assert f == []


def test_export_boundary_scrub():
    f: list[str] = []
    check_export_boundary_scrub(f)
    assert f == []


def test_provenance():
    f: list[str] = []
    check_provenance(f)
    assert f == []


if __name__ == "__main__":
    sys.exit(run())
