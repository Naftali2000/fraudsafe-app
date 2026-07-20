"""FraudSafe operator review + export CLI — the human gate OUT of the queue.

This is the EXPORT half of the LEARN-01 capture substrate (the ingress half is
`backend/detection/review_capture.py`, 03-02). Beta captures land in an
encrypted `review_queue.json` as `review_status="pending"` with the engine
verdict stored only as a SUGGESTION. This tool is the ONLY sanctioned path from
that queue into `tests/corpus.py` (the eval ground truth), and it runs OFFLINE.

Why a local operator CLI and not an HTTP endpoint (RESEARCH Open-Q 4 / V4):
review + export WRITE ground truth, so they are privileged. Exposing them as an
authenticated route would add an admin-authz surface to a consumer app; instead
export is a git-committed change reviewed in CI anyway, so a local CLI is both
safer and sufficient. There is deliberately NO `/api` route for review/export.

The three security invariants this tool enforces:

  • Human review gate = the corpus-poisoning defense (CALIB-05 / D-04). A case
    enters the corpus ONLY on an explicit per-case human confirmation. The engine
    verdict merely PRE-FILLS a suggestion to speed review; it is NEVER auto-
    accepted as the label. A malicious tester can flood the queue but can never
    reach the corpus.
  • Export is DELIBERATE, never automatic. `export` is a separate command that
    refuses any record whose `review_status` is not `confirmed` — pending and
    suggested captures are ignored. Export is append-only: it never rewrites an
    existing corpus case.
  • PII re-scrub at the git boundary (defense-in-depth over the capture-time
    scrub, D-05.4). `export` re-runs the SAME `review_capture.scrub_recipient_pii`
    on each captured message before it is written to the git-committed corpus:
    recipient-side PII (greeting name / email / long ID runs) is stripped, the
    scammer's artifacts (URL / phone / wallet / handle) are kept — they are the
    detection signal. One scrub implementation, applied at two boundaries.

Run it:

    py tools/review_queue.py list                     # pending captures + suggestions
    py tools/review_queue.py confirm 3 --family smishing_delivery --channel text --lang en
    py tools/review_queue.py confirm 4 --channel text --lang en --benign
    py tools/review_queue.py export                   # append confirmed -> tests/corpus.py

Confirmed cases are appended as the corpus 6-tuple
`(text, channel, sender, family_hint, lang, "beta-confirmed")` — `beta-confirmed`
is in `tests.corpus.ALLOWED_PROVENANCE` and, being human-confirmed, never starts
with "engine" (the machine-checkable form of CALIB-05).
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

# Repo root on the path so `py tools/review_queue.py ...` runs as a script and
# `import tools.review_queue` works (tools/ is a PEP-420 namespace package).
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from backend import store, security                              # noqa: E402
# The ONE PII scrub, reused at the export boundary (defense-in-depth, D-05.4).
from backend.detection.review_capture import scrub_recipient_pii  # noqa: E402
from backend.detection.fraud_taxonomy import FAMILY_BY_ID         # noqa: E402
# CRITICAL_FAMILIES = the critical-family space; all_cases lets us accept every
# family the corpus already recognises (a couple, e.g. loan_grant/quishing, are
# corpus labels not present in the compiled taxonomy).
from tests.corpus import CRITICAL_FAMILIES, all_cases            # noqa: E402


# ---- constants -------------------------------------------------------------
# Exported beta captures carry this provenance. It is in ALLOWED_PROVENANCE and
# is human-confirmed, so it can never be an "engine*" (engine-derived) label.
PROVENANCE = "beta-confirmed"
CORPUS_PATH = _ROOT / "tests" / "corpus.py"   # default export target; tests override it


# ---- the valid human-label space -------------------------------------------
def _valid_families() -> set[str]:
    """A confirmed scam family must RESOLVE (CALIB-05 / D-01): it is either a
    compiled taxonomy family or a family the corpus already uses. This rejects a
    typo or garbage label without rejecting an established corpus family; the
    engine's own suggestion still has to be re-typed by the human to be used."""
    fams = set(FAMILY_BY_ID.keys())
    fams |= {c["family"] for c in all_cases() if c.get("family")}
    return fams


def is_critical(family: str | None) -> bool:
    """A confirmed family is critical iff it is in CRITICAL_FAMILIES (the same
    rule tests/corpus.all_cases applies)."""
    return bool(family and family in CRITICAL_FAMILIES)


# ---- encrypted-queue persistence (reuse store's Fernet-at-rest writer) -------
def _load_queue() -> list:
    return store.read_review_queue()


def _save_queue(queue: list) -> None:
    """Persist the queue through the SAME encrypted writer capture used. Fail
    CLOSED if encryption is unavailable — the queue holds message content and must
    never be written in plaintext (mirrors store.enqueue_review's guard)."""
    if security.encryption_status() != "encrypted_at_rest":
        raise RuntimeError(
            "refusing to persist the review queue unencrypted — it holds message content")
    store._write(store.REVIEW_QUEUE_FILE, queue)


# ---- list: show pending captures with the engine SUGGESTION -----------------
def list_pending(queue: list | None = None) -> list[tuple[int, dict]]:
    """Every still-pending capture with its stable full-queue index (the index
    `confirm` takes). The engine verdict is shown clearly as a SUGGESTION."""
    queue = _load_queue() if queue is None else queue
    return [(i, rec) for i, rec in enumerate(queue)
            if rec.get("review_status") == "pending"]


def _fmt_ts(ts: object) -> str:
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(float(ts)))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "????-??-??"


def _print_list(queue: list | None = None) -> int:
    pend = list_pending(queue)
    if not pend:
        print("No pending captures in the review queue.")
        return 0
    print("Pending captures — the engine verdict is a SUGGESTION; YOU confirm the label:\n")
    for i, rec in pend:
        sug = rec.get("engine_suggestion") or {}
        print("  [%d] captured %s   channel=%s lang=%s"
              % (i, _fmt_ts(rec.get("capture_ts")), rec.get("channel"), rec.get("lang")))
        print("       engine SUGGESTS: family=%s risk=%s   (a hint only — NOT the label)"
              % (sug.get("family"), sug.get("risk")))
        print("       content: %s" % (rec.get("content", "")[:180]))
    print("\nConfirm one (you supply the family — the engine never assigns it):")
    print("  py tools/review_queue.py confirm <index> --family <id> --channel <ch> --lang <en|he>")
    print("  py tools/review_queue.py confirm <index> --channel <ch> --lang <en|he> --benign")
    return 0


# ---- confirm: record the HUMAN label (distinct from engine_suggestion) ------
def confirm(index: int, family: str | None, channel: str, lang: str,
            verdict: str = "scam", queue: list | None = None) -> dict:
    """Record a human-confirmed label on one queue case and mark it `confirmed`.

    The label is written under a NEW `label` key, kept DISTINCT from the engine's
    `engine_suggestion` — the engine NEVER assigns this (CALIB-05 / D-04). A scam
    verdict REQUIRES a family that resolves against the taxonomy; a benign verdict
    clears the family (corpus benigns carry no family_hint). Nothing is exported
    here — export is a separate, deliberate command."""
    persist = queue is None
    queue = _load_queue() if queue is None else queue
    if not 0 <= index < len(queue):
        raise IndexError("no queue record at index %d (see `list`)" % index)
    rec = queue[index]
    if rec.get("review_status") == "exported":
        raise ValueError("record [%d] was already exported to the corpus" % index)

    verdict = "benign" if verdict == "benign" else "scam"
    if verdict == "scam":
        if not family or family not in _valid_families():
            raise ValueError(
                "family %r does not resolve against the taxonomy — a confirmed label "
                "must be a real family (CALIB-05)" % family)
    else:
        family = None   # benign cases carry no family_hint (matches corpus.BENIGN)

    rec["review_status"] = "confirmed"
    rec["label"] = {                       # HUMAN-confirmed, distinct from engine_suggestion
        "verdict": verdict,                # "scam" | "benign"
        "family": family,                  # taxonomy id, or None for benign
        "channel": channel,                # human confirms/corrects the channel
        "lang": lang,                      # human confirms/corrects the language
        "critical": is_critical(family),
        "confirmed_ts": time.time(),
    }
    if persist:
        _save_queue(queue)
    return rec


# ---- export: append confirmed cases to the corpus 6-tuple (deliberate) ------
def _row_literal(row: tuple) -> str:
    """A corpus 6-tuple as a valid Python source line. `repr` escapes quotes and
    keeps unicode (Hebrew) readable — the corpus's own literal style."""
    text, channel, sender, family, lang, prov = row
    return "(%r, %r, %r, %r, %r, %r)" % (text, channel, sender, family, lang, prov)


def _append_corpus(target: Path, rows_scam: list[tuple], rows_benign: list[tuple]) -> None:
    """Append-only: extend SCAMS/BENIGN via `+=` blocks at EOF. This never touches
    an existing case, and `all_cases()` reads the lists at call time so appended
    rows are picked up. No per-row date is written — the corpus's time holdout is
    derived from append ORDER, and the 6-tuple carries no date field (03-03)."""
    parts = [
        "",
        "",
        "# ---- beta-confirmed captures exported by tools/review_queue.py ----",
        "# Human-confirmed queue captures; recipient PII re-scrubbed at this boundary.",
        "# Append-only — existing cases are never rewritten.",
    ]
    for label, rows in (("SCAMS", rows_scam), ("BENIGN", rows_benign)):
        if not rows:
            continue
        parts.append("%s += [" % label)
        parts.extend("    %s," % _row_literal(r) for r in rows)
        parts.append("]")
    with target.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(parts) + "\n")


def export(target: str | Path = CORPUS_PATH, queue: list | None = None) -> list[tuple]:
    """Append every CONFIRMED case to the corpus target as a 6-tuple, then mark it
    exported so a re-run never double-appends. Refuses (skips) any record whose
    `review_status` is not `confirmed` — no auto-export of pending/suggested. The
    captured content is RE-SCRUBBED here (defense-in-depth) before it is written.

    `target` is parameterised so tests point at a temp file; the default is the
    real corpus. Returns the exported rows (empty if nothing was confirmed)."""
    persist = queue is None
    queue = _load_queue() if queue is None else queue

    rows_scam: list[tuple] = []
    rows_benign: list[tuple] = []
    exported_idx: list[int] = []
    for i, rec in enumerate(queue):
        if rec.get("review_status") != "confirmed":
            continue                       # deliberate: only human-confirmed cases cross
        label = rec.get("label")
        if not label:
            continue
        # Defense-in-depth: the SAME capture-time scrub, re-run at the git boundary.
        scrubbed = scrub_recipient_pii(rec.get("content", ""))
        row = (scrubbed, label.get("channel"), rec.get("sender"),
               label.get("family"), label.get("lang"), PROVENANCE)
        (rows_benign if label.get("verdict") == "benign" else rows_scam).append(row)
        exported_idx.append(i)

    rows = rows_scam + rows_benign
    if not rows:
        return []

    _append_corpus(Path(target), rows_scam, rows_benign)
    for i in exported_idx:                  # idempotent: confirmed -> exported
        queue[i]["review_status"] = "exported"
    if persist:
        _save_queue(queue)
    return rows


# ---- CLI --------------------------------------------------------------------
def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="review_queue",
        description="FraudSafe operator review + export — LOCAL and offline; no HTTP surface. "
                    "The engine suggests, a human confirms, export is a deliberate step.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="show pending captures with the engine's suggestion")

    c = sub.add_parser("confirm", help="record a HUMAN-confirmed label on one pending case")
    c.add_argument("index", type=int, help="the case index from `list`")
    c.add_argument("--family", default=None, help="the confirmed fraud family (required for a scam)")
    c.add_argument("--channel", required=True, help="text | call | email | social | url ...")
    c.add_argument("--lang", required=True, choices=["en", "he"])
    g = c.add_mutually_exclusive_group()
    g.add_argument("--scam", action="store_const", const="scam", dest="verdict",
                   help="confirm as a scam (default)")
    g.add_argument("--benign", action="store_const", const="benign", dest="verdict",
                   help="confirm as a benign hard-negative")
    c.set_defaults(verdict="scam")

    e = sub.add_parser("export", help="append CONFIRMED cases to the corpus (deliberate, separate)")
    e.add_argument("--target", default=str(CORPUS_PATH),
                   help="corpus file to append to (default: the real tests/corpus.py)")

    args = p.parse_args(argv)

    if args.cmd == "list":
        return _print_list()

    if args.cmd == "confirm":
        try:
            rec = confirm(args.index, args.family, args.channel, args.lang, args.verdict)
        except (IndexError, ValueError, RuntimeError) as exc:
            print("confirm failed: %s" % exc, file=sys.stderr)
            return 1
        lab = rec["label"]
        print("confirmed [%d] as %s (family=%s, critical=%s) — the engine suggestion was NOT used"
              % (args.index, lab["verdict"], lab["family"], lab["critical"]))
        return 0

    if args.cmd == "export":
        try:
            rows = export(target=args.target)
        except RuntimeError as exc:
            print("export failed: %s" % exc, file=sys.stderr)
            return 1
        print("exported %d confirmed case(s) to %s with provenance=%s"
              % (len(rows), args.target, PROVENANCE))
        return 0

    return 2   # unreachable: subparser is required


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
