"""FraudSafe feedback harvest — the READ-ONLY health report over the review queue.

This is the missing heartbeat of the LEARN-01 loop. `review_queue.py` already
implements the human-gated path OUT of the queue (list -> confirm -> export ->
promote), but nothing tells you WHAT is waiting or WHERE the shipping engine now
disagrees with a human. This tool answers exactly that, and writes NOTHING:

  * it never touches tests/corpus.py, the SSOT, or any adaptive weight
  * it never confirms a label (the human gate in review_queue.py stays sacred)
  * it only READS the encrypted queue (same store.read_review_queue path that
    `list`/`export` use) and re-scores each message with the CURRENT engine

For every queued case it compares three things — the engine's ORIGINAL stored
suggestion, the LIVE engine verdict now, and the HUMAN label (if confirmed) — and
buckets them:

  PENDING          no human label yet            -> a human needs to review it
  FALSE_POSITIVE   human=benign, live engine flags (caution/danger)
  MISS             human=scam,   live engine says safe
  DRIFT            live engine != original stored suggestion (engine changed)
  AGREE            live engine matches the human label

FALSE_POSITIVE and MISS are the actionable clusters: they are real messages a
human confirmed the engine gets wrong today, and are what a rule/threshold fix
(or a review_queue.py export + promote) should target next.

Run it:
    py tools/harvest_feedback.py            # human-readable report
    py tools/harvest_feedback.py --json     # machine-readable (for CI summaries)

Requires the same env the store needs (FRAUDSAFE_DATABASE_URL to read the prod
queue; FRAUDSAFE_SECRET to decrypt the payloads). With neither set it reads the
local store and simply reports an empty queue — it never raises on an empty or
unreadable case, so it is safe to schedule.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from backend import store                                    # noqa: E402
from backend.detection.orchestrator import analyze           # noqa: E402
from backend.schema import AnalyzeRequest                     # noqa: E402


def _live_verdict(text: str, channel: str, sender: str | None, lang: str) -> str:
    """Re-score one message with the CURRENT engine. Returns the risk level, or
    'error' if the message can't be scored (never raises — one bad row must not
    sink the whole harvest)."""
    try:
        v = analyze(AnalyzeRequest(channel=channel or "text", content=text,
                                   sender=sender, lang=lang or "en"))
        return v.risk_level
    except Exception:
        return "error"


def _flagged(risk: str) -> bool:
    return risk in ("caution", "danger")


def classify(queue: list) -> dict:
    """Bucket every queue record. Read-only. Returns a dict of lists."""
    buckets: dict[str, list] = {
        "pending": [], "false_positive": [], "miss": [], "drift": [], "agree": [],
    }
    for rec in queue or []:
        content = (rec or {}).get("content") or ""
        if not content:
            continue
        channel = rec.get("channel") or "text"
        lang = rec.get("lang") or "en"
        sender = rec.get("sender")
        suggestion = (rec.get("engine_suggestion") or {})
        orig_risk = suggestion.get("risk")
        label = rec.get("label") or {}
        human = label.get("verdict")          # "benign" | "scam" | None
        live = _live_verdict(content, channel, sender, lang)

        item = {
            "content": content[:160],
            "channel": channel, "lang": lang,
            "engine_original": orig_risk,
            "engine_live": live,
            "human": human,
            "family": label.get("family") or suggestion.get("family"),
        }

        if human is None:
            buckets["pending"].append(item)
        elif human == "benign" and _flagged(live):
            buckets["false_positive"].append(item)
        elif human == "scam" and live == "safe":
            buckets["miss"].append(item)
        else:
            buckets["agree"].append(item)

        # Drift is orthogonal to the human buckets: the engine moved since capture.
        if orig_risk and live != "error" and live != orig_risk:
            buckets["drift"].append(item)
    return buckets


def _report(buckets: dict) -> str:
    n = {k: len(v) for k, v in buckets.items()}
    lines = [
        "FraudSafe feedback harvest",
        "=" * 42,
        f"  pending review : {n['pending']}",
        f"  FALSE POSITIVES: {n['false_positive']}   (human=benign, engine flags)",
        f"  MISSES         : {n['miss']}   (human=scam, engine safe)",
        f"  engine drift   : {n['drift']}   (live verdict != captured suggestion)",
        f"  agree          : {n['agree']}",
        "",
    ]
    for title, key in (("FALSE POSITIVES to fix", "false_positive"),
                       ("MISSES to fix", "miss")):
        if buckets[key]:
            lines.append(f"--- {title} ---")
            for it in buckets[key][:25]:
                lines.append(f"  [{it['engine_live']:7}] ({it['lang']}) {it['content']}")
            if len(buckets[key]) > 25:
                lines.append(f"  … and {len(buckets[key]) - 25} more")
            lines.append("")
    if not buckets["false_positive"] and not buckets["miss"]:
        lines.append("No engine/human disagreements — nothing to fix from confirmed cases.")
    if buckets["pending"]:
        lines.append(f"\n{n['pending']} capture(s) await human review: "
                     "py tools/review_queue.py list")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="harvest_feedback",
        description="Read-only health report over the review queue: pending, "
                    "false positives, misses, and engine drift. Writes nothing.")
    p.add_argument("--json", action="store_true",
                   help="emit machine-readable JSON (counts + items) instead of text")
    args = p.parse_args(argv)

    try:
        queue = store.read_review_queue()
    except Exception as exc:
        print("harvest failed to read the review queue: %s" % exc, file=sys.stderr)
        return 1

    buckets = classify(queue)
    if args.json:
        print(json.dumps({
            "counts": {k: len(v) for k, v in buckets.items()},
            "false_positive": buckets["false_positive"],
            "miss": buckets["miss"],
        }, ensure_ascii=False, indent=2))
    else:
        print(_report(buckets))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
