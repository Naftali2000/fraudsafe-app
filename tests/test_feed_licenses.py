"""Coverage-assertion gate for the per-feed license summaries in NOTICE (plan 05-03, URL-05).

NOTICE is a PUBLIC licensing claim: it asserts that every URL threat-intelligence
feed FraudSafe INTEGRATES carries a documented license summary confirming its
caching / redistribution / attribution terms (URL-05, D-08). A claim like that
rots the moment the doc and the shipped feed set disagree, so this test makes the
claim machine-checkable and keeps it honest — exactly as tests/test_landscape_coverage.py
does for detection-data/LANDSCAPE.md. It parses the FEED-LICENSE:* blocks in NOTICE
and checks:

  1. NOTICE declares a FEED-LICENSE block for EVERY integrated feed and ONLY those —
     the declared block set equals INTEGRATED_FEEDS exactly (a dropped/swapped feed
     listed as an integrated block is a red build, and so is a missing one). This is
     the built==taxonomy set-equality of the landscape gate, applied to feeds.
  2. Each integrated feed's block NAMES its license, its redistribution status, and
     an attribution/use line — the cache/redistribution/attribution terms URL-05
     requires (case-insensitive substring checks; a genuine summary names all three).
  3. The DROPPED/swapped feeds (OpenPhish, Safe Browsing) are NOT integrated blocks,
     and NOTICE explicitly RECORDS that OpenPhish was DROPPED (commercial +
     redistribution forbidden) and Safe Browsing was SWAPPED to Web Risk
     (non-commercial-only) — the D-08 discipline and a Repudiation/honesty check.

The two documented constants below (INTEGRATED_FEEDS, DROPPED_OR_SWAPPED) are the
Phase-5 ground truth from 05-CONTEXT.md (D-01/D-08) and 05-RESEARCH.md §Licensing
Analysis. When a future phase integrates or drops a feed, it must edit BOTH NOTICE
and these constants — that is the honesty mechanism, not an accident of brittleness.

Run:  py tests/test_feed_licenses.py   (or via pytest)
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # pragma: no cover - non-reconfigurable stream
    pass

ROOT = Path(__file__).resolve().parent.parent
NOTICE = ROOT / "NOTICE"
TEXT = NOTICE.read_text(encoding="utf-8") if NOTICE.exists() else ""

# ---- Phase-5 ground truth (05-CONTEXT.md D-01/D-08; 05-RESEARCH.md §Licensing) ----
# The feeds FraudSafe INTEGRATES this milestone. URLhaus data is CC0 (bundled into
# the Ed25519-signed cache); Google Web Risk is Google data queried via a LOCAL
# hash-prefix DB (NOT redistributed). Both MUST carry a documented license summary
# in NOTICE or the build goes red.
INTEGRATED_FEEDS = {"URLhaus", "Google Web Risk"}

# The feeds named in early planning that were DROPPED / SWAPPED on for-profit
# licensing grounds (D-08). These must NEVER appear as an integrated FEED-LICENSE
# block — only in the drop/swap note.
DROPPED_OR_SWAPPED = {"OpenPhish", "Safe Browsing"}

# For each integrated feed: the term categories its block MUST name, and the
# case-insensitive substrings that satisfy each. Any one acceptable substring per
# category is enough; a genuine license summary names all three categories.
REQUIRED_TERMS: dict[str, dict[str, list[str]]] = {
    "URLhaus": {
        "license name":          ["cc0"],
        "redistribution status": ["redistribut"],        # redistributable / redistribution
        "attribution/use line":  ["abuse.ch"],
    },
    "Google Web Risk": {
        "license name":          ["google"],             # Google-owned data / Google terms
        "redistribution status": ["not redistributed", "live-query", "live query"],
        "attribution/use line":  ["attribution"],
    },
}


# ---- parsing ---------------------------------------------------------------

def _block(name: str) -> str | None:
    """Return the text between the FEED-LICENSE:<name>:START/END markers, or None."""
    start = f"<!-- FEED-LICENSE:{name}:START -->"
    end = f"<!-- FEED-LICENSE:{name}:END -->"
    i = TEXT.find(start)
    j = TEXT.find(end)
    if i == -1 or j == -1 or j < i:
        return None
    return TEXT[i + len(start):j]


def _declared_feed_blocks() -> set[str]:
    """Every feed name that has a FEED-LICENSE:<name>:START marker in NOTICE."""
    return set(re.findall(r"<!-- FEED-LICENSE:(.+?):START -->", TEXT))


def _has_near(a: str, b: str, window: int = 260) -> bool:
    """True if a case-insensitive match of `a` occurs within `window` chars of a
    match of `b` anywhere in NOTICE (co-occurrence in the same note/paragraph)."""
    ia = [m.start() for m in re.finditer(re.escape(a), TEXT, re.I)]
    ib = [m.start() for m in re.finditer(re.escape(b), TEXT, re.I)]
    return any(abs(i - j) <= window for i in ia for j in ib)


# ---- checks ----------------------------------------------------------------

def check_notice_present() -> list[str]:
    if not TEXT:
        return [f"NOTICE not found or empty at {NOTICE}"]
    return []


def check_declared_equals_integrated() -> list[str]:
    """The declared FEED-LICENSE block set must equal INTEGRATED_FEEDS exactly —
    nothing integrated that was not documented, nothing documented that is not an
    integrated feed (mirrors built==taxonomy set-equality in the landscape gate)."""
    if not TEXT:
        return []
    declared = _declared_feed_blocks()
    if declared != INTEGRATED_FEEDS:
        missing = sorted(INTEGRATED_FEEDS - declared)
        extra = sorted(declared - INTEGRATED_FEEDS)
        return [f"declared FEED-LICENSE blocks {sorted(declared)} != integrated "
                f"feeds {sorted(INTEGRATED_FEEDS)} (missing={missing}, extra={extra})"]
    return []


def check_integrated_feeds_documented() -> list[str]:
    """Every integrated feed has a block that names its license, its redistribution
    status, and an attribution/use line (the URL-05 cache/redistribution/attribution
    terms)."""
    fails: list[str] = []
    for feed in sorted(INTEGRATED_FEEDS):
        block = _block(feed)
        if block is None:
            fails.append(f"integrated feed '{feed}' has no FEED-LICENSE block "
                         f"(START/END markers) in NOTICE")
            continue
        low = block.lower()
        for category, accepted in REQUIRED_TERMS[feed].items():
            if not any(sub.lower() in low for sub in accepted):
                fails.append(f"'{feed}' block is missing a {category} "
                             f"(expected one of {accepted})")
    return fails


def check_dropped_feeds_not_integrated() -> list[str]:
    """A dropped/swapped feed must NEVER be listed as an integrated FEED-LICENSE
    block — only in the drop/swap note (D-01/D-08)."""
    fails: list[str] = []
    declared = _declared_feed_blocks()
    for feed in sorted(DROPPED_OR_SWAPPED):
        if feed in declared or _block(feed) is not None:
            fails.append(f"'{feed}' is DROPPED/swapped (D-08) but appears as an "
                         f"integrated FEED-LICENSE block — it may only be named in "
                         f"the drop/swap note")
    return fails


def check_drop_swap_recorded() -> list[str]:
    """NOTICE must explicitly record the D-08 decisions (a Repudiation/honesty
    check): OpenPhish DROPPED (commercial + redistribution forbidden); Safe Browsing
    SWAPPED to Web Risk (non-commercial-only)."""
    if not TEXT:
        return []
    fails: list[str] = []
    if not _has_near("OpenPhish", "drop"):
        fails.append("NOTICE does not record OpenPhish as DROPPED "
                     "(no 'OpenPhish' near 'drop')")
    if not (_has_near("OpenPhish", "commercial") or _has_near("OpenPhish", "redistribut")):
        fails.append("NOTICE does not state OpenPhish's drop reason "
                     "(commercial-use / redistribution forbidden)")
    if not _has_near("Safe Browsing", "Web Risk"):
        fails.append("NOTICE does not record Safe Browsing being swapped to Web Risk")
    if not _has_near("Safe Browsing", "non-commercial"):
        fails.append("NOTICE does not state Safe Browsing's swap reason "
                     "('non-commercial use only')")
    return fails


def run() -> int:
    fails = (check_notice_present()
             + check_declared_equals_integrated()
             + check_integrated_feeds_documented()
             + check_dropped_feeds_not_integrated()
             + check_drop_swap_recorded())
    if fails:
        print("FEED LICENSE COVERAGE FAILURES:")
        for f in fails:
            print("  ✗ " + f)
        print(f"\n{len(fails)} issue(s)")
        return 1

    print(f"NOTICE feed-license coverage OK — {len(INTEGRATED_FEEDS)} integrated feeds "
          f"documented: {', '.join(sorted(INTEGRATED_FEEDS))}.")
    print("  every integrated feed names license + redistribution + attribution; "
          "OpenPhish recorded DROPPED and Safe Browsing swapped to Web Risk (D-08); "
          "neither dropped feed is an integrated block.")
    return 0


# pytest entry points
def test_notice_present():
    assert check_notice_present() == []


def test_declared_blocks_equal_integrated_feeds():
    assert check_declared_equals_integrated() == []


def test_integrated_feeds_documented():
    assert check_integrated_feeds_documented() == []


def test_dropped_feeds_not_integrated():
    assert check_dropped_feeds_not_integrated() == []


def test_drop_swap_recorded():
    assert check_drop_swap_recorded() == []


if __name__ == "__main__":
    sys.exit(run())
