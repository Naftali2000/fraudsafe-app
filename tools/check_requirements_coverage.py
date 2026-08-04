"""Fail the build when the requirement tracker disagrees with itself (FIX-10).

This repo already earned the invariant "a gate is wired into a CI job in the same commit, or
it is not a gate", after an audit found 16 of 35 suites running in no job while every required
check was green. `tools/check_ci_coverage.py` enforces it — FOR TEST SUITES.

The insight was right and the enforcement was too narrow, and the same shape then recurred in
the requirement tracker itself. At the time this was written the project reported its own
completion FOUR different ways:

    .planning/HANDOFF.md          46 / 47 requirements
    .planning/REQUIREMENTS.md     44 / 47 (three boxes unchecked)
    .planning/STATE.md            64% (7 of 11 phases) — accurate when written, later stale
    gsd-sdk progress bar          46/46 ~ 100% (flagged by the author as overstating)

Nobody could answer "how done is this?" from the repo — not an investor, not a collaborator,
not the author in three months. Worse, LEARN-03 was ticked while the code contradicted it,
which is a green checkmark concealing an exploitable defect.

So this is the same rule, applied one level up: a requirement's checkbox and its traceability
row must agree, and a claimed count must match the boxes. It cannot tell you whether a
requirement is TRUE — only that the tracker is internally consistent, which is the part that
kept silently drifting.

    py tools/check_requirements_coverage.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQ = ROOT / ".planning" / "REQUIREMENTS.md"

# "- [x] **GATE-01**: ..."  /  "- [ ] **URL-01**: ..."
_BOX = re.compile(r"^- \[([ xX])\]\s+\*\*([A-Za-z0-9]+-\d+)\*\*", re.M)
# "| GATE-01 | Phase 1 | Complete |"
_ROW = re.compile(r"^\|\s*([A-Za-z0-9]+-\d+)\s*\|([^|]*)\|([^|]*)\|", re.M)
# "- v1 requirements: 47 total"
_TOTAL = re.compile(r"v1 requirements:\s*(\d+)\s*total", re.I)


def main() -> int:
    if not REQ.exists():
        print(f"FAIL: {REQ} not found")
        return 1
    src = REQ.read_text(encoding="utf-8")

    boxes = {rid: (mark.lower() == "x") for mark, rid in _BOX.findall(src)}
    rows = {rid: status.strip() for rid, _phase, status in _ROW.findall(src)}

    fails: list[str] = []

    if not boxes:
        fails.append("no requirement checkboxes parsed — the format changed and this gate "
                     "would silently pass on anything; fix the parser, do not delete the gate")
    if not rows:
        fails.append("no traceability rows parsed — same problem, same instruction")

    # 1. every checkbox has a row and vice versa
    for rid in sorted(set(boxes) - set(rows)):
        fails.append(f"{rid}: has a checkbox but no traceability row")
    for rid in sorted(set(rows) - set(boxes)):
        fails.append(f"{rid}: has a traceability row but no checkbox")

    # 2. the two must agree. "Complete" in the table means the box is ticked, and vice versa.
    for rid in sorted(set(boxes) & set(rows)):
        done_box = boxes[rid]
        done_row = rows[rid].lower().startswith("complete")
        if done_box != done_row:
            fails.append(
                f"{rid}: checkbox says {'complete' if done_box else 'OPEN'} but the "
                f"traceability row says {rows[rid]!r} — these must agree")

    # 3. a stated total must match what is actually there
    m = _TOTAL.search(src)
    if m and int(m.group(1)) != len(boxes):
        fails.append(f"header claims {m.group(1)} v1 requirements, {len(boxes)} checkboxes exist")

    checked = sum(1 for v in boxes.values() if v)
    print(f"requirements: {len(boxes)} tracked, {checked} complete, {len(boxes) - checked} open")
    if fails:
        print(f"\n{len(fails)} inconsistency(ies):")
        for f in fails:
            print(f"  - {f}")
        print("\nThe tracker is the one artifact that arbitrates 'is this done'. It has to "
              "agree with itself before it can arbitrate anything.")
        return 1
    print("requirement tracker OK — every checkbox agrees with its traceability row")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
