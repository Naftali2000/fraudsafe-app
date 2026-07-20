"""Coverage-assertion gate for detection-data/LANDSCAPE.md (plan 02-09, DATA-06).

LANDSCAPE.md is a PUBLIC comprehensiveness claim: it asserts the taxonomy covers
the researched 2026 global scam landscape with zero unmapped categories. A claim
like that rots the moment the doc and the compiled taxonomy disagree, so this test
makes the claim machine-checkable and keeps it honest (D-12). It parses the four
COVERAGE:* blocks in LANDSCAPE.md and cross-checks them against the compiled
taxonomy (backend.detection._generated.taxonomy.FAMILY_BY_ID):

  1. Every family the map marks `existing` or `new-P2` EXISTS in FAMILY_BY_ID.
  2. Every family the map marks `planned-P3` is ABSENT from FAMILY_BY_ID — proving
     it is documented-but-not-built (D-01: the 15 deferred families are built in
     Phase 3 with the >=500-case corpus they need to hold the FPR budget).
  3. No coverage row carries an empty or "unmapped" status (any of the four blocks).
  4. The map's built-family set (existing + new-P2) equals FAMILY_BY_ID EXACTLY —
     nothing claimed that was not built, nothing built that was not mapped — and
     the `existing` count equals len(FAMILY_BY_ID) minus the 3 new-P2 families.
  5. Every §2-B variant folds into a parent family that is itself `existing`.

The two documented constants below (NEW_P2_FAMILIES, PLANNED_P3_FAMILIES) are the
Phase 2 ground truth from 02-CONTEXT.md (D-01). When a future phase promotes a
planned-P3 family, it must edit BOTH LANDSCAPE.md and these constants — that is the
honesty mechanism, not an accident of brittleness.

Run:  py tests/test_landscape_coverage.py   (or via pytest)
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # pragma: no cover - non-reconfigurable stream
    pass

from backend.detection._generated.taxonomy import FAMILY_BY_ID   # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LANDSCAPE = ROOT / "detection-data" / "LANDSCAPE.md"
TEXT = LANDSCAPE.read_text(encoding="utf-8") if LANDSCAPE.exists() else ""

# The four machine-readable coverage blocks and the status vocabulary.
BLOCK_NAMES = ["FAMILIES", "VARIANTS", "ADDITIONS", "CHANNELS"]
ALLOWED_STATUS = {"existing", "new-P2", "planned-P3", "deliberate-exclusion", "planned"}

# Phase 2 ground truth (02-CONTEXT.md D-01). These 3 P0 families were BUILT this
# phase (must be in FAMILY_BY_ID); these 15 are documented-but-DEFERRED to Phase 3
# (must NOT be in FAMILY_BY_ID).
NEW_P2_FAMILIES = {"il_toll_kvish6", "financial_sextortion_minor", "phantom_hacker"}
PLANNED_P3_FAMILIES = {
    "payment_app_support_impersonation", "online_retailer_account",
    "il_tax_authority", "immigration_impersonation", "customs_drug_interdiction",
    "realestate_wire_fraud", "account_recovery_hijack", "messaging_device_link_ato",
    "consumer_data_extortion", "address_poisoning", "fake_wallet_support",
    "crypto_investment_platform", "forex_binary_options", "stock_pump_dump",
    "money_mule_reshipping",
}


# ---- parsing ---------------------------------------------------------------

def _block(name: str) -> str | None:
    """Return the text between the COVERAGE:<name>:START/END markers, or None."""
    start = f"<!-- COVERAGE:{name}:START -->"
    end = f"<!-- COVERAGE:{name}:END -->"
    i = TEXT.find(start)
    j = TEXT.find(end)
    if i == -1 or j == -1 or j < i:
        return None
    return TEXT[i + len(start):j]


def _rows(block: str) -> list[list[str]]:
    """Parse a markdown table body into a list of 4-cell data rows (no header,
    no separator). Cells are stripped; a separator row (all dashes/colons) and the
    header row (status cell == "Status") are dropped."""
    out: list[list[str]] = []
    for line in block.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if not cells:
            continue
        # separator row: every cell is only dashes/colons/spaces
        if all(c and set(c) <= set("-: ") for c in cells):
            continue
        out.append(cells)
    return out


def _fid(cell: str) -> str:
    """Strip backticks/whitespace to recover a bare family id from column 1."""
    return cell.strip().strip("`").strip()


# ---- checks ----------------------------------------------------------------

def check_blocks_present() -> list[str]:
    fails: list[str] = []
    if not TEXT:
        return [f"LANDSCAPE.md not found or empty at {LANDSCAPE}"]
    for name in BLOCK_NAMES:
        if _block(name) is None:
            fails.append(f"missing COVERAGE:{name} block (START/END markers)")
    return fails


def _family_map() -> tuple[dict[str, str], list[str]]:
    """Return {family_id: status} from the FAMILIES block, plus structural fails
    (malformed rows / unrecognized status)."""
    fails: list[str] = []
    block = _block("FAMILIES")
    mapping: dict[str, str] = {}
    if block is None:
        return mapping, ["FAMILIES block missing"]
    for cells in _rows(block):
        if len(cells) != 4:
            fails.append(f"FAMILIES row is not 4 columns: {cells}")
            continue
        if cells[2] == "Status":          # header row
            continue
        fid, status = _fid(cells[0]), cells[2]
        if not fid:
            fails.append(f"FAMILIES row has empty family id: {cells}")
            continue
        if status not in {"existing", "new-P2", "planned-P3"}:
            fails.append(f"family '{fid}' has invalid/unmapped status {status!r}")
            continue
        if fid in mapping:
            fails.append(f"family '{fid}' listed twice in the map")
        mapping[fid] = status
    return mapping, fails


def check_existing_and_new_p2_are_built() -> list[str]:
    mapping, fails = _family_map()
    for fid, status in mapping.items():
        if status in {"existing", "new-P2"} and fid not in FAMILY_BY_ID:
            fails.append(f"'{fid}' marked {status} but ABSENT from FAMILY_BY_ID "
                         f"(claims a family that was not built)")
    return fails


def check_planned_p3_are_not_built() -> list[str]:
    mapping, fails = _family_map()
    for fid, status in mapping.items():
        if status == "planned-P3" and fid in FAMILY_BY_ID:
            fails.append(f"'{fid}' marked planned-P3 but PRESENT in FAMILY_BY_ID "
                         f"(a deferred family must be documented-not-built, D-01)")
    return fails


def check_no_unmapped_rows() -> list[str]:
    """No row in ANY coverage block may carry an empty or 'unmapped' status."""
    fails: list[str] = []
    for name in BLOCK_NAMES:
        block = _block(name)
        if block is None:
            continue
        for cells in _rows(block):
            if len(cells) < 3:
                fails.append(f"{name} row is malformed (<3 columns): {cells}")
                continue
            if cells[2] == "Status":      # header row
                continue
            status = cells[2]
            if not status or status.lower() == "unmapped":
                fails.append(f"{name} row '{cells[0]}' has empty/unmapped status")
            elif status not in ALLOWED_STATUS:
                fails.append(f"{name} row '{cells[0]}' has unrecognized status "
                             f"{status!r} (not in {sorted(ALLOWED_STATUS)})")
    return fails


def check_map_equals_taxonomy() -> list[str]:
    """The built-family set (existing + new-P2) must equal FAMILY_BY_ID exactly,
    and the counts must reconcile: existing == len(FAMILY_BY_ID) - 3 new-P2."""
    mapping, fails = _family_map()
    existing = {f for f, s in mapping.items() if s == "existing"}
    new_p2 = {f for f, s in mapping.items() if s == "new-P2"}
    planned_p3 = {f for f, s in mapping.items() if s == "planned-P3"}
    built = existing | new_p2
    taxonomy = set(FAMILY_BY_ID)

    if built != taxonomy:
        only_map = sorted(built - taxonomy)
        only_tax = sorted(taxonomy - built)
        fails.append("built-family set (existing + new-P2) != FAMILY_BY_ID "
                     f"(map-only={only_map}, taxonomy-only={only_tax})")

    if existing & new_p2:
        fails.append(f"families listed as BOTH existing and new-P2: "
                     f"{sorted(existing & new_p2)}")

    if len(existing) != len(FAMILY_BY_ID) - len(new_p2):
        fails.append(f"existing count {len(existing)} != len(FAMILY_BY_ID) "
                     f"({len(FAMILY_BY_ID)}) - new-P2 ({len(new_p2)})")

    if new_p2 != NEW_P2_FAMILIES:
        fails.append(f"new-P2 families {sorted(new_p2)} != the 3 Phase-2 families "
                     f"{sorted(NEW_P2_FAMILIES)}")

    if planned_p3 != PLANNED_P3_FAMILIES:
        missing = sorted(PLANNED_P3_FAMILIES - planned_p3)
        extra = sorted(planned_p3 - PLANNED_P3_FAMILIES)
        fails.append(f"planned-P3 families do not match the 15 deferred (D-01) "
                     f"(missing={missing}, extra={extra})")

    return fails


def check_variants_fold_into_existing_families() -> list[str]:
    """Every §2-B variant maps into a parent that is a real, existing family."""
    fails: list[str] = []
    block = _block("VARIANTS")
    if block is None:
        return ["VARIANTS block missing"]
    for cells in _rows(block):
        if len(cells) != 4:
            fails.append(f"VARIANTS row is not 4 columns: {cells}")
            continue
        if cells[2] == "Status":          # header row
            continue
        parent, status = _fid(cells[0]), cells[2]
        if status != "existing":
            fails.append(f"variant parent '{parent}' has status {status!r}, "
                         f"expected existing")
        if parent not in FAMILY_BY_ID:
            fails.append(f"variant maps into '{parent}', which is ABSENT from "
                         f"FAMILY_BY_ID")
    return fails


def run() -> int:
    fails = (check_blocks_present()
             + check_existing_and_new_p2_are_built()
             + check_planned_p3_are_not_built()
             + check_no_unmapped_rows()
             + check_map_equals_taxonomy()
             + check_variants_fold_into_existing_families())
    if fails:
        print("LANDSCAPE COVERAGE FAILURES:")
        for f in fails:
            print("  ✗ " + f)
        print(f"\n{len(fails)} issue(s)")
        return 1

    mapping, _ = _family_map()
    n_existing = sum(1 for s in mapping.values() if s == "existing")
    n_new = sum(1 for s in mapping.values() if s == "new-P2")
    n_planned = sum(1 for s in mapping.values() if s == "planned-P3")
    print(f"LANDSCAPE coverage OK — {len(mapping)} researched families mapped: "
          f"{n_existing} existing + {n_new} new-P2 + {n_planned} planned-P3.")
    print(f"  built (existing + new-P2) == FAMILY_BY_ID ({len(FAMILY_BY_ID)} families), "
          f"all {n_planned} planned-P3 absent from it, zero unmapped rows.")
    return 0


# pytest entry points
def test_existing_and_new_p2_families_are_built():
    assert check_existing_and_new_p2_are_built() == []


def test_planned_p3_families_are_not_built():
    assert check_planned_p3_are_not_built() == []


def test_no_coverage_row_is_unmapped():
    assert check_no_unmapped_rows() == []


def test_map_equals_compiled_taxonomy():
    assert check_map_equals_taxonomy() == []


def test_variants_fold_into_existing_families():
    assert check_variants_fold_into_existing_families() == []


def test_all_coverage_blocks_present():
    assert check_blocks_present() == []


if __name__ == "__main__":
    sys.exit(run())
