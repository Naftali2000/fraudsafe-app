"""Contract test for the detection-data SSOT JSON-Schema files (plan 02-01).

The `detection-data/schema/*.schema.json` documents are the enforcement contract
every downstream plan (the compiler, the 47-family migration, the new families)
authors against. A weak or dishonest schema lets bad data through later, so this
test proves three things — offline and deterministically:

  1. All five schemas load as JSON and are themselves legal JSON-Schema
     Draft 2020-12 documents (jsonschema.Draft202012Validator.check_schema).
  2. The taxonomy `channels` enum is a superset of backend.schema.Channel, so no
     family can declare a channel the verdict contract cannot carry.
  3. The taxonomy `category` enum equals the union of categories actually used by
     the shipping families (CATEGORIES) — so the schema can neither silently
     accept an invalid category nor reject a shipping one. Since plan 02-04 that
     list is derived from the compiled SSOT rather than hand-written, which makes
     this a genuine two-artifact check: the hand-authored schema enum against the
     categories the data actually uses.

Run:  py tests/test_schema_contracts.py   (or via pytest)
"""
from __future__ import annotations

import json
import sys
import typing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # pragma: no cover - non-reconfigurable stream
    pass

import jsonschema                                            # noqa: E402

from backend.schema import Channel                           # noqa: E402
from backend.detection.fraud_taxonomy import CATEGORIES      # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = ROOT / "detection-data" / "schema"
EXPECTED = ["taxonomy", "tactics", "indicators", "normalize", "calibration"]
DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"


def _load(name: str) -> dict:
    return json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))


def check_schemas_valid() -> list[str]:
    """Each expected schema exists, parses, is declared 2020-12, and is legal."""
    fails: list[str] = []
    for name in EXPECTED:
        path = SCHEMA_DIR / f"{name}.schema.json"
        if not path.exists():
            fails.append(f"missing schema file: {path.name}")
            continue
        try:
            schema = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            fails.append(f"{path.name} is not valid JSON: {e}")
            continue
        if schema.get("$schema") != DRAFT_2020_12:
            fails.append(f"{path.name} is not declared Draft 2020-12")
        try:
            jsonschema.Draft202012Validator.check_schema(schema)
        except jsonschema.exceptions.SchemaError as e:
            fails.append(f"{path.name} is not a legal JSON-Schema: {e.message}")
    return fails


def _taxonomy_enum(prop: str) -> list[str]:
    """Pull an enum out of the taxonomy family schema, whether it sits on the
    property (category) or on its array items (channels)."""
    node = _load("taxonomy")["$defs"]["family"]["properties"][prop]
    return node.get("enum") or node["items"]["enum"]


def check_channels_superset() -> list[str]:
    schema_channels = set(_taxonomy_enum("channels"))
    contract_channels = set(typing.get_args(Channel))
    missing = contract_channels - schema_channels
    if missing:
        return [f"taxonomy channels enum is missing schema.Channel value(s): "
                f"{sorted(missing)}"]
    return []


def check_category_matches_data() -> list[str]:
    schema_categories = set(_taxonomy_enum("category"))
    data_categories = set(CATEGORIES)
    if schema_categories != data_categories:
        only_schema = sorted(schema_categories - data_categories)
        only_data = sorted(data_categories - schema_categories)
        return [f"taxonomy category enum != the categories the families use "
                f"(schema-only={only_schema}, data-only={only_data})"]
    return []


def run() -> int:
    fails = (check_schemas_valid()
             + check_channels_superset()
             + check_category_matches_data()
             + check_replaces_verdict_id_contract())
    if fails:
        print("SCHEMA CONTRACT FAILURES:")
        for f in fails:
            print("  ✗ " + f)
        print(f"\n{len(fails)} issue(s)")
        return 1
    print(f"Schema contracts OK — {len(EXPECTED)} Draft 2020-12 schemas valid; "
          f"channels >= Channel ({len(set(typing.get_args(Channel)))} values); "
          f"category == CATEGORIES ({len(CATEGORIES)} values).")
    return 0


def check_replaces_verdict_id_contract() -> list[str]:
    """AnalyzeRequest.replaces_verdict_id (unified-scanner category-correction re-run) must be
    OPTIONAL, default None, and length-capped. Optional-and-absent is the load-bearing property:
    the eval harness and the Android live listener construct AnalyzeRequest without it, so a
    non-default would silently change what CI measures and what the phone posts."""
    from backend.schema import AnalyzeRequest
    fails: list[str] = []
    if AnalyzeRequest(content="hi").replaces_verdict_id is not None:
        fails.append("AnalyzeRequest.replaces_verdict_id must default to None (existing callers omit it)")
    if AnalyzeRequest(content="hi", replaces_verdict_id="v-123").replaces_verdict_id != "v-123":
        fails.append("AnalyzeRequest.replaces_verdict_id must round-trip when set")
    try:
        AnalyzeRequest(content="hi", replaces_verdict_id="x" * 65)
        fails.append("AnalyzeRequest.replaces_verdict_id must reject values over 64 chars")
    except Exception:
        pass
    return fails


# pytest entry points
def test_replaces_verdict_id_contract():
    assert check_replaces_verdict_id_contract() == []


def test_schemas_are_valid_draft202012():
    assert check_schemas_valid() == []


def test_channels_enum_superset_of_channel():
    assert check_channels_superset() == []


def test_category_enum_matches_taxonomy():
    assert check_category_matches_data() == []


if __name__ == "__main__":
    sys.exit(run())
