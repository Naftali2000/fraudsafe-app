"""Structural-equivalence proof: the compiled SSOT == the hand-written taxonomy.

This is the checkable gate behind plan 02-03's whole claim. Forty-seven fraud
families, ten payment rails, eight tactic levers and two brand lists were
re-serialized by hand-directed transcription from Python literals into YAML.
A single mistyped character in one of those regexes — a dropped `?`, a `.{0,20}`
that became `.{0,2}`, a Hebrew letter that survived a copy as its look-alike —
would change what the engine matches, and it would do so silently. Nothing else
in the test suite would necessarily go red: the corpus is a sample, not a proof.

So this compares the two modules field by field, BEFORE the engine is repointed
at the generated one in 02-04. Separating the two questions is the point:

    "did we transcribe correctly?"   -> this test (02-03)
    "does the swap preserve behavior?" -> the eval harness (02-04)

Answering them together would let a transcription error hide behind a corpus
that happens not to exercise it.

What is compared, and why each is strict:

  * The ORDERED pattern list, string by string. Not a set: `engine._match_families`
    counts hits and `sort(reverse=True)` is stable, so on an equal score the
    original list order decides the winner. Order is behavior.
  * base_weight by exact float equality AND repr, so an int that reads equal
    (`1 == 1.0`) or a value that merely rounds the same cannot pass.
  * The rails and tactic registries as whole dicts, including each tuple's
    weight and both language strings.
  * RAIL_WEIGHT / RAIL_TEXT / SENDER_BRANDS / URL_BRANDS against the engine and
    url_intel literals they were migrated out of (D-03b). The brand lists are
    compared IN ORDER as well as by membership: both consumers iterate and
    `break` on the first hit, and in url_intel's typosquat loop that decides
    whether the signal weighs 0.6 or 0.5.

Temporary scaffolding by design. 02-04 replaces the legacy literals with reads
from the generated module, at which point there is no second copy to compare
against and this file retires — the eval harness becomes the ongoing guarantee.

Run:  py tests/test_ssot_equivalence.py   (or via pytest)
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # pragma: no cover - non-reconfigurable stream
    pass

from backend.detection import engine, fraud_taxonomy as legacy, url_intel  # noqa: E402
from backend.detection._generated import taxonomy as generated            # noqa: E402


# ---- reporting -------------------------------------------------------------

def _show(value) -> str:
    """A short, unambiguous rendering — quoted, escaped, and truncated."""
    text = repr(value)
    return text if len(text) <= 220 else text[:217] + "..."


def _same(fails: list[str], where: str, field: str, got, want) -> bool:
    """Record a mismatch naming the id, the field and BOTH values.

    A failure message that says only "families differ" makes you diff 1,100
    lines of YAML by eye; naming the id and printing both sides makes the fix
    a one-line edit.
    """
    if got == want:
        return True
    fails.append(
        f"{where}.{field}\n"
        f"      generated: {_show(got)}\n"
        f"      legacy:    {_show(want)}"
    )
    return False


def _same_number(fails: list[str], where: str, field: str, got, want) -> None:
    """Exact numeric equality, plus repr — `1 == 1.0` must not slip through.

    Every weight in this system is fused into a confidence score, so a value
    that is merely close is a different product.
    """
    if _same(fails, where, field, got, want) and repr(got) != repr(want):
        fails.append(
            f"{where}.{field} compares equal but is a different type/repr\n"
            f"      generated: {_show(got)} ({type(got).__name__})\n"
            f"      legacy:    {_show(want)} ({type(want).__name__})"
        )


# ---- 1. the 47 families ----------------------------------------------------

def check_families(fails: list[str]) -> None:
    gen = {f["id"]: f for f in generated.FAMILIES}
    old = {f["id"]: f for f in legacy.FAMILIES}

    for missing in sorted(set(old) - set(gen)):
        fails.append(f"family {missing}: in fraud_taxonomy.py but NOT in the generated module")
    for extra in sorted(set(gen) - set(old)):
        fails.append(f"family {extra}: in the generated module but NOT in fraud_taxonomy.py")

    for fid in sorted(set(gen) & set(old)):
        g, o = gen[fid], old[fid]
        where = f"family {fid}"

        _same(fails, where, "id", g["id"], o["id"])
        _same(fails, where, "name", g["name"], o["name"])
        _same(fails, where, "category", g["category"], o["category"])
        _same(fails, where, "era", tuple(g["era"]), tuple(o["era"]))
        _same(fails, where, "channels", sorted(g["channels"]), sorted(o["channels"]))
        _same_number(fails, where, "base_weight", g["base_weight"], o["base_weight"])
        _same(fails, where, "payment_rails",
              sorted(g["payment_rails"]), sorted(o["payment_rails"]))
        _same(fails, where, "tactics", sorted(g["tactics"]), sorted(o["tactics"]))
        _same(fails, where, "action", g["action"], o["action"])
        _same(fails, where, "explain_en", g["explain_en"], o["explain_en"])
        _same(fails, where, "explain_he", g["explain_he"], o["explain_he"])

        # Ordered, and per-index so a failure names the pattern that drifted
        # rather than dumping both whole lists.
        if _same(fails, where, "pattern count", len(g["patterns"]), len(o["patterns"])):
            for n, (gp, op) in enumerate(zip(g["patterns"], o["patterns"])):
                _same(fails, where, f"patterns[{n}]", gp, op)

        # names.he is required of every family by the bilingual gate; the legacy
        # module has no Hebrew label to compare against, so assert it is present.
        if not (g.get("name_he") or "").strip():
            fails.append(f"{where}.name_he is empty — the bilingual promise is per-family")


# ---- 2. the registries -----------------------------------------------------

def check_payment_rails(fails: list[str]) -> None:
    for rail in sorted(set(legacy.PAYMENT_RAILS) | set(generated.PAYMENT_RAILS)):
        _same(fails, f"rail {rail}", "regex",
              generated.PAYMENT_RAILS.get(rail), legacy.PAYMENT_RAILS.get(rail))


def check_tactic_signals(fails: list[str]) -> None:
    fields = ("regex", "weight", "evidence_en", "evidence_he")
    for tactic in sorted(set(legacy.TACTIC_SIGNALS) | set(generated.TACTIC_SIGNALS)):
        where = f"tactic {tactic}"
        g, o = generated.TACTIC_SIGNALS.get(tactic), legacy.TACTIC_SIGNALS.get(tactic)
        if g is None or o is None:
            _same(fails, where, "entry", g, o)
            continue
        if not _same(fails, where, "tuple arity", len(g), len(o)):
            continue
        for name, gv, ov in zip(fields, g, o):
            if name == "weight":
                _same_number(fails, where, name, gv, ov)
            else:
                _same(fails, where, name, gv, ov)


# ---- 3. the D-03b migrations: rail weight/evidence + the brand lists --------

def check_rail_weight_and_text(fails: list[str]) -> None:
    """The halves of a rail that used to live in engine.py, not the taxonomy."""
    for rail in sorted(set(engine._RAIL_WEIGHT) | set(generated.RAIL_WEIGHT)):
        _same_number(fails, f"rail {rail}", "weight",
                     generated.RAIL_WEIGHT.get(rail), engine._RAIL_WEIGHT.get(rail))
    for rail in sorted(set(engine._RAIL_TEXT) | set(generated.RAIL_TEXT)):
        got, want = generated.RAIL_TEXT.get(rail), engine._RAIL_TEXT.get(rail)
        _same(fails, f"rail {rail}", "evidence (en, he)",
              tuple(got) if got else got, tuple(want) if want else want)


def check_brand_lists(fails: list[str]) -> None:
    """Membership AND order — see this module's docstring for why order is behavior."""
    for label, got, want in (
        ("SENDER_BRANDS", generated.SENDER_BRANDS, engine._BRANDS),
        ("URL_BRANDS", generated.URL_BRANDS, url_intel.KNOWN_BRANDS),
    ):
        _same(fails, label, "membership", sorted(set(got)), sorted(set(want)))
        _same(fails, label, "order", list(got), list(want))
        if len(set(got)) != len(got):
            dupes = sorted({b for b in got if list(got).count(b) > 1})
            fails.append(f"{label}.duplicates: {dupes} — dead weight in a first-match-wins loop")


# ---- 4. the derived lookups ------------------------------------------------

def check_derived(fails: list[str]) -> None:
    _same(fails, "module", "CATEGORIES", generated.CATEGORIES, legacy.CATEGORIES)
    _same(fails, "module", "FAMILY_BY_ID keys",
          sorted(generated.FAMILY_BY_ID), sorted(legacy.FAMILY_BY_ID))
    _same(fails, "module", "eras_span()", generated.eras_span(), legacy.eras_span())
    _same(fails, "module", "family count", len(generated.FAMILIES), len(legacy.FAMILIES))


# ---- runner ----------------------------------------------------------------

CHECKS = [
    ("families (ordered patterns, exact weights)", check_families),
    ("PAYMENT_RAILS", check_payment_rails),
    ("TACTIC_SIGNALS", check_tactic_signals),
    ("RAIL_WEIGHT / RAIL_TEXT (D-03b)", check_rail_weight_and_text),
    ("SENDER_BRANDS / URL_BRANDS (D-03b)", check_brand_lists),
    ("CATEGORIES / FAMILY_BY_ID / eras_span", check_derived),
]


def run() -> int:
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        check(fails)
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} mismatch(es) between the generated module and fraud_taxonomy.py:")
        for f in fails:
            print("  x " + f)
        print("\nThe SSOT is authored in detection-data/*.yaml; fix it there and re-run")
        print("`py tools/compile_detection.py`. Never edit backend/detection/_generated/.")
        return 1
    print(f"\nSSOT equivalence OK — {len(generated.FAMILIES)} families, "
          f"{sum(len(f['patterns']) for f in generated.FAMILIES)} patterns, "
          f"{len(generated.PAYMENT_RAILS)} rails, {len(generated.TACTIC_SIGNALS)} tactics, "
          f"{len(generated.SENDER_BRANDS)}+{len(generated.URL_BRANDS)} brands "
          f"are field-for-field identical to fraud_taxonomy.py.")
    return 0


# pytest entry points
def test_families_are_identical():
    f: list[str] = []
    check_families(f)
    assert f == []


def test_registries_are_identical():
    f: list[str] = []
    check_payment_rails(f)
    check_tactic_signals(f)
    assert f == []


def test_rails_and_brands_match_the_engine_literals():
    f: list[str] = []
    check_rail_weight_and_text(f)
    check_brand_lists(f)
    assert f == []


def test_derived_lookups_are_identical():
    f: list[str] = []
    check_derived(f)
    assert f == []


if __name__ == "__main__":
    sys.exit(run())
