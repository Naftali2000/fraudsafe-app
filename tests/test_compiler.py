"""Gate tests for the detection-data compiler (plan 02-02).

`tools/compile_detection.py` is the load-bearing piece of the SSOT: everything
the engine knows about scams passes through it on the way to the two runtimes.
Its gates are only worth having if they actually reject bad data, so this test
feeds the compiler deliberately broken input and proves each one fires.

What is proven here, offline and deterministically:

  1. Determinism      — compiling twice yields byte-identical artifacts. This is
                        the premise of the CI drift gate; without it
                        `git diff --exit-code` would be noise.
  2. Integrity        — a family pointing at a tactic/indicator/action that does
                        not exist fails the build (JSON-Schema cannot see this:
                        a dangling id is a perfectly well-formed string).
  3. Bilingual        — English text with no Hebrew counterpart is rejected.
  4. Provenance       — an example claiming any provenance other than
                        verbatim|reconstructed is rejected, so a reconstruction
                        can never reach a user as a real capture (D-12).
  5. Portability      — the D-07 lint: an ASCII \\b next to Hebrew is rejected,
                        the explicit (?<![א-ת])…(?![א-ת]) form is accepted, and
                        Python named groups are translated for the JS emit.
  6. Normalize parity — the compiled tables are the ones normalize.py imports,
                        and for_matching() still de-obfuscates the red-team
                        evasion samples (DATA-05, behavior-preserving).
  7. Artifact parity  — taxonomy.py matches parity.json. tools/check_js_artifact.mjs
                        proves taxonomy.js matches the same manifest, so the two
                        together are a real Python-vs-JS parity proof.

A former 8th check, seed fidelity, compared the compiled families against the
hand-written fraud_taxonomy.py literals. Plan 02-04 deleted those literals, so
the check became a comparison of one object with itself; see the note where it
used to live. The eval harness now carries that guarantee.

Run:  py tests/test_compiler.py   (or via pytest)
"""
from __future__ import annotations

import copy
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # pragma: no cover - non-reconfigurable stream
    pass

import yaml  # noqa: E402

import compile_detection as C  # noqa: E402


# ---- helpers --------------------------------------------------------------

def _compile_with(mutate) -> str | None:
    """Run the real pipeline over a mutated copy of the SSOT.

    Returns the CompileError message, or None if the build unexpectedly passed.
    Copying the whole dataset and mutating it on disk (rather than calling the
    gate functions directly) means the schema validation, the custom gates and
    the ordering all run exactly as they do in CI.
    """
    docs = {name: yaml.safe_load((C.DATA / f"{name}.yaml").read_text(encoding="utf-8"))
            for name in ("taxonomy", "tactics", "indicators", "normalize", "calibration")}
    mutate(docs)
    tmp = Path(tempfile.mkdtemp(prefix="fraudsafe-ssot-"))
    real_data, real_schema = C.DATA, C.SCHEMA_DIR
    try:
        for name, doc in docs.items():
            (tmp / f"{name}.yaml").write_text(
                yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
        C.DATA, C.SCHEMA_DIR = tmp, real_schema
        try:
            C.build_model()
        except C.CompileError as exc:
            return str(exc)
        return None
    finally:
        C.DATA, C.SCHEMA_DIR = real_data, real_schema
        shutil.rmtree(tmp, ignore_errors=True)


def _rejects(mutate, what: str, fails: list[str]) -> None:
    msg = _compile_with(mutate)
    if msg is None:
        fails.append(f"{what}: the compiler ACCEPTED input it must reject")


# ---- 1. determinism -------------------------------------------------------

def check_determinism(fails: list[str]) -> None:
    model = C.build_model()
    for name, emit in (("taxonomy.py", C.emit_python),
                       ("taxonomy.js", C.emit_js),
                       ("parity.json", C.emit_parity)):
        first, second = emit(model), emit(C.build_model())
        if first != second:
            fails.append(f"determinism: {name} differs between two compiles of the same source")


# ---- 2/3/4. the custom gates ----------------------------------------------

def check_integrity_gate(fails: list[str]) -> None:
    def dangling_tactic(docs):
        docs["taxonomy"]["families"][0]["tactics"] = ["no_such_tactic"]
    _rejects(dangling_tactic, "integrity/tactics", fails)

    def dangling_rail(docs):
        docs["taxonomy"]["families"][0].setdefault("indicators", {})["rails"] = ["no_such_rail"]
    _rejects(dangling_rail, "integrity/indicators", fails)

    def unknown_action(docs):
        docs["taxonomy"]["families"][0]["action"] = "not_a_real_action_key"
    _rejects(unknown_action, "integrity/action", fails)

    def duplicate_id(docs):
        fams = docs["taxonomy"]["families"]
        fams.append(copy.deepcopy(fams[0]))
    _rejects(duplicate_id, "integrity/duplicate id", fails)

    # `supersedes` is the one field that makes one lever DELETE another at scoring
    # time (engine.py drops the coarser signal so noisy-OR cannot count the same
    # manipulation twice). Three ways that goes wrong, all silent at runtime:
    def dangling_supersedes(docs):
        docs["tactics"]["tactics"][0]["supersedes"] = ["no_such_tactic"]
    _rejects(dangling_supersedes, "integrity/supersedes dangling", fails)

    def self_supersedes(docs):
        t = docs["tactics"]["tactics"][0]
        t["supersedes"] = [t["id"]]          # fires -> deletes itself -> scores 0
    _rejects(self_supersedes, "integrity/supersedes self-reference", fails)

    def cyclic_supersedes(docs):
        a, b = docs["tactics"]["tactics"][0], docs["tactics"]["tactics"][1]
        a["supersedes"], b["supersedes"] = [b["id"]], [a["id"]]   # both vanish
    _rejects(cyclic_supersedes, "integrity/supersedes cycle", fails)


def check_bilingual_gate(fails: list[str]) -> None:
    def blank_he(docs):
        docs["taxonomy"]["families"][0]["evidence"]["he"] = ""
    _rejects(blank_he, "bilingual/family evidence", fails)

    def missing_he(docs):
        docs["tactics"]["tactics"][0]["evidence"].pop("he", None)
    _rejects(missing_he, "bilingual/tactic evidence", fails)

    # The schema also requires a non-empty `he`, so the end-to-end checks above
    # could be satisfied by schema validation alone. Exercise the compiler's own
    # cross-file backstop directly so it cannot silently rot behind the schema.
    try:
        C._gate_bilingual({"en": "English only", "he": "   "}, "unit")
        fails.append("bilingual: _gate_bilingual accepted whitespace-only Hebrew")
    except C.CompileError:
        pass
    try:
        C._gate_bilingual({"en": "", "he": ""}, "unit")   # nothing to translate: fine
    except C.CompileError:
        fails.append("bilingual: _gate_bilingual rejected an empty pair (nothing to translate)")


def check_provenance_gate(fails: list[str]) -> None:
    def leaked(docs):
        # examples[] is optional, and most of the 47 migrated families carry none,
        # so mutate the first family that actually has one rather than families[0].
        fam = next(f for f in docs["taxonomy"]["families"] if f.get("examples"))
        fam["examples"][0]["provenance"] = "leaked"
    _rejects(leaked, "provenance/leaked", fails)

    try:
        C._gate_provenance([{"provenance": "scraped"}], "unit")
        fails.append("provenance: _gate_provenance accepted an unknown provenance")
    except C.CompileError:
        pass
    try:
        C._gate_provenance([{"provenance": "verbatim"}, {"provenance": "reconstructed"}], "unit")
    except C.CompileError:
        fails.append("provenance: _gate_provenance rejected a valid provenance")


# ---- 5. regex portability (D-07) ------------------------------------------

# (pattern, must_be_rejected, why). The two cases named in the plan come first.
PORTABILITY_CASES = [
    (r"\bביטוח\b", True, "ASCII \\b hugging Hebrew (JS \\b is ASCII-only)"),
    (r"(?<![א-ת])ביט(?![א-ת])", False, "explicit Hebrew boundaries — the required form"),
    (r"\b(bank|בנק)", True, "Hebrew in a non-first alternative (a group is transparent)"),
    (r"\b(?:ביט)", True, "through a non-capturing group"),
    (r"\b[א-ת]+", True, "through a Hebrew character class"),
    (r"(foo\b)ביט", True, "across a group edge"),
    # The shape most shipping rails are written in. Alternation is NOT
    # transparent: this \b closes the English branch and never touches the
    # Hebrew one, so rejecting it would be a false positive that makes the
    # lint unusable for exactly the data it exists to protect.
    (r"\b(gift ?cards?)\b|כרטיס מתנה", False, "alternation separates the branches"),
    (r"\bcodes?\b|מסור.{0,12}(קוד|סיסמה)", False, "the real otp-rail shape"),
    (r"\bwire transfer\b", False, "pure English"),
    (r"(העבר|תעביר).{0,30}לחשבון (בטוח|מאובטח)", False, "pure Hebrew, no boundary at all"),
    ("\\\\b" + "שלום", False, "an ESCAPED backslash then b is not a boundary"),
    (r"(?i)hello", True, "inline flag group is not valid JS"),
    (r"(?>foo)", True, "atomic group is not valid JS"),
    (r"\Afoo", True, "\\A has no JS equivalent"),
]


def check_portability_lint(fails: list[str]) -> None:
    for pattern, must_reject, why in PORTABILITY_CASES:
        try:
            C._lint_portability(pattern, ["i"], "test")
            rejected = False
        except C.CompileError:
            rejected = True
        if rejected != must_reject:
            verb = "rejected" if rejected else "accepted"
            fails.append(f"portability: {verb} a pattern it should not have — {why}")

    # The lint must also fire through the full pipeline, not just as a unit.
    def hebrew_boundary(docs):
        docs["taxonomy"]["families"][0]["match"][0]["pattern"] = r"\bביטוח\b"
    _rejects(hebrew_boundary, "portability/end-to-end", fails)

    # Named groups: Python keeps (?P<n>), JS gets (?<n>). Same for backrefs.
    if C.to_js_regex(r"(?P<name>\d+)") != r"(?<name>\d+)":
        fails.append("portability: (?P<name>) was not translated to (?<name>) for JS")
    if C.to_js_regex(r"(?P<a>x)(?P=a)") != r"(?<a>x)\k<a>":
        fails.append("portability: (?P=name) was not translated to \\k<name> for JS")
    if "(?P<" not in r"(?P<name>\d+)":                      # sanity on the fixture itself
        fails.append("portability: fixture is wrong")

    def named_group(docs):
        docs["taxonomy"]["families"][0]["match"][0]["pattern"] = r"(?P<amount>\d+) dollars"
    msg = _compile_with(named_group)
    if msg is not None:
        fails.append(f"portability: a valid named group was rejected — {msg.splitlines()[0]}")


def check_js_emit_has_no_python_syntax(fails: list[str]) -> None:
    js = (ROOT / "frontend" / "detection" / "_generated" / "taxonomy.js").read_text(encoding="utf-8")
    if "(?P<" in js or "(?P=" in js:
        fails.append("js emit: untranslated Python named-group syntax reached taxonomy.js")
    if "DO NOT EDIT" not in js:
        fails.append("js emit: taxonomy.js is missing its do-not-edit banner")
    py = (ROOT / "backend" / "detection" / "_generated" / "taxonomy.py").read_text(encoding="utf-8")
    if "DO NOT EDIT" not in py:
        fails.append("python emit: taxonomy.py is missing its do-not-edit banner")


# ---- 6. normalize single-sourcing (DATA-05) -------------------------------

def check_normalize_single_source(fails: list[str]) -> None:
    from backend.detection import normalize
    from backend.detection._generated import taxonomy as gen

    if normalize._HOMOGLYPH is not gen.HOMOGLYPH:
        fails.append("normalize: _HOMOGLYPH is not the compiled table (still hand-maintained?)")
    if normalize._INVISIBLE is not gen.INVISIBLE:
        fails.append("normalize: _INVISIBLE is not the compiled table")
    if normalize._LEET is not gen.LEET:
        fails.append("normalize: _LEET is not the compiled table")

    # The tables must still be the ones the shipping engine had. These are the
    # exact literals normalize.py carried before the migration — if a homoglyph
    # is dropped in the YAML, an evasion silently starts getting through.
    for src, want in (("ѕ", "s"), ("а", "a"), ("һ", "h"), ("Α", "A")):
        if gen.HOMOGLYPH.get(src) != want:
            fails.append(f"normalize: homoglyph U+{ord(src):04X} -> {want!r} was lost")
    for cp in (0x200B, 0x200E, 0x202E, 0xFEFF):
        if cp not in gen.INVISIBLE:
            fails.append(f"normalize: invisible U+{cp:04X} was lost")
    for src, want in (("0", "o"), ("4", "a"), ("$", "s")):
        if gen.LEET.get(src) != want:
            fails.append(f"normalize: leet {src!r} -> {want!r} was lost")

    # And de-obfuscation still works end to end on the evasions it exists for.
    for raw, expect in (("c4rd", "card"), ("g.i.f.t", "gift"), ("0tp", "otp"),
                        ("Ѕ​end", "send"), ("paýpal", "paypal")):
        got = normalize.for_matching(raw).lower()
        if expect not in got:
            fails.append(f"normalize: for_matching({raw!r}) lost {expect!r} (got {got!r})")


# ---- 7. Python artifact matches the parity manifest -----------------------

def check_python_artifact_parity(fails: list[str]) -> None:
    import json
    from backend.detection._generated import taxonomy as gen

    parity = json.loads((ROOT / "backend" / "detection" / "_generated"
                         / "parity.json").read_text(encoding="utf-8"))

    if [f["id"] for f in gen.FAMILIES] != [f["id"] for f in parity["families"]]:
        fails.append("parity: taxonomy.py family ids/order differ from parity.json")
    for want in parity["families"]:
        got = gen.FAMILY_BY_ID.get(want["id"])
        if got is None:
            fails.append(f"parity: family {want['id']} missing from taxonomy.py")
            continue
        if got["base_weight"] != want["base_weight"]:       # epsilon 0 by intent
            fails.append(f"parity: family {want['id']} weight differs from the manifest")
        if got["patterns"] != want["patterns_py"]:
            fails.append(f"parity: family {want['id']} patterns differ from the manifest")
    for want in parity["rails"]:
        if gen.PAYMENT_RAILS.get(want["id"]) != want["pattern_py"]:
            fails.append(f"parity: rail {want['id']} pattern differs from the manifest")
        if gen.RAIL_WEIGHT.get(want["id"]) != want["weight"]:
            fails.append(f"parity: rail {want['id']} weight differs from the manifest")
    for want in parity["tactics"]:
        got = gen.TACTIC_SIGNALS.get(want["id"])
        if not got or got[0] != want["pattern_py"] or got[1] != want["weight"]:
            fails.append(f"parity: tactic {want['id']} differs from the manifest")
        # arc_level / supersedes ride in a companion dict rather than the 4-tuple,
        # so the tuple shape every caller was written against is untouched. They
        # are checked here because supersedes CHANGES SCORING: a lost entry means
        # a coarser lever silently starts double-counting again.
        meta = gen.TACTIC_META.get(want["id"])
        if meta is None:
            fails.append(f"parity: tactic {want['id']} missing from TACTIC_META")
        elif (meta["arc_level"] != want["arc_level"]
              or meta["supersedes"] != want["supersedes"]):
            fails.append(f"parity: tactic {want['id']} metadata differs from the manifest")
    if set(gen.TACTIC_META) != set(gen.TACTIC_SIGNALS):
        fails.append("parity: TACTIC_META and TACTIC_SIGNALS cover different levers")
    if {ord(c) for c in parity["normalize"]["invisible"]} != set(gen.INVISIBLE):
        fails.append("parity: invisible table differs from the manifest")
    if parity["normalize"]["homoglyph"] != gen.HOMOGLYPH:
        fails.append("parity: homoglyph table differs from the manifest")


# ---- (retired) 8. seed fidelity to the shipping taxonomy -------------------
# `check_seed_fidelity` compared every compiled family, rail and tactic against
# the hand-written literals in fraud_taxonomy.py. Plan 02-04 deleted those
# literals and made fraud_taxonomy.py re-export the compiled module, so the
# check began comparing each object with ITSELF: `gen.FAMILIES[i] != src.
# FAMILY_BY_ID[...]` is `x != x`, always False. It could not fail — corrupting
# a regex and a whole explain_en still printed "ok  seed fidelity" — which is
# worse than no check, because a green tautology is read as evidence.
#
# What replaced it, and why nothing is actually lost: the compiler is
# deterministic, so `python tools/compile_detection.py && git diff --exit-code`
# (the CI drift gate) proves the artifacts still match detection-data/, and
# tests/eval_harness.py proves the artifacts still detect what they used to.
# Source-to-artifact and artifact-to-behaviour are both covered; only the
# comparison against a file that no longer holds data is gone.


# ---- runner ---------------------------------------------------------------

CHECKS = [
    ("determinism", check_determinism),
    ("referential integrity", check_integrity_gate),
    ("bilingual completeness", check_bilingual_gate),
    ("provenance", check_provenance_gate),
    ("regex portability (D-07)", check_portability_lint),
    ("js emit hygiene", check_js_emit_has_no_python_syntax),
    ("normalize single-sourcing", check_normalize_single_source),
    ("python artifact parity", check_python_artifact_parity),
]


def run() -> int:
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
    print(f"\nCompiler gates OK — {len(CHECKS)} checks, "
          f"{len(PORTABILITY_CASES)} regex-portability cases.")
    return 0


# pytest entry points
def test_determinism():
    f = []
    check_determinism(f)
    assert f == []


def test_gates_reject_bad_data():
    f = []
    check_integrity_gate(f)
    check_bilingual_gate(f)
    check_provenance_gate(f)
    assert f == []


def test_regex_portability():
    f = []
    check_portability_lint(f)
    check_js_emit_has_no_python_syntax(f)
    assert f == []


def test_normalize_is_single_sourced():
    f = []
    check_normalize_single_source(f)
    assert f == []


def test_artifacts_match_manifest_and_source():
    f = []
    check_python_artifact_parity(f)
    assert f == []


if __name__ == "__main__":
    sys.exit(run())
