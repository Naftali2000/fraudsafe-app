#!/usr/bin/env python3
"""FraudSafe detection-data compiler — the single source of truth, made real.

Everything the engine knows about scams is authored ONCE as schema-validated YAML
under `detection-data/`. This build-time compiler turns that one dataset into the
two runtime modules the two engines import:

    detection-data/*.yaml
        ├─→ backend/detection/_generated/taxonomy.py    (Python engine)
        ├─→ frontend/detection/_generated/taxonomy.js   (on-device JS engine)
        └─→ backend/detection/_generated/parity.json    (the cross-runtime manifest)

Why this exists (Phase 2, DATA-02/03/05): the Python and JS detectors used to be
hand-maintained twins, and twins drift. A scam pattern fixed in Python but missed
in JS is a user who gets a verdict on the server and silence on the device. The
compiler makes that failure mode structurally impossible — one source, two emits,
plus a `git diff --exit-code` CI gate that turns a stale or hand-edited artifact
into a red build.

    Run:      py tools/compile_detection.py
    Verify:   node tools/check_js_artifact.mjs && py tests/test_compiler.py

Build-time only. This module imports PyYAML and jsonschema; the artifacts it
emits are pure, dependency-free Python/JS, so neither package ever touches the
live /api/analyze request path (threat T-02-02d).

Compile gates (D-08 + D-07) — any failure exits non-zero and writes nothing:

  1. JSON-Schema        each document validated against detection-data/schema/*.schema.json
                        (Draft 2020-12): fields, enums, numeric ranges, id shapes.
  2. Referential integrity  every tactics[]/indicators.*[]/supersedes[]/action reference
                        resolves to a real id (actions resolve against backend/i18n.py, so
                        a family can never point at an action with no user-facing text);
                        ids are unique within each registry.
  3. Bilingual completeness  any en string with an empty/missing he counterpart is rejected.
                        The schema enforces this per-field; the compiler is the cross-file
                        backstop that protects the bilingual promise (Signal.text_he falls
                        back to EN at runtime, which would hide the omission).
  4. Provenance         every examples[].provenance is verbatim|reconstructed, so a
                        reconstruction can never be presented to a user as a real capture (D-12).
  5. Regex portability  the sharp edge — see _lint_portability(). Python `re` and JS
                        `RegExp` are NOT the same language, and a pattern that silently
                        means something different in the two runtimes is exactly the drift
                        this whole directory exists to kill.

Determinism (why the drift gate works at all): families/registries are sorted by
id, dict keys are emitted in a fixed order, floats use round-trip repr, and NO
timestamp or host detail is ever written. Re-running the compiler on unchanged
input produces byte-identical files, so `git diff --exit-code` means precisely
"the artifacts match the source" and nothing else.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "detection-data"
SCHEMA_DIR = DATA / "schema"
PY_OUT = ROOT / "backend" / "detection" / "_generated" / "taxonomy.py"
JS_OUT = ROOT / "frontend" / "detection" / "_generated" / "taxonomy.js"
PARITY_OUT = ROOT / "backend" / "detection" / "_generated" / "parity.json"
CAL_OUT = ROOT / "backend" / "detection" / "_generated" / "calibration.py"
CAL_JS_OUT = ROOT / "frontend" / "detection" / "_generated" / "calibration.js"

sys.path.insert(0, str(ROOT))


class CompileError(Exception):
    """A gate rejected the SSOT. The message names the offending id and field."""


# ---- regex portability (D-07) ---------------------------------------------
# Python `re` and JS `RegExp` overlap but are not the same language. These are
# the divergences that actually bite a bilingual detector; each entry is either
# translated on the JS emit or rejected outright at compile time.

# Hebrew block + Hebrew presentation forms. `\b` is ASCII-only in JS, so a
# `\b` touching one of these is the classic silent-divergence bug.
_HEBREW_RE = re.compile(r"[֐-׿יִ-ﭏ]")

# Constructs with no JS equivalent — `new RegExp` throws or means something else.
_UNPORTABLE = [
    (re.compile(r"\(\?[aiLmsux]+\)"),
     "inline flag group (?i) has no JS equivalent — put the flag in the `flags:` field instead"),
    (re.compile(r"\(\?>"),
     "atomic group (?>...) is not valid JS"),
    (re.compile(r"\(\?#"),
     "inline comment (?#...) is not valid JS"),
    (re.compile(r"\\[AZz]"),
     r"\A / \Z / \z have no JS equivalent — use ^ and $"),
]

_HEB_BOUNDARY_HINT = "(?<![א-ת])…(?![א-ת])"


def _iter_boundaries(pattern: str):
    """Yield the index of every ASCII ``\\b`` that is a real word-boundary assertion.

    Skips ``\\\\b`` (an escaped backslash then a literal b) and ``[\\b]`` (backspace
    inside a character class), because neither is a boundary assertion.
    """
    i, n, in_class = 0, len(pattern), False
    while i < n:
        c = pattern[i]
        if c == "\\":
            if i + 1 < n and pattern[i + 1] == "b" and not in_class:
                yield i
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        i += 1


# Group openers we look *through* when asking "what is next to this \b?" —
# `\b(ביט)` and `\b(?:ביט)` are just as broken as `\bביט`, because a group is
# transparent: the first thing actually matched is still the Hebrew letter.
_GROUP_OPEN = re.compile(r"\((\?P<\w+>|\?<\w+>|\?<[=!]|\?[:=!])?")

# Alternation is NOT transparent, and this is the subtlety the lint turns on.
# In `\b(gift cards?)\b|כרטיס מתנה` the second `\b` closes the ENGLISH branch;
# the Hebrew alternative that follows the `|` is a separate branch the boundary
# never touches. Treating `|` as skippable would reject that perfectly portable
# pattern — which is how most of the shipping rails are written.


def _class_span(pattern: str, start: int) -> int:
    """Return the index just past the character class opening at ``start``."""
    i = start + 1
    if i < len(pattern) and pattern[i] == "^":
        i += 1
    if i < len(pattern) and pattern[i] == "]":       # a leading ] is literal
        i += 1
    while i < len(pattern):
        if pattern[i] == "\\":
            i += 2
            continue
        if pattern[i] == "]":
            return i + 1
        i += 1
    return len(pattern)


def _paren_map(pattern: str) -> dict[int, int]:
    """close-index -> open-index for every group, skipping escapes and classes."""
    stack: list[int] = []
    pairs: dict[int, int] = {}
    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            i = _class_span(pattern, i)
            continue
        if c == "(":
            stack.append(i)
        elif c == ")" and stack:
            pairs[i] = stack.pop()
        i += 1
    return pairs


def _group_span(pattern: str, open_idx: int, pairs: dict[int, int]) -> tuple[int, int]:
    """(first index inside the group, index of its closing paren)."""
    inner = _GROUP_OPEN.match(pattern, open_idx).end()
    for close, opener in pairs.items():
        if opener == open_idx:
            return inner, close
    return inner, len(pattern)


def _alternatives(pattern: str, inner: int, close: int) -> list[tuple[int, int]]:
    """Top-level alternative spans inside a group: `(a|b|c)` -> three spans."""
    spans, start, depth, i = [], inner, 0, inner
    while i < close:
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            i = _class_span(pattern, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            spans.append((start, i))
            start = i + 1
        i += 1
    spans.append((start, close))
    return spans


def _hebrew_after(pattern: str, j: int, limit: int, pairs: dict, depth: int = 0) -> bool:
    """Can a Hebrew character be the very next thing matched at position ``j``?

    Descends into groups and checks EVERY alternative, so `\\b(bank|בנק)` is
    caught even though its first branch is English.
    """
    if depth > 12 or j >= limit:
        return False
    c = pattern[j]
    if c == "(":
        inner, close = _group_span(pattern, j, pairs)
        return any(_hebrew_after(pattern, s, e, pairs, depth + 1)
                   for s, e in _alternatives(pattern, inner, close))
    if c == "[":
        return bool(_HEBREW_RE.search(pattern[j:_class_span(pattern, j)]))
    if c == "\\":
        return False                                  # an escape is never a letter
    return bool(_HEBREW_RE.match(c))


def _hebrew_before(pattern: str, j: int, low: int, pairs: dict, depth: int = 0) -> bool:
    """Can a Hebrew character be the last thing matched before position ``j``?"""
    if depth > 12 or j < low:
        return False
    while j >= low and pattern[j] in "*+?":           # step back over quantifiers
        j -= 1
    if j >= low and pattern[j] == "}":                # ...and over {0,25}
        k = pattern.rfind("{", low, j)
        j = k - 1 if k != -1 else j
    if j < low:
        return False
    c = pattern[j]
    if c == ")":
        open_idx = pairs.get(j)
        if open_idx is None:
            return False
        inner, close = _group_span(pattern, open_idx, pairs)
        return any(_hebrew_before(pattern, e - 1, s, pairs, depth + 1)
                   for s, e in _alternatives(pattern, inner, close))
    if c == "]":
        k = j
        while k >= low:
            if pattern[k] == "[" and _unescaped(pattern, k):
                return bool(_HEBREW_RE.search(pattern[k:j + 1]))
            k -= 1
        return False
    if j > low and pattern[j - 1] == "\\" and _unescaped(pattern, j - 1):
        return False                                  # part of an escape sequence
    return bool(_HEBREW_RE.match(c))


# Belt-and-braces: the structural walk above follows the regex grammar, but a
# `\b` can also sit against Hebrew ACROSS a group edge (`(foo\b)ביט`), which the
# walk does not model. Nothing downstream can catch this — a `\b`-next-to-Hebrew
# regex is valid JS syntax, so `new RegExp` compiles it happily and it simply
# matches different text. These two cheap checks close the gap: if only pure
# group punctuation (never `|`, never a literal) separates the two, reject.
# They are anchored at a REAL boundary index, never pattern-matched loose over
# the whole string, so an escaped `\\b` is not mistaken for an assertion.
_BRIDGE_AFTER = re.compile(r"[()?:=!<>]*[֐-׿]")
_BRIDGE_BEFORE = re.compile(r"[֐-׿][()?:=!<>]*$")


def _lint_portability(pattern: str, flags: list[str], where: str) -> None:
    """Reject a pattern that would not mean the same thing under JS ``RegExp``.

    The headline rule (D-07): an ASCII ``\\b`` adjacent to Hebrew. In Python `re`
    a word boundary is Unicode-aware, so ``\\bביטוח\\b`` behaves as intended; in JS
    ``\\b`` is defined over ``[A-Za-z0-9_]`` only, so every Hebrew letter counts as a
    non-word character and the boundary fires *inside* the word. The pattern then
    matches different text in the two runtimes with no error anywhere — the exact
    silent drift the SSOT exists to prevent. The fix is the explicit form
    ``(?<![א-ת])…(?![א-ת])`` that normalize.py already uses for ``ביט``.
    """
    if "x" in flags:
        raise CompileError(
            f"{where}: verbose/extended flag 'x' has no JS equivalent — "
            "write the pattern without whitespace/comments"
        )
    for rx, why in _UNPORTABLE:
        if rx.search(pattern):
            raise CompileError(f"{where}: {why}\n  pattern: {pattern}")
    pairs = _paren_map(pattern)
    n = len(pattern)
    for i in _iter_boundaries(pattern):
        if (_hebrew_after(pattern, i + 2, n, pairs)
                or _hebrew_before(pattern, i - 1, 0, pairs)
                or _BRIDGE_AFTER.match(pattern, i + 2)
                or _BRIDGE_BEFORE.search(pattern[:i])):
            raise CompileError(
                f"{where}: ASCII \\b is adjacent to Hebrew — JS \\b is ASCII-only, so it "
                f"fires INSIDE a Hebrew word and this pattern matches different text in "
                f"the two engines (silently — it is valid JS).\n"
                f"  pattern: {pattern}\n"
                f"  use explicit Hebrew boundaries instead: {_HEB_BOUNDARY_HINT}"
            )
    try:
        re.compile(pattern)
    except re.error as exc:                            # pragma: no cover - authoring bug
        raise CompileError(f"{where}: not a valid Python regex ({exc})\n  pattern: {pattern}")


def _unescaped(pattern: str, idx: int) -> bool:
    """True when the char at ``idx`` is not escaped by a preceding backslash run."""
    k, n = idx - 1, 0
    while k >= 0 and pattern[k] == "\\":
        n += 1
        k -= 1
    return n % 2 == 0


def to_js_regex(pattern: str) -> str:
    """Translate a Python regex source into its JS ``RegExp`` equivalent.

    Python spells named groups ``(?P<name>…)`` and their backreferences ``(?P=name)``;
    JS spells them ``(?<name>…)`` and ``\\k<name>``. Everything else that survives
    _lint_portability() is already common to both dialects.
    """
    def group(m):
        return m.group(0) if not _unescaped(pattern, m.start()) else "(?<%s>" % m.group(1)

    def backref(m):
        return m.group(0) if not _unescaped(pattern, m.start()) else "\\k<%s>" % m.group(1)

    out = re.sub(r"\(\?P<(\w+)>", group, pattern)
    return re.sub(r"\(\?P=(\w+)\)", backref, out)


def js_flags(flags: list[str]) -> str:
    """Data flags -> a JS flag string, in a fixed order so the emit is stable."""
    return "".join(f for f in "gimsuy" if f in flags)


# ---- load + validate -------------------------------------------------------

def _load_yaml(name: str) -> dict:
    import yaml
    path = DATA / name
    if not path.exists():
        raise CompileError(f"missing SSOT document: {path.relative_to(ROOT)}")
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _validate(doc: dict, schema_name: str, label: str) -> None:
    from jsonschema import Draft202012Validator
    with (SCHEMA_DIR / schema_name).open(encoding="utf-8") as fh:
        schema = json.load(fh)
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path))
    if errors:
        detail = "\n".join(
            "  at %s: %s" % ("/".join(str(p) for p in e.absolute_path) or "<root>", e.message)
            for e in errors[:12]
        )
        raise CompileError(f"{label} failed schema validation ({len(errors)} error(s)):\n{detail}")


# ---- the custom gates (D-08) ----------------------------------------------

def _gate_bilingual(node: dict | None, where: str) -> None:
    """Reject an `en` string whose `he` counterpart is missing or blank."""
    if not node:
        return
    en, he = (node.get("en") or "").strip(), (node.get("he") or "").strip()
    if en and not he:
        raise CompileError(
            f"{where}: has English text but no Hebrew. Every user-visible string is "
            "bilingual by contract — Signal.text_he falls back to EN at runtime, which "
            "would hide the gap instead of surfacing it."
        )


def _gate_provenance(examples: list[dict] | None, where: str) -> None:
    for n, ex in enumerate(examples or []):
        prov = ex.get("provenance")
        if prov not in ("verbatim", "reconstructed"):
            raise CompileError(
                f"{where}.examples[{n}]: provenance must be 'verbatim' or 'reconstructed' "
                f"(got {prov!r}). A reconstruction must never reach a user as a real capture."
            )


def _known_actions() -> set[str]:
    """Selectable recommended-action keys, read from the shipping i18n table.

    Resolving `action` against backend/i18n.py (rather than a list duplicated here)
    is what makes the gate meaningful: a family pointing at an action with no
    user-facing text would silently fall back to a generic line.

    The underscore-prefixed keys (`_danger`, `_caution`) are INCLUDED. They read
    like private fallbacks, but they are deliberate, fully bilingual choices for
    families whose best advice really is the generic one — `ransomware_lure` and
    `quishing_qr` say "do not open / do not scan", `subscription_trap` is a
    read-the-small-print caution. Excluding them would have forced three shipping
    families to be re-pointed at an action that gives worse advice, which is a
    behavior change this migration must not make.
    """
    from backend.i18n import ACTIONS
    en, he = set(ACTIONS["en"]), set(ACTIONS["he"])
    missing = sorted(en - he)
    if missing:
        raise CompileError(f"backend/i18n.py: actions missing a Hebrew translation: {missing}")
    return en


def _gate_supersedes(tactics: list[dict]) -> None:
    """Reject a supersedes graph that DELETES a lever instead of absorbing one.

    `supersedes` is the only field that lets one lever remove another at scoring
    time: when `isolation` fires it drops `secrecy`, so the noisy-OR fusion cannot
    count the same sentence twice. That power has two catastrophic shapes, and
    neither is visible at runtime — nothing throws, the lever simply stops
    contributing and every message carrying it quietly scores lower:

        self-reference   x supersedes x     x fires -> x deletes x -> x scores 0
        cycle            a -> b -> a        both fire -> both delete -> both 0

    A dangling id is rejected earlier, where the full tactic id set is in scope.
    """
    edges = {t["id"]: list(t.get("supersedes") or []) for t in tactics}
    for tid, victims in edges.items():
        if tid in victims:
            raise CompileError(
                f"tactic {tid}.supersedes: lists itself. A lever that supersedes "
                "itself is dropped the instant it fires, so it could never score."
            )

    WHITE, GREY, BLACK = 0, 1, 2
    colour = {tid: WHITE for tid in edges}

    def walk(tid: str, path: list[str]) -> None:
        colour[tid] = GREY
        for victim in edges.get(tid, ()):
            if colour.get(victim) == GREY:
                loop = (path[path.index(victim):] + [victim]) if victim in path else [tid, victim]
                raise CompileError(
                    "tactics.yaml supersedes: cycle %s. Each lever in a cycle deletes "
                    "the next, so when they fire together they ALL vanish and the "
                    "message scores as if none of them had matched." % " -> ".join(loop)
                )
            if colour.get(victim) == WHITE:
                walk(victim, path + [victim])
        colour[tid] = BLACK

    for tid in sorted(edges):
        if colour[tid] == WHITE:
            walk(tid, [tid])


def _unique_ids(items: list[dict], label: str) -> None:
    seen: set[str] = set()
    for item in items:
        i = item["id"]
        if i in seen:
            raise CompileError(f"{label}: duplicate id {i!r}")
        seen.add(i)


def _build_brands(doc: dict) -> dict[str, list[str]]:
    """The two brand-impersonation lists, order preserved (D-03b).

    Order is behavior, not style: `engine._sender_signals` and both of
    `url_intel.analyze_url`'s brand loops iterate the list and `break` on the
    first hit, so a brand's position decides which brand a message is reported
    against — and in the typosquat loop it decides whether the emitted signal
    weighs 0.6 (look-alike) or 0.5 (misspelling). The lists are therefore emitted
    as authored, NOT sorted, which is why this is the one place the compiler does
    not impose its own ordering. Determinism is unaffected: YAML sequence order
    is itself stable input.
    """
    brands = doc.get("brands") or {}
    out: dict[str, list[str]] = {}
    for surface in ("sender", "url"):
        names = list(brands.get(surface) or [])
        seen: set[str] = set()
        for name in names:
            if name in seen:
                raise CompileError(
                    f"indicators.yaml brands.{surface}: duplicate brand {name!r} — a "
                    "duplicate is dead weight in a first-match-wins loop and hides a typo"
                )
            seen.add(name)
        out[surface] = names
    return out


def _build_host_lists(doc: dict) -> dict[str, list[str]]:
    """The two host DATA lists — the shared-host cap set + the high-trust allowlist
    (D-07, Phase 5 URL threat-intelligence).

    Modeled on _build_brands: read the authored sequence, reject a duplicate (dead
    weight in a membership check that also hides a typo), lowercase every entry (a host
    compare is case-insensitive; the schema pattern already forbids uppercase, so this
    is the defensive backstop), and preserve authored order so the emit is deterministic.
    UNLIKE the brand lists, order is NOT behavior here — feed_intel.py reads these as
    membership sets, to CAP a hit whose registrable domain is a shortener/CDN/shared host
    (feed_sharedhost_cap) and to SUPPRESS a hit on a major trusted domain (URL-03) — but
    authored order still gives a clean artifact diff. Both are DATA: they compile to
    Python + JS + parity so the on-device engine caps/suppresses exactly as the server
    does, never a Python-only literal (DATA-05).
    """
    out: dict[str, list[str]] = {}
    for key in ("shared_hosts", "high_trust_allowlist", "bare_host_tlds"):
        names = [str(h).lower() for h in (doc.get(key) or [])]
        seen: set[str] = set()
        for name in names:
            if name in seen:
                raise CompileError(
                    f"indicators.yaml {key}: duplicate host {name!r} — a duplicate is dead "
                    "weight in a membership check and hides a typo"
                )
            seen.add(name)
        out[key] = names
    return out


# ---- model -----------------------------------------------------------------

def build_model() -> dict:
    """Load, validate, gate and normalize the SSOT into one in-memory model.

    Both emitters and the parity manifest are derived from this single object, so
    the Python artifact, the JS artifact and the manifest cannot disagree about a
    weight or an id by construction.
    """
    taxonomy = _load_yaml("taxonomy.yaml")
    tactics = _load_yaml("tactics.yaml")
    indicators = _load_yaml("indicators.yaml")
    normalize = _load_yaml("normalize.yaml")
    calibration = _load_yaml("calibration.yaml")

    _validate(taxonomy, "taxonomy.schema.json", "detection-data/taxonomy.yaml")
    _validate(tactics, "tactics.schema.json", "detection-data/tactics.yaml")
    _validate(indicators, "indicators.schema.json", "detection-data/indicators.yaml")
    _validate(normalize, "normalize.schema.json", "detection-data/normalize.yaml")
    # A malformed calibration.yaml (bad key / out-of-range threshold) fails the
    # build here exactly like the four detection schemas — CompileError, non-zero
    # exit, nothing written (T-03-01c).
    _validate(calibration, "calibration.schema.json", "detection-data/calibration.yaml")

    fams = sorted(taxonomy["families"], key=lambda f: f["id"])
    tacs = sorted(tactics["tactics"], key=lambda t: t["id"])
    inds = sorted(indicators["indicators"], key=lambda i: i["id"])
    _unique_ids(fams, "taxonomy.yaml")
    _unique_ids(tacs, "tactics.yaml")
    _unique_ids(inds, "indicators.yaml")

    tactic_ids = {t["id"] for t in tacs}
    indicator_ids = {i["id"] for i in inds}
    actions = _known_actions()

    # ---- tactics
    out_tactics = []
    for t in tacs:
        where = f"tactic {t['id']}"
        _gate_bilingual(t.get("names"), where + ".names")
        _gate_bilingual(t.get("evidence"), where + ".evidence")
        for dangling in sorted(set(t.get("supersedes") or []) - tactic_ids):
            raise CompileError(f"{where}.supersedes: unknown tactic id {dangling!r}")
        # Only match[0] is compiled into TACTIC_SIGNALS (a lever is one regex in
        # both runtimes), so a second entry would be authored detection data that
        # silently never runs. Reject it instead of dropping it: the whole point
        # of this directory is that what is written is what executes.
        if len(t["match"]) > 1:
            raise CompileError(
                f"{where}.match: {len(t['match'])} entries, but a tactic compiles to a "
                "single regex — everything after match[0] would be silently dropped. "
                "Combine them into one pattern with `|` (keep EN and HE as separate "
                "top-level alternatives so an ASCII \\b never touches a Hebrew letter)."
            )
        pats = []
        for n, m in enumerate(t["match"]):
            flags = list(m.get("flags") or ["i"])
            _lint_portability(m["pattern"], flags, f"{where}.match[{n}]")
            pats.append({"pattern": m["pattern"], "flags": flags,
                         "target": m.get("target", "raw")})
        out_tactics.append({
            "id": t["id"], "weight": float(t["weight"]),
            "arc_level": bool(t.get("arc_level", False)),
            "name_en": t["names"]["en"], "name_he": t["names"]["he"],
            "evidence_en": t["evidence"]["en"], "evidence_he": t["evidence"]["he"],
            "supersedes": sorted(t.get("supersedes") or []), "match": pats,
        })
    _gate_supersedes(out_tactics)

    # ---- indicators
    out_indicators = []
    for i in inds:
        where = f"indicator {i['id']}"
        _gate_bilingual(i.get("evidence"), where + ".evidence")
        flags = list(i.get("flags") or ["i"])
        if i.get("regex"):
            _lint_portability(i["regex"], flags, where + ".regex")
        out_indicators.append({
            "id": i["id"], "kind": i["kind"], "weight": float(i["weight"]),
            "regex": i.get("regex"), "flags": flags, "target": i.get("target", "raw"),
            "heuristic": i.get("heuristic"), "params": i.get("params"),
            "evidence_en": i["evidence"]["en"], "evidence_he": i["evidence"]["he"],
        })

    # ---- families
    out_families = []
    for f in fams:
        where = f"family {f['id']}"
        _gate_bilingual(f.get("names"), where + ".names")
        _gate_bilingual(f.get("evidence"), where + ".evidence")
        _gate_provenance(f.get("examples"), where)

        if f["action"] not in actions:
            raise CompileError(
                f"{where}.action: unknown action key {f['action']!r}. Known keys "
                f"(backend/i18n.py ACTIONS): {sorted(actions)}"
            )
        for dangling in sorted(set(f.get("tactics") or []) - tactic_ids):
            raise CompileError(f"{where}.tactics: unknown tactic id {dangling!r}")
        ind = f.get("indicators") or {}
        for bucket in ("rails", "url", "linguistic"):
            for dangling in sorted(set(ind.get(bucket) or []) - indicator_ids):
                raise CompileError(f"{where}.indicators.{bucket}: unknown indicator id {dangling!r}")

        pats = []
        for n, m in enumerate(f["match"]):
            flags = list(m.get("flags") or ["i"])
            _lint_portability(m["pattern"], flags, f"{where}.match[{n}]")
            pats.append({"pattern": m["pattern"], "flags": flags,
                         "target": m.get("target", "raw")})

        variants = []
        for v in sorted(f.get("variants") or [], key=lambda v: v["id"]):
            _gate_provenance(v.get("examples"), f"{where}.variant {v['id']}")
            vpats = []
            for n, m in enumerate(v.get("add_match") or []):
                flags = list(m.get("flags") or ["i"])
                _lint_portability(m["pattern"], flags, f"{where}.variant {v['id']}.add_match[{n}]")
                vpats.append({"pattern": m["pattern"], "flags": flags,
                              "target": m.get("target", "raw")})
            variants.append({"id": v["id"], "note": v.get("note"), "match": vpats,
                             "examples": v.get("examples") or []})

        era = f.get("era") or {}
        out_families.append({
            "id": f["id"], "name": f["names"]["en"], "name_he": f["names"]["he"],
            "category": f["category"], "subcategory": f.get("subcategory"),
            "regions": list(f.get("regions") or ["global"]),
            "era": (int(era.get("first_seen", 0)), bool(era.get("active", True))),
            "channels": list(f["channels"]), "risk_tier": f.get("risk_tier"),
            "class": f.get("class", "fraud"),
            # Absent means eligible: the floor's historical behaviour is the default,
            # so adding the key can only ever REMOVE a conviction, never create one.
            "floor_eligible": bool(f.get("floor_eligible", True)),
            "base_weight": float(f["base_weight"]),
            "match": pats,
            "payment_rails": list(ind.get("rails") or []),
            "url_indicators": list(ind.get("url") or []),
            "linguistic_indicators": list(ind.get("linguistic") or []),
            "tactics": list(f.get("tactics") or []),
            "aliases": list(f.get("aliases") or []),
            "examples": list(f.get("examples") or []),
            "variants": variants,
            "action": f["action"],
            "explain_en": f["evidence"]["en"], "explain_he": f["evidence"]["he"],
        })

    return {
        "versions": {
            "taxonomy": taxonomy.get("version", 1), "tactics": tactics.get("version", 1),
            "indicators": indicators.get("version", 1), "normalize": normalize.get("version", 1),
        },
        "families": out_families,
        "tactics": out_tactics,
        "indicators": out_indicators,
        "brands": _build_brands(indicators),
        "host_lists": _build_host_lists(indicators),
        "normalize": _build_normalize(normalize),
        "calibration": calibration,
    }


_CODEPOINT_KEY = re.compile(r"^U\+([0-9A-Fa-f]{4,6})$")


def _decode_key(key: str) -> str:
    """`U+200B` -> the character. Any other key is taken literally.

    Homoglyph and invisible tables are authored as codepoints on purpose: a table
    of look-alike characters written with literal look-alikes cannot be reviewed,
    because that is precisely what a homoglyph is.
    """
    m = _CODEPOINT_KEY.match(key)
    return chr(int(m.group(1), 16)) if m else key


def _build_normalize(doc: dict) -> dict:
    out: dict[str, dict[str, str]] = {}
    for table in ("homoglyph", "invisible", "leet", "hebrew_final_form", "translit"):
        rows: dict[str, str] = {}
        for raw_key, value in (doc.get(table) or {}).items():
            if isinstance(value, list):
                for variant in value:
                    rows[_decode_key(variant)] = _decode_key(raw_key)
            else:
                rows[_decode_key(raw_key)] = value
        out[table] = dict(sorted(rows.items()))
    for ch in out["invisible"]:
        if len(ch) != 1:
            raise CompileError(
                f"normalize.yaml invisible: {ch!r} is not a single character — the table "
                "compiles into a str.translate() map keyed by codepoint"
            )
    return out


# ---- variants: how a sub-campaign folds into its parent family -------------

def _family_match(f: dict) -> list[dict]:
    """Every match rule the family scores with — its own, then its variants'.

    A `variant` is a named sub-campaign INSIDE a family (il_toll_kvish6 /
    carmel_tunnels), not a family of its own. Its patterns therefore have to
    count toward the SAME hit count the parent already uses: engine._match_families
    scores `base_weight * (1 + 0.15 * (hits - 1))`, so if a variant's patterns were
    scored separately, authoring one would make the parent score LOWER on exactly
    the messages the variant was written to describe. Folding is what makes a
    variant free to add.

    Variant rules come strictly AFTER the family's own, and a family with no
    variants gets a list identical to `f["match"]` — which is why adding this
    mechanism leaves all 47 shipping families byte-identical in every artifact.
    """
    return list(f["match"]) + [m for v in f["variants"] for m in v["match"]]


def _variant_patterns(f: dict) -> dict[str, list[str]]:
    """variant id -> its own pattern strings, for the "which sub-campaign?" report.

    Only variants that actually carry patterns appear: a note-only variant can
    never be the top match, so listing it would offer the engine a choice it can
    never justify. Empty for every family without variants, and the emitters skip
    the key entirely in that case rather than writing `{}` onto all 47 families.
    """
    return {v["id"]: [m["pattern"] for m in v["match"]] for v in f["variants"] if v["match"]}


# ---- deterministic Python emit --------------------------------------------

def _pystr(s: str) -> str:
    """A stable Python string literal: raw form for regexes, repr otherwise."""
    if "\\" in s and '"' not in s and "\n" not in s and not s.endswith("\\"):
        return 'r"%s"' % s
    return repr(s)


def _escaped_char(ch: str) -> str:
    """`\\uXXXX` for a single character — used for the normalize table keys.

    Confusable and invisible characters are ALWAYS escaped in both artifacts. A
    generated file containing a raw zero-width space or a raw Cyrillic 'а' is a
    file nobody can review, which is the tampering surface these artifacts are
    gated against (threat T-02-02a).
    """
    return "\\u%04x" % ord(ch) if ord(ch) <= 0xFFFF else "\\U%08x" % ord(ch)


def _pyval(v, indent: int = 0) -> str:
    pad = "    " * indent
    inner = "    " * (indent + 1)
    if isinstance(v, str):
        return _pystr(v)
    if isinstance(v, bool) or v is None:
        return {True: "True", False: "False", None: "None"}[v]
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, tuple):
        return "(%s)" % ", ".join(_pyval(x, indent) for x in v)
    if isinstance(v, list):
        if not v:
            return "[]"
        if all(isinstance(x, (str, int, float, bool)) for x in v):
            one = "[%s]" % ", ".join(_pyval(x, indent) for x in v)
            if len(one) + len(pad) <= 96:
                return one
        return "[\n%s\n%s]" % (
            ",\n".join(inner + _pyval(x, indent + 1) for x in v), pad)
    if isinstance(v, dict):
        if not v:
            return "{}"
        return "{\n%s\n%s}" % (
            ",\n".join("%s%s: %s" % (inner, _pystr(k), _pyval(v[k], indent + 1))
                       for k in v),
            pad)
    raise CompileError(f"cannot serialize {type(v).__name__}")  # pragma: no cover


_FAMILY_ORDER = ["id", "name", "name_he", "category", "subcategory", "regions", "era",
                 "channels", "risk_tier", "class", "floor_eligible", "base_weight", "patterns", "match",
                 "payment_rails", "url_indicators", "linguistic_indicators", "tactics",
                 "aliases", "examples", "variants", "variant_patterns", "action",
                 "explain_en", "explain_he"]

_BANNER_PY = '''"""GENERATED FILE — DO NOT EDIT.

Compiled from the detection-data/ single source of truth by tools/compile_detection.py.
Hand-edit detection-data/*.yaml and re-run the compiler:

    py tools/compile_detection.py

Any change made here directly is destroyed by the next compile, and the CI
drift gate ("Detection-data drift gate") fails the build the moment this file
stops matching the source it was generated from.

Pure Python with no third-party imports: the compiler needs PyYAML and
jsonschema, this artifact needs neither, so the live request path stays clean.
"""
'''


def emit_python(model: dict) -> str:
    fams = []
    for f in model["families"]:
        row = dict(f)
        row["patterns"] = [m["pattern"] for m in _family_match(f)]
        vpats = _variant_patterns(f)
        if vpats:
            row["variant_patterns"] = vpats
        else:
            row.pop("variant_patterns", None)
        fams.append({k: row[k] for k in _FAMILY_ORDER if k in row})

    rails = {i["id"]: i["regex"] for i in model["indicators"]
             if i["kind"] == "rail" and i["regex"]}
    rail_weight = {i["id"]: i["weight"] for i in model["indicators"] if i["kind"] == "rail"}
    rail_text = {i["id"]: (i["evidence_en"], i["evidence_he"])
                 for i in model["indicators"] if i["kind"] == "rail"}
    tactic_signals = {t["id"]: (t["match"][0]["pattern"], t["weight"],
                                t["evidence_en"], t["evidence_he"])
                      for t in model["tactics"]}
    tactic_meta = {t["id"]: {"arc_level": t["arc_level"], "supersedes": t["supersedes"]}
                   for t in model["tactics"]}
    indicators = {i["id"]: {k: i[k] for k in
                            ("kind", "weight", "regex", "flags", "target", "heuristic",
                             "params", "evidence_en", "evidence_he")}
                  for i in model["indicators"]}
    categories = sorted({f["category"] for f in model["families"]})
    norm = model["normalize"]

    def table(rows: dict, as_ordinals: bool = False) -> str:
        if not rows:
            return "{}"
        body = ",\n".join(
            '    %s: %s' % (
                ("0x%04X" % ord(k)) if as_ordinals else ('"%s"' % _escaped_char(k)),
                "None" if as_ordinals else _pystr(v))
            for k, v in sorted(rows.items(), key=lambda kv: kv[0]))
        return "{\n%s,\n}" % body

    out = [_BANNER_PY]
    out.append("from __future__ import annotations\n")
    out.append("SOURCE_VERSIONS = %s\n" % _pyval(dict(sorted(model["versions"].items()))))
    out.append("# ---- fraud families ------------------------------------------------------")
    out.append("FAMILIES = %s\n" % _pyval(fams))
    out.append("# ---- registries ----------------------------------------------------------")
    out.append("PAYMENT_RAILS = %s\n" % _pyval(dict(sorted(rails.items()))))
    out.append("RAIL_WEIGHT = %s\n" % _pyval(dict(sorted(rail_weight.items()))))
    out.append("RAIL_TEXT = %s\n" % _pyval(dict(sorted(rail_text.items()))))
    out.append("TACTIC_SIGNALS = %s\n" % _pyval(dict(sorted(tactic_signals.items()))))
    out.append("# Lever metadata, kept OUT of the TACTIC_SIGNALS 4-tuple so the shape every")
    out.append("# caller was written against is unchanged. `supersedes` is load-bearing at")
    out.append("# scoring time: engine.py drops a fired lever that a finer fired lever")
    out.append("# supersedes, so noisy-OR fusion cannot count one sentence twice.")
    out.append("# `arc_level` marks the levers whose real evidence is the sender's history")
    out.append("# (conversation.py), not any single message.")
    out.append("TACTIC_META = %s\n" % _pyval(dict(sorted(tactic_meta.items()))))
    out.append("INDICATORS = %s\n" % _pyval(dict(sorted(indicators.items()))))
    out.append("# ---- brand-impersonation lists (D-03b) -----------------------------------")
    out.append("# Emitted in AUTHORED order, not sorted: engine.py and url_intel.py iterate")
    out.append("# these and break on the first hit, so position is behavior. Re-ordering them")
    out.append("# changes which brand a message is reported against, and can change a URL")
    out.append("# signal's weight from 0.6 to 0.5. Edit detection-data/indicators.yaml.")
    out.append("SENDER_BRANDS = %s\n" % _pyval(model["brands"]["sender"]))
    out.append("URL_BRANDS = %s\n" % _pyval(model["brands"]["url"]))
    out.append("# ---- host DATA lists (D-07, Phase 5 URL threat-intelligence) --------------")
    out.append("# feed_intel.py reads these to bound a feed-cache hit BEFORE it becomes a Signal")
    out.append("# (URL-03): SHARED_HOSTS discounts a hit on a shortener/CDN/shared host by")
    out.append("# feed_sharedhost_cap; HIGH_TRUST_ALLOWLIST suppresses a hit on a major trusted")
    out.append("# domain entirely. DATA so the on-device JS engine caps/suppresses the same way")
    out.append("# (DATA-05) — edit detection-data/indicators.yaml, never this file.")
    out.append("SHARED_HOSTS = %s\n" % _pyval(model["host_lists"]["shared_hosts"]))
    out.append("HIGH_TRUST_ALLOWLIST = %s\n" % _pyval(model["host_lists"]["high_trust_allowlist"]))
    out.append("# BARE_HOST_TLDS (FIX-7): the TLDs under which url_intel reads a SCHEMELESS host")
    out.append("# in running text as a link. NOT the Public Suffix List and not the IANA root")
    out.append("# zone — an unlisted TLD just means the bare host is not extracted, which is the")
    out.append("# pre-FIX-7 behaviour, so a stale list degrades to the status quo, never to a")
    out.append("# false alarm. Shared with the JS engine so the phone reads links the same way.")
    out.append("BARE_HOST_TLDS = %s\n" % _pyval(model["host_lists"]["bare_host_tlds"]))
    out.append("# ---- anti-evasion normalization (detection-data/normalize.yaml) ----------")
    out.append("# Keys are escaped codepoints on purpose — a table of look-alike characters")
    out.append("# written with literal look-alikes cannot be reviewed.")
    out.append("HOMOGLYPH = %s\n" % table(norm["homoglyph"]))
    out.append("# str.translate() map: codepoint -> None (delete).")
    out.append("INVISIBLE = %s\n" % table(norm["invisible"], as_ordinals=True))
    out.append("LEET = %s\n" % table(norm["leet"]))
    out.append("HEBREW_FINAL_FORM = %s\n" % table(norm["hebrew_final_form"]))
    out.append("TRANSLIT = %s\n" % table(norm["translit"]))
    out.append("# ---- convenience lookups -------------------------------------------------")
    out.append('FAMILY_BY_ID = {f["id"]: f for f in FAMILIES}')
    out.append("CATEGORIES = %s\n" % _pyval(categories))
    out.append('''
def eras_span() -> tuple[int, int]:
    """(earliest first_seen, current year) — the "30 years of scams" view."""
    from datetime import date
    years = [f["era"][0] for f in FAMILIES]
    return (min(years), date.today().year)
''')
    return "\n".join(out)


# ---- deterministic JS emit -------------------------------------------------

def _jsstr(s: str) -> str:
    """A JS string literal. Printable non-ASCII (Hebrew) stays readable; control,
    format and confusable characters are escaped so they are visible in review."""
    out = []
    for ch in s:
        if ch in '"\\':
            out.append("\\" + ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("\\u%04x" % ord(ch))
        elif unicodedata.category(ch) in ("Cf", "Co", "Cs", "Zs") and ch != " ":
            out.append("\\u%04x" % ord(ch))
        elif ch in (" ", " "):
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    return '"%s"' % "".join(out)


def _jsval(v, indent: int = 0) -> str:
    pad, inner = "  " * indent, "  " * (indent + 1)
    if isinstance(v, str):
        return _jsstr(v)
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v) if isinstance(v, float) else str(v)
    if isinstance(v, tuple):
        v = list(v)
    if isinstance(v, list):
        if not v:
            return "[]"
        if all(isinstance(x, (str, int, float, bool)) for x in v):
            one = "[%s]" % ", ".join(_jsval(x) for x in v)
            if len(one) + len(pad) <= 96:
                return one
        return "[\n%s\n%s]" % (",\n".join(inner + _jsval(x, indent + 1) for x in v), pad)
    if isinstance(v, dict):
        if not v:
            return "{}"
        return "{\n%s\n%s}" % (
            ",\n".join("%s%s: %s" % (inner, _jsstr(str(k)), _jsval(v[k], indent + 1))
                       for k in v), pad)
    raise CompileError(f"cannot serialize {type(v).__name__} to JS")  # pragma: no cover


def _js_regex(pattern: str, flags: list[str]) -> str:
    """A `new RegExp(...)` expression. Constructing it at load time means a broken
    pattern throws where it is obvious, not silently fails to match at runtime."""
    return "new RegExp(%s, %s)" % (_jsstr(to_js_regex(pattern)), _jsstr(js_flags(flags)))


_BANNER_JS = """/* GENERATED FILE - DO NOT EDIT.
 *
 * Compiled from the detection-data/ single source of truth by
 * tools/compile_detection.py. Hand-edit detection-data/*.yaml and re-run:
 *
 *     py tools/compile_detection.py
 *
 * Any change made here directly is destroyed by the next compile, and the CI
 * drift gate ("Detection-data drift gate") fails the build the moment this file
 * stops matching the source it was generated from.
 *
 * This is the on-device (Capacitor WebView) half of the detection knowledge
 * base. Every pattern here was linted for Python-re vs JS-RegExp portability at
 * compile time - notably, an ASCII \\b is never allowed next to a Hebrew letter,
 * because JS word boundaries are ASCII-only and would fire mid-word. Weights are
 * emitted as the identical numbers the Python engine uses, so the two engines
 * score a message the same way.
 *
 * Loads with no build step: CommonJS `require` under Node, or a plain
 * <script src> that publishes globalThis.FRAUDSAFE_TAXONOMY in the browser.
 * File encoding is UTF-8.
 */
"""


def emit_js(model: dict) -> str:
    fams = []
    for f in model["families"]:
        fams.append({
            "id": f["id"], "name": f["name"], "nameHe": f["name_he"],
            "category": f["category"], "subcategory": f["subcategory"],
            "regions": f["regions"], "era": {"firstSeen": f["era"][0], "active": f["era"][1]},
            "channels": f["channels"], "riskTier": f["risk_tier"],
            "cls": f.get("class", "fraud"),
            "floorEligible": f.get("floor_eligible", True),
            "baseWeight": f["base_weight"],
            "paymentRails": f["payment_rails"], "urlIndicators": f["url_indicators"],
            "linguisticIndicators": f["linguistic_indicators"], "tactics": f["tactics"],
            "aliases": f["aliases"], "action": f["action"],
            "explainEn": f["explain_en"], "explainHe": f["explain_he"],
        })

    lines = [_BANNER_JS, '"use strict";', ""]
    lines.append("const FRAUDSAFE_TAXONOMY = (function () {")
    lines.append("  const SOURCE_VERSIONS = %s;" % _jsval(dict(sorted(model["versions"].items())), 1))
    lines.append("")
    lines.append("  const FAMILIES = %s;" % _jsval(fams, 1))
    lines.append("")
    lines.append("  // Patterns are constructed at load time: a non-portable regex throws here,")
    lines.append("  // loudly, instead of silently never matching on a victim's phone.")
    lines.append("  // `patterns` includes each variant's rules, folded in after the family's")
    lines.append("  // own, so a sub-campaign contributes to the same hit count in both engines.")
    lines.append("  // `variantPatterns` is that same data kept separable, so the engine can")
    lines.append("  // also report WHICH sub-campaign matched (Verdict.fraud_variant, D-05).")
    index = {x["id"]: n for n, x in enumerate(model["families"])}
    for f in model["families"]:
        pats = ", ".join(_js_regex(m["pattern"], m["flags"]) for m in _family_match(f))
        lines.append("  FAMILIES[%d].patterns = [%s];" % (index[f["id"]], pats))
        vmatch = {v["id"]: v["match"] for v in f["variants"] if v["match"]}
        if vmatch:
            body = ", ".join(
                "%s: [%s]" % (_jsstr(vid),
                              ", ".join(_js_regex(m["pattern"], m["flags"]) for m in ms))
                for vid, ms in vmatch.items())
            lines.append("  FAMILIES[%d].variantPatterns = { %s };" % (index[f["id"]], body))
    lines.append("")
    rails = [i for i in model["indicators"] if i["kind"] == "rail" and i["regex"]]
    lines.append("  const PAYMENT_RAILS = {")
    for i in rails:
        lines.append("    %s: %s," % (_jsstr(i["id"]), _js_regex(i["regex"], i["flags"])))
    lines.append("  };")
    lines.append("  const RAIL_WEIGHT = %s;"
                 % _jsval({i["id"]: i["weight"] for i in rails}, 1))
    lines.append("  const RAIL_TEXT = %s;"
                 % _jsval({i["id"]: {"en": i["evidence_en"], "he": i["evidence_he"]}
                           for i in rails}, 1))
    lines.append("")
    lines.append("  const TACTIC_SIGNALS = {")
    for t in model["tactics"]:
        lines.append("    %s: { re: %s, weight: %s, en: %s, he: %s }," % (
            _jsstr(t["id"]), _js_regex(t["match"][0]["pattern"], t["match"][0]["flags"]),
            repr(t["weight"]), _jsstr(t["evidence_en"]), _jsstr(t["evidence_he"])))
    lines.append("  };")
    lines.append("")
    lines.append("  // The full indicator registry — the non-rail half included (kind url /")
    lines.append("  // struct / linguistic). Those carry a named `heuristic` and its `params`")
    lines.append("  // instead of a regex, because a conjunction (\"an official-brand claim AND a")
    lines.append("  // link that is not .il\") or an ABSENCE (\"a parcel claim with NO tracking")
    lines.append("  // number\") cannot be expressed as one search(). The params are the tuning:")
    lines.append("  // brand token lexicons, trusted domain suffixes, weights. They are emitted")
    lines.append("  // here so the on-device engine reads the SAME lexicon the server does — a")
    lines.append("  // heuristic whose data lived only in Python would be a scam the server")
    lines.append("  // catches and the phone does not (DATA-05).")
    lines.append("  const INDICATORS = {")
    for i in model["indicators"]:
        row = {"kind": i["kind"], "weight": i["weight"], "target": i["target"],
               "heuristic": i["heuristic"], "params": i["params"],
               "en": i["evidence_en"], "he": i["evidence_he"]}
        body = ", ".join("%s: %s" % (_jsstr(k), _jsval(v, 2)) for k, v in row.items())
        pattern = (_js_regex(i["regex"], i["flags"]) if i["regex"] else "null")
        lines.append("    %s: { re: %s, %s }," % (_jsstr(i["id"]), pattern, body))
    lines.append("  };")
    lines.append("")
    lines.append("  // Lever metadata (same source as the Python TACTIC_META). `supersedes` is")
    lines.append("  // load-bearing: a fired lever listed here by another fired lever must be")
    lines.append("  // dropped before fusion, or one sentence is counted twice.")
    lines.append("  const TACTIC_META = %s;" % _jsval(
        {t["id"]: {"arcLevel": t["arc_level"], "supersedes": t["supersedes"]}
         for t in model["tactics"]}, 1))
    lines.append("")
    lines.append("  // Brand-impersonation lists (D-03b), in AUTHORED order — both consumers")
    lines.append("  // iterate and break on the first hit, so position is behavior.")
    lines.append("  const SENDER_BRANDS = %s;" % _jsval(model["brands"]["sender"], 1))
    lines.append("  const URL_BRANDS = %s;" % _jsval(model["brands"]["url"], 1))
    lines.append("")
    lines.append("  // Host DATA lists (D-07, Phase 5): SHARED_HOSTS caps a feed hit on a")
    lines.append("  // shortener/CDN/shared host; HIGH_TRUST_ALLOWLIST suppresses one on a major")
    lines.append("  // trusted domain. DATA so the on-device engine caps/suppresses like the server.")
    lines.append("  const SHARED_HOSTS = %s;" % _jsval(model["host_lists"]["shared_hosts"], 1))
    lines.append("  const HIGH_TRUST_ALLOWLIST = %s;"
                 % _jsval(model["host_lists"]["high_trust_allowlist"], 1))
    lines.append("  // BARE_HOST_TLDS (FIX-7): TLDs under which a SCHEMELESS host in running text")
    lines.append("  // is read as a link. Shared so the phone extracts the same links the server")
    lines.append("  // does; an unlisted TLD simply means the bare host is skipped (fails safe).")
    lines.append("  const BARE_HOST_TLDS = %s;"
                 % _jsval(model["host_lists"]["bare_host_tlds"], 1))
    lines.append("")
    norm = model["normalize"]
    lines.append("  // Anti-evasion tables, compiled from the SAME detection-data/normalize.yaml")
    lines.append("  // the Python normalizer uses (DATA-05). Keys are escaped codepoints so an")
    lines.append("  // invisible or look-alike character cannot hide in this file.")
    lines.append("  const NORMALIZE = {")
    for name in ("homoglyph", "invisible", "leet", "hebrew_final_form", "translit"):
        key = {"hebrew_final_form": "hebrewFinalForm"}.get(name, name)
        rows = ", ".join('"\\u%04x": %s' % (ord(k), _jsstr(v))
                         for k, v in norm[name].items())
        lines.append("    %s: { %s }," % (key, rows))
    lines.append("  };")
    lines.append("")
    lines.append("  const FAMILY_BY_ID = {};")
    lines.append("  for (const f of FAMILIES) FAMILY_BY_ID[f.id] = f;")
    lines.append("  const CATEGORIES = %s;"
                 % _jsval(sorted({f["category"] for f in model["families"]}), 1))
    lines.append("")
    lines.append("  // RegExp objects are deliberately NOT frozen: a global/sticky regex writes")
    lines.append("  // its own lastIndex during exec(), which throws on a frozen object in strict")
    lines.append("  // mode. Their containers are frozen, so the graph is still tamper-evident.")
    lines.append("  const deepFreeze = (o) => {")
    lines.append("    if (o && typeof o === \"object\" && !Object.isFrozen(o) && !(o instanceof RegExp)) {")
    lines.append("      Object.freeze(o);")
    lines.append("      for (const k of Object.keys(o)) deepFreeze(o[k]);")
    lines.append("    }")
    lines.append("    return o;")
    lines.append("  };")
    lines.append("")
    lines.append("  return deepFreeze({ SOURCE_VERSIONS, FAMILIES, FAMILY_BY_ID, PAYMENT_RAILS,")
    lines.append("    RAIL_WEIGHT, RAIL_TEXT, INDICATORS, TACTIC_SIGNALS, TACTIC_META,")
    lines.append("    SENDER_BRANDS, URL_BRANDS, SHARED_HOSTS, HIGH_TRUST_ALLOWLIST,")
    lines.append("    BARE_HOST_TLDS, NORMALIZE, CATEGORIES });")
    lines.append("})();")
    lines.append("")
    lines.append("if (typeof module !== \"undefined\" && module.exports) {")
    lines.append("  module.exports = FRAUDSAFE_TAXONOMY;")
    lines.append("} else if (typeof globalThis !== \"undefined\") {")
    lines.append("  globalThis.FRAUDSAFE_TAXONOMY = FRAUDSAFE_TAXONOMY;")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


# ---- parity manifest -------------------------------------------------------

def _parity_family(f: dict) -> dict:
    """One family's cross-runtime contract.

    patterns_* are the FOLDED list (family rules THEN every variant's), because
    that is the list each engine actually scores with. Comparing only the family's
    own half would leave variant rules free to differ between Python and JS — a
    scam the server catches and the phone does not, which is the precise failure
    this manifest exists to make impossible.

    `variants` carries the same rules keyed by sub-campaign, so the "which variant
    matched" report is compared too, and is OMITTED when a family has none — that
    is what keeps all 47 variant-less families byte-identical in this manifest
    when the mechanism is introduced.
    """
    match = _family_match(f)
    row = {"id": f["id"], "base_weight": f["base_weight"], "action": f["action"],
           "patterns_py": [m["pattern"] for m in match],
           "patterns_js": [to_js_regex(m["pattern"]) for m in match],
           "flags_js": [js_flags(m["flags"]) for m in match]}
    variants = [{"id": v["id"],
                 "patterns_py": [m["pattern"] for m in v["match"]],
                 "patterns_js": [to_js_regex(m["pattern"]) for m in v["match"]],
                 "flags_js": [js_flags(m["flags"]) for m in v["match"]]}
                for v in f["variants"] if v["match"]]
    if variants:
        row["variants"] = variants
    return row


def emit_parity(model: dict) -> str:
    """The cross-runtime contract both check scripts assert against.

    Emitted from the same model as the two artifacts, so it closes the triangle:
    tests/test_compiler.py proves taxonomy.py == manifest, and
    tools/check_js_artifact.mjs proves taxonomy.js == manifest. Together that is
    a real Python-vs-JS parity proof rather than two independent self-checks.
    """
    doc = {
        "note": "GENERATED - DO NOT EDIT. Cross-runtime parity contract; see tools/compile_detection.py.",
        "versions": dict(sorted(model["versions"].items())),
        "families": [_parity_family(f) for f in model["families"]],
        "rails": [
            {"id": i["id"], "weight": i["weight"], "pattern_py": i["regex"],
             "pattern_js": to_js_regex(i["regex"]), "flags_js": js_flags(i["flags"])}
            for i in model["indicators"] if i["kind"] == "rail" and i["regex"]],
        # arc_level/supersedes ride in the manifest for the same reason the weights
        # do: supersedes decides whether a lever contributes AT ALL, so the two
        # runtimes disagreeing about it is a scoring divergence, not a metadata one.
        "tactics": [
            {"id": t["id"], "weight": t["weight"],
             "arc_level": t["arc_level"], "supersedes": t["supersedes"],
             "pattern_py": t["match"][0]["pattern"],
             "pattern_js": to_js_regex(t["match"][0]["pattern"]),
             "flags_js": js_flags(t["match"][0]["flags"])}
            for t in model["tactics"]],
        # The whole indicator registry, rails included, so the non-rail half is
        # covered too. `params` rides along VERBATIM and is compared byte-for-byte
        # by both check scripts: it is where the brand-token lexicons and the
        # trusted `.il` suffix list live, so a params drift is a detection drift,
        # not a metadata one. `heuristic` is carried for the same reason — the two
        # runtimes must agree on WHICH code implements an indicator, not just on
        # its weight.
        "indicators": [
            {"id": i["id"], "kind": i["kind"], "weight": i["weight"],
             "heuristic": i["heuristic"], "params": i["params"],
             "pattern_py": i["regex"],
             "pattern_js": to_js_regex(i["regex"]) if i["regex"] else None,
             "flags_js": js_flags(i["flags"])}
            for i in model["indicators"]],
        # Ordered, because order is behavior in both consumers (see _build_brands).
        # Carried here so the Node check proves the JS artifact has the same list
        # in the same order the Python artifact does — a set comparison would miss
        # exactly the re-ordering that changes a signal's weight.
        "brands": model["brands"],
        # Host DATA lists (D-07, Phase 5). Carried so the artifact drift gate covers the
        # shared-host cap + high-trust allowlist too: a host the server discounts/suppresses
        # and the phone does not is a detection divergence, not metadata. Order preserved
        # (authored), though unlike brands it is not behavior — a membership test, not a loop.
        "host_lists": model["host_lists"],
        # Full tables, not just sizes: this is what makes DATA-05 provable rather
        # than assumed. The Node check asserts taxonomy.js matches these, the
        # Python test asserts taxonomy.py does, so "both engines de-obfuscate
        # text from one normalize.yaml" is a checked fact.
        "normalize": {k: v for k, v in sorted(model["normalize"].items())},
    }
    return json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


# ---- calibration emit (CALIB-01 / CALIB-02) --------------------------------

_BANNER_CAL = '''"""GENERATED FILE — DO NOT EDIT.

Compiled from detection-data/calibration.yaml (the fitted fusion operating point)
by tools/compile_detection.py. Hand-edit the source and re-run the compiler:

    py tools/compile_detection.py

Any change made here directly is destroyed by the next compile, and the CI
drift gate fails the build the moment this file stops matching the source it was
generated from.

Pure Python with no third-party imports: orchestrator.py imports CALIBRATION,
RULESET_VERSION and MODEL_VERSION from here, so the live request path never loads
PyYAML or hashes anything (CALIB-01 / CALIB-02).
"""
'''


def emit_calibration(cal: dict, parity_bytes: bytes) -> str:
    """Emit the dependency-free calibration artifact: the fusion operating point
    plus the two content-hash version stamps (CALIB-02 / D-09).

    RULESET_VERSION hashes the ALREADY-emitted parity.json bytes, so it changes
    iff detection-data changes and can never be forgotten. MODEL_VERSION hashes a
    canonical serialization of the fitted+held VALUES plus the version integer —
    NOT this file's own bytes, which would be circular (the file contains
    MODEL_VERSION). Determinism: keys sorted, floats via round-trip repr, LF
    endings — the drift gate depends on byte-stability.
    """
    fitted, held = cal["fitted"], cal["held"]
    calibration = {
        "alert_floor": float(fitted["alert_floor"]),
        "caution_t": float(fitted["caution_t"]),
        "critical_weight": float(fitted["critical_weight"]),
        "danger_t": float(fitted["danger_t"]),
        "fusion_scale": float(held["fusion_scale"]),
        # Phase 4 (CALIB-03/04): the compact-ML fusion bound + slope. ml_signal.py
        # reads these to bound ml:scam_prob (w = min(ml_cap, ml_weight * p)); ml_cap
        # < critical_weight keeps the model below the DANGER floor. Bootstrap 0.0 =
        # no fused ML until Plan 04 fits them (MODEL_VERSION rolls automatically via
        # the fitted-dict hash below).
        "ml_cap": float(fitted["ml_cap"]),
        "ml_weight": float(fitted["ml_weight"]),
        # Phase 5 (URL-03/04, D-05/06/07): the live-feed + RDAP bounds. feed_intel.py
        # (05-04) reads feed_weight/feed_half_life_days/feed_max_age_days/feed_sharedhost_cap
        # and rdap_intel.py reads rdap_weight/rdap_young_days. feed_weight and rdap_weight
        # are kept < critical_weight (asserted at import), so a feed hit or a young-domain
        # age can never DANGER alone (URL-03/04). Principled bounds — non-identifiable from
        # the static corpus; the *_days values are durations (freshness half-life, drop-after
        # max age, RDAP young threshold), the cap discounts a shortener/CDN/shared-host hit.
        "feed_weight": float(fitted["feed_weight"]),
        "feed_half_life_days": float(fitted["feed_half_life_days"]),
        "feed_max_age_days": float(fitted["feed_max_age_days"]),
        "feed_sharedhost_cap": float(fitted["feed_sharedhost_cap"]),
        "rdap_weight": float(fitted["rdap_weight"]),
        "rdap_young_days": float(fitted["rdap_young_days"]),
        # FIX-7: the schemeless-host discount. url_intel.analyze_url() and
        # feed_intel.signal() scale every signal derived from a bare host by this,
        # so an inferred, untappable link weighs less than a written-out one.
        "bare_host_cap": float(fitted["bare_host_cap"]),
    }
    ruleset_version = "rs_" + hashlib.sha256(parity_bytes).hexdigest()[:12]
    canonical = json.dumps(
        {
            "version": cal["version"],
            "fitted": {k: float(v) for k, v in sorted(fitted.items())},
            "held": {k: float(v) for k, v in sorted(held.items())},
        },
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    model_version = "cal_v%d_%s" % (cal["version"], hashlib.sha256(canonical).hexdigest()[:8])

    out = [_BANNER_CAL]
    out.append("from __future__ import annotations\n")
    out.append("# Fitted fusion operating point (keys sorted for determinism). Imported by")
    out.append("# orchestrator.py at runtime — no hand-maintained shadow constant (Phase 2 D-03b).")
    out.append("CALIBRATION = %s\n" % _pyval(dict(sorted(calibration.items()))))
    out.append("# Content-hash version stamps (D-09). RULESET_VERSION tracks detection-data via")
    out.append("# parity.json's bytes; MODEL_VERSION tracks the fitted values + the version int.")
    out.append("RULESET_VERSION = %s" % _pystr(ruleset_version))
    out.append("MODEL_VERSION = %s\n" % _pystr(model_version))
    return "\n".join(out)


# ---- driver ----------------------------------------------------------------

def _write(path: Path, text: str) -> bool:
    """Write only when the bytes change, and always with LF endings.

    Byte-stability is the whole basis of the drift gate: the compiler must be a
    pure function of detection-data/, independent of platform line endings.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    new = text.encode("utf-8")
    old = path.read_bytes() if path.exists() else None
    if old == new:
        return False
    with path.open("wb") as fh:
        fh.write(new)
    return True


def emit_calibration_js(calibration_py: str) -> str:
    """Emit the SAME fitted operating point as calibration.py, for the on-device engine.

    Why this exists: the offline scorer carried HAND-WRITTEN thresholds, so a re-fit moved the
    server's operating point while the device kept the old one — the device could say DANGER where
    the server said caution, on the identical message. Deriving both artifacts from one fitted source
    in one compile pass makes that drift impossible; the drift gate then guards the pair.

    Parsed out of the already-emitted Python TEXT (not re-derived from the model) so the two files
    cannot disagree by construction.
    """
    import ast as _ast
    ns: dict = {}
    for node in _ast.parse(calibration_py).body:
        if isinstance(node, _ast.Assign) and getattr(node.targets[0], "id", None) in (
                "CALIBRATION", "RULESET_VERSION", "MODEL_VERSION"):
            ns[node.targets[0].id] = _ast.literal_eval(node.value)
    cal = dict(sorted(ns["CALIBRATION"].items()))
    body = ",\n".join('  %s: %s' % (json.dumps(k), _jsnum(v)) for k, v in cal.items())
    parts = [
        _BANNER_JS,
        '"use strict";',
        "",
        "const FRAUDSAFE_CALIBRATION = {",
        body,
        "};",
        "",
        "const FRAUDSAFE_RULESET_VERSION = %s;" % json.dumps(ns["RULESET_VERSION"]),
        "const FRAUDSAFE_MODEL_VERSION = %s;" % json.dumps(ns["MODEL_VERSION"]),
        "",
        'if (typeof module !== "undefined" && module.exports) {',
        "  module.exports = {",
        "    CALIBRATION: FRAUDSAFE_CALIBRATION,",
        "    RULESET_VERSION: FRAUDSAFE_RULESET_VERSION,",
        "    MODEL_VERSION: FRAUDSAFE_MODEL_VERSION,",
        "  };",
        '} else if (typeof globalThis !== "undefined") {',
        "  globalThis.FRAUDSAFE_CALIBRATION = FRAUDSAFE_CALIBRATION;",
        "  globalThis.FRAUDSAFE_RULESET_VERSION = FRAUDSAFE_RULESET_VERSION;",
        "  globalThis.FRAUDSAFE_MODEL_VERSION = FRAUDSAFE_MODEL_VERSION;",
        "}",
        "",
    ]
    return "\n".join(parts)


def _jsnum(v) -> str:
    """Emit a float the way JS will read it back identically (round-trip repr)."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    return json.dumps(v)


def main(argv: list[str]) -> int:
    try:
        model = build_model()
    except CompileError as exc:
        print("detection-data compile FAILED\n", file=sys.stderr)
        print(str(exc), file=sys.stderr)
        return 1

    # Emit parity FIRST: calibration's RULESET_VERSION hashes the exact parity.json
    # bytes, so the same text object is both written and hashed (they cannot drift).
    parity_text = emit_parity(model)
    _cal_py = emit_calibration(model["calibration"], parity_text.encode("utf-8"))
    changed = [
        ("backend/detection/_generated/taxonomy.py", _write(PY_OUT, emit_python(model))),
        ("frontend/detection/_generated/taxonomy.js", _write(JS_OUT, emit_js(model))),
        ("backend/detection/_generated/parity.json", _write(PARITY_OUT, parity_text)),
        ("backend/detection/_generated/calibration.py", _write(CAL_OUT, _cal_py)),
        # The on-device half of the SAME fitted operating point: the offline engine must score
        # against the thresholds that were actually fitted, never a hand-copied stale pair.
        ("frontend/detection/_generated/calibration.js",
         _write(CAL_JS_OUT, emit_calibration_js(_cal_py))),
    ]
    init = PY_OUT.parent / "__init__.py"
    if not init.exists():
        _write(init, '"""Generated detection artifacts — see tools/compile_detection.py."""\n')

    print("detection-data compiled: %d families, %d tactics, %d indicators"
          % (len(model["families"]), len(model["tactics"]), len(model["indicators"])))
    for name, was_changed in changed:
        print("  %-46s %s" % (name, "updated" if was_changed else "unchanged"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
