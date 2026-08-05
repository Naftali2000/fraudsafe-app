"""Anti-evasion text normalization (UPGRADE-PROMPT Phase 1 — red-team hardening).

Scammers dodge keyword/regex detection by obfuscating text:
  • homoglyphs      — Cyrillic/Greek look-alikes (ѕеnd, раypal)
  • zero-width chars — invisible separators inside words (gi<ZWSP>ft card)
  • leetspeak        — g1ft c4rd, cryp70, 0tp
  • spaced letters   — g.i.f.t  c-a-r-d

`for_matching()` returns a de-obfuscated copy of the text. The engine searches
BOTH the original and this copy, so de-obfuscation can only ADD detections
(catch evasion) and never removes a legitimate one.

SINGLE SOURCE (Phase 2, DATA-05): the three lookup tables below are no longer
written here. They are authored once in `detection-data/normalize.yaml` and
compiled by `tools/compile_detection.py` into BOTH this Python module's import
and `frontend/detection/_generated/taxonomy.js`. That matters because an evasion
the server de-obfuscates but the on-device engine does not is a scam that gets
through on the phone — and hand-maintained twin tables always drift eventually.
Adding a homoglyph now means editing the YAML and re-running the compiler; CI
fails the build if the generated artifacts are stale.
"""
from __future__ import annotations

import re
import unicodedata

# Compiled from detection-data/normalize.yaml — see the module docstring.
#   HOMOGLYPH  look-alike letters -> Latin (extends the URL homoglyph set to full text)
#   INVISIBLE  str.translate() map: zero-width and bidi-override codepoints -> None
#   LEET       conservative leetspeak map (letters commonly substituted by scammers)
#   HEBREW_FINAL_FORM  the five Hebrew sofit letters -> their medial twin
from ._generated.taxonomy import (  # noqa: E402  (data import, not a cycle)
    HOMOGLYPH as _HOMOGLYPH,
    INVISIBLE as _INVISIBLE,
    LEET as _LEET,
    HEBREW_FINAL_FORM as _HEBREW_FINAL_FORM,
)


def strip_invisibles(text: str) -> str:
    return (text or "").translate(_INVISIBLE)


def dehomoglyph(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "")
    # strip diacritics so accented look-alikes normalize (paýpal -> paypal)
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return "".join(_HOMOGLYPH.get(c, c) for c in text)


# A final (sofit) letter is only ever legitimate at the END of a word. One
# followed by another Hebrew letter is an orthographically impossible sequence,
# so it is always deliberate — which is exactly the evasion: מךס reads as מכס
# ("customs") to a person and matches nothing to a keyword.
#
# The lookahead is what makes this safe to run on every message. Rewriting final
# forms unconditionally would change the matching copy of essentially ALL Hebrew
# text (ם, ן and ך end ordinary words like שלום and כאן), and engine.analyze
# treats "the normalized copy differs from the original" as an evasion tell worth
# 0.2 — so a blanket rewrite would quietly attach an evasion signal to every
# Hebrew message that tripped any family, rail or lever. Restricted this way,
# correct Hebrew normalizes to itself and the evasion tell keeps its meaning.
_FINAL_FORM_RE = (re.compile("[%s](?=[א-ת])" % "".join(sorted(_HEBREW_FINAL_FORM)))
                  if _HEBREW_FINAL_FORM else None)


def canonicalize_hebrew_final_forms(text: str) -> str:
    """Map a MID-WORD Hebrew final form to its medial twin (matching copy only).

    Never applied to displayed text: the original wording is what the user reads,
    and rewriting their message would be both wrong and confusing.
    """
    if _FINAL_FORM_RE is None:
        return text or ""
    return _FINAL_FORM_RE.sub(lambda m: _HEBREW_FINAL_FORM[m.group(0)], text or "")


def _collapse_spacing(text: str) -> str:
    # join runs of single characters split by a separator: "g.i.f.t" -> "gift"
    #
    # The leading negative lookbehind excludes a contraction's tail: without it
    # "I'm a" collapsed to "I'ma", because the apostrophe puts a word boundary
    # before the "m" and the rule then saw a single letter, a separator, and
    # another single letter — the exact shape it exists to join. That corrupted
    # the normalized copy of ordinary English prose, which then differed from the
    # raw text and fabricated a `struct:evasion` signal on messages nobody had
    # obfuscated. Two fixed-width chars, so Python's lookbehind accepts it.
    prev = None
    while prev != text:
        prev = text
        text = re.sub(r"(?<!['’]\w)(?<=\b\w)[ .\-_·•](?=\w\b)", "", text)
    return text


def _deleet(text: str) -> str:
    # only de-leet inside alphanumeric runs so we don't touch prices/phone numbers
    #
    # TWO alphabetic characters, not one: a run like "280k" or "60k" is a number
    # with a unit suffix, and at the one-letter threshold it satisfied "has a
    # letter" plus "has a leet digit" and came out as "2bok" / "6ok" — garbage
    # that then read as obfuscation. Every real leet-spelled lure carries at
    # least two letters ("g1ft", "c4rd", "p4yp4l", "b1tc01n"), so the higher bar
    # costs no coverage; the evasion regression set pins that.
    def sub(m):
        w = m.group(0)
        if sum(ch.isalpha() for ch in w) >= 2 and any(ch in _LEET for ch in w):
            return "".join(_LEET.get(ch, ch) for ch in w)
        return w
    return re.sub(r"[A-Za-z0-9@$]{3,}", sub, text)


def for_matching(text: str) -> str:
    """De-obfuscated copy for regex matching (safe to search alongside the original)."""
    t = strip_invisibles(text)
    t = dehomoglyph(t)
    # After invisibles are gone (a zero-width space between the final form and the
    # next letter would otherwise make a mid-word swap look word-final) and after
    # NFKC (which folds Hebrew presentation forms onto the base letters), so the
    # mid-word test sees the real letter sequence.
    t = canonicalize_hebrew_final_forms(t)
    t = _collapse_spacing(t)
    t = _deleet(t)
    return t
