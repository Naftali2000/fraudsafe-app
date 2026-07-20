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
from ._generated.taxonomy import (  # noqa: E402  (data import, not a cycle)
    HOMOGLYPH as _HOMOGLYPH,
    INVISIBLE as _INVISIBLE,
    LEET as _LEET,
)


def strip_invisibles(text: str) -> str:
    return (text or "").translate(_INVISIBLE)


def dehomoglyph(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "")
    # strip diacritics so accented look-alikes normalize (paýpal -> paypal)
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return "".join(_HOMOGLYPH.get(c, c) for c in text)


def _collapse_spacing(text: str) -> str:
    # join runs of single characters split by a separator: "g.i.f.t" -> "gift"
    prev = None
    while prev != text:
        prev = text
        text = re.sub(r"(?<=\b\w)[ .\-_·•](?=\w\b)", "", text)
    return text


def _deleet(text: str) -> str:
    # only de-leet inside alphanumeric runs so we don't touch prices/phone numbers
    def sub(m):
        w = m.group(0)
        if any(ch.isalpha() for ch in w) and any(ch in _LEET for ch in w):
            return "".join(_LEET.get(ch, ch) for ch in w)
        return w
    return re.sub(r"[A-Za-z0-9@$]{3,}", sub, text)


def for_matching(text: str) -> str:
    """De-obfuscated copy for regex matching (safe to search alongside the original)."""
    t = strip_invisibles(text)
    t = dehomoglyph(t)
    t = _collapse_spacing(t)
    t = _deleet(t)
    return t
