"""Anti-evasion text normalization (UPGRADE-PROMPT Phase 1 — red-team hardening).

Scammers dodge keyword/regex detection by obfuscating text:
  • homoglyphs      — Cyrillic/Greek look-alikes (ѕеnd, раypal)
  • zero-width chars — invisible separators inside words (gi<ZWSP>ft card)
  • leetspeak        — g1ft c4rd, cryp70, 0tp
  • spaced letters   — g.i.f.t  c-a-r-d

`for_matching()` returns a de-obfuscated copy of the text. The engine searches
BOTH the original and this copy, so de-obfuscation can only ADD detections
(catch evasion) and never removes a legitimate one.
"""
from __future__ import annotations

import re
import unicodedata

# Invisible / formatting characters used to break up words or reverse display
# order (bidi RTL-override tricks that hide a real domain/extension).
_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E, 0x200E, 0x200F,
     0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069], None)

# Look-alike letters -> Latin (extends the URL homoglyph set to full text).
_HOMOGLYPH = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "к": "k", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ь": "b",
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "τ": "t", "μ": "u",
    "ⅼ": "l", "ⅰ": "i", "ѵ": "v", "ԛ": "q", "ԝ": "w",
    # uppercase look-alikes
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "У": "Y", "Х": "X",
    "К": "K", "І": "I", "Ј": "J", "Ѕ": "S", "Н": "H", "В": "B", "М": "M", "Т": "T",
    "Α": "A", "Ο": "O", "Ρ": "P", "Ν": "N", "Τ": "T", "Ε": "E", "Κ": "K",
}

# Conservative leet map (letters commonly substituted by scammers).
_LEET = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
         "@": "a", "$": "s"}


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
