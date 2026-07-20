"""URL & domain intelligence (heuristic layer).

Transparent, offline checks that need no network or API key: shortener
detection, IP-literal hosts, punycode/homoglyph hints, typosquat distance to
known brands, suspicious TLDs, and brand-name-in-subdomain impersonation.

These are deliberately explainable: every finding becomes a human-readable
Signal that feeds the auditable log and the "Tell me more" panel.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from ..schema import Signal

URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"')]+""", re.IGNORECASE)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
}

# High-abuse / low-cost TLDs frequently used in phishing campaigns.
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "club", "click", "link", "live", "cam",
    "rest", "country", "kim", "work", "gq", "cf", "ml", "tk", "ga",
}

# Brands commonly impersonated (extend per locale — see Phase 4 localization).
# Short names (< 5 chars: ups, dhl, irs, usps…) are matched only as an exact
# domain label, never fuzzily — otherwise "apps.com" flags as a typo of "ups".
# Generic dictionary words ("discount", "gov") are deliberately excluded; they
# need locale-aware handling to avoid flagging ordinary domains.
KNOWN_BRANDS = [
    "paypal", "apple", "microsoft", "amazon", "google", "netflix", "facebook",
    "instagram", "whatsapp", "fedex", "ups", "dhl", "usps", "royalmail",
    "chase", "wellsfargo", "bankofamerica", "hsbc", "barclays", "citibank",
    "leumi", "hapoalim", "mizrahi", "israelpost", "bituachleumi",
    "irs", "binance", "coinbase", "metamask", "ezpass",
]
_FUZZY_MIN_BRAND_LEN = 5   # no edit-distance matching for shorter brands

HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "ѕ": "s", "і": "i",
    "ӏ": "l", "0": "o", "1": "l", "rn": "m", "vv": "w",
}


def _deglyph(name: str) -> str:
    """Normalize look-alike characters so 'paypa1' / 'аpple' compare equal to
    the real brand name."""
    for src, dst in HOMOGLYPHS.items():
        name = name.replace(src, dst)
    return name


def find_urls(text: str) -> list[str]:
    return URL_RE.findall(text or "")


def _normalize(url: str) -> str:
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url
    return url


def _host(url: str) -> str:
    try:
        host = (urlparse(_normalize(url)).hostname or "").lower()
    except ValueError:
        return ""
    # urlparse happily returns "hostnames" containing spaces or punctuation when
    # fed arbitrary text (e.g. a whole message pasted into Link mode). A string
    # that isn't a plausible host must not reach the brand/typosquat checks.
    if not re.fullmatch(r"[a-z0-9._-]+|\[[0-9a-f:]+\]", host):
        return ""
    return host


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def analyze_url(url: str) -> list[Signal]:
    signals: list[Signal] = []
    host = _host(url)
    if not host:
        return signals

    labels = host.split(".")
    tld = labels[-1] if len(labels) > 1 else ""
    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host

    # 1. URL shortener hides the true destination.
    if registrable in SHORTENERS:
        signals.append(Signal(
            detector="url_intel", weight=0.35,
            text_en=f"Link uses a URL shortener ({registrable}) that hides where it really goes.",
            text_he=f"הקישור משתמש במקצר כתובות ({registrable}) שמסתיר לאן הוא באמת מוביל.",
        ))

    # 2. Raw IP address instead of a domain.
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        signals.append(Signal(
            detector="url_intel", weight=0.5,
            text_en="Link points to a raw IP address instead of a real website name.",
            text_he="הקישור מפנה לכתובת IP גולמית במקום לשם אתר אמיתי.",
        ))

    # 3. Punycode / non-ASCII homoglyph host.
    if "xn--" in host or any(ord(c) > 127 for c in host):
        signals.append(Signal(
            detector="url_intel", weight=0.55,
            text_en="Web address uses look-alike or foreign-alphabet characters to impersonate a real site.",
            text_he="כתובת האתר משתמשת בתווים דומים או מאלפבית זר כדי להתחזות לאתר אמיתי.",
        ))

    # 4. Suspicious / high-abuse TLD.
    if tld in SUSPICIOUS_TLDS:
        signals.append(Signal(
            detector="url_intel", weight=0.3,
            text_en=f"Link ends in .{tld}, a domain ending often used by scam sites.",
            text_he=f"הקישור מסתיים ב-.{tld}, סיומת שמשמשת לעיתים קרובות אתרי הונאה.",
        ))

    # 5. Brand impersonation: known brand appears but not as the real domain.
    # Long brands may match as a substring ("secure-paypal-login.top"); short
    # brands must be an exact label ("ups.deliveries.top") to avoid false hits.
    flat = re.sub(r"[^a-z0-9]", "", host)
    name = registrable.split(".")[0]
    for brand in KNOWN_BRANDS:
        if name == brand:
            continue  # registrable domain IS the brand — legitimate
        present = (brand in flat) if len(brand) >= _FUZZY_MIN_BRAND_LEN else (brand in labels[:-1])
        if present:
            signals.append(Signal(
                detector="url_intel", weight=0.55,
                text_en=f'Address contains "{brand}" but is not the official {brand} domain.',
                text_he=f'הכתובת מכילה "{brand}" אך אינה הדומיין הרשמי של {brand}.',
            ))
            break

    # 6. Homoglyph / typosquat: registrable domain that normalizes or edits into
    # a known brand. Short brands are excluded from fuzzy matching entirely.
    deglyphed = _deglyph(name)
    for brand in KNOWN_BRANDS:
        if not name or name == brand:
            continue
        if deglyphed == brand:
            signals.append(Signal(
                detector="url_intel", weight=0.6,
                text_en=f'Domain "{name}" uses look-alike characters to imitate "{brand}".',
                text_he=f'הדומיין "{name}" משתמש בתווים דומים כדי לחקות את "{brand}".',
            ))
            break
        if len(brand) < _FUZZY_MIN_BRAND_LEN:
            continue
        max_dist = 1 if len(brand) <= 6 else 2
        if 0 < _levenshtein(deglyphed, brand) <= max_dist and abs(len(name) - len(brand)) <= 2:
            signals.append(Signal(
                detector="url_intel", weight=0.5,
                text_en=f'Domain "{name}" is a misspelling of "{brand}" (a common impersonation trick).',
                text_he=f'הדומיין "{name}" הוא שיבוש של "{brand}" (טריק התחזות נפוץ).',
            ))
            break

    # 7. Excessive subdomains / look-real prefixes.
    if len(labels) >= 5:
        signals.append(Signal(
            detector="url_intel", weight=0.25,
            text_en="Link has an unusually long chain of sub-addresses, a tactic to look legitimate.",
            text_he="לקישור שרשרת ארוכה וחריגה של תת-כתובות, טקטיקה כדי להיראות לגיטימי.",
        ))

    return signals


def analyze_text_urls(text: str) -> list[Signal]:
    signals: list[Signal] = []
    for url in find_urls(text):
        signals.extend(analyze_url(url))
    return signals
