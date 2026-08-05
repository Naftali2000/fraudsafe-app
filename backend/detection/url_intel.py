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
# Brands commonly impersonated in URLs. The list is DATA and lives in the SSOT
# (detection-data/indicators.yaml, `brands.url`), which also feeds the on-device
# JS engine — a second copy here could only ever drift out of agreement with it.
# ORDER IS BEHAVIOR: both loops below break on the first hit, so position decides
# which brand gets reported and whether the typosquat signal weighs 0.6 or 0.5.
# The compiler emits this list in authored order for exactly that reason.
from ._generated.taxonomy import URL_BRANDS as KNOWN_BRANDS
# The Israel-specific tells below read their weights, evidence sentences and —
# critically — their brand-token lexicons from the compiled indicator registry,
# so the tuning is data (detection-data/indicators.yaml) and only the fixed
# matching idiom is code. See the il_official_domain entry there for why the
# lexicons are plain tokens rather than regexes.
from ._generated.taxonomy import INDICATORS as _INDICATORS
# The TLDs under which a SCHEMELESS host in running text is read as a link, and the
# discount applied to what it produces. Both are DATA (detection-data/indicators.yaml,
# detection-data/calibration.yaml) so the on-device JS engine extracts and weighs the
# same links — see _BARE_HOST_RE below for the whole rationale.
from ._generated.taxonomy import BARE_HOST_TLDS
from ._generated.calibration import CALIBRATION

URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"')]+""", re.IGNORECASE)

# ---- schemeless ("bare") hosts (FIX-7) --------------------------------------
# URL_RE above demands http:// or www., so `pay at leumi-verify.click/il` used to be
# INVISIBLE — and because feed_intel.signal() and the RDAP warm loop both iterate the
# same find_urls(), one missing scheme blinded the entire URL-intelligence layer, the
# live URLhaus feed included. Scammers omit the scheme routinely; it also suppresses
# the link preview that would otherwise show the real domain.
#
# The obvious fix — treat any dotted token as a host — was MEASURED and is worse than
# the bug. A currency amount ("23.50 ₪") and a Hebrew date ("ניתן לאסוף עד 25.8") both
# parse as hosts, taking HE FPR from 2.9% to 5.7% on the tuning corpus and 20% to 30%
# on the held-out one, for two extra scams. Sentence artefacts ("Bituach Leumi.We")
# are the same failure in prose.
#
# So a bare host must clear THREE guards, and every one of them earns its place by
# killing a measured false positive:
#   1. a real TLD, from the curated BARE_HOST_TLDS list — this alone kills the numeric
#      class outright, because "50" and "8" are not TLDs;
#   2. the TLD written LOWERCASE — real hosts are, and a capital is the tell of a
#      missing space after a full stop ("Bituach Leumi.We", "thanks.It was great").
#      An explicit http:// link is exempt: it said it was a URL;
#   3. plausible host shape — every label 1..63 chars, no leading/trailing hyphen, and
#      a label immediately before the TLD that is not purely numeric, so a version
#      string or a price that happens to end in a real TLD still cannot get through.
# What survives is weighed at bare_host_cap, BELOW an explicit link (see analyze_url).
_BARE_HOST_RE = re.compile(
    r"""(?<![\w@.\-/])            # not mid-token, not an e-mail local part, not a path
        (?P<host>
          [a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?      # first label
          (?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)*   # middle labels
          \.[a-z]{2,63}                              # TLD (case-checked below)
        )
        (?P<path>/[^\s<>"')]*)?                      # optional path/query
    """,
    re.IGNORECASE | re.VERBOSE,
)

_BARE_TLDS = frozenset(BARE_HOST_TLDS)
# Discount for anything derived from a bare host: the extraction is inferred rather
# than declared, and an untappable string is one step further from the harm than a
# link a frightened person can press. A discount, never a veto.
BARE_HOST_CAP = float(CALIBRATION["bare_host_cap"])


def _bare_host_ok(host: str) -> bool:
    """Guards 1-3 above, applied to the matched host (path already stripped)."""
    labels = host.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if tld != tld.lower() or tld.lower() not in _BARE_TLDS:
        return False                              # guards 1 + 2
    # Guard 3: the label carrying the name must not be a bare number, so "25.8"-shaped
    # text cannot sneak through even when its tail happens to be a listed TLD.
    if labels[-2].isdigit():
        return False
    return all(0 < len(l) <= 63 and not l.startswith("-") and not l.endswith("-")
               for l in labels)


def find_urls_tagged(text: str) -> list[tuple[str, bool]]:
    """Every link in `text` as (url, is_bare) — is_bare marks a schemeless host.

    Explicit http:// and www. links are found first and their spans blocked out, so a
    bare-host scan cannot re-report the tail of a link it already matched (the host
    inside `https://a.example.com/x` must not also surface as a second, "bare" hit).
    """
    t = text or ""
    out: list[tuple[str, bool]] = []
    taken: list[tuple[int, int]] = []
    for m in URL_RE.finditer(t):
        out.append((m.group(0), False))
        taken.append(m.span())
    for m in _BARE_HOST_RE.finditer(t):
        s, e = m.span()
        if any(s < te and ts < e for ts, te in taken):
            continue                              # inside an already-reported link
        if not _bare_host_ok(m.group("host")):
            continue
        out.append((m.group("host") + (m.group("path") or ""), True))
    return out

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
}

# High-abuse / low-cost TLDs frequently used in phishing campaigns.
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "club", "click", "link", "live", "cam",
    "rest", "country", "kim", "work", "gq", "cf", "ml", "tk", "ga",
}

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
    """Every link in `text`, explicit and schemeless alike.

    Kept as the flat list every existing caller (feed_intel, the RDAP warm loop, the
    il_* body tells) already expects, so widening the extractor reaches all of them
    at once — that shared blindness was the whole point of FIX-7. Callers that need
    to weigh a bare host differently use find_urls_tagged().
    """
    return [u for u, _bare in find_urls_tagged(text)]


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


# Second-level labels that are part of the PUBLIC SUFFIX rather than part of the
# name, under a two-letter country TLD: israelpost.co.il, bank.gov.il, hsbc.co.uk.
# Without this, the registrable domain of "israelpost.co.il" computes as "co.il",
# the name computes as "co", and every legitimate Israeli (or British, or
# Australian) brand domain is reported as impersonating ITSELF — at weight 0.55,
# which is over the orchestrator's critical floor, so a real bank's own site
# scored DANGER. That was the single biggest false-alarm source for exactly the
# Israeli audience this plan is about.
#
# Honest scope: this is a short list, not the full Public Suffix List. Shipping a
# PSL would mean a new dependency or a bundled data file that silently goes stale;
# these are the ccSLDs that actually appear in the brand list and the corpus. A
# domain under an unlisted ccSLD keeps the old, slightly-too-eager behaviour.
_CCSLD = frozenset({"co", "com", "net", "org", "ac", "gov", "edu", "mil",
                    "muni", "idf", "k12", "sch", "ne", "or", "gr", "ltd", "plc"})


def _registrable(labels: list[str]) -> str:
    """The name-bearing part of a host: 'israelpost.co.il', not 'co.il'."""
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _CCSLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else ".".join(labels)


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


def analyze_url(url: str, bare: bool = False) -> list[Signal]:
    """Per-URL heuristics. `bare=True` marks a schemeless host recovered from running
    text; every weight it produces is scaled by BARE_HOST_CAP (FIX-7), so an inferred,
    untappable link is real evidence but never as strong as a written-out one."""
    signals: list[Signal] = []
    host = _host(url)
    if not host:
        return signals

    labels = host.split(".")
    tld = labels[-1] if len(labels) > 1 else ""
    registrable = _registrable(labels) if len(labels) >= 2 else host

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

    if bare:
        # Applied once, at the exit, so every rule above stays written in terms of the
        # evidence it found and only the confidence in the EXTRACTION is discounted.
        signals = [s.model_copy(update={"weight": round(s.weight * BARE_HOST_CAP, 3)})
                   for s in signals]
    return signals


def analyze_text_urls(text: str) -> list[Signal]:
    signals: list[Signal] = []
    for url, bare in find_urls_tagged(text):
        signals.extend(analyze_url(url, bare=bare))
    return signals


# ---- Israel-specific body tells -------------------------------------------
# Two heuristics that judge the BODY against the LINK, so neither fits the
# per-URL loop above. Both are conjunctions the rail/URL regexes cannot express:
# "this claims an Israeli official body AND the link is not on .il", "this claims
# an Israel Post parcel AND carries no tracking number". Their tuning lives in
# detection-data/indicators.yaml; this module supplies only the matching idiom.

_HEBREW_LETTER = re.compile(r"[א-ת]")

# Hebrew writes the definite article and several one-letter prepositions and
# conjunctions ATTACHED to the following word: חבילה ("parcel") appears far more
# often as החבילה ("the parcel"), and דואר ישראל as בדואר ישראל ("via Israel
# Post"). A token matcher that does not allow for that misses the most natural
# phrasing of the very messages it is written for.
_HEBREW_PREFIXES = "הבלמושכ"
# ...but only in front of a token long enough that a prefix plus the token is
# still distinctive. At three letters the prefixed forms start colliding with
# ordinary words, and the short card brands (מקס, כאל) are exactly three, so they
# stay strict. This is the one number in the rule and it is deliberately blunt.
_HEBREW_PREFIX_MIN_LEN = 4


def token_pattern(token: str) -> re.Pattern[str]:
    """Compile one SSOT token with EXPLICIT, cross-runtime-safe boundaries.

    This is the D-07 idiom, applied uniformly instead of left to each author.
    An ASCII ``\\b`` cannot be used: it is Unicode-aware in Python and ASCII-only
    in JS, so ``\\bמקס\\b`` means opposite things in the two engines. And a bare
    substring test is not an option either — the short Israeli card brands are
    substrings of ordinary Hebrew words (מקס inside מקסים "lovely", כאל inside
    כאלה "such"), so matching them loosely would flag innocent Hebrew. Wrapping
    each token in the explicit lookaround form gives one rule that behaves
    identically in both runtimes and keeps the short brands FP-safe.

    The guard is chosen per side from the token's own edge characters: Hebrew
    edges get the Hebrew-letter lookaround, alphanumeric edges the ASCII one, and
    a punctuation/space edge needs no guard at all. So "כביש 6" will not match
    inside "כביש 60", and "israel post" will not match inside "israelposta".

    A Hebrew-initial token of four or more letters additionally admits one
    attached prefix letter, because that is simply how Hebrew is written; the
    closing guard still does the false-positive work, so מקסים stays unmatched
    whether or not a prefix is allowed.
    """
    if not token:
        return re.compile(r"(?!)")                   # never matches
    def guard(ch: str, behind: bool) -> str:
        kind = "<" if behind else ""
        if _HEBREW_LETTER.match(ch):
            return "(?%s![א-ת])" % kind
        if ch.isalnum():
            return "(?%s![a-z0-9])" % kind
        return ""
    prefix = ""
    if _HEBREW_LETTER.match(token[0]) and len(token) >= _HEBREW_PREFIX_MIN_LEN:
        prefix = "[%s]?" % _HEBREW_PREFIXES
    return re.compile(guard(token[0], True) + prefix + re.escape(token) + guard(token[-1], False),
                      re.IGNORECASE)


def _params(indicator_id: str) -> dict:
    return (_INDICATORS.get(indicator_id) or {}).get("params") or {}


def _signal(indicator_id: str, detector: str) -> Signal:
    """Build the Signal for an indicator straight from the compiled registry, so
    the weight and both evidence sentences have exactly one home."""
    ind = _INDICATORS.get(indicator_id) or {}
    return Signal(detector=detector, weight=float(ind.get("weight") or 0.0),
                  text_en=ind.get("evidence_en") or "",
                  text_he=ind.get("evidence_he") or "")


# il_official_domain — the positive .il trust anchor.
_IL_BRAND_MATCHERS = [(brand, token_pattern(tok))
                      for brand, tokens in (_params("il_official_domain").get("brands") or {}).items()
                      for tok in tokens]
_IL_TRUSTED_SUFFIXES = tuple(_params("il_official_domain").get("trusted_suffixes") or ())

# il_tracking_format — an Israel Post parcel claim with no tracking number.
_IL_TRACK_BRAND = [token_pattern(t) for t in _params("il_tracking_format").get("brand_tokens") or ()]
_IL_TRACK_DELIVERY = [token_pattern(t) for t in _params("il_tracking_format").get("delivery_tokens") or ()]
_IL_TRACK_REQUIRES_URL = bool(_params("il_tracking_format").get("requires_url", True))
# A real Israel Post tracking number is a run of exactly N letters/digits with no
# spaces or symbols (N=13 today, carried as data). The lookarounds keep "13 in a
# row" from matching the middle of a 20-character string.
_IL_TRACK_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z0-9]{%d}(?![A-Za-z0-9])"
    % int(_params("il_tracking_format").get("tracking_len") or 13))


def il_official_domain_signal(text: str) -> list[Signal]:
    """The single most-published Israeli scam tell: an official-body claim whose
    link is not on a .il address.

    Deliberately silent unless BOTH halves are present, because either half alone
    is ordinary. A brand claim with no link is just a message; a non-.il link with
    no claim is most of the internet. Requiring the pair is what lets this carry
    real weight without spending the false-positive budget.

    A trusted .il link ANYWHERE in the message suppresses the signal entirely,
    even if another link is not .il. That is the conservative reading on purpose:
    it means an attacker can mute this one tell by pasting a decoy gov.il link
    beside the phishing one. That trade is taken knowingly — this is a
    corroborator layered on top of the family match and the per-URL checks, which
    still see the bad link, and a false alarm on a genuine Israeli message costs
    more trust than this single signal buys back.
    """
    if not _IL_BRAND_MATCHERS or not _IL_TRUSTED_SUFFIXES:
        return []                                    # indicator absent from the SSOT
    hosts = [h for h in (_host(u) for u in find_urls(text)) if h]
    if not hosts or any(h.endswith(_IL_TRUSTED_SUFFIXES) for h in hosts):
        return []
    if not any(rx.search(text or "") for _brand, rx in _IL_BRAND_MATCHERS):
        return []
    return [_signal("il_official_domain", "url_intel:il_official_domain")]


def il_tracking_format_signal(text: str) -> list[Signal]:
    """An Israel Post parcel message that carries no valid tracking number.

    Genuine notices quote the 13-character code; the smishing copies do not,
    because the attacker has no parcel. Small weight, and three conditions must
    hold — Israel Post named, a delivery claim, and a link — so an ordinary
    "your parcel was left by the door" text stays silent.

    The tracking token is searched for in the WHOLE message, links included: real
    notices often carry the code inside the tracking URL, and it is far better to
    stay quiet on a scam that happens to contain a 13-character path segment than
    to alarm someone holding a genuine notice.
    """
    t = text or ""
    if not (_IL_TRACK_BRAND and _IL_TRACK_DELIVERY):
        return []
    if _IL_TRACK_REQUIRES_URL and not find_urls(t):
        return []
    if not any(rx.search(t) for rx in _IL_TRACK_BRAND):
        return []
    if not any(rx.search(t) for rx in _IL_TRACK_DELIVERY):
        return []
    if _IL_TRACK_TOKEN.search(t):
        return []                                    # it has a real tracking number
    return [_signal("il_tracking_format", "struct:il_tracking_format")]


def il_signals(text: str) -> list[Signal]:
    """Every Israel-specific body tell, in one call for the engine."""
    return il_official_domain_signal(text) + il_tracking_format_signal(text)
