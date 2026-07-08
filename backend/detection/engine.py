"""FraudSafe detection engine — multi-layer scorer and fraud-family classifier.

Layers, all explainable and combined by the orchestrator:
  1. Taxonomy match   — which known fraud family (of ~35, spanning 30 years) fits
  2. Payment rails    — the money-movement tell (gift card, crypto, wire, OTP, ...)
  3. Tactic signals   — social-engineering levers (urgency, authority, secrecy, ...)
  4. URL intelligence — homoglyph / typosquat / shortener / brand impersonation
  5. Sender heuristics — mismatched or throwaway senders
  6. Structural cues  — generic greeting, shouting, amount+urgency combos
  7. Adaptive layer   — learned indicators + novelty score (see adaptive.py)

Output is a structured result the orchestrator fuses into the final verdict,
including the classified fraud family and the year that family first appeared.
"""
from __future__ import annotations

import re

from ..schema import Signal
from . import url_intel, normalize
from .fraud_taxonomy import FAMILIES, PAYMENT_RAILS, TACTIC_SIGNALS, FAMILY_BY_ID

# ---- Compile once ---------------------------------------------------------
_FAMILIES = [(f, [re.compile(p, re.I) for p in f["patterns"]]) for f in FAMILIES]
_RAILS = {k: re.compile(v, re.I) for k, v in PAYMENT_RAILS.items()}
_TACTICS = {k: (re.compile(v[0], re.I), v[1], v[2], v[3]) for k, v in TACTIC_SIGNALS.items()}

_RAIL_WEIGHT = {"gift_card": 0.42, "crypto": 0.38, "wire": 0.32, "p2p_app": 0.30,
                "prepaid": 0.36, "bank_details": 0.35, "otp": 0.50, "remote_access": 0.50,
                "credential_harvest": 0.46}
_RAIL_TEXT = {
    "gift_card": ("Asks for payment in gift cards — a hallmark of scams; no real business is paid this way.",
                  "מבקש תשלום בכרטיסי מתנה — סימן מובהק להונאה; אף עסק אמיתי לא מקבל תשלום כך."),
    "crypto": ("Wants payment in cryptocurrency, which is fast and irreversible — a scammer favourite.",
               "רוצה תשלום בקריפטו, שהוא מהיר ובלתי הפיך — מועדף על רמאים."),
    "wire": ("Pushes a wire transfer (Western Union / bank wire) that can't be recalled once sent.",
             "דוחף העברה בנקאית (ווסטרן יוניון / העברה) שלא ניתן לבטל לאחר השליחה."),
    "p2p_app": ("Requests payment via an instant app (Zelle, Venmo, Cash App) where money can't be recovered.",
                "מבקש תשלום דרך אפליקציה מיידית (זל, וונמו) שבה לא ניתן לשחזר כסף."),
    "prepaid": ("Asks for prepaid or reload cards — untraceable, a classic scam payment method.",
                "מבקש כרטיסים נטענים מראש — בלתי ניתנים למעקב, שיטת תשלום קלאסית בהונאות."),
    "bank_details": ("Asks for full card or online-banking details — never share these.",
                     "מבקש פרטי כרטיס מלאים או בנקאות מקוונת — לעולם אל תשתף אותם."),
    "otp": ("Asks for a one-time / verification code — the key to your account. Never share it.",
            "מבקש קוד חד-פעמי / אימות — המפתח לחשבון שלך. לעולם אל תשתף."),
    "remote_access": ("Wants you to install remote-access software or share your screen — this hands over your device.",
                      "רוצה שתתקין תוכנת גישה מרחוק או תשתף מסך — זה מוסר את המכשיר שלך."),
    "credential_harvest": ("Asks you to reveal your password or login — never share these; real staff never ask.",
                           "מבקש שתחשוף את הסיסמה או ההתחברות שלך — לעולם אל תשתף; גורם אמיתי לעולם לא מבקש."),
}

# Brands checked against sender addresses. Only names of 5+ characters are used
# for substring matching — short ones ("ups", "irs", "dhl") appear inside too
# many ordinary words ("groups", "first") and generic words ("discount") flag
# innocent senders, so they are excluded here and handled by URL intelligence.
_BRANDS = ["paypal", "apple", "microsoft", "amazon", "google", "netflix", "facebook",
           "whatsapp", "fedex", "barclays", "chase",
           "wellsfargo", "leumi", "hapoalim", "binance", "coinbase"]


def _match_families(text: str):
    out = []
    for f, regs in _FAMILIES:
        hits = sum(1 for r in regs if r.search(text))
        if hits:
            score = min(0.9, f["base_weight"] * (1 + 0.15 * (hits - 1)))
            out.append((f, round(score, 3), hits))
    out.sort(key=lambda x: x[1], reverse=True)
    return out


def _sender_signals(sender: str | None, lang: str) -> list[Signal]:
    sig: list[Signal] = []
    if not sender:
        return sig
    s = sender.lower().strip()
    if "@" in s:
        domain = s.split("@")[-1]
        reg = domain.split(":")[0]
        # brand name in the local part or display but not the registrable domain
        flat = re.sub(r"[^a-z0-9]", "", s.split("@")[0])
        for b in _BRANDS:
            if b in flat and b not in reg:
                sig.append(Signal(detector="sender:brand_mismatch", weight=0.4,
                    text_en=f'Sender name mentions "{b}" but the email domain ({reg}) isn\'t {b}\'s.',
                    text_he=f'שם השולח מזכיר "{b}" אך דומיין האימייל ({reg}) אינו של {b}.'))
                break
        if re.search(r"\.(top|xyz|click|live|gq|cf|ml|tk|info|online)$", reg):
            sig.append(Signal(detector="sender:suspicious_tld", weight=0.25,
                text_en="Sender's email domain uses an ending often seen in scams.",
                text_he="דומיין האימייל של השולח משתמש בסיומת שנפוצה בהונאות."))
    return sig


def _structural_signals(text: str, lang: str) -> list[Signal]:
    sig: list[Signal] = []
    if re.search(r"\b(dear (customer|user|client|account holder|member)|valued customer)\b", text, re.I):
        sig.append(Signal(detector="struct:generic_greeting", weight=0.15,
            text_en='Uses a generic greeting ("Dear customer") instead of your name.',
            text_he='משתמש בפנייה כללית ("לקוח יקר") במקום בשמך.'))
    caps = re.findall(r"\b[A-Z]{4,}\b", text)
    if len(caps) >= 3:
        sig.append(Signal(detector="struct:shouting", weight=0.12,
            text_en="Heavy use of ALL-CAPS to create alarm.",
            text_he="שימוש מוגבר באותיות גדולות כדי ליצור בהלה."))
    if re.search(r"[£$€₪]\s?\d", text) and re.search(r"\b(now|today|urgent|immediately|within)\b", text, re.I):
        sig.append(Signal(detector="struct:money_urgency", weight=0.18,
            text_en="Combines a specific sum of money with time pressure.",
            text_he="משלב סכום כסף מסוים עם לחץ זמן."))
    return sig


# Inbound OTP DELIVERY (a code being given to the user) — legitimate, must not alarm.
_OTP_DELIVERY = re.compile(
    r"(your |is your )?(verification|security|one[- ]time|login|access|2fa|two[- ]?factor)?\s?"
    r"(code|otp|passcode)[:\s]+[a-z]?-?\d{3,}"
    r"|\b[a-z]?-?\d{3,6}\s+is your\b"
    r"|\bcode is[:\s]+\d{3,}", re.I)
# Legitimate security/service notice language.
_LEGIT_NOTICE = re.compile(
    r"no (further )?action (is )?(needed|required)|if this was you|"
    r"do not reply to this|no action is needed|will never (call|ask|email)", re.I)
_MONEY_RAILS = {"gift_card", "crypto", "wire", "p2p_app", "prepaid"}


def _damp_false_positives(signals, text, rails, top_family, has_url):
    """Remove weak alarm signals that legitimate messages trip. Conservative: only
    fires with no money rail, no credential/OTP-theft ask, and no flagged URL —
    i.e. exactly the shape of a real notice, never a real scam."""
    money = bool(_MONEY_RAILS & set(rails))
    theft = "otp" in rails or "credential_harvest" in rails or "remote_access" in rails
    if money or theft or has_url:
        return signals
    low = text or ""
    # legit inbound OTP delivery: drop urgency/secrecy/emerging + any 2FA family
    if _OTP_DELIVERY.search(low):
        signals = [s for s in signals if s.detector not in
                   ("tactic:secrecy", "tactic:urgency", "adaptive:emerging")
                   and not s.detector.startswith("taxonomy:account_verify_2fa")]
    # legit security notice ("no action needed", "if this was you"): drop the
    # family + authority/fear signals that would otherwise raise a false danger
    if _LEGIT_NOTICE.search(low):
        signals = [s for s in signals if not s.detector.startswith("taxonomy:")
                   and s.detector not in ("tactic:authority", "tactic:fear",
                                          "tactic:urgency", "adaptive:emerging")]
    return signals


def analyze(text: str, channel: str = "text", sender: str | None = None,
            lang: str = "en", adaptive=None) -> dict:
    """Run all layers. Returns signals + classification metadata."""
    text = text or ""
    signals: list[Signal] = []

    # Anti-evasion: search patterns against BOTH the original and a de-obfuscated
    # copy (homoglyphs/zero-width/leetspeak stripped). \x01 keeps the two apart so
    # no pattern matches across the seam. If de-obfuscation changed nothing, the
    # extra half is identical and costs almost nothing.
    norm = normalize.for_matching(text)
    hay = text if norm == text else (text + "\x01" + norm)
    evaded = norm != text

    # 1. Taxonomy
    fam_scores = _match_families(hay)
    top_family = None
    if fam_scores:
        f, score, hits = fam_scores[0]
        top_family = f["id"]
        signals.append(Signal(detector="taxonomy:" + f["id"], weight=score,
                              text_en=f["explain_en"], text_he=f["explain_he"]))
        for f2, s2, _h in fam_scores[1:3]:
            signals.append(Signal(detector="taxonomy:" + f2["id"], weight=round(s2 * 0.5, 3),
                                  text_en=f2["explain_en"], text_he=f2["explain_he"]))

    # 2. Payment rails
    rails = [name for name, reg in _RAILS.items() if reg.search(hay)]
    for name in rails:
        en, he = _RAIL_TEXT[name]
        signals.append(Signal(detector="payment:" + name, weight=_RAIL_WEIGHT[name],
                              text_en=en, text_he=he))

    # 3. Tactic signals
    tactics = []
    for name, (reg, w, en, he) in _TACTICS.items():
        if reg.search(hay):
            tactics.append(name)
            signals.append(Signal(detector="tactic:" + name, weight=w, text_en=en, text_he=he))

    # Evasion is itself a scam tell — obfuscated wording is not how real senders write.
    if evaded and (top_family or rails or tactics):
        signals.append(Signal(detector="struct:evasion", weight=0.2,
            text_en="Uses hidden or disguised characters (look-alike letters, invisible spaces, or number-for-letter tricks) to dodge filters.",
            text_he="משתמש בתווים מוסתרים או מוסווים (אותיות דומות, רווחים בלתי נראים או ספרות במקום אותיות) כדי לעקוף מסננים."))

    # 4. URL intelligence — on the original AND the de-obfuscated text, so a
    # leetspeak/homoglyph domain (amaz0n-verify.click) is caught too.
    url_sigs = url_intel.analyze_url(text) if channel == "url" else url_intel.analyze_text_urls(text)
    if evaded:
        extra = url_intel.analyze_url(norm) if channel == "url" else url_intel.analyze_text_urls(norm)
        seen_u = {s.text_en for s in url_sigs}
        url_sigs += [s for s in extra if s.text_en not in seen_u]
    signals += url_sigs
    has_url = bool(url_sigs)

    # 5. Sender heuristics + 6. structural
    signals += _sender_signals(sender, lang)
    signals += _structural_signals(text, lang)

    # 6b. Benign dampers — suppress the weak signals that legitimate messages trip,
    # so a real OTP delivery or "no action needed" security notice stays SAFE.
    signals = _damp_false_positives(signals, text, rails, top_family, has_url)

    # 7. Adaptive learned indicators + novelty
    novelty = 0.0
    if adaptive is not None:
        try:
            learned, novelty = adaptive.evaluate(text, top_family)
            signals += learned
            # Emerging-threat heuristic: an unsolicited, unfamiliar message that asks
            # for money via a scam-favourite rail (gift card, crypto, wire, OTP,
            # remote access, prepaid) but matches NO known family — a candidate for a
            # new attack method the taxonomy hasn't captured yet.
            _strong = {"gift_card", "crypto", "wire", "otp", "remote_access", "prepaid"} & set(rails)
            if top_family is None and novelty >= 0.55 and _strong:
                signals.append(Signal(detector="adaptive:emerging", weight=0.32,
                    text_en="This doesn't match any known scam, but it uses scam-like pressure and payment tactics — treat it as a possible new type of scam.",
                    text_he="זה לא תואם לאף הונאה מוכרת, אך משתמש בלחץ ובטקטיקות תשלום אופייניות להונאה — התייחס לזה כאל סוג הונאה חדש אפשרי."))
        except Exception:
            pass

    return {
        "signals": signals,
        "family": top_family,
        "family_name": FAMILY_BY_ID[top_family]["name"] if top_family else None,
        "family_era": FAMILY_BY_ID[top_family]["era"][0] if top_family else None,
        "action": FAMILY_BY_ID[top_family]["action"] if top_family else None,
        "rails": rails,
        "tactics": tactics,
        "novelty": round(novelty, 3),
        "candidates": [(f["id"], score) for f, score, _hits in fam_scores[:3]],
    }


def coverage() -> dict:
    """Summary of what the engine covers — for the 'state of the art' display."""
    from datetime import date
    years = [f["era"][0] for f in FAMILIES]
    return {
        "families": len(FAMILIES),
        "since": min(years),
        "through": date.today().year,
        "categories": sorted({f["category"] for f in FAMILIES}),
    }
