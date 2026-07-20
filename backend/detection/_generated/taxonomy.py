"""GENERATED FILE — DO NOT EDIT.

Compiled from the detection-data/ single source of truth by tools/compile_detection.py.
Hand-edit detection-data/*.yaml and re-run the compiler:

    py tools/compile_detection.py

Any change made here directly is destroyed by the next compile, and the CI
drift gate ("Detection-data drift gate") fails the build the moment this file
stops matching the source it was generated from.

Pure Python with no third-party imports: the compiler needs PyYAML and
jsonschema, this artifact needs neither, so the live request path stays clean.
"""

from __future__ import annotations

SOURCE_VERSIONS = {
    'indicators': 1,
    'normalize': 1,
    'tactics': 1,
    'taxonomy': 1
}

# ---- fraud families ------------------------------------------------------
FAMILIES = [
    {
        'id': 'otp_social_eng',
        'name': 'One-time-code / OTP theft',
        'name_he': 'גניבת קוד חד-פעמי (OTP)',
        'category': 'account_takeover',
        'subcategory': 'otp_theft',
        'regions': ['global', 'IL'],
        'era': (2015, True),
        'channels': ['call', 'text'],
        'risk_tier': 'danger',
        'base_weight': 0.55,
        'patterns': [
            r"\b(read (out|me)?.{0,20}code|share (the|your) code|what('?s| is) the code|tell me the.{0,15}code|confirm the code (we|i) (sent|texted)|the code (we|i) (just )?(sent|texted)|do not share this code with anyone .{0,30}(unless|but))\b"
        ],
        'match': [
            {
                'pattern': r"\b(read (out|me)?.{0,20}code|share (the|your) code|what('?s| is) the code|tell me the.{0,15}code|confirm the code (we|i) (sent|texted)|the code (we|i) (just )?(sent|texted)|do not share this code with anyone .{0,30}(unless|but))\b",
                'flags': ['i'],
                'target': 'raw'
            }
        ],
        'payment_rails': ['otp'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'urgency', 'secrecy'],
        'aliases': [],
        'examples': [
            {
                'lang': 'en',
                'text': "I am calling from the bank's security team. To cancel the suspicious charge, please read me the code we just texted you.",
                'provenance': 'reconstructed',
                'source': 'representative of documented campaigns; not a capture'
            },
            {
                'lang': 'he',
                'text': 'מדובר במוקד האבטחה של הבנק. כדי לבטל את החיוב החשוד, מסור לי את הקוד ששלחנו כרגע.',
                'provenance': 'reconstructed',
                'source': 'representative of documented campaigns; not a capture'
            }
        ],
        'variants': [],
        'action': 'credential_otp',
        'explain_en': 'It asks you to read out a one-time code — the key to your account. No genuine staff will ever ask for it; sharing it hands over your account.',
        'explain_he': 'זה מבקש שתקריא קוד חד-פעמי — המפתח לחשבון שלך. אף גורם אמיתי לא יבקש זאת; שיתוף מוסר את החשבון שלך.'
    },
    {
        'id': 'safe_account',
        'name': "'Safe account' / APP transfer fraud",
        'name_he': "הונאת 'חשבון בטוח' (העברה בהנחיית תוקף)",
        'category': 'impersonation',
        'subcategory': 'bank_impersonation',
        'regions': ['global', 'IL'],
        'era': (2016, True),
        'channels': ['call', 'text'],
        'risk_tier': 'danger',
        'base_weight': 0.55,
        'patterns': [
            r"\b(move|transfer|send) (your )?(money|funds|savings|balance|cash) to (a|the|this|our|your)?\s?(new )?(safe|secure|holding|protected|different) account\b",
            r"\btransfer (your )?(money|funds|savings|balance) (for your )?(safety|security|protection)\b",
            r"\bfor your (safety|security),? (please )?(move|transfer)\b",
            r"\byour account (is|has been) compromised .{0,25}(move|transfer)\b",
            r"\b(we('?ll| will) keep your money safe|your money is at risk .{0,25}(transfer|move))\b",
            r"\b(don'?t|do not) tell the (bank|teller|cashier|branch)\b",
            r"\bif (the (bank|teller)|they|anyone) asks?,? (say|tell them)\b",
            '(העבר|תעביר|להעביר).{0,30}לחשבון (בטוח|מאובטח)'
        ],
        'match': [
            {
                'pattern': r"\b(move|transfer|send) (your )?(money|funds|savings|balance|cash) to (a|the|this|our|your)?\s?(new )?(safe|secure|holding|protected|different) account\b",
                'flags': ['i'],
                'target': 'raw'
            },
            {
                'pattern': r"\btransfer (your )?(money|funds|savings|balance) (for your )?(safety|security|protection)\b",
                'flags': ['i'],
                'target': 'raw'
            },
            {
                'pattern': r"\bfor your (safety|security),? (please )?(move|transfer)\b",
                'flags': ['i'],
                'target': 'raw'
            },
            {
                'pattern': r"\byour account (is|has been) compromised .{0,25}(move|transfer)\b",
                'flags': ['i'],
                'target': 'raw'
            },
            {
                'pattern': r"\b(we('?ll| will) keep your money safe|your money is at risk .{0,25}(transfer|move))\b",
                'flags': ['i'],
                'target': 'raw'
            },
            {
                'pattern': r"\b(don'?t|do not) tell the (bank|teller|cashier|branch)\b",
                'flags': ['i'],
                'target': 'raw'
            },
            {
                'pattern': r"\bif (the (bank|teller)|they|anyone) asks?,? (say|tell them)\b",
                'flags': ['i'],
                'target': 'raw'
            },
            {
                'pattern': '(העבר|תעביר|להעביר).{0,30}לחשבון (בטוח|מאובטח)',
                'flags': ['i'],
                'target': 'raw'
            }
        ],
        'payment_rails': ['wire', 'bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'fear', 'urgency', 'secrecy'],
        'aliases': [],
        'examples': [
            {
                'lang': 'en',
                'text': 'This is the bank fraud team. Your account is compromised - for your security, transfer your balance to the safe account we opened for you. If the teller asks, say it is a house purchase.',
                'provenance': 'reconstructed',
                'source': 'representative of documented campaigns; not a capture'
            },
            {
                'lang': 'he',
                'text': 'מדובר במחלקת ההונאות של הבנק. החשבון שלך נפרץ - יש להעביר את היתרה לחשבון מאובטח שפתחנו עבורך.',
                'provenance': 'reconstructed',
                'source': 'representative of documented campaigns; not a capture'
            }
        ],
        'variants': [],
        'action': 'impersonation:bank',
        'explain_en': "Someone posing as your bank or police says your account is compromised and tells you to move your money to a 'safe account'. That account is theirs. Banks never do this.",
        'explain_he': "מישהו שמתחזה לבנק או למשטרה אומר שהחשבון שלך נפרץ ומורה להעביר כסף ל'חשבון בטוח'. החשבון הזה שלהם. בנקים לעולם לא עושים זאת."
    },
    {
        'id': 'smishing_delivery',
        'name': 'Fake parcel / delivery',
        'name_he': 'הודעת משלוח או חבילה מזויפת',
        'category': 'impersonation',
        'subcategory': 'delivery',
        'regions': ['global'],
        'era': (2013, True),
        'channels': ['text'],
        'risk_tier': 'danger',
        'base_weight': 0.42,
        'patterns': [
            r"\b(parcel|package|shipment|delivery|courier)\b.{0,45}(fee|pay\b|charge|customs|held|re[- ]?deliver|re[- ]?schedul|verify|confirm|incomplete|invalid|https?://|bit\.ly|update your)",
            r"\b(re[- ]?schedule delivery|redelivery|held at (our )?(depot|warehouse|customs)|address (is )?(incomplete|invalid)|(customs|shipping|redelivery|service) (fee|charge))\b",
            r"\b(royal mail|usps|fedex|ups|dhl|an post|evri|hermes|dpd)\b.{0,40}(fee|pay|link|track|deliver)"
        ],
        'match': [
            {
                'pattern': r"\b(parcel|package|shipment|delivery|courier)\b.{0,45}(fee|pay\b|charge|customs|held|re[- ]?deliver|re[- ]?schedul|verify|confirm|incomplete|invalid|https?://|bit\.ly|update your)",
                'flags': ['i'],
                'target': 'raw'
            },
            {
                'pattern': r"\b(re[- ]?schedule delivery|redelivery|held at (our )?(depot|warehouse|customs)|address (is )?(incomplete|invalid)|(customs|shipping|redelivery|service) (fee|charge))\b",
                'flags': ['i'],
                'target': 'raw'
            },
            {
                'pattern': r"\b(royal mail|usps|fedex|ups|dhl|an post|evri|hermes|dpd)\b.{0,40}(fee|pay|link|track|deliver)",
                'flags': ['i'],
                'target': 'raw'
            }
        ],
        'payment_rails': ['bank_details', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['urgency', 'reward'],
        'aliases': [],
        'examples': [
            {
                'lang': 'en',
                'text': 'Your parcel is held at our depot: an unpaid shipping fee of 1.99 is required. Confirm your address here: bit.ly/redeliver-uk',
                'provenance': 'reconstructed',
                'source': 'representative of documented campaigns; not a capture'
            },
            {
                'lang': 'he',
                'text': 'החבילה שלך ממתינה במחסן. יש להסדיר דמי משלוח כדי לתאם מסירה מחדש.',
                'provenance': 'reconstructed',
                'source': 'representative of documented campaigns; not a capture'
            }
        ],
        'variants': [],
        'action': 'delivery_parcel',
        'explain_en': 'A fake delivery text asks for a small fee or your details to free a parcel. It is one of the most common scams today.',
        'explain_he': "הודעת משלוח מזויפת מבקשת עמלה קטנה או את הפרטים שלך כדי 'לשחרר' חבילה — מהודעות ההונאה הנפוצות ביותר כיום."
    }
]

# ---- registries ----------------------------------------------------------
PAYMENT_RAILS = {
    'bank_details': r"\b(account number|card number|cvv|full card details|card details|expiry date|online banking (password|login|credentials|details)|banking (password|credentials))\b",
    'gift_card': r"\b(gift ?cards?|itunes|google play|steam cards?|amazon cards?|voucher codes?|redeem codes?)\b|כרטיס(י|ים)?\s?(מתנה|גוגל|אמזון|נטענ)|גוגל\s?פליי|קוד\s?מימוש",
    'otp': r"\b(send|share|give|read|tell|provide|confirm|enter|forward|verify|need|repeat|reply(\s+with)?)(\s+me|\s+us)?(\s+the|\s+your|\s+a)?(\s+[\w-]+){0,3}?\s+(codes?|otp|passcodes?|pins?)\b|מסור.{0,12}(קוד|סיסמה)|שלח.{0,12}(קוד|סיסמה)|הזן.{0,12}(קוד|סיסמה)|תגיד.{0,12}הקוד",
    'p2p_app': r"\b(zelle|venmo|cash ?app|paypal friends|revolut|paybox|bit app|e[- ]?transfers?|interac|email money transfer)\b|(?<![א-ת])[בלמ]?ביט(?![א-ת])",
    'wire': r"\b(wire transfer|western union|moneygram|bank transfer|swift|iban|routing number|sort code)\b|\bwire\s+(the\s+|your\s+)?(balance|funds|money|payment)\b|\b(transfer|move|send)\s+(the\s+|your\s+)?(balance|funds|money|savings|payment)\s+(to|via|now|today)\b"
}

RAIL_WEIGHT = {
    'bank_details': 0.35,
    'gift_card': 0.42,
    'otp': 0.5,
    'p2p_app': 0.3,
    'wire': 0.32
}

RAIL_TEXT = {
    'bank_details': ('Asks for full card or online-banking details — never share these.', 'מבקש פרטי כרטיס מלאים או בנקאות מקוונת — לעולם אל תשתף אותם.'),
    'gift_card': ('Asks for payment in gift cards — a hallmark of scams; no real business is paid this way.', 'מבקש תשלום בכרטיסי מתנה — סימן מובהק להונאה; אף עסק אמיתי לא מקבל תשלום כך.'),
    'otp': ('Asks for a one-time / verification code — the key to your account. Never share it.', 'מבקש קוד חד-פעמי / אימות — המפתח לחשבון שלך. לעולם אל תשתף.'),
    'p2p_app': ("Requests payment via an instant app (Zelle, Venmo, Cash App) where money can't be recovered.", 'מבקש תשלום דרך אפליקציה מיידית (זל, וונמו) שבה לא ניתן לשחזר כסף.'),
    'wire': ("Pushes a wire transfer (Western Union / bank wire) that can't be recalled once sent.", 'דוחף העברה בנקאית (ווסטרן יוניון / העברה) שלא ניתן לבטל לאחר השליחה.')
}

TACTIC_SIGNALS = {
    'authority': (r"\b(official|government|federal|irs|hmrc|police|court|legal action|law enforcement|tax office|social security|immigration|customs|the bank'?s? (security|fraud) team)\b", 0.22, "It leans on an authority's name to make you comply.", 'זה נשען על שם של רשות כדי לגרום לך לציית.'),
    'fear': (r"\b(arrest(ed)?|warrant|lawsuit|penalt|fine|deport|account (closed|frozen|blocked)|legal (action|consequences)|criminal|owe|debt)\b", 0.24, 'It uses fear of loss or punishment to override your judgement.', 'זה משתמש בפחד מהפסד או עונש כדי לעקוף את שיקול הדעת שלך.'),
    'reward': (r"\b(you('?ve| have) (won|been selected)|congratulations|prize|reward|refund|compensation|inheritance|grant|free (gift|money|iphone|vacation))\b", 0.2, 'It dangles a reward you never earned to draw you in.', 'זה מנופף בפרס שמעולם לא הרווחת כדי למשוך אותך.'),
    'secrecy': (r"\b(don'?t tell|keep (this|it) (secret|confidential|between us)|do not (share|discuss|mention)|stay on the (phone|line)|don'?t hang up|don'?t contact)\b", 0.3, 'It tells you to keep it secret and stay isolated — so no one warns you.', 'זה אומר לך לשמור בסוד ולהישאר מבודד — כדי שאף אחד לא יזהיר אותך.'),
    'urgency': (r"\b(urgent|immediately|right away|within \d+ (min|hour|day)|act now|expires?|expiring|last (chance|warning)|final notice|deadline|today only|24 hours|48 hours|suspend(ed|ing)?)\b", 0.28, "It pressures you to act fast so you won't stop to think.", 'זה לוחץ עליך לפעול מהר כדי שלא תעצור לחשוב.')
}

INDICATORS = {
    'bank_details': {
        'kind': 'rail',
        'weight': 0.35,
        'regex': r"\b(account number|card number|cvv|full card details|card details|expiry date|online banking (password|login|credentials|details)|banking (password|credentials))\b",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Asks for full card or online-banking details — never share these.',
        'evidence_he': 'מבקש פרטי כרטיס מלאים או בנקאות מקוונת — לעולם אל תשתף אותם.'
    },
    'gift_card': {
        'kind': 'rail',
        'weight': 0.42,
        'regex': r"\b(gift ?cards?|itunes|google play|steam cards?|amazon cards?|voucher codes?|redeem codes?)\b|כרטיס(י|ים)?\s?(מתנה|גוגל|אמזון|נטענ)|גוגל\s?פליי|קוד\s?מימוש",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Asks for payment in gift cards — a hallmark of scams; no real business is paid this way.',
        'evidence_he': 'מבקש תשלום בכרטיסי מתנה — סימן מובהק להונאה; אף עסק אמיתי לא מקבל תשלום כך.'
    },
    'otp': {
        'kind': 'rail',
        'weight': 0.5,
        'regex': r"\b(send|share|give|read|tell|provide|confirm|enter|forward|verify|need|repeat|reply(\s+with)?)(\s+me|\s+us)?(\s+the|\s+your|\s+a)?(\s+[\w-]+){0,3}?\s+(codes?|otp|passcodes?|pins?)\b|מסור.{0,12}(קוד|סיסמה)|שלח.{0,12}(קוד|סיסמה)|הזן.{0,12}(קוד|סיסמה)|תגיד.{0,12}הקוד",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Asks for a one-time / verification code — the key to your account. Never share it.',
        'evidence_he': 'מבקש קוד חד-פעמי / אימות — המפתח לחשבון שלך. לעולם אל תשתף.'
    },
    'p2p_app': {
        'kind': 'rail',
        'weight': 0.3,
        'regex': r"\b(zelle|venmo|cash ?app|paypal friends|revolut|paybox|bit app|e[- ]?transfers?|interac|email money transfer)\b|(?<![א-ת])[בלמ]?ביט(?![א-ת])",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': "Requests payment via an instant app (Zelle, Venmo, Cash App) where money can't be recovered.",
        'evidence_he': 'מבקש תשלום דרך אפליקציה מיידית (זל, וונמו) שבה לא ניתן לשחזר כסף.'
    },
    'wire': {
        'kind': 'rail',
        'weight': 0.32,
        'regex': r"\b(wire transfer|western union|moneygram|bank transfer|swift|iban|routing number|sort code)\b|\bwire\s+(the\s+|your\s+)?(balance|funds|money|payment)\b|\b(transfer|move|send)\s+(the\s+|your\s+)?(balance|funds|money|savings|payment)\s+(to|via|now|today)\b",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': "Pushes a wire transfer (Western Union / bank wire) that can't be recalled once sent.",
        'evidence_he': 'דוחף העברה בנקאית (ווסטרן יוניון / העברה) שלא ניתן לבטל לאחר השליחה.'
    }
}

# ---- anti-evasion normalization (detection-data/normalize.yaml) ----------
# Keys are escaped codepoints on purpose — a table of look-alike characters
# written with literal look-alikes cannot be reviewed.
HOMOGLYPH = {
    "\u0391": 'A',
    "\u0395": 'E',
    "\u039a": 'K',
    "\u039d": 'N',
    "\u039f": 'O',
    "\u03a1": 'P',
    "\u03a4": 'T',
    "\u03b1": 'a',
    "\u03b9": 'i',
    "\u03bc": 'u',
    "\u03bd": 'v',
    "\u03bf": 'o',
    "\u03c1": 'p',
    "\u03c4": 't',
    "\u0405": 'S',
    "\u0406": 'I',
    "\u0408": 'J',
    "\u0410": 'A',
    "\u0412": 'B',
    "\u0415": 'E',
    "\u041a": 'K',
    "\u041c": 'M',
    "\u041d": 'H',
    "\u041e": 'O',
    "\u0420": 'P',
    "\u0421": 'C',
    "\u0422": 'T',
    "\u0423": 'Y',
    "\u0425": 'X',
    "\u0430": 'a',
    "\u0435": 'e',
    "\u043a": 'k',
    "\u043e": 'o',
    "\u0440": 'p',
    "\u0441": 'c',
    "\u0443": 'y',
    "\u0445": 'x',
    "\u044c": 'b',
    "\u0455": 's',
    "\u0456": 'i',
    "\u0458": 'j',
    "\u0475": 'v',
    "\u04bb": 'h',
    "\u04cf": 'l',
    "\u0501": 'd',
    "\u051b": 'q',
    "\u051d": 'w',
    "\u2170": 'i',
    "\u217c": 'l',
}

# str.translate() map: codepoint -> None (delete).
INVISIBLE = {
    0x00AD: None,
    0x180E: None,
    0x200B: None,
    0x200C: None,
    0x200D: None,
    0x200E: None,
    0x200F: None,
    0x202A: None,
    0x202B: None,
    0x202C: None,
    0x202D: None,
    0x202E: None,
    0x2060: None,
    0x2066: None,
    0x2067: None,
    0x2068: None,
    0x2069: None,
    0xFEFF: None,
}

LEET = {
    "\u0024": 's',
    "\u0030": 'o',
    "\u0031": 'l',
    "\u0033": 'e',
    "\u0034": 'a',
    "\u0035": 's',
    "\u0037": 't',
    "\u0038": 'b',
    "\u0040": 'a',
}

HEBREW_FINAL_FORM = {}

TRANSLIT = {}

# ---- convenience lookups -------------------------------------------------
FAMILY_BY_ID = {f["id"]: f for f in FAMILIES}
CATEGORIES = ['account_takeover', 'impersonation']


def eras_span() -> tuple[int, int]:
    """(earliest first_seen, current year) — the "30 years of scams" view."""
    from datetime import date
    years = [f["era"][0] for f in FAMILIES]
    return (min(years), date.today().year)
