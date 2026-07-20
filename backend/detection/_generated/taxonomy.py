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
    'credential_harvest': r"\b(send|share|give|tell|forward|provide|read)(\s+me|\s+us)?(\s+your|\s+the)?(\s+[\w-]+){0,2}?\s+(passwords?|logins?|usernames?|passphrases?|credentials?)\b|מסור.{0,12}(סיסמה|שם משתמש|פרטי התחברות)|שלח.{0,12}(סיסמה|פרטי התחברות)",
    'crypto': r"\b(bitcoin|btc|ethereum|eth|usdt|tether|crypto|wallet address|binance|coinbase|metamask|seed phrase)\b",
    'gift_card': r"\b(gift ?cards?|itunes|google play|steam cards?|amazon cards?|voucher codes?|redeem codes?)\b|כרטיס(י|ים)?\s?(מתנה|גוגל|אמזון|נטענ)|גוגל\s?פליי|קוד\s?מימוש",
    'otp': r"\b(send|share|give|read|tell|provide|confirm|enter|forward|verify|need|repeat|reply(\s+with)?)(\s+me|\s+us)?(\s+the|\s+your|\s+a)?(\s+[\w-]+){0,3}?\s+(codes?|otp|passcodes?|pins?)\b|מסור.{0,12}(קוד|סיסמה)|שלח.{0,12}(קוד|סיסמה)|הזן.{0,12}(קוד|סיסמה)|תגיד.{0,12}הקוד",
    'p2p_app': r"\b(zelle|venmo|cash ?app|paypal friends|revolut|paybox|bit app|e[- ]?transfers?|interac|email money transfer)\b|(?<![א-ת])[בלמ]?ביט(?![א-ת])",
    'premium_rate_call': r"\bcall\s?0?9(0|6)\d{7,8}\b|\b0?871\d{7}\b|\bcost\s?\d+p\s?(/|per)\s?min(ute)?s?\b",
    'prepaid': r"\b(prepaid|reload|greendot|paysafe|steam wallet)\b",
    'remote_access': r"\b(anydesk|teamviewer|ultraviewer|rustdesk|supremo|splashtop|zoho assist|screen ?connect|connectwise|logmein|goto ?assist|remote (access|desktop|support)|quick assist|screen ?share|share (your |the )?screen)\b",
    'wire': r"\b(wire transfer|western union|moneygram|bank transfer|swift|iban|routing number|sort code)\b|\bwire\s+(the\s+|your\s+)?(balance|funds|money|payment)\b|\b(transfer|move|send)\s+(the\s+|your\s+)?(balance|funds|money|savings|payment)\s+(to|via|now|today)\b"
}

RAIL_WEIGHT = {
    'bank_details': 0.35,
    'credential_harvest': 0.46,
    'crypto': 0.38,
    'gift_card': 0.42,
    'otp': 0.5,
    'p2p_app': 0.3,
    'premium_rate_call': 0.34,
    'prepaid': 0.36,
    'remote_access': 0.5,
    'wire': 0.32
}

RAIL_TEXT = {
    'bank_details': ('Asks for full card or online-banking details — never share these.', 'מבקש פרטי כרטיס מלאים או בנקאות מקוונת — לעולם אל תשתף אותם.'),
    'credential_harvest': ('Asks you to reveal your password or login — never share these; real staff never ask.', 'מבקש שתחשוף את הסיסמה או ההתחברות שלך — לעולם אל תשתף; גורם אמיתי לעולם לא מבקש.'),
    'crypto': ('Wants payment in cryptocurrency, which is fast and irreversible — a scammer favourite.', 'רוצה תשלום בקריפטו, שהוא מהיר ובלתי הפיך — מועדף על רמאים.'),
    'gift_card': ('Asks for payment in gift cards — a hallmark of scams; no real business is paid this way.', 'מבקש תשלום בכרטיסי מתנה — סימן מובהק להונאה; אף עסק אמיתי לא מקבל תשלום כך.'),
    'otp': ('Asks for a one-time / verification code — the key to your account. Never share it.', 'מבקש קוד חד-פעמי / אימות — המפתח לחשבון שלך. לעולם אל תשתף.'),
    'p2p_app': ("Requests payment via an instant app (Zelle, Venmo, Cash App) where money can't be recovered.", 'מבקש תשלום דרך אפליקציה מיידית (זל, וונמו) שבה לא ניתן לשחזר כסף.'),
    'premium_rate_call': ('Pushes you to call or text a premium-rate number, which charges you just for responding.', 'דוחף אותך להתקשר או לשלוח הודעה למספר יקר במיוחד, שגובה תשלום רק על התגובה.'),
    'prepaid': ('Asks for prepaid or reload cards — untraceable, a classic scam payment method.', 'מבקש כרטיסים נטענים מראש — בלתי ניתנים למעקב, שיטת תשלום קלאסית בהונאות.'),
    'remote_access': ('Wants you to install remote-access software or share your screen — this hands over your device.', 'רוצה שתתקין תוכנת גישה מרחוק או תשתף מסך — זה מוסר את המכשיר שלך.'),
    'wire': ("Pushes a wire transfer (Western Union / bank wire) that can't be recalled once sent.", 'דוחף העברה בנקאית (ווסטרן יוניון / העברה) שלא ניתן לבטל לאחר השליחה.')
}

TACTIC_SIGNALS = {
    'authority': (r"\b(official|government|federal|irs|hmrc|police|court|legal action|law enforcement|tax office|social security|immigration|customs|the bank'?s? (security|fraud) team)\b", 0.22, "It leans on an authority's name to make you comply.", 'זה נשען על שם של רשות כדי לגרום לך לציית.'),
    'fear': (r"\b(arrest(ed)?|warrant|lawsuit|penalt|fine|deport|account (closed|frozen|blocked)|legal (action|consequences)|criminal|owe|debt)\b", 0.24, 'It uses fear of loss or punishment to override your judgement.', 'זה משתמש בפחד מהפסד או עונש כדי לעקוף את שיקול הדעת שלך.'),
    'platform_switch': (r"\b((message|contact|chat with|add) me on (whatsapp|telegram|signal|viber)|(move|continue|let'?s talk) (this |our )?(chat |conversation )?(to|on) (whatsapp|telegram|signal)|my (whatsapp|telegram) (number|id) is)\b|(עבור|נמשיך|תכתוב לי) ב?(וואטסאפ|טלגרם)", 0.3, 'It pushes the conversation onto WhatsApp/Telegram — off the platform that could protect or ban them.', 'זה דוחף את השיחה לוואטסאפ/טלגרם — הרחק מהפלטפורמה שיכולה להגן עליך או לחסום אותם.'),
    'reward': (r"\b(you('?ve| have) (won|been selected)|congratulations|prize|reward|refund|compensation|inheritance|grant|free (gift|money|iphone|vacation))\b", 0.2, 'It dangles a reward you never earned to draw you in.', 'זה מנופף בפרס שמעולם לא הרווחת כדי למשוך אותך.'),
    'scarcity': (r"\b(limited (time|offer|slots)|only \d+ left|exclusive|selected|lucky (winner|few)|while stocks last)\b", 0.18, 'It manufactures scarcity to rush your decision.', 'זה ממציא מחסור כדי לזרז את ההחלטה שלך.'),
    'secrecy': (r"\b(don'?t tell|keep (this|it) (secret|confidential|between us)|do not (share|discuss|mention)|stay on the (phone|line)|don'?t hang up|don'?t contact)\b", 0.3, 'It tells you to keep it secret and stay isolated — so no one warns you.', 'זה אומר לך לשמור בסוד ולהישאר מבודד — כדי שאף אחד לא יזהיר אותך.'),
    'trust_build': (r"\b(i love you|my dear|soulmate|god ?bless|dear (beloved|friend)|trust me|we have a connection)\b", 0.18, 'It builds false intimacy or trust before the ask.', 'זה בונה אינטימיות או אמון מזויפים לפני הבקשה.'),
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
    'credential_harvest': {
        'kind': 'rail',
        'weight': 0.46,
        'regex': r"\b(send|share|give|tell|forward|provide|read)(\s+me|\s+us)?(\s+your|\s+the)?(\s+[\w-]+){0,2}?\s+(passwords?|logins?|usernames?|passphrases?|credentials?)\b|מסור.{0,12}(סיסמה|שם משתמש|פרטי התחברות)|שלח.{0,12}(סיסמה|פרטי התחברות)",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Asks you to reveal your password or login — never share these; real staff never ask.',
        'evidence_he': 'מבקש שתחשוף את הסיסמה או ההתחברות שלך — לעולם אל תשתף; גורם אמיתי לעולם לא מבקש.'
    },
    'crypto': {
        'kind': 'rail',
        'weight': 0.38,
        'regex': r"\b(bitcoin|btc|ethereum|eth|usdt|tether|crypto|wallet address|binance|coinbase|metamask|seed phrase)\b",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Wants payment in cryptocurrency, which is fast and irreversible — a scammer favourite.',
        'evidence_he': 'רוצה תשלום בקריפטו, שהוא מהיר ובלתי הפיך — מועדף על רמאים.'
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
    'premium_rate_call': {
        'kind': 'rail',
        'weight': 0.34,
        'regex': r"\bcall\s?0?9(0|6)\d{7,8}\b|\b0?871\d{7}\b|\bcost\s?\d+p\s?(/|per)\s?min(ute)?s?\b",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Pushes you to call or text a premium-rate number, which charges you just for responding.',
        'evidence_he': 'דוחף אותך להתקשר או לשלוח הודעה למספר יקר במיוחד, שגובה תשלום רק על התגובה.'
    },
    'prepaid': {
        'kind': 'rail',
        'weight': 0.36,
        'regex': r"\b(prepaid|reload|greendot|paysafe|steam wallet)\b",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Asks for prepaid or reload cards — untraceable, a classic scam payment method.',
        'evidence_he': 'מבקש כרטיסים נטענים מראש — בלתי ניתנים למעקב, שיטת תשלום קלאסית בהונאות.'
    },
    'remote_access': {
        'kind': 'rail',
        'weight': 0.5,
        'regex': r"\b(anydesk|teamviewer|ultraviewer|rustdesk|supremo|splashtop|zoho assist|screen ?connect|connectwise|logmein|goto ?assist|remote (access|desktop|support)|quick assist|screen ?share|share (your |the )?screen)\b",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Wants you to install remote-access software or share your screen — this hands over your device.',
        'evidence_he': 'רוצה שתתקין תוכנת גישה מרחוק או תשתף מסך — זה מוסר את המכשיר שלך.'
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

# ---- brand-impersonation lists (D-03b) -----------------------------------
# Emitted in AUTHORED order, not sorted: engine.py and url_intel.py iterate
# these and break on the first hit, so position is behavior. Re-ordering them
# changes which brand a message is reported against, and can change a URL
# signal's weight from 0.6 to 0.5. Edit detection-data/indicators.yaml.
SENDER_BRANDS = [
    'paypal',
    'apple',
    'microsoft',
    'amazon',
    'google',
    'netflix',
    'facebook',
    'whatsapp',
    'fedex',
    'barclays',
    'chase',
    'wellsfargo',
    'leumi',
    'hapoalim',
    'binance',
    'coinbase'
]

URL_BRANDS = [
    'paypal',
    'apple',
    'microsoft',
    'amazon',
    'google',
    'netflix',
    'facebook',
    'instagram',
    'whatsapp',
    'fedex',
    'ups',
    'dhl',
    'usps',
    'royalmail',
    'chase',
    'wellsfargo',
    'bankofamerica',
    'hsbc',
    'barclays',
    'citibank',
    'leumi',
    'hapoalim',
    'mizrahi',
    'israelpost',
    'bituachleumi',
    'irs',
    'binance',
    'coinbase',
    'metamask',
    'ezpass'
]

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
