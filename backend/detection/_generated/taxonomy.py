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
        'id': 'accidental_transfer',
        'name': "'Sent you money by mistake' reversal scam",
        'name_he': 'הונאת "העברתי לך כסף בטעות"',
        'category': 'marketplace',
        'subcategory': None,
        'regions': ['global'],
        'era': (2019, True),
        'channels': ['text', 'dm'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.36,
        'patterns': [
            r"\b(sent|transferred|paid) you [^.]{0,20}(by (mistake|accident)|in error)\b",
            r"\baccidentally (sent|transferred|paid) you\b",
            r"\b(that was (my|a) mistake|wrong (person|number))[^.]{0,30}(send|pay|transfer|give) (it|the money) back\b",
            'העברתי לך בטעות|שלחתי לך בטעות'
        ],
        'match': [
            {
                'pattern': r"\b(sent|transferred|paid) you [^.]{0,20}(by (mistake|accident)|in error)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\baccidentally (sent|transferred|paid) you\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(that was (my|a) mistake|wrong (person|number))[^.]{0,30}(send|pay|transfer|give) (it|the money) back\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': 'העברתי לך בטעות|שלחתי לך בטעות',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['p2p_app', 'wire'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['urgency', 'trust_build'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': "Someone says they sent you money by mistake and asks you to send it back. The 'mistake' payment often comes from a stolen card, and the money you return comes out of your own pocket.",
        'explain_he': "מישהו אומר שהעביר לך כסף בטעות ומבקש שתחזיר אותו. התשלום 'בטעות' מגיע לרוב מכרטיס גנוב, והכסף שתחזיר ייצא מהכיס שלך."
    },
    {
        'id': 'account_verify_2fa',
        'name': "Login / '2FA reset' phishing",
        'name_he': 'פישינג התחברות / איפוס אימות דו-שלבי',
        'category': 'account_takeover',
        'subcategory': None,
        'regions': ['global'],
        'era': (2012, True),
        'channels': ['email', 'text'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.38,
        'patterns': [
            r"\b(new (sign[- ]?in|login|device) (detected|to your account)|was this you\??|reset your (password|2fa|two[- ]?factor)|your (apple id|google account|facebook|instagram|paypal) (was|has been) (locked|limited|disabled))\b"
        ],
        'match': [
            {
                'pattern': r"\b(new (sign[- ]?in|login|device) (detected|to your account)|was this you\??|reset your (password|2fa|two[- ]?factor)|your (apple id|google account|facebook|instagram|paypal) (was|has been) (locked|limited|disabled))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['otp', 'bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['fear', 'authority', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'impersonation:bank',
        'explain_en': 'It warns of a suspicious login and links you to a fake sign-in page to steal your password. Go to the app or site directly, not via the link.',
        'explain_he': 'זה מזהיר על התחברות חשודה ומקשר אותך לעמוד התחברות מזויף לגניבת הסיסמה. היכנס לאפליקציה או לאתר ישירות, לא דרך הקישור.'
    },
    {
        'id': 'advance_fee_419',
        'name': "Advance-fee / 'Nigerian prince'",
        'name_he': 'הונאת תשלום מראש ("הנסיך הניגרי")',
        'category': 'advance_fee',
        'subcategory': None,
        'regions': ['global'],
        'era': (1994, True),
        'channels': ['email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.55,
        'patterns': [
            r"\b(next of kin|beneficiary|dormant account|late (mr|mrs|dr)|deceased client|transfer.{0,20}(fund|sum)|million (usd|dollars|pounds)|barrister|attorney to the late|business proposal|100%\s*(risk[- ]?free|confidential)|reconfirm your)\b",
            r"\b(honou?rable|God[- ]fearing|assist me to (transfer|move)|percentage for your assistance)\b",
            r"(יורש חוקי|בעל הזכות החוקי|חשבון רדום|לקוח שנפטר|העברת (כספים|סכום|קרן).{0,20}(מיליון|חשבונך)|מיליון (דולר|יורו|שקל|ליש)|עורך דין\S*.{0,25}(ירושה|נפטר|עיזבון)|אלמנ(ה|ת)\S*.{0,20}(עשיר|נפטר|מיליונר)|אחוזים (עבור|תמורת) (עזרתך|שיתוף הפעולה)|הצעה עסקית (סודית|חסויה))"
        ],
        'match': [
            {
                'pattern': r"\b(next of kin|beneficiary|dormant account|late (mr|mrs|dr)|deceased client|transfer.{0,20}(fund|sum)|million (usd|dollars|pounds)|barrister|attorney to the late|business proposal|100%\s*(risk[- ]?free|confidential)|reconfirm your)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(honou?rable|God[- ]fearing|assist me to (transfer|move)|percentage for your assistance)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(יורש חוקי|בעל הזכות החוקי|חשבון רדום|לקוח שנפטר|העברת (כספים|סכום|קרן).{0,20}(מיליון|חשבונך)|מיליון (דולר|יורו|שקל|ליש)|עורך דין\S*.{0,25}(ירושה|נפטר|עיזבון)|אלמנ(ה|ת)\S*.{0,20}(עשיר|נפטר|מיליונר)|אחוזים (עבור|תמורת) (עזרתך|שיתוף הפעולה)|הצעה עסקית (סודית|חסויה))",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['wire'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'secrecy', 'trust_build'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': 'A stranger offers you a share of a huge sum if you help move money — the classic advance-fee scam. There is no money.',
        'explain_he': 'זר מציע לך חלק מסכום ענק אם תעזור להעביר כסף — הונאת התשלום-מראש הקלאסית. אין כסף.'
    },
    {
        'id': 'bec_invoice',
        'name': 'Business email compromise / invoice fraud',
        'name_he': 'פריצה לדוא"ל עסקי / הונאת חשבוניות',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2013, True),
        'channels': ['email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.5,
        'patterns': [
            r"\b(change (of )?bank (details|account)|updated (banking|payment) (details|information)|new (account|beneficiary) details|remit(tance)? to|kindly (process|arrange) (the )?payment|outstanding invoice|wire the (funds|payment)|are you (at your desk|available)\?)\b",
            r"\b(ceo|cfo|director|managing director)\b.{0,40}(urgent|confidential|payment|transfer|gift ?card)",
            r"\b(update|change) my direct deposit\b",
            r"\b((bank|banking|account|payment|beneficiary) (details|account|info(rmation)?) (have|has) (been )?(changed|updated|amended)|we (have )?(recently )?(changed|updated|amended) (our |the )?(bank|banking|payment|account) (details|information|account)|(please )?(use|note|remit to) (the |our )?(new|updated|amended) (bank|account|banking|payment|iban)|(pay|process|settle) (this |the )?invoice to (the )?(new|updated) (account|bank|details|iban))\b"
        ],
        'match': [
            {
                'pattern': r"\b(change (of )?bank (details|account)|updated (banking|payment) (details|information)|new (account|beneficiary) details|remit(tance)? to|kindly (process|arrange) (the )?payment|outstanding invoice|wire the (funds|payment)|are you (at your desk|available)\?)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(ceo|cfo|director|managing director)\b.{0,40}(urgent|confidential|payment|transfer|gift ?card)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(update|change) my direct deposit\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b((bank|banking|account|payment|beneficiary) (details|account|info(rmation)?) (have|has) (been )?(changed|updated|amended)|we (have )?(recently )?(changed|updated|amended) (our |the )?(bank|banking|payment|account) (details|information|account)|(please )?(use|note|remit to) (the |our )?(new|updated|amended) (bank|account|banking|payment|iban)|(pay|process|settle) (this |the )?invoice to (the )?(new|updated) (account|bank|details|iban))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['wire', 'bank_details', 'gift_card'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'urgency', 'secrecy'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': "It poses as a boss or supplier asking to redirect a payment or 'update' bank details — business email compromise. Verify by phone on a known number.",
        'explain_he': 'זה מתחזה לבוס או ספק ומבקש להפנות תשלום או \'לעדכן\' פרטי בנק — פריצה לדוא"ל עסקי. אמת בטלפון במספר מוכר.'
    },
    {
        'id': 'booking_travel',
        'name': 'Fake booking / hotel payment verification',
        'name_he': 'הזמנת נופש מזויפת / אימות תשלום מלון',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2023, True),
        'channels': ['email', 'text', 'dm'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': False,
        'base_weight': 0.42,
        'patterns': [
            r"\b(your (booking|reservation) (will be|has been) (cancell?ed|suspended)|(booking|airbnb|expedia|hotels?)\.?com?.{0,30}(verify|confirm) (your )?(card|payment)|property (has )?requested (additional )?verification|confirm your (stay|reservation) within \d+ hours)\b",
            'ההזמנה שלך (תבוטל|בוטלה)|אמת את (הכרטיס|התשלום).{0,20}הזמנה'
        ],
        'match': [
            {
                'pattern': r"\b(your (booking|reservation) (will be|has been) (cancell?ed|suspended)|(booking|airbnb|expedia|hotels?)\.?com?.{0,30}(verify|confirm) (your )?(card|payment)|property (has )?requested (additional )?verification|confirm your (stay|reservation) within \d+ hours)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': 'ההזמנה שלך (תבוטל|בוטלה)|אמת את (הכרטיס|התשלום).{0,20}הזמנה',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['urgency', 'fear', 'authority'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'deception:fake_offer',
        'explain_en': "A fake booking-cancellation notice (often sent through hacked hotel accounts) asks you to 're-verify' your card. Pay only inside the official app or site.",
        'explain_he': "הודעת ביטול-הזמנה מזויפת (לרוב דרך חשבונות מלון פרוצים) מבקשת 'לאמת מחדש' את הכרטיס. שלם רק בתוך האפליקציה או האתר הרשמיים."
    },
    {
        'id': 'celeb_endorsement',
        'name': 'Deepfake celebrity investment ad',
        'name_he': 'פרסומת השקעות עם סלבריטי מזויף (דיפפייק)',
        'category': 'investment',
        'subcategory': None,
        'regions': ['global'],
        'era': (2023, True),
        'channels': ['web', 'dm', 'email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': False,
        'base_weight': 0.45,
        'patterns': [
            r"\b(elon musk|celebrity|famous (investor|billionaire)).{0,40}(investment|platform|giveaway|secret)\b",
            r"\b(as seen on|endorsed by).{0,30}(shark tank|dragons'? den|the news)\b",
            r"\b(quantum|instant|automated) (ai )?trading (app|platform|system)\b",
            r"\bturn \$?\d+ into \$?\d+\b",
            r"(אלון מאסק|מפורסם|איש עסקים מפורסם).{0,30}(השקעה|פלטפורמה)|הפוך \d+.{0,10}ל-?\d+"
        ],
        'match': [
            {
                'pattern': r"\b(elon musk|celebrity|famous (investor|billionaire)).{0,40}(investment|platform|giveaway|secret)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(as seen on|endorsed by).{0,30}(shark tank|dragons'? den|the news)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(quantum|instant|automated) (ai )?trading (app|platform|system)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\bturn \$?\d+ into \$?\d+\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(אלון מאסק|מפורסם|איש עסקים מפורסם).{0,30}(השקעה|פלטפורמה)|הפוך \d+.{0,10}ל-?\d+",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto', 'wire'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'reward', 'scarcity'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': 'A fake celebrity advert promises a sure-win trading app. Celebrities do not do this. The app just keeps your money.',
        'explain_he': "המלצת סלבריטי מזויפת (לרוב מיוצרת ב-AI) על פלטפורמת מסחר 'מובטחת'. סלבריטאים לא ממליצים על השקעות; הפלטפורמה גוזלת את ההפקדה."
    },
    {
        'id': 'charity_disaster',
        'name': 'Fake charity / disaster appeal',
        'name_he': 'עמותה מזויפת / מגבית אסון',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2005, True),
        'channels': ['email', 'text', 'web'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.35,
        'patterns': [
            r"\b(donate (now|today) to (help|support)|urgent appeal|disaster relief|victims of (the )?(earthquake|flood|war|hurricane)|every (dollar|pound) helps|tax[- ]?deductible donation)\b"
        ],
        'match': [
            {
                'pattern': r"\b(donate (now|today) to (help|support)|urgent appeal|disaster relief|victims of (the )?(earthquake|flood|war|hurricane)|every (dollar|pound) helps|tax[- ]?deductible donation)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto', 'gift_card', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['urgency', 'reward'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': "It exploits a disaster or cause to rush a donation, often via untraceable methods. Give only through the charity's official website.",
        'explain_he': 'זה מנצל אסון או מטרה כדי לזרז תרומה, לרוב בשיטות בלתי ניתנות למעקב. תרום רק דרך האתר הרשמי של העמותה.'
    },
    {
        'id': 'crypto_giveaway',
        'name': 'Crypto giveaway / impersonation',
        'name_he': 'חלוקת קריפטו מזויפת / התחזות',
        'category': 'investment',
        'subcategory': None,
        'regions': ['global'],
        'era': (2018, True),
        'channels': ['dm', 'web', 'email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.5,
        'patterns': [
            r"\b(send \d+ (btc|eth|usdt) .{0,15}(receive|get back) \d+|(elon|musk|tesla|binance|coinbase) .{0,15}(giveaway|airdrop|double)|claim your (airdrop|tokens?|free crypto)|connect your wallet to (claim|verify)|seed phrase|recovery phrase)\b"
        ],
        'match': [
            {
                'pattern': r"\b(send \d+ (btc|eth|usdt) .{0,15}(receive|get back) \d+|(elon|musk|tesla|binance|coinbase) .{0,15}(giveaway|airdrop|double)|claim your (airdrop|tokens?|free crypto)|connect your wallet to (claim|verify)|seed phrase|recovery phrase)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'authority', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': 'It impersonates a celebrity or exchange promising to double any crypto you send, or asks for your wallet/seed phrase. Both drain your funds.',
        'explain_he': 'זה מתחזה לסלב או בורסה ומבטיח להכפיל כל קריפטו שתשלח, או מבקש את הארנק/משפט השחזור שלך. שניהם מרוקנים את הכספים שלך.'
    },
    {
        'id': 'debt_collection',
        'name': 'Fake debt collection',
        'name_he': 'גביית חוב מזויפת',
        'category': 'extortion',
        'subcategory': None,
        'regions': ['global'],
        'era': (2010, True),
        'channels': ['call', 'email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.38,
        'patterns': [
            r"\b(outstanding debt|you owe|final demand|legal action will be taken|pay (now|today) to avoid (court|bailiff|marshals)|settle (the|your) (account|balance) (immediately|today))\b"
        ],
        'match': [
            {
                'pattern': r"\b(outstanding debt|you owe|final demand|legal action will be taken|pay (now|today) to avoid (court|bailiff|marshals)|settle (the|your) (account|balance) (immediately|today))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['gift_card', 'wire', 'prepaid', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['fear', 'authority', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'impersonation:government',
        'explain_en': 'It demands immediate payment for a debt you may not owe, threatening court or arrest. Real collectors provide written proof and never demand gift cards.',
        'explain_he': 'זה דורש תשלום מיידי על חוב שאולי אינך חייב, ומאיים בבית משפט או מעצר. גובים אמיתיים מספקים הוכחה בכתב ולעולם לא דורשים כרטיסי מתנה.'
    },
    {
        'id': 'deepfake_voice',
        'name': 'AI voice-clone / deepfake call',
        'name_he': 'שיחת שכפול קול בבינה מלאכותית (דיפפייק)',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2023, True),
        'channels': ['call'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.45,
        'patterns': [
            r"\b(it'?s me,? .{0,15}(mum|dad|son|daughter|boss)|you (must )?recognise my voice|i can'?t talk long|i'?m in (trouble|an accident) .{0,20}(send|need) money)\b"
        ],
        'match': [
            {
                'pattern': r"\b(it'?s me,? .{0,15}(mum|dad|son|daughter|boss)|you (must )?recognise my voice|i can'?t talk long|i'?m in (trouble|an accident) .{0,20}(send|need) money)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['wire', 'gift_card', 'crypto'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['fear', 'urgency', 'trust_build', 'secrecy'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'impersonation:voice',
        'explain_en': "Scammers can now clone a loved one's or boss's voice from seconds of audio. If a call demands urgent money, hang up and call the real person back.",
        'explain_he': 'רמאים יכולים כעת לשכפל קול של אדם אהוב או בוס משניות של אודיו. אם שיחה דורשת כסף דחוף, נתק והתקשר חזרה לאדם האמיתי.'
    },
    {
        'id': 'fake_invoice_saas',
        'name': 'Fake invoice / renewal (antivirus, domain, listing)',
        'name_he': 'חשבונית או חידוש מנוי מזויפים (אנטי-וירוס, דומיין)',
        'category': 'deception',
        'subcategory': None,
        'regions': ['global'],
        'era': (2009, True),
        'channels': ['email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.34,
        'patterns': [
            r"\b(your (subscription|licen[cs]e|domain|antivirus|membership) (will|has) (auto[- ]?)?(renew|expire)|invoice (attached|for renewal)|(geek ?squad|norton|mcafee|paypal) .{0,20}(renewal|charged|\$\d+)|to cancel .{0,15}call \+?\d)\b",
            r"\b(if you (did not|didn'?t) (make|authori[sz]e|recogni[sz]e|place)[^.]{0,40}call [^.]{0,15}\d{3}|to (dispute|cancel|refund)[^.]{0,20}call [^.]{0,12}\d{3})"
        ],
        'match': [
            {
                'pattern': r"\b(your (subscription|licen[cs]e|domain|antivirus|membership) (will|has) (auto[- ]?)?(renew|expire)|invoice (attached|for renewal)|(geek ?squad|norton|mcafee|paypal) .{0,20}(renewal|charged|\$\d+)|to cancel .{0,15}call \+?\d)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(if you (did not|didn'?t) (make|authori[sz]e|recogni[sz]e|place)[^.]{0,40}call [^.]{0,15}\d{3}|to (dispute|cancel|refund)[^.]{0,20}call [^.]{0,12}\d{3})",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details', 'remote_access'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['fear', 'authority'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': "A fake invoice says you've been charged for a renewal you don't recognise, with a number to 'cancel' that leads to a scammer. Don't call it.",
        'explain_he': "חשבונית מזויפת אומרת שחויבת על חידוש שאינך מזהה, עם מספר 'לביטול' שמוביל לרמאי. אל תתקשר אליו."
    },
    {
        'id': 'family_emergency',
        'name': 'Grandparent / family emergency',
        'name_he': 'מצוקת בן משפחה / הונאת "הסבא"',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2008, True),
        'channels': ['call', 'text'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.45,
        'patterns': [
            r"\b(grandma|grandpa|nan|mum|mom|dad)\b.{0,30}(it'?s me|new number|in trouble|accident|arrested|hospital|bail|need money|don'?t tell)\b",
            r"\b(it'?s|this is) your (grandson|granddaughter|grandchild|son|daughter|niece|nephew)\b",
            r"\b(i (lost|broke|dropped) my phone|my phone (broke|is broken|got (broken|damaged)|died)|this is my (new|temporary) number|save my new number|(texting|messaging|writing)( you)? from a friend'?s phone|using a friend'?s phone|borrowed (a |someone'?s )?phone|i'?m in (trouble|jail|hospital)|need (money|help) (urgently|right now))\b",
            '(?=.*(סבתא|סבא|אמא|אבא))(?=.*(זה אני|זו אני|מספר חדש|בצרה|תאונה|בבית חולים|איבדתי את הטלפון|נשבר לי הטלפון|כסף|₪|דחוף))',
            'אני בצרה|(שלחי|שלח|תשלח|שתעבירי|תעביר).{0,15}(כסף|קודים|₪)'
        ],
        'match': [
            {
                'pattern': r"\b(grandma|grandpa|nan|mum|mom|dad)\b.{0,30}(it'?s me|new number|in trouble|accident|arrested|hospital|bail|need money|don'?t tell)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(it'?s|this is) your (grandson|granddaughter|grandchild|son|daughter|niece|nephew)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(i (lost|broke|dropped) my phone|my phone (broke|is broken|got (broken|damaged)|died)|this is my (new|temporary) number|save my new number|(texting|messaging|writing)( you)? from a friend'?s phone|using a friend'?s phone|borrowed (a |someone'?s )?phone|i'?m in (trouble|jail|hospital)|need (money|help) (urgently|right now))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(?=.*(סבתא|סבא|אמא|אבא))(?=.*(זה אני|זו אני|מספר חדש|בצרה|תאונה|בבית חולים|איבדתי את הטלפון|נשבר לי הטלפון|כסף|₪|דחוף))',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': 'אני בצרה|(שלחי|שלח|תשלח|שתעבירי|תעביר).{0,15}(כסף|קודים|₪)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['gift_card', 'wire', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['fear', 'urgency', 'secrecy', 'trust_build'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'crisis:family_emergency',
        'explain_en': "Someone claims to be a relative in trouble on a 'new number' needing money fast and secretly. Call your family member on their real number to check.",
        'explain_he': "מישהו טוען שהוא קרוב משפחה בצרה מ'מספר חדש' שזקוק לכסף מהר ובסתר. התקשר לבן המשפחה במספר האמיתי שלו כדי לבדוק."
    },
    {
        'id': 'financial_sextortion_minor',
        'name': 'Sextortion of a child or teenager',
        'name_he': 'סחיטה מינית של ילד או נער',
        'category': 'extortion',
        'subcategory': 'child_safety',
        'regions': ['global'],
        'era': (2022, True),
        'channels': ['social', 'dm'],
        'risk_tier': 'danger',
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.55,
        'patterns': [
            r"\bi (have|got|hold)\b.{0,20}\byour\b.{0,20}\b(photos?|pics?|pictures?|images?|nudes?|videos?|screenshots?)\b.{0,90}(?:\b(pay|cash ?app|venmo|zelle|paypal|gift ?cards?|steam cards?|bitcoin|btc|crypto)\b|[$£€₪]\s?\d).{0,90}\b(school|classmates?|followers|principal|your teacher|your mom|your mum|your dad|your parents|everyone you know)\b",
            r"\b(pay|send)\b.{0,15}(?:[$£€₪]\s?\d|\d+\s?(dollars|usd|shekels)).{0,60}\b(or|otherwise|before) i('?ll| will)? (send|post|leak|share|expose|spread|drop)\b.{0,60}\b(school|classmates?|followers|principal|your teacher|your mom|your mum|your dad|your parents|everyone you know)\b",
            '(יש לי|יש לנו|השגתי|שמרתי|צילמתי).{0,25}(התמונות|תמונות|התמונה|תמונה|הסרטון|סרטון|הצילומים).{0,20}שלך.{0,80}(תשלם|שלם|תעביר|העבר|₪|שקלים|ביטקוין).{0,90}(בית הספר|בית ספר|הכיתה|החברים שלך|העוקבים שלך|ההורים שלך|אמא שלך|אבא שלך|כל מי שאתה מכיר)',
            '(תשלם|שלם|תעביר|העבר).{0,60}(או ש|אחרת).{0,20}(אשלח|ישלח|שולח|נשלח|אפרסם|מפרסם|אעלה|מעלה).{0,60}(בית הספר|בית ספר|הכיתה|החברים שלך|העוקבים שלך|ההורים שלך|אמא שלך|אבא שלך)'
        ],
        'match': [
            {
                'pattern': r"\bi (have|got|hold)\b.{0,20}\byour\b.{0,20}\b(photos?|pics?|pictures?|images?|nudes?|videos?|screenshots?)\b.{0,90}(?:\b(pay|cash ?app|venmo|zelle|paypal|gift ?cards?|steam cards?|bitcoin|btc|crypto)\b|[$£€₪]\s?\d).{0,90}\b(school|classmates?|followers|principal|your teacher|your mom|your mum|your dad|your parents|everyone you know)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(pay|send)\b.{0,15}(?:[$£€₪]\s?\d|\d+\s?(dollars|usd|shekels)).{0,60}\b(or|otherwise|before) i('?ll| will)? (send|post|leak|share|expose|spread|drop)\b.{0,60}\b(school|classmates?|followers|principal|your teacher|your mom|your mum|your dad|your parents|everyone you know)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(יש לי|יש לנו|השגתי|שמרתי|צילמתי).{0,25}(התמונות|תמונות|התמונה|תמונה|הסרטון|סרטון|הצילומים).{0,20}שלך.{0,80}(תשלם|שלם|תעביר|העבר|₪|שקלים|ביטקוין).{0,90}(בית הספר|בית ספר|הכיתה|החברים שלך|העוקבים שלך|ההורים שלך|אמא שלך|אבא שלך|כל מי שאתה מכיר)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(תשלם|שלם|תעביר|העבר).{0,60}(או ש|אחרת).{0,20}(אשלח|ישלח|שולח|נשלח|אפרסם|מפרסם|אעלה|מעלה).{0,60}(בית הספר|בית ספר|הכיתה|החברים שלך|העוקבים שלך|ההורים שלך|אמא שלך|אבא שלך)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['p2p_app', 'gift_card', 'crypto'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['fear', 'urgency', 'secrecy'],
        'aliases': [],
        'examples': [
            {
                'lang': 'en',
                'text': 'I have your pic and a list of your followers. Send $300 in Steam cards in 20 minutes or I send this to your mom and your whole school.',
                'provenance': 'reconstructed',
                'source': 'representative of documented campaigns (catalog §C2); not a capture'
            },
            {
                'lang': 'he',
                'text': 'יש לי את התמונות שלך. תשלם 500 ₪ תוך שעה או שאני שולח אותן לכל החברים שלך ולבית הספר.',
                'provenance': 'reconstructed',
                'source': 'representative of documented campaigns (catalog §C2); not a capture'
            }
        ],
        'variants': [],
        'action': 'crisis:sextortion_minor',
        'explain_en': 'Someone is threatening to send a private photo of a young person to their school or friends unless money is paid. This is a crime against the child. Paying does not stop it.',
        'explain_he': 'מישהו מאיים לשלוח תמונה פרטית של ילד או נער לבית הספר או לחברים אם לא ישולם כסף. זו עבירה נגד הילד. תשלום לא עוצר את זה.'
    },
    {
        'id': 'gov_impersonation_tax',
        'name': 'Tax / government impersonation',
        'name_he': 'התחזות לרשות מס או לגוף ממשלתי',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2000, True),
        'channels': ['call', 'text', 'email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.48,
        'patterns': [
            r"\b(arrest warrant|court (summons|order)|deportation|outstanding (tax|fine|debt))\b",
            r"\b(irs|hmrc|tax office|social security|national insurance|customs|benefits? office)\b.{0,45}(pay|owe|fine|penalt|arrest|warrant|immediately|press \d|verify|click|suspend|legal action|gift ?card|back tax)",
            r"\b((missed|failed to (appear|report) for) jury (duty|service)|bench warrant|failure to appear.{0,30}(warrant|fine|bond))\b",
            r"\byour (identity|ssn|social security number|id number?) (was|has been) (used|linked|involved|compromised) in\b",
            r"(רשות המסים|מס הכנסה|מס ערך מוסף|ביטוח לאומי|ההוצאה לפועל|רשות האכיפה|רשות המכס|המכס)\S*(\s+\S+){0,6}\s?(צו מעצר|עיקול|הליכים משפטיים|חוב לתשלום|קנס|לשלם באופן מיידי|תשלום מיידי|יינקטו|ננקוט)",
            '(צו מעצר|צו הבאה|הליך פלילי נגדך|תביעה פלילית נגדך)',
            r"(רשות המסים|מס הכנסה|רשות המיסים|מס ערך מוסף)\S*(\s+\S+){0,10}?\s?(החזר|זיכוי|מענק)\S*(\s+\S+){0,10}?\s?(לאישור|לקבלת|למשיכ|לחצ|לחץ|קישור|להזנת|הזן|עדכן פרטי|אמת פרטי)"
        ],
        'match': [
            {
                'pattern': r"\b(arrest warrant|court (summons|order)|deportation|outstanding (tax|fine|debt))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(irs|hmrc|tax office|social security|national insurance|customs|benefits? office)\b.{0,45}(pay|owe|fine|penalt|arrest|warrant|immediately|press \d|verify|click|suspend|legal action|gift ?card|back tax)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b((missed|failed to (appear|report) for) jury (duty|service)|bench warrant|failure to appear.{0,30}(warrant|fine|bond))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\byour (identity|ssn|social security number|id number?) (was|has been) (used|linked|involved|compromised) in\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(רשות המסים|מס הכנסה|מס ערך מוסף|ביטוח לאומי|ההוצאה לפועל|רשות האכיפה|רשות המכס|המכס)\S*(\s+\S+){0,6}\s?(צו מעצר|עיקול|הליכים משפטיים|חוב לתשלום|קנס|לשלם באופן מיידי|תשלום מיידי|יינקטו|ננקוט)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(צו מעצר|צו הבאה|הליך פלילי נגדך|תביעה פלילית נגדך)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(רשות המסים|מס הכנסה|רשות המיסים|מס ערך מוסף)\S*(\s+\S+){0,10}?\s?(החזר|זיכוי|מענק)\S*(\s+\S+){0,10}?\s?(לאישור|לקבלת|למשיכ|לחצ|לחץ|קישור|להזנת|הזן|עדכן פרטי|אמת פרטי)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['gift_card', 'wire', 'crypto', 'prepaid'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'fear', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'impersonation:government',
        'explain_en': 'It pretends to be the tax office. It threatens a fine or arrest unless you pay now. Real offices never do this.',
        'explain_he': 'זה מתחזה לרשות מס או גוף ממשלתי ומאיים בקנסות או מעצר אם לא תשלם עכשיו. רשויות לעולם לא דורשות תשלום כך.'
    },
    {
        'id': 'health_insurance',
        'name': 'Health-insurance / Medicare / Kupat Holim scam',
        'name_he': 'הונאת ביטוח בריאות / קופת חולים',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2015, True),
        'channels': ['call', 'text', 'email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': False,
        'base_weight': 0.38,
        'patterns': [
            r"\b(medicare|medicaid|health insurance|new (medicare|health) card|your (coverage|benefits) (will|has) (lapse|expire|been updated)|confirm your (medicare|insurance|policy) number)\b",
            '(קופת חולים|כרטיס מגן|כרטיס בריאות|ביטוח בריאות).{0,45}(עדכן|עדכון|אמת|לאמת|לאימות|לחץ|קישור|הזן|פרטי|מספר (זהות|חבר|פוליסה)|כדי לשמור|יבוטל|יפוג|http)'
        ],
        'match': [
            {
                'pattern': r"\b(medicare|medicaid|health insurance|new (medicare|health) card|your (coverage|benefits) (will|has) (lapse|expire|been updated)|confirm your (medicare|insurance|policy) number)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(קופת חולים|כרטיס מגן|כרטיס בריאות|ביטוח בריאות).{0,45}(עדכן|עדכון|אמת|לאמת|לאימות|לחץ|קישור|הזן|פרטי|מספר (זהות|חבר|פוליסה)|כדי לשמור|יבוטל|יפוג|http)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'fear', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'impersonation:government',
        'explain_en': "It impersonates a health insurer, Medicare, or Kupat Holim to get your policy or ID number 'to keep coverage active'. They don't cold-call for this.",
        'explain_he': "מתחזה לקופת חולים או מבטח בריאות כדי להשיג את מספר הפוליסה או תעודת הזהות שלך 'כדי לשמור על הכיסוי'. הם לא מתקשרים יזום לשם כך."
    },
    {
        'id': 'il_bituach_leumi',
        'name': 'Israel National Insurance (Bituach Leumi) impersonation',
        'name_he': 'התחזות לביטוח הלאומי',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2018, True),
        'channels': ['text', 'call'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.45,
        'patterns': [
            r"(ביטוח לאומי|בטוח לאומי|מענק|זכאות|החזר (מס|כספי)).{0,45}(עדכן|לעדכן|אמת|לאמת|לאימות|לחץ|קישור|הזן|למלא|פרטי (חשבון|בנק|אשראי|כרטיס)|כדי לקבל|כדי לממש|למימוש|תוך \d+ שעות|יבוטל|http)|עדכן.{0,12}פרטי.{0,12}(חשבון|בנק)",
            r"\b(bituach leumi|national insurance)\b.{0,30}(grant|refund|update|claim|link)"
        ],
        'match': [
            {
                'pattern': r"(ביטוח לאומי|בטוח לאומי|מענק|זכאות|החזר (מס|כספי)).{0,45}(עדכן|לעדכן|אמת|לאמת|לאימות|לחץ|קישור|הזן|למלא|פרטי (חשבון|בנק|אשראי|כרטיס)|כדי לקבל|כדי לממש|למימוש|תוך \d+ שעות|יבוטל|http)|עדכן.{0,12}פרטי.{0,12}(חשבון|בנק)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(bituach leumi|national insurance)\b.{0,30}(grant|refund|update|claim|link)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'reward', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'impersonation:government',
        'explain_en': 'It pretends to be Bituach Leumi and offers a grant or refund through a link. The link steals your bank details. The real office never does this.',
        'explain_he': 'מתחזה לביטוח הלאומי ומציע מענק או החזר דרך קישור כדי לגנוב את פרטי הבנק שלך. המוסד אינו גובה פרטים כך.'
    },
    {
        'id': 'il_marketplace',
        'name': 'Israel marketplace (Yad2 / Facebook) scam (Hebrew)',
        'name_he': 'הונאת לוח יד שנייה (יד2 / פייסבוק)',
        'category': 'marketplace',
        'subcategory': None,
        'regions': ['global'],
        'era': (2019, True),
        'channels': ['dm', 'text', 'web'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.4,
        'patterns': [
            r"יד2|יד שנייה|לוח.{0,10}מודעות|שליח.{0,10}(יבוא|יגיע)|תשלום.{0,10}(מקדמה|מראש).{0,15}(לשמור|להבטיח)|קישור.{0,10}תשלום.{0,10}מאובטח|bit\.ly.{0,15}(תשלום|pay)"
        ],
        'match': [
            {
                'pattern': r"יד2|יד שנייה|לוח.{0,10}מודעות|שליח.{0,10}(יבוא|יגיע)|תשלום.{0,10}(מקדמה|מראש).{0,15}(לשמור|להבטיח)|קישור.{0,10}תשלום.{0,10}מאובטח|bit\.ly.{0,15}(תשלום|pay)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['p2p_app', 'bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['urgency', 'trust_build', 'scarcity'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': "A second-hand marketplace 'buyer' or 'seller' pushes a fake secure-payment link or an advance deposit. Deal in person and never click their payment link.",
        'explain_he': "'קונה' או 'מוכר' בלוח יד שנייה דוחף קישור תשלום מזויף או מקדמה. בצע עסקה פנים אל פנים ולעולם אל תלחץ על קישור התשלום שלהם."
    },
    {
        'id': 'il_police_fine',
        'name': 'Israel Police / traffic-fine impersonation (Hebrew)',
        'name_he': 'התחזות למשטרת ישראל / דוח תנועה',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2020, True),
        'channels': ['text', 'call'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.44,
        'patterns': [
            'משטרת ישראל|דו.?ח.{0,10}(תנועה|חניה)|קנס.{0,10}(תנועה|לתשלום)|צו.{0,10}(מעצר|בית משפט)|תשלום.{0,10}(דו.?ח|קנס).{0,15}(מיידי|היום)'
        ],
        'match': [
            {
                'pattern': 'משטרת ישראל|דו.?ח.{0,10}(תנועה|חניה)|קנס.{0,10}(תנועה|לתשלום)|צו.{0,10}(מעצר|בית משפט)|תשלום.{0,10}(דו.?ח|קנס).{0,15}(מיידי|היום)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'fear', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'impersonation:government',
        'explain_en': 'It pretends to be the police or a traffic fine and tells you to pay now through a link. Real fines are never paid by a text link.',
        'explain_he': 'מתחזה למשטרת ישראל או לרשות דוחות ודורש תשלום מיידי דרך קישור. קנסות אמיתיים אינם נגבים בקישור בהודעה.'
    },
    {
        'id': 'il_post',
        'name': 'Israel Post / delivery (Hebrew)',
        'name_he': 'התחזות לדואר ישראל / הודעת חבילה',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2019, True),
        'channels': ['text'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.42,
        'patterns': [
            'חבילה.{0,15}(ממתינה|מעוכבת|בבית הדואר)|דמי.{0,10}(מכס|משלוח|שחרור)|עדכן.{0,10}כתובת.{0,10}(למסירה|משלוח)|החבילה שלך.{0,15}(ממתינה|מעוכבת|תשלום|מכס)|דואר ישראל.{0,30}(תשלום|דמי|קישור|לחץ|עדכן|מכס|http)'
        ],
        'match': [
            {
                'pattern': 'חבילה.{0,15}(ממתינה|מעוכבת|בבית הדואר)|דמי.{0,10}(מכס|משלוח|שחרור)|עדכן.{0,10}כתובת.{0,10}(למסירה|משלוח)|החבילה שלך.{0,15}(ממתינה|מעוכבת|תשלום|מכס)|דואר ישראל.{0,30}(תשלום|דמי|קישור|לחץ|עדכן|מכס|http)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'delivery_parcel',
        'explain_en': "A Hebrew fake 'Israel Post' text says a parcel is held and asks for a customs fee or your details. Check on the official Israel Post app or site.",
        'explain_he': "הודעת 'דואר ישראל' מזויפת אומרת שחבילה מעוכבת ומבקשת דמי מכס או פרטים. בדוק באפליקציה או באתר הרשמי של דואר ישראל."
    },
    {
        'id': 'il_toll_kvish6',
        'name': 'Israeli toll / Highway 6 (Kvish 6) fake debt',
        'name_he': 'התחזות לכביש 6 / אגרת כביש — חוב מזויף',
        'category': 'impersonation',
        'subcategory': 'toll',
        'regions': ['IL'],
        'era': (2023, True),
        'channels': ['text', 'email'],
        'risk_tier': 'danger',
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.46,
        'patterns': [
            r"(כביש\s?6|כביש שש|דרך ארץ|כביש אגרה|כביש חוצה ישראל|kvish\s?6|highway\s?6)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור|unpaid|outstanding)[\s\S]{0,140}(היום|מיידי|תוך 24|הוצאה לפועל|עיקול|גבייה|הליכים משפטיים|today|immediately|within 24|enforcement|bailiff)",
            r"(מנהרות הכרמל|מנהרת הכרמל)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור)[\s\S]{0,140}(היום|מיידי|תוך 24|הוצאה לפועל|עיקול|גבייה|הליכים משפטיים)",
            r"(כביש\s?6|כביש שש|דרך ארץ|כביש אגרה|kvish\s?6|highway\s?6)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור|unpaid|outstanding)[\s\S]{0,140}(הוצאה לפועל|עיקול|הליכים משפטיים|enforcement|bailiff)",
            r"(פנגו|סלופארק)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור)[\s\S]{0,140}(היום|מיידי|תוך 24|הוצאה לפועל|עיקול|גבייה|הליכים משפטיים)"
        ],
        'match': [
            {
                'pattern': r"(כביש\s?6|כביש שש|דרך ארץ|כביש אגרה|כביש חוצה ישראל|kvish\s?6|highway\s?6)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור|unpaid|outstanding)[\s\S]{0,140}(היום|מיידי|תוך 24|הוצאה לפועל|עיקול|גבייה|הליכים משפטיים|today|immediately|within 24|enforcement|bailiff)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details'],
        'url_indicators': ['il_official_domain'],
        'linguistic_indicators': [],
        'tactics': ['authority', 'urgency', 'fear'],
        'aliases': [],
        'examples': [
            {
                'lang': 'he',
                'text': 'כביש 6: נותר חוב נסיעה בסך 50.60 ₪. אם לא ישולם היום, יועבר להוצאה לפועל. להסדרה: kvish6-pay.online',
                'provenance': 'reconstructed',
                'source': 'ice.co.il/social/news/article/1060734; maariv.co.il/economy/israel/article-1220769'
            }
        ],
        'variants': [
            {
                'id': 'carmel_tunnels',
                'note': 'Carmel Tunnels (מנהרות הכרמל) — same script, different toll brand',
                'match': [
                    {
                        'pattern': r"(מנהרות הכרמל|מנהרת הכרמל)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור)[\s\S]{0,140}(היום|מיידי|תוך 24|הוצאה לפועל|עיקול|גבייה|הליכים משפטיים)",
                        'flags': ['i'],
                        'target': ['raw', 'normalized']
                    }
                ],
                'examples': []
            },
            {
                'id': 'kvish6_enforcement_pressure',
                'note': "'debt on its way to enforcement (הוצאה לפועל) / attachment order' wording",
                'match': [
                    {
                        'pattern': r"(כביש\s?6|כביש שש|דרך ארץ|כביש אגרה|kvish\s?6|highway\s?6)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור|unpaid|outstanding)[\s\S]{0,140}(הוצאה לפועל|עיקול|הליכים משפטיים|enforcement|bailiff)",
                        'flags': ['i'],
                        'target': ['raw', 'normalized']
                    }
                ],
                'examples': []
            },
            {
                'id': 'pango',
                'note': 'Pango / Cellopark parking (פנגו) — parking rather than road toll',
                'match': [
                    {
                        'pattern': r"(פנגו|סלופארק)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור)[\s\S]{0,140}(היום|מיידי|תוך 24|הוצאה לפועל|עיקול|גבייה|הליכים משפטיים)",
                        'flags': ['i'],
                        'target': ['raw', 'normalized']
                    }
                ],
                'examples': []
            }
        ],
        'variant_patterns': {
            'carmel_tunnels': [
                r"(מנהרות הכרמל|מנהרת הכרמל)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור)[\s\S]{0,140}(היום|מיידי|תוך 24|הוצאה לפועל|עיקול|גבייה|הליכים משפטיים)"
            ],
            'kvish6_enforcement_pressure': [
                r"(כביש\s?6|כביש שש|דרך ארץ|כביש אגרה|kvish\s?6|highway\s?6)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור|unpaid|outstanding)[\s\S]{0,140}(הוצאה לפועל|עיקול|הליכים משפטיים|enforcement|bailiff)"
            ],
            'pango': [
                r"(פנגו|סלופארק)[^.!?]{0,70}(חוב|לא שולם|לא שולמה|טרם שולם|בפיגור)[\s\S]{0,140}(היום|מיידי|תוך 24|הוצאה לפועל|עיקול|גבייה|הליכים משפטיים)"
            ]
        },
        'action': 'impersonation:government',
        'explain_en': 'This pretends to be the Highway 6 road toll and claims you owe a small debt, to rush you onto a fake payment page. A real toll bill is paid only in your own account on the official Israeli site.',
        'explain_he': 'זה מתחזה לאגרת כביש 6 וטוען לחוב קטן כדי לדחוף אותך לעמוד תשלום מזויף. תשלום אמיתי מתבצע רק באזור האישי שלך באתר הרשמי בסיומת il.'
    },
    {
        'id': 'investment_ponzi',
        'name': 'Investment / Ponzi / HYIP',
        'name_he': 'הונאת השקעות / פונזי',
        'category': 'investment',
        'subcategory': None,
        'regions': ['global'],
        'era': (1996, True),
        'channels': ['email', 'dm', 'web'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.45,
        'patterns': [
            r"\b(high[- ]?yield|guaranteed (returns?|income|profit)|risk[- ]?free (investment|profit)|double your (money|investment)|\d+% (guaranteed|per (day|week|month)|daily|weekly|monthly)|passive income|forex signals?|binary options|get rich|financial freedom)\b",
            r"\b(vip|exclusive|private) (stock|share|trading|investment|crypto|wealth|signal)s?[^.]{0,20}(group|channel|community|class)\b",
            r"\b(professor|mentor|analyst)'?s? [^.]{0,15}assistant\b",
            r"(תשוא(ה|ות) מובטח(ת|ות)|רווח(ים)? מובטח(ים)?|הכפל\S*.{0,8}(את )?(ה)?כסף|\d+% (ביום|בשבוע|בחודש)|קבוצת (מסחר|השקעות)\S*.{0,10}(סגורה|בלעדית|פרטית|VIP)|אותות מסחר|השקעה ללא סיכון|רווח יומי מובטח)"
        ],
        'match': [
            {
                'pattern': r"\b(high[- ]?yield|guaranteed (returns?|income|profit)|risk[- ]?free (investment|profit)|double your (money|investment)|\d+% (guaranteed|per (day|week|month)|daily|weekly|monthly)|passive income|forex signals?|binary options|get rich|financial freedom)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(vip|exclusive|private) (stock|share|trading|investment|crypto|wealth|signal)s?[^.]{0,20}(group|channel|community|class)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(professor|mentor|analyst)'?s? [^.]{0,15}assistant\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(תשוא(ה|ות) מובטח(ת|ות)|רווח(ים)? מובטח(ים)?|הכפל\S*.{0,8}(את )?(ה)?כסף|\d+% (ביום|בשבוע|בחודש)|קבוצת (מסחר|השקעות)\S*.{0,10}(סגורה|בלעדית|פרטית|VIP)|אותות מסחר|השקעה ללא סיכון|רווח יומי מובטח)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto', 'wire', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'scarcity', 'trust_build'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': "It promises guaranteed or unrealistic returns. Real investments can't guarantee profit; this is how Ponzi and 'get-rich' scams hook people.",
        'explain_he': "זה מבטיח תשואות מובטחות או לא ריאליות. השקעות אמיתיות לא יכולות להבטיח רווח; כך הונאות פונזי ו'להתעשר מהר' לוכדות אנשים."
    },
    {
        'id': 'job_scam',
        'name': 'Employment / task-scam',
        'name_he': 'הונאת עבודה או משימות בתשלום',
        'category': 'advance_fee',
        'subcategory': None,
        'regions': ['global'],
        'era': (2005, True),
        'channels': ['email', 'text', 'dm'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.42,
        'patterns': [
            r"\b(work from home|remote (job|position|role|work) .{0,25}(no experience|no interview|\$\d+/(hour|hr|day))|earn \$?\d+ .{0,10}(per day|weekly|from home)|part[- ]?time (job|task)s?|we (found|reviewed|received) your (resume|cv|application)|job offer|(complete|do) simple tasks|rate (products|apps|hotels)|reshipping|process payments on our behalf|mystery shopper|pay .{0,10}(a |an )?(onboarding|registration|training|starter) fee)\b",
            '(עבודה מה?בית\\S*.{0,25}(ללא ניסיון|ללא ראיון|₪?\\d+ ל(שעה|יום))|הרווח\\S*.{0,12}₪?\\d+.{0,12}(ליום|בשבוע|מהבית)|משרה\\S*.{0,20}(ללא ניסיון|בשכר גבוה)\\S*.{0,15}מהבית|דירוג (מוצרים|מלונות|אפליקציות)\\S*.{0,15}(בתשלום|תמורת)|לחיצה על לייקים\\S*.{0,10}תשלום|משימות (פשוטות )?בתשלום|קיבלנו את (קורות החיים|הקו"ח) שלך)'
        ],
        'match': [
            {
                'pattern': r"\b(work from home|remote (job|position|role|work) .{0,25}(no experience|no interview|\$\d+/(hour|hr|day))|earn \$?\d+ .{0,10}(per day|weekly|from home)|part[- ]?time (job|task)s?|we (found|reviewed|received) your (resume|cv|application)|job offer|(complete|do) simple tasks|rate (products|apps|hotels)|reshipping|process payments on our behalf|mystery shopper|pay .{0,10}(a |an )?(onboarding|registration|training|starter) fee)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(עבודה מה?בית\\S*.{0,25}(ללא ניסיון|ללא ראיון|₪?\\d+ ל(שעה|יום))|הרווח\\S*.{0,12}₪?\\d+.{0,12}(ליום|בשבוע|מהבית)|משרה\\S*.{0,20}(ללא ניסיון|בשכר גבוה)\\S*.{0,15}מהבית|דירוג (מוצרים|מלונות|אפליקציות)\\S*.{0,15}(בתשלום|תמורת)|לחיצה על לייקים\\S*.{0,10}תשלום|משימות (פשוטות )?בתשלום|קיבלנו את (קורות החיים|הקו"ח) שלך)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto', 'wire', 'gift_card', 'bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'trust_build'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': 'It offers easy high pay for a job you did not apply for. Then it asks for money or your bank details. Real jobs never do this.',
        'explain_he': 'זה מציע שכר גבוה קל למשימות פשוטות או עבודה שלא הגשת אליה מועמדות, ואז מבקש כסף או פרטי בנק, או מנצל אותך להעברת כספים גנובים.'
    },
    {
        'id': 'loan_grant_advance',
        'name': 'Loan / grant advance-fee',
        'name_he': 'הלוואה או מענק בתשלום מראש',
        'category': 'advance_fee',
        'subcategory': None,
        'regions': ['global'],
        'era': (2003, True),
        'channels': ['email', 'text', 'call'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.4,
        'patterns': [
            r"\b(guaranteed (loan|approval)|no credit check|pre[- ]?approved (loan|grant)|government grant .{0,15}(you qualify|approved)|pay .{0,15}(insurance|processing|advance) fee .{0,15}(to release|before) (the )?(loan|grant|funds))\b",
            r"\b(you (qualify|are eligible)|check your eligibility) (for|to claim)[^.]{0,25}[\$£€]?\d[\d,]*[^.]{0,25}(subsidy|relief|stimulus|grant|rebate)\b",
            r"\bclaim your[^.]{0,15}(relief|stimulus|subsidy|rebate) (payment|check|funds)\b"
        ],
        'match': [
            {
                'pattern': r"\b(guaranteed (loan|approval)|no credit check|pre[- ]?approved (loan|grant)|government grant .{0,15}(you qualify|approved)|pay .{0,15}(insurance|processing|advance) fee .{0,15}(to release|before) (the )?(loan|grant|funds))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(you (qualify|are eligible)|check your eligibility) (for|to claim)[^.]{0,25}[\$£€]?\d[\d,]*[^.]{0,25}(subsidy|relief|stimulus|grant|rebate)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\bclaim your[^.]{0,15}(relief|stimulus|subsidy|rebate) (payment|check|funds)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['gift_card', 'wire', 'prepaid'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'authority'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': "It offers a guaranteed loan or grant but demands an upfront 'fee' to release it. Legitimate lenders deduct fees from the loan; they never ask first.",
        'explain_he': "זה מציע הלוואה או מענק מובטחים אך דורש 'עמלה' מראש לשחרורם. מלווים לגיטימיים מנכים עמלות מההלוואה; הם לעולם לא מבקשים קודם."
    },
    {
        'id': 'lottery_prize',
        'name': 'Lottery / prize win',
        'name_he': 'זכייה בהגרלה או בפרס',
        'category': 'advance_fee',
        'subcategory': None,
        'regions': ['global'],
        'era': (1995, True),
        'channels': ['email', 'text', 'call'],
        'risk_tier': None,
        'class': 'spam',
        'floor_eligible': True,
        'base_weight': 0.5,
        'patterns': [
            r"\b(you('?ve| have) won|winning notification|lucky winner|claim your (prize|winnings|reward)|lottery|sweepstake|raffle|ballot|promo(tion)? draw|microsoft award|coca[- ]?cola award)\b",
            r"\b(processing fee|release fee|claim fee|handling charge) .{0,20}(prize|winnings)\b",
            r"זכית(?![א-ת])|זכייה|הגרלה|(?<![א-ת])[הבלמושכ]?פרס(ים)?(?![א-ת])|ממש את הפרס|דמי\s?(טיפול|מימוש|שחרור).{0,15}(פרס|זכייה)?"
        ],
        'match': [
            {
                'pattern': r"\b(you('?ve| have) won|winning notification|lucky winner|claim your (prize|winnings|reward)|lottery|sweepstake|raffle|ballot|promo(tion)? draw|microsoft award|coca[- ]?cola award)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(processing fee|release fee|claim fee|handling charge) .{0,20}(prize|winnings)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"זכית(?![א-ת])|זכייה|הגרלה|(?<![א-ת])[הבלמושכ]?פרס(ים)?(?![א-ת])|ממש את הפרס|דמי\s?(טיפול|מימוש|שחרור).{0,15}(פרס|זכייה)?",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['gift_card', 'wire', 'prepaid'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'lottery_prize',
        'explain_en': "It says you won a lottery or prize you never entered, then asks for a fee to release it. You can't win what you never entered.",
        'explain_he': 'זה אומר שזכית בהגרלה או בפרס שמעולם לא נרשמת אליהם, ואז מבקש עמלה לשחרור. אי אפשר לזכות במה שלא נרשמת אליו.'
    },
    {
        'id': 'loyalty_points',
        'name': 'Expiring points / miles / rewards',
        'name_he': 'נקודות, מיילים או הטבות שעומדים לפוג',
        'category': 'deception',
        'subcategory': None,
        'regions': ['global'],
        'era': (2017, True),
        'channels': ['email', 'text'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.34,
        'patterns': [
            r"\b(your (points|miles|rewards|cashback) (are|will) expir|redeem your \d+[, ]?\d* (points|miles)|loyalty (points|reward) .{0,15}(expire|claim)|(amex|airline|credit card) (points|miles) .{0,15}(expire|redeem now))\b"
        ],
        'match': [
            {
                'pattern': r"\b(your (points|miles|rewards|cashback) (are|will) expir|redeem your \d+[, ]?\d* (points|miles)|loyalty (points|reward) .{0,15}(expire|claim)|(amex|airline|credit card) (points|miles) .{0,15}(expire|redeem now))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['urgency', 'reward', 'scarcity'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'deception:fake_offer',
        'explain_en': 'It warns your points or miles are about to expire and links to a fake redemption page to steal your login. Check in the real app, not via the link.',
        'explain_he': 'מזהיר שהנקודות או המיילים שלך עומדים לפוג ומקשר לעמוד מימוש מזויף לגניבת ההתחברות. בדוק באפליקציה האמיתית, לא דרך הקישור.'
    },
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
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.55,
        'patterns': [
            r"\b(?:read|tell|give|send|text|repeat|confirm|share|provide|enter|forward|verify|need|reply(?:\s+with)?)(?:\s+(?:me|us|back|to me|to us))?(?:\s+(?:the|your|a|that|those))?(?:\s+[\w-]+){0,3}?\s+(?:(?:(?:verification|security|login|access|one[- ]?time|2fa|two[- ]?factor|auth(?:entication)?|otp)[- ]?)?(?:codes?|otps?|passcodes?)|(?:verification|security|login|one[- ]?time|2fa|two[- ]?factor)[- ]?pins?|one[- ]?time (?:code|pin|password|passcode)|verification (?:code|pin|number|text)|(?:\d|two|three|four|five|six|seven|eight|nine|ten)[\s-]?digit(?:s)?(?:\s+(?:code|otp|pin|passcode|number))?)\b|\b(?:one[- ]?time (?:code|passcode|pin)|verification (?:code|text)|2fa code|authenticat(?:ion|or) code|security code|otps?|passcodes?)(?:\s+[\w-]+){0,4}?\s+(?:send|read|give|text|forward|repeat|share)(?:\s+(?:it|them|that))(?:\s+back)?(?:\s+(?:to me|to us))?\b|\b(?:one[- ]?time (?:code|passcode|pin)|verification (?:code|text)|2fa code|authenticat(?:ion|or) code|security code|otps?|passcodes?)(?:\s+[\w-]+){0,5}?\s+(?:read|tell|give|send|text|repeat|confirm|share)(?:\s+(?:me|us))?(?:\s+(?:the|those|that))?\s+(?:numbers?|digits)\b|\bthe code (?:we|i) (?:just )?(?:sent|texted)\b|\bdo not share this code with anyone .{0,30}(?:unless|but)\b",
            r"(מסור|תמסור|תן|תגיד|הקרא|תקריא|שלח|תשלח|העבר|תעביר|אמור)\S*( לי| לנו)?(\s+\S+){0,3}\s?(את )?ה?קוד|(מה|מהו) הקוד ש(שלחנו|קיבלת|נשלח)"
        ],
        'match': [
            {
                'pattern': r"\b(?:read|tell|give|send|text|repeat|confirm|share|provide|enter|forward|verify|need|reply(?:\s+with)?)(?:\s+(?:me|us|back|to me|to us))?(?:\s+(?:the|your|a|that|those))?(?:\s+[\w-]+){0,3}?\s+(?:(?:(?:verification|security|login|access|one[- ]?time|2fa|two[- ]?factor|auth(?:entication)?|otp)[- ]?)?(?:codes?|otps?|passcodes?)|(?:verification|security|login|one[- ]?time|2fa|two[- ]?factor)[- ]?pins?|one[- ]?time (?:code|pin|password|passcode)|verification (?:code|pin|number|text)|(?:\d|two|three|four|five|six|seven|eight|nine|ten)[\s-]?digit(?:s)?(?:\s+(?:code|otp|pin|passcode|number))?)\b|\b(?:one[- ]?time (?:code|passcode|pin)|verification (?:code|text)|2fa code|authenticat(?:ion|or) code|security code|otps?|passcodes?)(?:\s+[\w-]+){0,4}?\s+(?:send|read|give|text|forward|repeat|share)(?:\s+(?:it|them|that))(?:\s+back)?(?:\s+(?:to me|to us))?\b|\b(?:one[- ]?time (?:code|passcode|pin)|verification (?:code|text)|2fa code|authenticat(?:ion|or) code|security code|otps?|passcodes?)(?:\s+[\w-]+){0,5}?\s+(?:read|tell|give|send|text|repeat|confirm|share)(?:\s+(?:me|us))?(?:\s+(?:the|those|that))?\s+(?:numbers?|digits)\b|\bthe code (?:we|i) (?:just )?(?:sent|texted)\b|\bdo not share this code with anyone .{0,30}(?:unless|but)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(מסור|תמסור|תן|תגיד|הקרא|תקריא|שלח|תשלח|העבר|תעביר|אמור)\S*( לי| לנו)?(\s+\S+){0,3}\s?(את )?ה?קוד|(מה|מהו) הקוד ש(שלחנו|קיבלת|נשלח)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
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
        'id': 'phantom_hacker',
        'name': "Phantom hacker / three-stage 'safe account' hand-off",
        'name_he': 'הונאת ההאקר המדומה (העברה לחשבון "ממשלתי")',
        'category': 'impersonation',
        'subcategory': 'bank_impersonation',
        'regions': ['global'],
        'era': (2022, True),
        'channels': ['call', 'web', 'text'],
        'risk_tier': 'danger',
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.5,
        'patterns': [
            r"\b(your|the) (computer|pc|laptop|device|system|network)\b.{0,40}\b(compromis\w*|hack\w*|infect\w*|breach\w*|at risk)\b.{0,90}\b(bank|savings|accounts?|funds|money|assets)\b.{0,90}\b(federal|fbi|treasury|government|homeland security|law enforcement)\b",
            r"\b(move|transfer|wire|send|deposit|convert)\b.{0,60}(?:\b(safe|secure|protected|protective)\w*\b.{0,20}\b(government|federal|treasury|fbi)\b|\b(government|federal|treasury|fbi)\b.{0,20}\b(safe|secure|protected|protective)\w*\b).{0,25}\baccount\b",
            r"\b(federal|fbi|treasury|government)\b.{0,20}\b(agent|officer|official|investigator)\b.{0,60}\b(will|is going to)\b.{0,25}\b(call|contact|phone|reach out to|verify|confirm)\b.{0,90}\b(bank|accounts?|funds|savings|money|transfer)\b",
            '(המחשב שלך|המחשב שלכם|הרשת שלך|המכשיר שלך).{0,30}(נפרץ|נפרצה|נגוע|נחשף|בסכנה).{0,110}(הבנק|חשבון|כספ|החסכונות).{0,110}(משטרה|ממשלת|ממשלתי|רשות|חוקר|סוכן פדרלי)',
            '(העבר|תעביר|להעביר|תפקיד|להפקיד).{0,40}(לחשבון|חשבון).{0,25}(הממשלתי|ממשלתי|של המדינה|של הרשות|המשטרתי)'
        ],
        'match': [
            {
                'pattern': r"\b(your|the) (computer|pc|laptop|device|system|network)\b.{0,40}\b(compromis\w*|hack\w*|infect\w*|breach\w*|at risk)\b.{0,90}\b(bank|savings|accounts?|funds|money|assets)\b.{0,90}\b(federal|fbi|treasury|government|homeland security|law enforcement)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(move|transfer|wire|send|deposit|convert)\b.{0,60}(?:\b(safe|secure|protected|protective)\w*\b.{0,20}\b(government|federal|treasury|fbi)\b|\b(government|federal|treasury|fbi)\b.{0,20}\b(safe|secure|protected|protective)\w*\b).{0,25}\baccount\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(federal|fbi|treasury|government)\b.{0,20}\b(agent|officer|official|investigator)\b.{0,60}\b(will|is going to)\b.{0,25}\b(call|contact|phone|reach out to|verify|confirm)\b.{0,90}\b(bank|accounts?|funds|savings|money|transfer)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(המחשב שלך|המחשב שלכם|הרשת שלך|המכשיר שלך).{0,30}(נפרץ|נפרצה|נגוע|נחשף|בסכנה).{0,110}(הבנק|חשבון|כספ|החסכונות).{0,110}(משטרה|ממשלת|ממשלתי|רשות|חוקר|סוכן פדרלי)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(העבר|תעביר|להעביר|תפקיד|להפקיד).{0,40}(לחשבון|חשבון).{0,25}(הממשלתי|ממשלתי|של המדינה|של הרשות|המשטרתי)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details', 'wire', 'crypto'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'fear', 'secrecy', 'urgency'],
        'aliases': [],
        'examples': [
            {
                'lang': 'en',
                'text': "Your account has been accessed from overseas. For your protection we need to move your balance to a secure Federal Reserve holding account while we investigate. Please don't discuss this with the teller.",
                'provenance': 'reconstructed',
                'source': 'representative of documented FBI-reported campaigns (catalog §B1); not a capture'
            },
            {
                'lang': 'he',
                'text': 'כאן התמיכה הטכנית. המחשב שלך נפרץ והכסף בחשבון הבנק שלך בסכנה. נציג מהמשטרה ייצור איתך קשר.',
                'provenance': 'reconstructed',
                'source': 'representative of documented campaigns (catalog §B1); not a capture'
            }
        ],
        'variants': [],
        'action': 'impersonation:bank_call',
        'explain_en': 'A fake support agent, a fake bank officer and a fake government agent take turns telling you your savings are at risk, so that you move the money yourself. No real agency ever asks for this.',
        'explain_he': 'מתחזה לתמיכה טכנית, אחריו מתחזה לנציג הבנק ואחריו מתחזה לגורם ממשלתי, כולם אומרים שהחסכונות שלך בסכנה כדי שתעביר את הכסף בעצמך. אף גוף אמיתי לא מבקש זאת.'
    },
    {
        'id': 'phishing_bank',
        'name': 'Bank / account phishing',
        'name_he': 'פישינג בנקאי / התחזות לחשבון',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (1996, True),
        'channels': ['email', 'text'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.45,
        'patterns': [
            r"\b(verify your (account|identity|details)|confirm your (password|login|account|identity|details)|account (has been )?(locked|suspended|limited|on hold|restricted)|unusual (activity|sign[- ]?in|login)|update your (details|information|payment|card|payment method)|re[- ]?activate|log ?in to (verify|confirm))\b",
            r"secure your account.{0,35}(here|now|immediately|http|www\.|link|click|tap)",
            'זוהתה כניסה חשודה|אמת את (זהותך|חשבונך|פרטיך)|חשבונך (ננעל|הוגבל|הושעה)|עדכן את פרטי (הכרטיס|התשלום|החשבון)'
        ],
        'match': [
            {
                'pattern': r"\b(verify your (account|identity|details)|confirm your (password|login|account|identity|details)|account (has been )?(locked|suspended|limited|on hold|restricted)|unusual (activity|sign[- ]?in|login)|update your (details|information|payment|card|payment method)|re[- ]?activate|log ?in to (verify|confirm))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"secure your account.{0,35}(here|now|immediately|http|www\.|link|click|tap)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': 'זוהתה כניסה חשודה|אמת את (זהותך|חשבונך|פרטיך)|חשבונך (ננעל|הוגבל|הושעה)|עדכן את פרטי (הכרטיס|התשלום|החשבון)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details', 'otp'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'urgency', 'fear'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'impersonation:bank',
        'explain_en': "It pretends to be your bank and pushes you to 'verify' or 'unlock' your account via a link. Banks never do this.",
        'explain_he': "זה מתחזה לבנק שלך ודוחף אותך 'לאמת' או 'לשחרר' את החשבון דרך קישור. בנקים לעולם לא עושים זאת."
    },
    {
        'id': 'pig_butchering',
        'name': 'Pig-butchering / crypto romance-investment',
        'name_he': 'הונאת "שחיטת חזיר" (רומנטית-השקעתית בקריפטו)',
        'category': 'investment',
        'subcategory': None,
        'regions': ['global'],
        'era': (2019, True),
        'channels': ['dm', 'text'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.5,
        'patterns': [
            r"\b(wrong number|is this (still )?\w+\?|sorry to bother)\b",
            r"\b(guaranteed (returns?|profit)|\d+% (daily|weekly|monthly|return)|my (uncle|mentor|teacher) (in|is a) (crypto|trading|finance)|exclusive (trading|investment) (platform|signal|group)|withdraw your profit|small (deposit|fee) to (unlock|withdraw))\b",
            r"((הדוד|הדודה|המנטור|המורה|החבר|החברה) שלי\S*.{0,20}(קריפטו|מסחר|השקעות|ביטקוין)|קבוצת (מסחר|השקעות) (בלעדית|סגורה|פרטית)|רווחים? (מובטח|יומי|יומיים)|למשוך את הרווחים|הפקד(ה)? (ראשונית |קטנה )?כדי (למשוך|לפתוח|להתחיל))"
        ],
        'match': [
            {
                'pattern': r"\b(wrong number|is this (still )?\w+\?|sorry to bother)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(guaranteed (returns?|profit)|\d+% (daily|weekly|monthly|return)|my (uncle|mentor|teacher) (in|is a) (crypto|trading|finance)|exclusive (trading|investment) (platform|signal|group)|withdraw your profit|small (deposit|fee) to (unlock|withdraw))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"((הדוד|הדודה|המנטור|המורה|החבר|החברה) שלי\S*.{0,20}(קריפטו|מסחר|השקעות|ביטקוין)|קבוצת (מסחר|השקעות) (בלעדית|סגורה|פרטית)|רווחים? (מובטח|יומי|יומיים)|למשוך את הרווחים|הפקד(ה)? (ראשונית |קטנה )?כדי (למשוך|לפתוח|להתחיל))",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['trust_build', 'reward', 'scarcity'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': "A friendly 'wrong number' chat slowly leads you to a fake crypto app. It shows fake profits you can never take out.",
        'explain_he': "צ'אט ידידותי של 'טעות במספר' מנווט אותך לאט לעבר אפליקציית השקעות קריפטו מזויפת שמציגה רווחים מזויפים שלעולם לא תוכל למשוך."
    },
    {
        'id': 'premium_rate_smishing',
        'name': "Premium-rate 'claim your prize' text",
        'name_he': 'הודעת פרס למספר בתעריף מיוחד',
        'category': 'advance_fee',
        'subcategory': None,
        'regions': ['global'],
        'era': (2003, True),
        'channels': ['text'],
        'risk_tier': None,
        'class': 'spam',
        'floor_eligible': True,
        'base_weight': 0.4,
        'patterns': [
            r"\b(txt|text) [a-z]{2,10} to \d{4,6}\b",
            r"\bcall\s?0?9(0|6)\d{7,8}\b",
            r"\bcost\s?\d+p\s?(/|per)\s?min(ute)?s?\b",
            r"\b(account statement|un-?redeemed points)\b.{0,80}\bidentifier code\b",
            r"\b(special|exclusive|free) (prize|gift|cinema pass|membership)\b.{0,40}\bcall\b"
        ],
        'match': [
            {
                'pattern': r"\b(txt|text) [a-z]{2,10} to \d{4,6}\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\bcall\s?0?9(0|6)\d{7,8}\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\bcost\s?\d+p\s?(/|per)\s?min(ute)?s?\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(account statement|un-?redeemed points)\b.{0,80}\bidentifier code\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(special|exclusive|free) (prize|gift|cinema pass|membership)\b.{0,40}\bcall\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['premium_rate_call'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'urgency', 'scarcity'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'lottery_prize',
        'explain_en': 'It offers a prize, then tells you to call or text a special number. That number charges you a lot, just for answering.',
        'explain_he': "זה מנופף בפרס או 'תגמול חשבון' ודוחף אותך להתקשר או לשלוח הודעה למספר יקר במיוחד — אתה מחויב רק על התגובה."
    },
    {
        'id': 'prize_spin',
        'name': "Spin-to-win / you're the visitor scam",
        'name_he': 'הונאת "סובב וזכה" / "אתה המבקר בר-המזל"',
        'category': 'advance_fee',
        'subcategory': None,
        'regions': ['global'],
        'era': (2016, True),
        'channels': ['web', 'text'],
        'risk_tier': None,
        'class': 'spam',
        'floor_eligible': True,
        'base_weight': 0.36,
        'patterns': [
            r"\b(spin (the wheel|to win)|you('?re| are) (today'?s|our) (\d+(st|th)|lucky) (visitor|winner)|claim your (free )?(iphone|prize|gift) .{0,15}(spin|answer|survey)|congratulations you have been chosen)\b"
        ],
        'match': [
            {
                'pattern': r"\b(spin (the wheel|to win)|you('?re| are) (today'?s|our) (\d+(st|th)|lucky) (visitor|winner)|claim your (free )?(iphone|prize|gift) .{0,15}(spin|answer|survey)|congratulations you have been chosen)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details', 'prepaid'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'scarcity', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'lottery_prize',
        'explain_en': "A pop-up or text says you 'won' a spin/prize or are the lucky visitor, then asks for card details for 'shipping'. It's a data-harvesting trap.",
        'explain_he': "חלון קופץ או הודעה אומרים ש'זכית' בסיבוב או פרס או שאתה המבקר בר-המזל, ואז מבקשים פרטי כרטיס ל'משלוח'. זו מלכודת לאיסוף מידע."
    },
    {
        'id': 'puppy_goods_nondelivery',
        'name': 'Non-delivery / fake goods (pets, tickets, electronics)',
        'name_he': 'אי-משלוח סחורה / מוצרים מזויפים (חיות, כרטיסים, מוצרי חשמל)',
        'category': 'marketplace',
        'subcategory': None,
        'regions': ['global'],
        'era': (2004, True),
        'channels': ['web', 'dm', 'email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.34,
        'patterns': [
            r"\b(puppy|pet|kitten) .{0,20}(shipping|delivery|crate|insurance) fee\b",
            r"\b(concert|festival|match) tickets? .{0,20}(below face value|urgent sale|can'?t make it)\b",
            r"\b(pay (via|with) (gift ?card|zelle|crypto|wire) .{0,15}(to (reserve|hold|ship)))\b"
        ],
        'match': [
            {
                'pattern': r"\b(puppy|pet|kitten) .{0,20}(shipping|delivery|crate|insurance) fee\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(concert|festival|match) tickets? .{0,20}(below face value|urgent sale|can'?t make it)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(pay (via|with) (gift ?card|zelle|crypto|wire) .{0,15}(to (reserve|hold|ship)))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['p2p_app', 'gift_card', 'crypto', 'wire'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['scarcity', 'reward', 'trust_build'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': 'It sells a pet or item far too cheaply and wants payment up front. The item never arrives.',
        'explain_he': "זה מוכר פריט (חיה, כרטיסים, גאדג'ט) בזול מדי ומבקש תשלום מראש בשיטות בלתי ניתנות למעקב — הסחורה לעולם לא מגיעה."
    },
    {
        'id': 'quishing_qr',
        'name': "QR-code scam ('quishing')",
        'name_he': 'הונאת קוד QR ("קוישינג")',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2021, True),
        'channels': ['text', 'email', 'physical'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.4,
        'patterns': [
            r"\b(scan (the|this) qr( ?code)?|scan to (pay|verify|park|confirm|log ?in)|qr code (to|for) (payment|parking|penalty|refund))\b"
        ],
        'match': [
            {
                'pattern': r"\b(scan (the|this) qr( ?code)?|scan to (pay|verify|park|confirm|log ?in)|qr code (to|for) (payment|parking|penalty|refund))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details', 'crypto'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'qr_code',
        'explain_en': "It asks you to scan a QR code that leads to a fake payment or login page. Don't scan QR codes from texts, emails, or stickers on machines.",
        'explain_he': 'זה מבקש שתסרוק קוד QR שמוביל לעמוד תשלום או התחברות מזויף. אל תסרוק קודי QR מהודעות, אימיילים או מדבקות על מכונות.'
    },
    {
        'id': 'ransomware_lure',
        'name': 'Ransomware / malware lure',
        'name_he': 'פיתיון כופרה או תוכנה זדונית',
        'category': 'malware',
        'subcategory': None,
        'regions': ['global'],
        'era': (2013, True),
        'channels': ['email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.4,
        'patterns': [
            r"\b(open the attach(ed|ment)|enable (macros|content|editing)|view (your )?(invoice|document|voicemail|fax) .{0,15}attach|your (files|documents) (have been|are) encrypted|download to (view|unlock))\b"
        ],
        'match': [
            {
                'pattern': r"\b(open the attach(ed|ment)|enable (macros|content|editing)|view (your )?(invoice|document|voicemail|fax) .{0,15}attach|your (files|documents) (have been|are) encrypted|download to (view|unlock))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['urgency', 'authority'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'malware_file',
        'explain_en': 'It pushes you to open a file you did not expect. Opening it can put a virus on your device. Do not open it.',
        'explain_he': 'זה דוחף אותך לפתוח קובץ מצורף או להפעיל מאקרו — דרך נפוצה להתקין תוכנה זדונית או כופרה. אל תפתח קבצים מצורפים לא צפויים.'
    },
    {
        'id': 'recovery_scam',
        'name': "Recovery / 'get your money back' scam",
        'name_he': 'הונאת שחזור כספים ("נחזיר לך את הכסף")',
        'category': 'advance_fee',
        'subcategory': None,
        'regions': ['global'],
        'era': (2015, True),
        'channels': ['call', 'email', 'dm'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.42,
        'patterns': [
            r"\b(we can (help you )?recover (your )?(lost )?(funds|money|crypto)|(funds?|fund)[- ]recovery (agency|service|specialist)|(get|recover) (your |the )?(lost )?money back|pay .{0,15}(fee|tax|commission) .{0,15}(to release|before) .{0,15}(recovered|your) funds|pay .{0,10}\d{1,3}%.{0,15}(release|recovery) fee|we recovered your (lost )?(money|funds))\b"
        ],
        'match': [
            {
                'pattern': r"\b(we can (help you )?recover (your )?(lost )?(funds|money|crypto)|(funds?|fund)[- ]recovery (agency|service|specialist)|(get|recover) (your |the )?(lost )?money back|pay .{0,15}(fee|tax|commission) .{0,15}(to release|before) .{0,15}(recovered|your) funds|pay .{0,10}\d{1,3}%.{0,15}(release|recovery) fee|we recovered your (lost )?(money|funds))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto', 'wire', 'gift_card'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'trust_build', 'authority'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': 'It targets past scam victims, promising to recover lost money for an upfront fee — a second scam layered on the first. No genuine service works this way.',
        'explain_he': 'זה מכוון לקורבנות הונאה קודמים, ומבטיח להשיב כסף אבוד תמורת עמלה מראש — הונאה שנייה על הראשונה. אף שירות אמיתי לא פועל כך.'
    },
    {
        'id': 'refund_overpay',
        'name': "Refund / 'you were overcharged' scam",
        'name_he': 'הונאת החזר כספי / "חויבת ביתר"',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2016, True),
        'channels': ['call', 'email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.42,
        'patterns': [
            r"\b(refund .{0,20}(overcharg|subscription|renewal|antivirus|order)|we (accidentally )?(refunded|sent) you too much|log ?in to your bank to (receive|confirm) (the|your) refund|install .{0,15}(to process|for) (the|your) refund)\b"
        ],
        'match': [
            {
                'pattern': r"\b(refund .{0,20}(overcharg|subscription|renewal|antivirus|order)|we (accidentally )?(refunded|sent) you too much|log ?in to your bank to (receive|confirm) (the|your) refund|install .{0,15}(to process|for) (the|your) refund)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['remote_access', 'bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'authority'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'remote_access',
        'explain_en': 'It says you are owed a refund. Then it tricks you into paying back money you were never sent. There was no refund.',
        'explain_he': "זה טוען שמגיע לך החזר, ואז מכניס אותך לבנקאות מקוונת או גישה מרחוק ומרמה אותך 'להחזיר' תשלום ביתר שמעולם לא קרה."
    },
    {
        'id': 'rental_scam',
        'name': 'Rental / marketplace / overpayment',
        'name_he': 'הונאת השכרה / שוק יד שנייה / תשלום ביתר',
        'category': 'marketplace',
        'subcategory': None,
        'regions': ['global'],
        'era': (2006, True),
        'channels': ['email', 'web', 'dm'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.4,
        'patterns': [
            r"\b(deposit to (hold|secure) the (flat|apartment|room|car)|i'?m (currently )?(abroad|overseas|out of town)|can'?t (show|meet) in person|use (a )?shipping (agent|company)|i'?ll send (a )?(cheque|check) for more|overpay|refund the difference|pay (via|with|through) (gift ?card|zelle|wire) to (reserve|confirm))\b"
        ],
        'match': [
            {
                'pattern': r"\b(deposit to (hold|secure) the (flat|apartment|room|car)|i'?m (currently )?(abroad|overseas|out of town)|can'?t (show|meet) in person|use (a )?shipping (agent|company)|i'?ll send (a )?(cheque|check) for more|overpay|refund the difference|pay (via|with|through) (gift ?card|zelle|wire) to (reserve|confirm))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['wire', 'p2p_app', 'gift_card'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['urgency', 'trust_build', 'scarcity'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': 'A cheap listing wants a deposit before you can see it. Or a buyer overpays and asks for money back. Both are common frauds.',
        'explain_he': "מודעה טובה מדי מבקשת פיקדון לפני שתוכל לראות, או ש'הקונה' משלם ביתר ומבקש החזר — הונאת שוק/השכרה קלאסית."
    },
    {
        'id': 'romance',
        'name': 'Romance scam',
        'name_he': 'הונאה רומנטית',
        'category': 'romance',
        'subcategory': None,
        'regions': ['global'],
        'era': (2000, True),
        'channels': ['dm', 'email', 'text'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.4,
        'patterns': [
            r"\b(i love you|my love|my dear|soulmate|never felt this way|we have a connection|can'?t (video ?call|meet)|stuck (abroad|overseas)|on an? (oil rig|deployment|mission)|widow(er)?|army (general|doctor)|need (money|help) to (come|travel|clear customs))\b"
        ],
        'match': [
            {
                'pattern': r"\b(i love you|my love|my dear|soulmate|never felt this way|we have a connection|can'?t (video ?call|meet)|stuck (abroad|overseas)|on an? (oil rig|deployment|mission)|widow(er)?|army (general|doctor)|need (money|help) to (come|travel|clear customs))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['gift_card', 'crypto', 'wire', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['trust_build', 'reward'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'romance',
        'explain_en': "Someone builds a romance online, then invents an emergency needing money. Genuine partners you've never met don't ask for cash.",
        'explain_he': 'מישהו בונה קשר רומנטי אונליין, ואז ממציא מקרה חירום שדורש כסף. בני זוג אמיתיים שמעולם לא פגשת לא מבקשים מזומן.'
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
        'class': 'fraud',
        'floor_eligible': True,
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
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\btransfer (your )?(money|funds|savings|balance) (for your )?(safety|security|protection)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\bfor your (safety|security),? (please )?(move|transfer)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\byour account (is|has been) compromised .{0,25}(move|transfer)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(we('?ll| will) keep your money safe|your money is at risk .{0,25}(transfer|move))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(don'?t|do not) tell the (bank|teller|cashier|branch)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\bif (the (bank|teller)|they|anyone) asks?,? (say|tell them)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(העבר|תעביר|להעביר).{0,30}לחשבון (בטוח|מאובטח)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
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
        'action': 'impersonation:bank_call',
        'explain_en': "Someone posing as your bank or police says your account is compromised and tells you to move your money to a 'safe account'. That account is theirs. Banks never do this.",
        'explain_he': "מישהו שמתחזה לבנק או למשטרה אומר שהחשבון שלך נפרץ ומורה להעביר כסף ל'חשבון בטוח'. החשבון הזה שלהם. בנקים לעולם לא עושים זאת."
    },
    {
        'id': 'sextortion',
        'name': 'Sextortion / blackmail',
        'name_he': 'סחיטה מינית / איומי פרסום',
        'category': 'extortion',
        'subcategory': None,
        'regions': ['global'],
        'era': (2014, True),
        'channels': ['email', 'dm'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.5,
        'patterns': [
            r"\b(i (have|recorded|filmed) .{0,20}(video|footage|webcam)|i know your password|i('?ve| have) been watching|pay .{0,15}(bitcoin|btc|cash ?app|venmo|zelle|gift ?cards?) .{0,15}(or|otherwise|in \d+)|i will (send|leak|expose|release|post|share) .{0,30}(to (all )?your (contacts|friends|family|followers)|video|school)|(or|otherwise) i('?ll| will)? (send|post|share|leak|expose) .{0,40}(followers|school|contacts|friends|family))\b",
            r"(יש לי|השגתי|צילמתי|הקלטתי|תיעדתי)\S*(\s+\S+){0,3}\s?(סרטון|וידאו|הקלטה שלך|צילומי מצלמה)|(פרצתי|נכנסתי)\S*(\s+\S+){0,2}\s?(למצלמה|למחשב שלך|לטלפון שלך)",
            r"(אפרסם|אשלח|אעביר|אפיץ|אשתף)\S*(\s+\S+){0,4}\s?(לכל|לאנשי הקשר|לרשימת הקשר|לחברים שלך|למשפחה שלך|לכולם)"
        ],
        'match': [
            {
                'pattern': r"\b(i (have|recorded|filmed) .{0,20}(video|footage|webcam)|i know your password|i('?ve| have) been watching|pay .{0,15}(bitcoin|btc|cash ?app|venmo|zelle|gift ?cards?) .{0,15}(or|otherwise|in \d+)|i will (send|leak|expose|release|post|share) .{0,30}(to (all )?your (contacts|friends|family|followers)|video|school)|(or|otherwise) i('?ll| will)? (send|post|share|leak|expose) .{0,40}(followers|school|contacts|friends|family))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(יש לי|השגתי|צילמתי|הקלטתי|תיעדתי)\S*(\s+\S+){0,3}\s?(סרטון|וידאו|הקלטה שלך|צילומי מצלמה)|(פרצתי|נכנסתי)\S*(\s+\S+){0,2}\s?(למצלמה|למחשב שלך|לטלפון שלך)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(אפרסם|אשלח|אעביר|אפיץ|אשתף)\S*(\s+\S+){0,4}\s?(לכל|לאנשי הקשר|לרשימת הקשר|לחברים שלך|למשפחה שלך|לכולם)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto', 'p2p_app', 'gift_card'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['fear', 'urgency', 'secrecy'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'extortion',
        'explain_en': "It threatens to expose embarrassing material unless you pay. These threats are almost always an empty bluff — don't pay, don't reply.",
        'explain_he': 'זה מאיים לחשוף חומר מביך אם לא תשלם. האיומים האלה כמעט תמיד בלוף ריק — אל תשלם, אל תגיב.'
    },
    {
        'id': 'sim_swap',
        'name': 'SIM-swap social engineering',
        'name_he': 'החלפת כרטיס SIM בהנדסה חברתית',
        'category': 'account_takeover',
        'subcategory': None,
        'regions': ['global'],
        'era': (2017, True),
        'channels': ['call', 'text'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.4,
        'patterns': [
            r"\b(port(ing)? your number|sim (swap|replacement|card)|upgrade your sim|activate (your )?(new|e)?sim|network upgrade requires|your number will be (deactivated|ported))\b"
        ],
        'match': [
            {
                'pattern': r"\b(port(ing)? your number|sim (swap|replacement|card)|upgrade your sim|activate (your )?(new|e)?sim|network upgrade requires|your number will be (deactivated|ported))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['otp', 'bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'credential_otp',
        'explain_en': 'It tries to move your phone number to a new SIM card. Then they can steal the codes that are sent to you.',
        'explain_he': 'זה מנסה לגרום לך לאשר העברת מספר הטלפון לסים חדש — החלפת סים שמאפשרת להם ליירט את הקודים שלך.'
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
        'class': 'fraud',
        'floor_eligible': False,
        'base_weight': 0.42,
        'patterns': [
            r"\b(parcel|package|shipment|delivery|courier)\b.{0,45}(fee|pay\b|charge|customs|held|re[- ]?deliver|re[- ]?schedul|verify|confirm|incomplete|invalid|https?://|bit\.ly|update your)",
            r"\b(re[- ]?schedule delivery|redelivery|held at (our )?(depot|warehouse|customs)|address (is )?(incomplete|invalid)|(customs|shipping|redelivery) (fee|charge))\b",
            r"\b(royal mail|usps|fedex|ups|dhl|an post|evri|hermes|dpd)\b.{0,40}(fee|pay|link|track|deliver)"
        ],
        'match': [
            {
                'pattern': r"\b(parcel|package|shipment|delivery|courier)\b.{0,45}(fee|pay\b|charge|customs|held|re[- ]?deliver|re[- ]?schedul|verify|confirm|incomplete|invalid|https?://|bit\.ly|update your)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(re[- ]?schedule delivery|redelivery|held at (our )?(depot|warehouse|customs)|address (is )?(incomplete|invalid)|(customs|shipping|redelivery) (fee|charge))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(royal mail|usps|fedex|ups|dhl|an post|evri|hermes|dpd)\b.{0,40}(fee|pay|link|track|deliver)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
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
    },
    {
        'id': 'social_media_phish',
        'name': "Social account 'violation' / verification phishing",
        'name_he': 'פישינג "הפרת כללים" או אימות ברשתות חברתיות',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2019, True),
        'channels': ['email', 'dm'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.42,
        'patterns': [
            r"\b(your (instagram|facebook|tiktok|x|twitter|youtube|whatsapp|snapchat|linkedin|telegram) account.{0,45}(violat|suspend|disabl|delet|restrict|deactivat)|copyright (infringement|violation) (report|notice)|(apply|eligible) for (the )?(blue|verified) badge|appeal (form|within \d+ hours)|community guidelines? .{0,20}(violation|strike))\b",
            r"\bis (this|that) (really )?you in (this|the|that) (video|photo|pic(ture)?)\b.{0,45}(https?://|www\.|bit\.ly|t\.co|click|tap here|link)",
            'חשבון ה(אינסטגרם|פייסבוק|טיקטוק|וואטסאפ) שלך.{0,20}(יושעה|הופר|נחסם)'
        ],
        'match': [
            {
                'pattern': r"\b(your (instagram|facebook|tiktok|x|twitter|youtube|whatsapp|snapchat|linkedin|telegram) account.{0,45}(violat|suspend|disabl|delet|restrict|deactivat)|copyright (infringement|violation) (report|notice)|(apply|eligible) for (the )?(blue|verified) badge|appeal (form|within \d+ hours)|community guidelines? .{0,20}(violation|strike))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\bis (this|that) (really )?you in (this|the|that) (video|photo|pic(ture)?)\b.{0,45}(https?://|www\.|bit\.ly|t\.co|click|tap here|link)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': 'חשבון ה(אינסטגרם|פייסבוק|טיקטוק|וואטסאפ) שלך.{0,20}(יושעה|הופר|נחסם)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details', 'otp'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'urgency', 'fear'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'credential_otp',
        'explain_en': "A fake 'violation' or 'verified badge' notice pushes you to a look-alike login page to steal your social account. Platforms notify you in-app, not by DM.",
        'explain_he': "הודעת 'הפרה' או 'תג מאומת' מזויפת דוחפת לעמוד התחברות דמוי-אמיתי כדי לגנוב את החשבון. הפלטפורמות מודיעות בתוך האפליקציה, לא בהודעה פרטית."
    },
    {
        'id': 'subscription_trap',
        'name': 'Free-trial / subscription trap',
        'name_he': 'מלכודת ניסיון חינם / מנוי מתחדש',
        'category': 'deception',
        'subcategory': None,
        'regions': ['global'],
        'era': (2010, True),
        'channels': ['web', 'email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.28,
        'patterns': [
            r"\b(free trial .{0,20}(just pay|shipping)|you will be (auto[- ]?)?(billed|charged) .{0,15}(unless|after)|cancel any ?time .{0,15}(before|within)|risk[- ]?free trial|only pay (postage|shipping))\b"
        ],
        'match': [
            {
                'pattern': r"\b(free trial .{0,20}(just pay|shipping)|you will be (auto[- ]?)?(billed|charged) .{0,15}(unless|after)|cancel any ?time .{0,15}(before|within)|risk[- ]?free trial|only pay (postage|shipping))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'scarcity'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'deception:fake_offer',
        'explain_en': "A 'free' trial quietly enrols you in recurring charges. Read the small print before entering card details.",
        'explain_he': "ניסיון 'חינם' רושם אותך בשקט לחיובים חוזרים. קרא את האותיות הקטנות לפני הזנת פרטי כרטיס."
    },
    {
        'id': 'task_scam',
        'name': 'Paid-task / app-review job scam',
        'name_he': 'הונאת משימות בתשלום / דירוג אפליקציות',
        'category': 'employment',
        'subcategory': None,
        'regions': ['global'],
        'era': (2022, True),
        'channels': ['text', 'dm'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.45,
        'patterns': [
            r"\b((easy|simple) (daily )?tasks?|complete (orders|tasks).{0,20}(commission|earn))\b",
            r"\bearn \$?\d+ ?(-|to) ?\$?\d+ (a |per )?(day|hour|week)\b",
            r"\b(like|review|rate) (videos|products|apps|hotels|songs).{0,30}(paid|earn|money|commission)\b",
            r"\bwork from (home|your phone).{0,30}(no experience|flexible|part[- ]time)\b",
            r"\b(deposit|top ?up).{0,25}(unlock|next level|higher level|withdraw)\b",
            r"משימות פשוטות|הרווח \d+.{0,10}ביום|לייקים בתשלום|עבודה מהבית.{0,20}(בלי ניסיון|מהנייד)"
        ],
        'match': [
            {
                'pattern': r"\b((easy|simple) (daily )?tasks?|complete (orders|tasks).{0,20}(commission|earn))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\bearn \$?\d+ ?(-|to) ?\$?\d+ (a |per )?(day|hour|week)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(like|review|rate) (videos|products|apps|hotels|songs).{0,30}(paid|earn|money|commission)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\bwork from (home|your phone).{0,30}(no experience|flexible|part[- ]time)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(deposit|top ?up).{0,25}(unlock|next level|higher level|withdraw)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"משימות פשוטות|הרווח \d+.{0,10}ביום|לייקים בתשלום|עבודה מהבית.{0,20}(בלי ניסיון|מהנייד)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['reward', 'trust_build', 'scarcity'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'payment_redirection',
        'explain_en': "A 'paid tasks' job pays a little at first. Then it asks you to deposit money to earn more. The deposit is the scam.",
        'explain_he': "'עבודת משימות' שמשלמת סכומים קטנים בהתחלה, ואז דורשת הפקדה כדי 'לשחרר' רווחים גדולים — ההפקדה היא ההונאה."
    },
    {
        'id': 'tech_support',
        'name': 'Tech-support scam',
        'name_he': 'הונאת תמיכה טכנית',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2008, True),
        'channels': ['call', 'email', 'web'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.5,
        'patterns': [
            r"\b(microsoft|windows|apple) (support|security|technician|team)\b",
            r"\b(your (computer|device|pc) (is|has been) (infected|hacked|compromised|at risk)|virus detected|suspicious activity on your (device|computer)|error codes?|call (this|the) number (now|immediately|urgently|to (cancel|fix|verify|refund))|your subscription .{0,20}(renew(ed|s|al)?|auto[- ]?renew(ed|s|al)?|charged))\b",
            r"(תמיכה טכנית|התמיכה הטכנית|מחלקת התמיכה)\S*(\s+\S+){0,2}\s?(של )?(מיקרוסופט|מייקרוסופט|אפל|גוגל|windows|microsoft|apple)|(מיקרוסופט|מייקרוסופט|אפל)\S*(\s+\S+){0,2}\s?(תמיכה|אבטחה|טכנאי)",
            r"(המחשב|המכשיר|הטלפון|הנייד) שלך (נפרץ|נדבק|נגוע|בסכנה|הותקף|נחשף)(\s+\S+){0,12}\s?(התקשר|חייג|התקן|הורד|לחץ|היכנס|צור קשר|שלם|תשלם|אנידסק|anydesk|teamviewer|גישה מרחוק|שיתוף מסך)|(זוהה|נמצא|התגלה)\S*(\s+\S+){0,2}\s?(וירוס|נוזקה|תוכנה זדונית)(\s+\S+){0,12}\s?(התקשר|חייג|התקן|הורד|לחץ|שלם|תשלם|גישה מרחוק)"
        ],
        'match': [
            {
                'pattern': r"\b(microsoft|windows|apple) (support|security|technician|team)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(your (computer|device|pc) (is|has been) (infected|hacked|compromised|at risk)|virus detected|suspicious activity on your (device|computer)|error codes?|call (this|the) number (now|immediately|urgently|to (cancel|fix|verify|refund))|your subscription .{0,20}(renew(ed|s|al)?|auto[- ]?renew(ed|s|al)?|charged))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(תמיכה טכנית|התמיכה הטכנית|מחלקת התמיכה)\S*(\s+\S+){0,2}\s?(של )?(מיקרוסופט|מייקרוסופט|אפל|גוגל|windows|microsoft|apple)|(מיקרוסופט|מייקרוסופט|אפל)\S*(\s+\S+){0,2}\s?(תמיכה|אבטחה|טכנאי)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(המחשב|המכשיר|הטלפון|הנייד) שלך (נפרץ|נדבק|נגוע|בסכנה|הותקף|נחשף)(\s+\S+){0,12}\s?(התקשר|חייג|התקן|הורד|לחץ|היכנס|צור קשר|שלם|תשלם|אנידסק|anydesk|teamviewer|גישה מרחוק|שיתוף מסך)|(זוהה|נמצא|התגלה)\S*(\s+\S+){0,2}\s?(וירוס|נוזקה|תוכנה זדונית)(\s+\S+){0,12}\s?(התקשר|חייג|התקן|הורד|לחץ|שלם|תשלם|גישה מרחוק)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['remote_access', 'gift_card', 'bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['fear', 'authority', 'urgency'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'remote_access',
        'explain_en': "It claims your device is infected and wants you to call, install remote-access software, or pay. Real tech firms don't cold-contact you.",
        'explain_he': 'זה טוען שהמכשיר שלך נגוע ורוצה שתתקשר, תתקין תוכנת גישה מרחוק או תשלם. חברות טכנולוגיה אמיתיות לא יוצרות קשר יזום.'
    },
    {
        'id': 'toll_fine',
        'name': 'Fake toll / traffic-fine text',
        'name_he': 'הודעת אגרה או קנס תנועה מזויפת',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2023, True),
        'channels': ['text'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.42,
        'patterns': [
            r"\b(unpaid (toll|road ?toll|congestion charge)|outstanding (toll|fine|penalty charge)|(e[- ]?zpass|sunpass|dartford|m6 toll|clean air) .{0,20}(pay|link|fee)|final reminder .{0,15}(toll|fine) .{0,15}(before|to avoid))\b",
            r"\b(dmv|department of motor vehicles)\b.{0,45}(pay|fine|ticket|penalt|suspend|final notice|link|http)",
            r"\b(fastrak|fas ?trak|txtag|i-?pass|peach pass|toll ?way|turnpike)\b.{0,30}(pay|balance|due|fee|link|http)",
            r"\b(licen[cs]e|registration) (suspension|(will|may) be suspended)\b"
        ],
        'match': [
            {
                'pattern': r"\b(unpaid (toll|road ?toll|congestion charge)|outstanding (toll|fine|penalty charge)|(e[- ]?zpass|sunpass|dartford|m6 toll|clean air) .{0,20}(pay|link|fee)|final reminder .{0,15}(toll|fine) .{0,15}(before|to avoid))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(dmv|department of motor vehicles)\b.{0,45}(pay|fine|ticket|penalt|suspend|final notice|link|http)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(fastrak|fas ?trak|txtag|i-?pass|peach pass|toll ?way|turnpike)\b.{0,30}(pay|balance|due|fee|link|http)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(licen[cs]e|registration) (suspension|(will|may) be suspended)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['authority', 'urgency', 'fear'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'impersonation:government',
        'explain_en': 'A text claims you owe a tiny toll or fine and links to a fake payment page to harvest your card. Check directly with the real toll operator.',
        'explain_he': 'הודעה טוענת שאתה חייב אגרה או קנס זעום ומקשרת לעמוד תשלום מזויף לגניבת הכרטיס. בדוק ישירות מול מפעיל האגרה האמיתי.'
    },
    {
        'id': 'utility_impersonation',
        'name': 'Utility / energy provider impersonation',
        'name_he': 'התחזות לחברת חשמל, מים או גז',
        'category': 'impersonation',
        'subcategory': None,
        'regions': ['global'],
        'era': (2011, True),
        'channels': ['call', 'text', 'email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.36,
        'patterns': [
            r"\b(your (electricity|gas|water|energy|utility) .{0,20}(overdue|disconnect|cut off)|pay .{0,15}to avoid disconnection|meter (upgrade|reading) required|energy (rebate|grant|refund) .{0,15}(claim|apply))\b",
            r"\b(your (power|electric(ity)?|gas|water|utility) (service |supply )?(will (be|get)|is (going|about) to be|is being|may be) (shut ?off|cut ?off|turned ?off|disconnected|suspended)|(shut ?off|disconnect(ion)?|cut ?off) (of )?your (power|electric(ity)?|gas|water))\b",
            r"(ניתוק (החשמל|המים|הגז)|החשמל\S*.{0,15}(ינותק|יינותק)|למניעת ניתוק|חשבון ה(חשמל|מים|גז)\S*.{0,25}(ינותק|יינותק|ניתוק|באיחור חמור)|חברת החשמל\S*.{0,25}(ניתוק|יינותק|חוב דחוף|לנתק))"
        ],
        'match': [
            {
                'pattern': r"\b(your (electricity|gas|water|energy|utility) .{0,20}(overdue|disconnect|cut off)|pay .{0,15}to avoid disconnection|meter (upgrade|reading) required|energy (rebate|grant|refund) .{0,15}(claim|apply))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(your (power|electric(ity)?|gas|water|utility) (service |supply )?(will (be|get)|is (going|about) to be|is being|may be) (shut ?off|cut ?off|turned ?off|disconnected|suspended)|(shut ?off|disconnect(ion)?|cut ?off) (of )?your (power|electric(ity)?|gas|water))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(ניתוק (החשמל|המים|הגז)|החשמל\S*.{0,15}(ינותק|יינותק)|למניעת ניתוק|חשבון ה(חשמל|מים|גז)\S*.{0,25}(ינותק|יינותק|ניתוק|באיחור חמור)|חברת החשמל\S*.{0,25}(ניתוק|יינותק|חוב דחוף|לנתק))",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['bank_details', 'gift_card', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['fear', 'urgency', 'authority'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'impersonation:government',
        'explain_en': 'It threatens to cut off your power or water within hours unless you pay now. Real providers warn you in writing first.',
        'explain_he': 'זה מאיים לנתק את השירותים שלך תוך שעות אם לא תשלם מיד. ספקים נותנים הודעה בכתב ולא דורשים תשלום מיידי.'
    },
    {
        'id': 'virtual_kidnapping',
        'name': 'Virtual kidnapping / ransom call',
        'name_he': 'חטיפה מדומה / שיחת כופר',
        'category': 'extortion',
        'subcategory': None,
        'regions': ['global'],
        'era': (2015, True),
        'channels': ['call', 'text'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.55,
        'patterns': [
            r"\bwe (have|took|are holding|'?ve got) your (son|daughter|child|kid|wife|husband|mother|father|mom|dad|grand(son|daughter|child))\b",
            r"\bif you (ever )?want to see (him|her|them|your \w+) (again|alive)\b",
            r"\b(pay|send) (the |a )?ransom\b",
            r"\b(don'?t|do not) (call|contact|tell|involve) the (police|cops|authorities)\b",
            '(בתך|בנך|הילד שלך|הילדה שלך) בידינו|אם (אתה רוצה|תרצה) לראות (אותו|אותה) שוב',
            '(חטפנו|תפסנו|לקחנו|מחזיקים)( את)? (הבן|הבת|הילד|הילדה|הנכד|הנכדה|אשתך|בעלך|אמא|אבא|אח|אחות)',
            r"(הבן|הבת|הילד|הילדה|הנכד|הנכדה|האח|האחות) שלך (בידינו|נמצא בידינו|נמצאת בידינו)|(הבן|הבת|הילד|הילדה|הנכד|הנכדה|האח|האחות) שלך (אצלנו|נמצא אצלנו|נמצאת אצלנו)\S*(\s+\S+){0,10}\s?(תשלם|שלם|תעביר|העבר|כופר|משטרה|תראה אות)",
            r"אל ת(תקשר|פנה|דווח|ערב|יידע)\S*( את|ל)?\s?(ה)?משטרה|אם (תפנה|תתקשר|תדווח)\S*\s?(ל)?(ה)?משטרה",
            r"(שלם|תשלם|לשלם|שלח|תשלח|העבר|תעביר|נדרש|דורשים)\S*(\s+\S+){0,3}\s?כופר|דמי כופר"
        ],
        'match': [
            {
                'pattern': r"\bwe (have|took|are holding|'?ve got) your (son|daughter|child|kid|wife|husband|mother|father|mom|dad|grand(son|daughter|child))\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\bif you (ever )?want to see (him|her|them|your \w+) (again|alive)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(pay|send) (the |a )?ransom\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"\b(don'?t|do not) (call|contact|tell|involve) the (police|cops|authorities)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(בתך|בנך|הילד שלך|הילדה שלך) בידינו|אם (אתה רוצה|תרצה) לראות (אותו|אותה) שוב',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': '(חטפנו|תפסנו|לקחנו|מחזיקים)( את)? (הבן|הבת|הילד|הילדה|הנכד|הנכדה|אשתך|בעלך|אמא|אבא|אח|אחות)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(הבן|הבת|הילד|הילדה|הנכד|הנכדה|האח|האחות) שלך (בידינו|נמצא בידינו|נמצאת בידינו)|(הבן|הבת|הילד|הילדה|הנכד|הנכדה|האח|האחות) שלך (אצלנו|נמצא אצלנו|נמצאת אצלנו)\S*(\s+\S+){0,10}\s?(תשלם|שלם|תעביר|העבר|כופר|משטרה|תראה אות)",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"אל ת(תקשר|פנה|דווח|ערב|יידע)\S*( את|ל)?\s?(ה)?משטרה|אם (תפנה|תתקשר|תדווח)\S*\s?(ל)?(ה)?משטרה",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': r"(שלם|תשלם|לשלם|שלח|תשלח|העבר|תעביר|נדרש|דורשים)\S*(\s+\S+){0,3}\s?כופר|דמי כופר",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['wire', 'crypto', 'p2p_app'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['fear', 'urgency', 'secrecy'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'crisis:kidnapping',
        'explain_en': 'A caller claims they are holding a loved one and demands money right now. These calls are staged to cause panic — your loved one is almost always safe. Call them directly on their own number.',
        'explain_he': 'מתקשר טוען שהוא מחזיק באדם יקר לך ודורש כסף מיד. השיחות האלה מבוימות כדי ליצור בהלה — יקירך כמעט תמיד בטוח. התקשר אליו ישירות למספר שלו.'
    },
    {
        'id': 'wallet_drainer',
        'name': 'Crypto wallet drainer / fake airdrop',
        'name_he': 'רוקן ארנקי קריפטו / אירדרופ מזויף',
        'category': 'crypto',
        'subcategory': None,
        'regions': ['global'],
        'era': (2021, True),
        'channels': ['dm', 'web', 'email'],
        'risk_tier': None,
        'class': 'fraud',
        'floor_eligible': True,
        'base_weight': 0.5,
        'patterns': [
            r"\b(claim your (free )?(airdrop|tokens?|nft)|connect your wallet|validate your wallet|wallet (sync|verification|migration)|(seed|recovery) phrase|sign (this )?transaction|approve.{0,20}(token|contract)|your (wallet|assets) (will be|are) (suspended|lost) unless)\b",
            'חבר את הארנק|ביטול.{0,10}ארנק|משפט (השחזור|הזרע)'
        ],
        'match': [
            {
                'pattern': r"\b(claim your (free )?(airdrop|tokens?|nft)|connect your wallet|validate your wallet|wallet (sync|verification|migration)|(seed|recovery) phrase|sign (this )?transaction|approve.{0,20}(token|contract)|your (wallet|assets) (will be|are) (suspended|lost) unless)\b",
                'flags': ['i'],
                'target': ['raw', 'normalized']
            },
            {
                'pattern': 'חבר את הארנק|ביטול.{0,10}ארנק|משפט (השחזור|הזרע)',
                'flags': ['i'],
                'target': ['raw', 'normalized']
            }
        ],
        'payment_rails': ['crypto'],
        'url_indicators': [],
        'linguistic_indicators': [],
        'tactics': ['urgency', 'reward', 'fear'],
        'aliases': [],
        'examples': [],
        'variants': [],
        'action': 'credential_otp',
        'explain_en': 'It wants you to connect your wallet or enter your secret wallet words. Doing so hands over everything in your wallet.',
        'explain_he': "רוצה שתחבר ארנק, תחתום על עסקה או תזין משפט שחזור בשביל 'אירדרופ' או 'אימות' — פעולה כזו מוסרת את כל תוכן הארנק."
    }
]

# ---- registries ----------------------------------------------------------
PAYMENT_RAILS = {
    'bank_details': r"\b(account number|card number|cvv|full card details|card details|expiry date|online banking (password|login|credentials|details)|banking (password|credentials))\b",
    'credential_harvest': r"\b(send|share|give|tell|forward|provide|read)(\s+me|\s+us)?(\s+your|\s+the)?(\s+[\w-]+){0,2}?\s+(passwords?|logins?|usernames?|passphrases?|credentials?)\b|מסור.{0,12}(סיסמה|שם משתמש|פרטי התחברות)|שלח.{0,12}(סיסמה|פרטי התחברות)",
    'crypto': r"\b(bitcoin|btc|ethereum|eth|usdt|tether|crypto|wallet address|binance|coinbase|metamask|seed phrase)\b|(קריפטו|ביטקוין|ביטקויין|את'ריום|מטבע דיגיטלי|מטבעות דיגיטליים|מטבע קריפטו|ארנק קריפטו|ארנק דיגיטלי|בינאנס|קוינבייס)",
    'gift_card': r"\b(gift ?cards?|itunes|google play|steam cards?|amazon cards?|voucher codes?|redeem codes?)\b|כרטיס(י|ים)?\s?(מתנה|גוגל|אמזון|נטענ)|גוגל\s?פליי|קוד\s?מימוש",
    'otp': r"\b(?:read|tell|give|send|text|repeat|confirm|share|provide|enter|forward|verify|need|reply(?:\s+with)?)(?:\s+(?:me|us|back|to me|to us))?(?:\s+(?:the|your|a|that|those))?(?:\s+[\w-]+){0,3}?\s+(?:(?:(?:verification|security|login|access|one[- ]?time|2fa|two[- ]?factor|auth(?:entication)?|otp)[- ]?)?(?:codes?|otps?|passcodes?)|(?:verification|security|login|one[- ]?time|2fa|two[- ]?factor)[- ]?pins?|one[- ]?time (?:code|pin|password|passcode)|verification (?:code|pin|number|text)|(?:\d|two|three|four|five|six|seven|eight|nine|ten)[\s-]?digit(?:s)?(?:\s+(?:code|otp|pin|passcode|number))?)\b|\b(?:one[- ]?time (?:code|passcode|pin)|verification (?:code|text)|2fa code|authenticat(?:ion|or) code|security code|otps?|passcodes?)(?:\s+[\w-]+){0,4}?\s+(?:send|read|give|text|forward|repeat|share)(?:\s+(?:it|them|that))(?:\s+back)?(?:\s+(?:to me|to us))?\b|\b(?:one[- ]?time (?:code|passcode|pin)|verification (?:code|text)|2fa code|authenticat(?:ion|or) code|security code|otps?|passcodes?)(?:\s+[\w-]+){0,5}?\s+(?:read|tell|give|send|text|repeat|confirm|share)(?:\s+(?:me|us))?(?:\s+(?:the|those|that))?\s+(?:numbers?|digits)\b|מסור.{0,12}(קוד|סיסמה)|שלח.{0,12}(קוד|סיסמה)|הזן.{0,12}(קוד|סיסמה)|תגיד.{0,12}הקוד",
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
    'anti_interference': (r"\b(?:the )?(?:bank|police|they|we)[^.]{0,25}\b(?:will|'?ll|may|might|gonna|going to|are going to)\b[^.]{0,20}\b(?:try(?:ing)? to )?(?:stop|talk|convince|discourage|dissuade|question)\b[^.]{0,10}\byou\b|\btalk(?:ing)? you out of\b|\bdon'?t let (?:the bank|them|anyone|the teller)[^.]{0,15}\b(?:stop|talk you out|convince|discourage|change your mind|interfere)\b|\b(?:they|the bank|police|staff|teller)\b[^.]{0,18}(?:'?ll| will| may| might| are going to| gonna)?[^.]{0,15}\b(?:say|tell you|claim|pretend|call it)\b[^.]{0,15}\b(?:scam|fraud|fake|not real)\b|\bdon'?t (?:believe|trust|listen to)\b[^.]{0,20}\b(?:the bank|your bank|the police|them if)\b|\bignore\b[^.]{0,20}\b(?:warnings?|alerts?|messages?|calls?)\b[^.]{0,15}\bfrom (?:the |your )?bank\b|\bif (?:the bank|they|anyone|the teller) (?:asks?|calls?)[^.]{0,20}\b(?:say|tell them|just say)\b|הבנק (?:ינסה|עלול|עשוי)[^.]{0,20}(?:לעצור|לחסום|לבטל|למנוע|לשכנע) אותך|(?:הם|הבנק|המשטרה)[^.]{0,18}(?:יגיד|יגידו|יטענו|יאמרו)[^.]{0,15}(?:שזו|שזאת|שזה) (?:הונאה|תרמית)|אל תקשיב (?:לבנק|למשטרה|להם)|אל תיתן ל(?:בנק|הם|אף אחד)[^.]{0,15}(?:לעצור|לשכנע)", 0.32, 'It coaches you to distrust or hide this from your own bank — a scam trying to stop anyone from warning you.', 'זה מנחה אותך לא לבטוח בבנק שלך או להסתיר ממנו — הונאה שמנסה למנוע מכל אחד להזהיר אותך.'),
    'authority': (r"\b(official|government|federal|irs|hmrc|police|court|legal action|law enforcement|tax office|social security|immigration|customs|the bank'?s? (security|fraud) team)\b", 0.22, "It leans on an authority's name to make you comply.", 'זה נשען על שם של רשות כדי לגרום לך לציית.'),
    'fear': (r"\b(arrest(ed)?|warrant|lawsuit|penalt|fine|deport|account (closed|frozen|blocked)|legal (action|consequences)|criminal|owe|debt)\b", 0.24, 'It uses fear of loss or punishment to override your judgement.', 'זה משתמש בפחד מהפסד או עונש כדי לעקוף את שיקול הדעת שלך.'),
    'isolation': (r"\b((don'?t|dont|do not)[^.]{0,20}(tell|discuss|talk to|talk about|mention|involve|consult|ask)[^.]{0,30}(with )?(your |the )?(family|families|relatives|friends|husband|wife|spouse|partner|children|kids|son|daughter|parents|mother|father|mom|mum|dad|bank|adviser|advisor)|(they|your family|your kids|your children|no one|nobody|others)[^.]{0,15}(just )?(won'?t|wouldn'?t|will not|would not|don'?t|do not)[^.]{0,15}understand|(this|it) (is|stays) (just )?between (you and me|us)|(no one|nobody) else (needs|has) to know)|אל ת(ספר|ספרי|דבר|דברי|שאל|שאלי|ערב|ערבי)[^.]{0,30}(למשפחה|לאף אחד|לילדים|לבעל|לאישה|להורים|לאמא|לאבא|לבנק|ליועץ)|(הם|המשפחה שלך|אף אחד) לא (יבינו|יבין|מבינים)|(אף אחד|איש) לא צריך לדעת", 0.3, 'It tells you to keep the people who would warn you — your family, your bank — out of it.', 'זה אומר לך להשאיר מחוץ לעניין את מי שהיה מזהיר אותך — המשפחה שלך, הבנק שלך.'),
    'love_bombing': (r"\b((i (love|adore) you|my (love|darling|queen|king|angel)|(you are|you'?re) my (soulmate|destiny|everything|future)|soul ?mate).{0,90}(marry|marrying|our future together|spend (my|the rest of my) life|be together forever|move in together|come live with)|(i'?ve )?never felt this way (about anyone|before)|(you are|you'?re) the (love of my life|only one who (truly )?understands me)|(i (love|adore) you|my (love|dear|darling)|soul ?mate).{0,80}(we'?ve only (been )?(talking|known|chatting)|we (just )?(met|started talking)|(since|after) we (met|started)|(a |two |three |few )(days?|weeks?) (ago|of talking)))|(אני אוהב אותך|אני אוהבת אותך|נשמה תאומה|אהובתי|אהובי).{0,90}(נתחתן|להתחתן|העתיד שלנו|לחיות יחד|להיות יחד לנצח|לבלות את שארית חיי)", 0.18, 'It floods you with love and promises about the future far faster than a real relationship moves.', 'זה מציף אותך באהבה ובהבטחות על העתיד הרבה יותר מהר ממה שקורה בקשר אמיתי.'),
    'pay_to_withdraw': (r"\b((deposit|pay|paying|add|transfer|top ?up|recharge|fund|invest)[^.]{0,45}(to|before you can|in order to|so you can|and (then )?you can)[^.]{0,20}(withdraw|unlock|release|receive|claim|access|cash out)[^.]{0,25}(your |the |it|them)?(funds?|money|profits?|balance|winnings|earnings|withdrawal|payout|prize|reward|commission|bonus)|(withdraw(al|ing)?|payout|cash ?out)[^.]{0,35}(requires?|is (locked|blocked|frozen|on hold|unavailable)( until)?|needs?|only after|will be released (once|after))[^.]{0,35}(deposit|payment|fee|tax|commission|top ?up|recharge)|(pay|clear|settle|cover)[^.]{0,25}(the |a |an )?(release|processing|clearance|activation|insurance|platform|verification|handling)? ?(tax|fee|commission|charge|levy|deposit)[^.]{0,30}(to|before|in order to)[^.]{0,25}(release|receive|withdraw|claim|unlock|get)[^.]{0,25}(your |the |it|them)?(funds?|money|profits?|balance|winnings|earnings|withdrawal|payout|prize|reward|inheritance))|(תפקיד|להפקיד|תשלם|לשלם|תעביר|להעביר|תוסיף)[^.]{0,45}(כדי|לפני ש|על מנת)[^.]{0,25}(למשוך|לשחרר|לקבל|לפתוח)[^.]{0,25}(את )?(הכסף|הרווחים|הכספים|היתרה|הזכייה|המשיכה)|(המשיכה|המשיכות|הרווחים|הכספים)[^.]{0,35}(דורשת|דורשים|חסומה|חסומים|מוקפאת|מוקפאים)[^.]{0,35}(הפקדה|תשלום|עמלה|מס)|(עמלה|מס|דמי טיפול)[^.]{0,30}(לשחרור|למשיכת|כדי למשוך|כדי לשחרר)", 0.3, 'It wants you to pay before you can take out money it says is already yours — real money never works that way.', 'זה רוצה שתשלם לפני שתוכל למשוך כסף שלטענתו כבר שלך — כסף אמיתי אף פעם לא עובד ככה.'),
    'platform_switch': (r"\b((message|contact|chat with|add) me on (whatsapp|telegram|signal|viber)|(move|continue|let'?s talk) (this |our )?(chat |conversation )?(to|on) (whatsapp|telegram|signal)|my (whatsapp|telegram) (number|id) is)\b|(עבור|נמשיך|תכתוב לי) ב?(וואטסאפ|טלגרם)", 0.3, 'It pushes the conversation onto WhatsApp/Telegram — off the platform that could protect or ban them.', 'זה דוחף את השיחה לוואטסאפ/טלגרם — הרחק מהפלטפורמה שיכולה להגן עליך או לחסום אותם.'),
    'reciprocity': (r"\b((i|we) (already )?(sent|gave|transferred|credited) you [^.]{0,25}(bonus|gift|free|reward|credit|profit)[^.]{0,40}(now|so|then)[^.]{0,25}(you |please )?(send|pay|deposit|transfer|help|return)|(i|we) helped you[^.]{0,25}(now|so)[^.]{0,20}(you |please )?(help|send|pay|return)|as a (thank ?you|gift)[^.]{0,25}(just |only )?(send|pay|deposit|transfer)|(your|the) (first|initial) withdrawal (was |is )?(approved|successful|completed)[^.]{0,40}(now|next)[^.]{0,30}(deposit|send|pay|invest|top ?up))|(שלחתי|נתתי|העברתי) לך[^.]{0,25}(בונוס|מתנה|רווח|קרדיט)[^.]{0,40}(עכשיו|אז)[^.]{0,25}(תשלח|תעביר|תפקיד|תחזיר)|עזרתי לך[^.]{0,25}(עכשיו|אז)[^.]{0,20}(תעזור|תשלח|תעביר)", 0.16, 'It hands you a small gift first so you feel you owe them the bigger favour.', 'זה נותן לך מתנה קטנה קודם כדי שתרגיש שאתה חייב להם טובה גדולה יותר.'),
    'reward': (r"\b(you('?ve| have) (won|been selected)|congratulations|prize|reward|refund|compensation|inheritance|grant|free (gift|money|iphone|vacation))\b", 0.2, 'It dangles a reward you never earned to draw you in.', 'זה מנופף בפרס שמעולם לא הרווחת כדי למשוך אותך.'),
    'scarcity': (r"\b(limited (time|offer|slots)|only \d+ left|exclusive|selected|lucky (winner|few)|while stocks last)\b", 0.18, 'It manufactures scarcity to rush your decision.', 'זה ממציא מחסור כדי לזרז את ההחלטה שלך.'),
    'secrecy': (r"\b(don'?t tell|keep (this|it) (secret|confidential|between us)|do not (share|discuss|mention)|stay on the (phone|line)|don'?t hang up|don'?t contact)\b", 0.3, 'It tells you to keep it secret and stay isolated — so no one warns you.', 'זה אומר לך לשמור בסוד ולהישאר מבודד — כדי שאף אחד לא יזהיר אותך.'),
    'social_proof': (r"\b((join|joining) (our|the|my)[^.]{0,20}(vip|exclusive|private|signals?)[^.]{0,12}(group|channel|club)|invited to (our|the|my)[^.]{0,20}(vip|exclusive|private)[^.]{0,20}(group|channel|club)|(everyone|all (of )?(our|the) (members|clients|students)|other members|hundreds|thousands)[^.]{0,30}(are |is |have |has )?(already )?(earning|profiting|making (money|profits?)|getting paid|cashed out)|members (are )?(earn|earning|making|profiting)|(screenshots?|proof) of (my|our|their|his|her) (profits?|earnings?|withdrawals?|gains))|קבוצת ?vip|קבוצת ?וי ?איי ?פי|(כולם|כל החברים|כל המשתתפים|כל התלמידים)[^.]{0,30}(כבר )?(מרוויחים|מרוויחות|עושים כסף|מושכים רווחים)", 0.16, "It claims everyone else is already making money, so you won't want to be left out.", 'זה טוען שכולם כבר מרוויחים, כדי שלא תרצה להישאר בחוץ.'),
    'sunk_cost': (r"\b((add|deposit|invest|put in|top ?up|send)[^.]{0,30}(a (little|bit) |some |just )?more[^.]{0,35}(to|and|so you can|before you can)[^.]{0,20}(unlock|withdraw|release|complete|access|get (it|your|the))|(you|you'?ve|you have) already (invested|deposited|put in|paid)[^.]{0,45}(don'?t|do not|dont)[^.]{0,25}(lose|give up|walk away|waste)|(one|just one|only one) more (payment|deposit|fee|step|level)[^.]{0,35}(and|to|before)[^.]{0,25}(you|get|withdraw|release|unlock|receive))|(תוסיף|להוסיף|תפקיד|להפקיד|תשקיע)[^.]{0,30}(עוד|קצת)[^.]{0,35}(כדי )?(למשוך|לשחרר|לפתוח|להשלים)|כבר (השקעת|הפקדת|שילמת)[^.]{0,45}(אל תוותר|אל תפסיד|חבל)", 0.14, "It pushes you to pay more so the money you already put in won't feel wasted.", 'זה דוחף אותך לשלם עוד כדי שהכסף שכבר הכנסת לא ירגיש מבוזבז.'),
    'trust_build': (r"\b(i love you|my dear|soulmate|god ?bless|dear (beloved|friend)|trust me|we have a connection)\b", 0.18, 'It builds false intimacy or trust before the ask.', 'זה בונה אינטימיות או אמון מזויפים לפני הבקשה.'),
    'urgency': (r"\b(urgent|immediately|right away|within \d+ (min|hour|day)|act now|expires?|expiring|last (chance|warning)|final notice|deadline|today only|24 hours|48 hours|suspend(ed|ing)?)\b", 0.28, "It pressures you to act fast so you won't stop to think.", 'זה לוחץ עליך לפעול מהר כדי שלא תעצור לחשוב.')
}

# Lever metadata, kept OUT of the TACTIC_SIGNALS 4-tuple so the shape every
# caller was written against is unchanged. `supersedes` is load-bearing at
# scoring time: engine.py drops a fired lever that a finer fired lever
# supersedes, so noisy-OR fusion cannot count one sentence twice.
# `arc_level` marks the levers whose real evidence is the sender's history
# (conversation.py), not any single message.
TACTIC_META = {
    'anti_interference': {
        'arc_level': False,
        'supersedes': []
    },
    'authority': {
        'arc_level': False,
        'supersedes': []
    },
    'fear': {
        'arc_level': False,
        'supersedes': []
    },
    'isolation': {
        'arc_level': True,
        'supersedes': ['secrecy']
    },
    'love_bombing': {
        'arc_level': False,
        'supersedes': ['trust_build']
    },
    'pay_to_withdraw': {
        'arc_level': False,
        'supersedes': ['sunk_cost']
    },
    'platform_switch': {
        'arc_level': False,
        'supersedes': []
    },
    'reciprocity': {
        'arc_level': False,
        'supersedes': []
    },
    'reward': {
        'arc_level': False,
        'supersedes': []
    },
    'scarcity': {
        'arc_level': False,
        'supersedes': []
    },
    'secrecy': {
        'arc_level': False,
        'supersedes': []
    },
    'social_proof': {
        'arc_level': False,
        'supersedes': []
    },
    'sunk_cost': {
        'arc_level': True,
        'supersedes': []
    },
    'trust_build': {
        'arc_level': False,
        'supersedes': []
    },
    'urgency': {
        'arc_level': False,
        'supersedes': []
    }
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
    'bank_transfer_il': {
        'kind': 'struct',
        'weight': 0.15,
        'regex': None,
        'flags': ['i'],
        'target': 'raw',
        'heuristic': 'il_iban_with_beneficiary_swap',
        'params': {
            'swap_tokens': [
                'bank details have changed',
                'banking details have changed',
                'account details have changed',
                'payment details have changed',
                'updated our bank details',
                'updated bank details',
                'change of bank account',
                'new bank account',
                'new account details',
                'remit to the new account',
                'pay into the new account',
                'update the beneficiary',
                'change the beneficiary',
                'פרטי החשבון שלנו השתנו',
                'פרטי הבנק השתנו',
                'שינוי פרטי חשבון',
                'חשבון בנק חדש',
                'לחשבון החדש',
                'עדכן את פרטי החשבון',
                'עדכון פרטי חשבון'
            ]
        },
        'evidence_en': 'Gives a new Israeli bank account and asks you to send the money there instead.',
        'evidence_he': 'נותן חשבון בנק ישראלי חדש ומבקש להעביר אליו את הכסף במקום.'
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
        'regex': r"\b(bitcoin|btc|ethereum|eth|usdt|tether|crypto|wallet address|binance|coinbase|metamask|seed phrase)\b|(קריפטו|ביטקוין|ביטקויין|את'ריום|מטבע דיגיטלי|מטבעות דיגיטליים|מטבע קריפטו|ארנק קריפטו|ארנק דיגיטלי|בינאנס|קוינבייס)",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Wants payment in cryptocurrency, which is fast and irreversible — a scammer favourite.',
        'evidence_he': 'רוצה תשלום בקריפטו, שהוא מהיר ובלתי הפיך — מועדף על רמאים.'
    },
    'damper_ask_hook': {
        'kind': 'damper',
        'weight': 0.0,
        'regex': r"(pay|send|transfer|wire|deposit)\b[^.]{0,25}(fee|charge|\$|£|€|₪|\d|gift ?card|bitcoin|btc|crypto|usdt|now|immediately|today)|buy[^.]{0,15}(gift ?card|voucher|prepaid)|(click|tap|open|visit|go to|follow)[^.]{0,18}(here|link|below|this (link|page|site|form|url|button|attachment|file)|to (verify|confirm|pay|log|update))|(call|dial|press)[^.]{0,12}(this number|\+?\d{3,}|1 (now|to)|option \d|immediately)|(install|download)[^.]{0,20}(anydesk|teamviewer|the app|software|to (fix|secure|remove))|(connect|validate|re-?validate)[^.]{0,10}your wallet|seed phrase|recovery phrase|move (your )?(money|funds|balance|savings)|(read|send|give|tell|forward|provide|share)( me| us| back)?[^.]{0,12}(the |your |a )?\d?[- ]?digit? ?(code|otp|passcode|pin)|(update|confirm|verify) your[^.]{0,20}(card|payment|bank|account|details|identity)[^.]{0,12}(here|now|at |: |http)|שלם|לחץ (כאן|על הקישור)|התקשר[^.]{0,12}(עכשיו|מיד|למספר)|מסור[^.]{0,10}(קוד|פרטים|סיסמה)|העבר[^.]{0,10}(כסף|כספים)",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Internal damper - never shown to a user.',
        'evidence_he': 'מנגנון פנימי - לעולם לא מוצג למשתמש.'
    },
    'damper_claim_number': {
        'kind': 'damper',
        'weight': 0.0,
        'regex': r"\b(?:call|ring|telephone|dial|txt|text)\b[^.]{0,45}?\d{5,}|\b(?:txt|text)\s+\w{2,15}\s+to\s+\d{4,6}\b|\bclaim\b[^.]{0,20}?\d{5,}|\bclaim\s+(?:code|number|line)\b|\b(?:09\d{6,}|087[0-6]\d{5,}|118\d{3,})|\bcost\s?\d+\s?p(?:pm|/?\s?min| per min| per msg|/msg)?|\bfreefone\b",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Internal damper - never shown to a user.',
        'evidence_he': 'מנגנון פנימי - לעולם לא מוצג למשתמש.'
    },
    'damper_confirm_notice': {
        'kind': 'damper',
        'weight': 0.0,
        'regex': r"no (further )?action (is )?(needed|required)|if this was you|do not reply to this|will never (call|ask|email|request)|has been (approved|processed|completed|credited|posted|received|refunded|delivered|shipped|paid)|will be (paid|credited|deposited|delivered)|(payment|deposit|withdrawal|refund|order|delivery|transfer|donation|statement)[^!?]{0,30}?(complete|completed|successful|posted|credited|delivered|approved|received|processed|paid|ready)|(out for delivery|arriv(es|ing)|delivered|dispatched)[^!?]{0,35}?(today|tomorrow|by \d|between \d)|manage[^.]{0,25}in the [^.]{0,15}app|update your[^.]{0,25}in the [^.]{0,15}app|renews (on|next)|thanks? for your payment|payment of [£$€₪]?\d|אושר ויופקד|יופקד לחשבונך|הופקד לחשבונך|בוצע חיוב|תגיע היום|נמסרה ל|תודה על התשלום",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Internal damper - never shown to a user.',
        'evidence_he': 'מנגנון פנימי - לעולם לא מוצג למשתמש.'
    },
    'damper_never_share_code': {
        'kind': 'damper',
        'weight': 0.0,
        'regex': "(do not|don'?t|never|won'?t|will never)[^.]{0,25}(share|give|send|tell|ask|request|reveal)[^.]{0,18}(code|otp|passcode|pin|password)|never (ask|call|request|email)[^.]{0,22}(code|otp|passcode|pin|password|details)|לעולם לא נבקש[^.]{0,20}(קוד|סיסמה)|אל תשתף[^.]{0,12}(קוד|סיסמה)",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Internal damper - never shown to a user.',
        'evidence_he': 'מנגנון פנימי - לעולם לא מוצג למשתמש.'
    },
    'damper_otp_delivery': {
        'kind': 'damper',
        'weight': 0.0,
        'regex': r"(your |is your )?(verification|security|one[- ]time|login|access|2fa|two[- ]?factor)?\s?(code|otp|passcode)[:\s]+[a-z]?-?\d{3,}|\b[a-z]?-?\d{3,6}\s+is your\b|\bcode is[:\s]+\d{3,}|\buse\s+[a-z]?-?\d{3,}\s+to\s+(log|sign|finish|verify|complete|continue)|קוד.{0,8}(האימות|האבטחה|ההתחברות|החד[- ]?פעמי).{0,6}(שלך|הוא)",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Internal damper - never shown to a user.',
        'evidence_he': 'מנגנון פנימי - לעולם לא מוצג למשתמש.'
    },
    'damper_otp_theft_ask': {
        'kind': 'damper',
        'weight': 0.0,
        'regex': r"(read|tell|give|send|forward|repeat|provide)\s+(me|us|back)\b[^.]{0,15}(code|otp|passcode|pin)|what'?s the (\d[- ]?digit )?(code|otp)|(code|otp) (we|i) (just )?(sent|texted)[^.]{0,25}(to me|so (i|we)|to verify|to confirm|to cancel)|share (the|your) (code|otp)[^.]{0,10}(with (me|us)|now)|מסור.{0,10}(לי|לנו).{0,12}(הקוד|קוד)|תגיד.{0,10}(לי|לנו).{0,12}הקוד",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Internal damper - never shown to a user.',
        'evidence_he': 'מנגנון פנימי - לעולם לא מוצג למשתמש.'
    },
    'damper_prize_fee_demand': {
        'kind': 'damper',
        'weight': 0.0,
        'regex': r"\b(?:processing|release|releasing|claim(?:ing)?|handling|admin(?:istrative)?|clearance|delivery|courier|shipping|insurance|legal|transfer|customs|redemption)\s*(?:fee|charge|cost|payment|tax|duty|deposit)\b|\b(?:fee|charge|payment|tax|deposit)\b[^.]{0,20}\b(?:to|b4|before)\b[^.]{0,15}(?:claim|release|receive|collect|process|unlock)\b|\b(?:pay|send|transfer|wire|deposit|remit)\b[^.]{0,30}?\b(?:to|b4|before)\b[^.]{0,18}(?:claim|release|receive|collect|unlock|get your)\b|\b(?:bank\s*(?:account|details)|card\s*(?:details|number)|account\s*(?:number|details)|sort\s*code|routing\s*number|cvv|(?:full|personal|payment)\s*details)\b|\b(?:one[- ]time|verification|security|otp|pin)\s*(?:code|number|password)\b|\b09\d{6,}|\b087[0-6]\d{5,}|\bcost\s?\d+\s?p(?:pm|/?\s?min| ?per ?min)|\b(?:txt|text)\s+\w{2,15}\s+to\s+\d{4,6}\b|דמי\s?(?:טיפול|מימוש|שחרור|משלוח|עיבוד|רישום)|עמלה|פרטי\s?(?:אשראי|כרטיס|בנק|הבנק|חשבון|החשבון)",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Internal damper - never shown to a user.',
        'evidence_he': 'מנגנון פנימי - לעולם לא מוצג למשתמש.'
    },
    'damper_reader_directive': {
        'kind': 'damper',
        'weight': 0.0,
        'regex': r"\byou (?:need|have|must|should|gotta|are required|will need)(?: to)?\b[^.]{0,22}\b(?:pay|send|buy|purchase|verify|confirm|transfer|wire|deposit|call|dial|click|tap|install|share|provide|update|log ?in|sign ?in|activate)\b|\b(?:verify|confirm|update|activate|re-?activate|unlock|restore|validate|secure) your (?:account|identity|card|details|payment|bank|profile|wallet|info(?:rmation)?|billing|subscription|membership|plan)\b|\b(?:claim|collect|receive|redeem) your (?:refund|prize|reward|payment|package|parcel|delivery|money|compensation|winnings|inheritance|subsidy|grant)\b|\btell (?:you|u|them|him|her)\b[^.]{0,20}(?:to )?(?:pay|send|transfer|wire|deposit|buy|verify|confirm|call|click|install|share|move|give)\b|\b(?:pay|send|transfer|wire|deposit|verify|confirm|move|buy|call|click|re-?activate|unlock)\b[^.]{0,40}\bor (?:it|your|the|you|we|els)\b[^.]{0,25}\b(?:frozen|freeze|closed?|suspend|block|delet|lock|lose|charg|arrest|cancel|terminat|deactivat|expire)|\b(?:buy|buying|purchase|purchasing|get|grab|pick up|load|reload|obtain)\b[^.]{0,30}\b(?:gift ?cards?|vouchers?|prepaid|itunes|google ?play|steam cards?|amazon cards?|apple cards?|redeem codes?|redemption codes?)\b|\b(?:read|send|text|forward|give|share|tell|provide|repeat|confirm|enter|type)\b[^.]{0,20}(?:me |us |back |the |your |a |those )*(?:codes?|otps?|passcodes?|pins?|verification (?:code|number|passcode)|redemption codes?|one[- ]?time (?:code|password|passcode|pin))\b|\b(?:reply|send|share|give|provide|confirm|verify|enter|text|read)\b[^.]{0,25}\b(?:card number|cvv|card details|full card|account number|routing number|sort code|expiry|expiration|social security|ssn|pin number)\b|\b(?:zelle|venmo|cash ?app|paypal|western union|moneygram|wire|remit|transfer|send|deposit|move)\b[^.]{0,30}\b(?:\$|£|€|₪|\d+|dollars?|money|funds|cash|everything|balance|savings|shekels?)\b|\bmove\b[^.]{0,25}\bto (?:the |a |your |our )?(?:new |safe |secure |protected )?(?:wallet|account|address)\b|תעביר|תשלח|תאשר|תתקשר|תמסור|תלחץ|תשלם|תיכנס|תעדכן|תמלא|תספק|עליך ל|את צריכה ל|אתה צריך ל|תצטרך|(?<![א-ת])(?:שלח|קנה|תן|העבר|הזן|הורד|רשום|שלם|היכנס|הקלד)(?![א-ת])",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Internal damper - never shown to a user.',
        'evidence_he': 'מנגנון פנימי - לעולם לא מוצג למשתמש.'
    },
    'damper_report_narration': {
        'kind': 'damper',
        'weight': 0.0,
        'regex': r"\b(?:said|told|claimed|claiming|pretended|pretending|impersonated|impersonating|posed as|posing as|warned (?:me|us|her|him|them)|reported that)\b|\b(?:got|getting|received|had|answered)\b[^.]{0,12}\b(?:call|text|message|e-?mail|voicemail|dm)\b|\b(?:someone|somebody|a (?:guy|man|woman|caller|person|number)|this (?:guy|caller|person)|scammers?)\b[^.]{0,20}\b(?:call(?:ed|ing)?|text(?:ed|ing)?|phoned|messag(?:ed|ing)|claim(?:ed|ing)|pretend(?:ed|ing))\b|\bfake (?:cop|cops|police|policeman|officer|bank|caller|agent|number|text|message|e-?mail|website|link|site|rep|representative)\b|\bwas (?:called|phoned|texted|contacted|targeted|scammed|approached|messaged|e-?mailed)\b|\b(?:hung up|blocked (?:the|that|his|her|their) number|almost (?:got|been) scammed|nearly fell for|fell for (?:it|the)|lost \$?\d|reported (?:it|them|the (?:call|number|scam)))\b|\b(?:police|the ftc|the fbi|the irs|authorities|officials|watchdog|regulators?)\b[^.]{0,30}\b(?:scams?|frauds?|fraudsters?|impost[eo]rs?|phishing)\b|\b(?:rise|surge|increase|spike|wave|epidemic) (?:in|of) [^.]{0,20}?\b(?:scams?|frauds?|phishing)\b|\bnever (?:send|share|give|pay|provide|reveal|disclose|click|wire|transfer)\b|\b(?:do ?n'?t|do not|dont) (?:click|share|send|pay|wire|transfer|fall for)\b|\bwill never (?:ask|call|request|e-?mail|text|contact|phone)\b|\bis (?:this|that|it) (?:a |an )?(?:scam|real|legit|legitimate|fake|phishing|fraud|genuine|for real)\b|\bdoes (?:this|it) (?:look|seem|sound) (?:legit|real|fake|genuine|like a scam)\b|\bi think (?:this|it|that)\b[^.]{0,14}\b(?:scam|fake|phishing|fraud|phoney|phony)\b|\bshould i (?:worry|be worried|trust|be concerned)\b|סיפר|סיפרה|סיפרו|הזהיר|הזהירו|התחזה|התחזו|התחזתה|התקשר אלי|התקשרו אל|קיבלתי (?:שיחה|הודעה|מסרון|מייל)|קיבלה (?:שיחה|הודעה)|מישהו (?:התקשר|שלח|התחזה)|זו הונאה|זה הונאה|האם זה אמיתי|זה מכם\?|האם זה מכם|נראה לכם אמיתי|האם זו הונאה|אל תמסור|אל תלחץ|לעולם לא נבקש|היזהרו מ|תיזהרו מ",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Internal damper - never shown to a user.',
        'evidence_he': 'מנגנון פנימי - לעולם לא מוצג למשתמש.'
    },
    'damper_strong_distance': {
        'kind': 'damper',
        'weight': 0.0,
        'regex': r"\bnever (?:send|share|give|pay|provide|reveal|disclose|click|wire|transfer)\b|\b(?:do ?n'?t|do not|dont) (?:click|share|send|pay|wire|transfer|give)\b|\bwill never (?:ask|call|request|e-?mail|text|contact|phone)\b|אל תמסור|אל תלחץ|לעולם לא נבקש",
        'flags': ['i'],
        'target': 'raw',
        'heuristic': None,
        'params': None,
        'evidence_en': 'Internal damper - never shown to a user.',
        'evidence_he': 'מנגנון פנימי - לעולם לא מוצג למשתמש.'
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
    'il_official_domain': {
        'kind': 'url',
        'weight': 0.35,
        'regex': None,
        'flags': ['i'],
        'target': 'raw',
        'heuristic': 'brand_claims_il_body_but_link_not_il',
        'params': {
            'brands': {
                'israelpost': ['דואר ישראל', 'israel post', 'israelpost'],
                'taxauthority': ['רשות המסים', 'רשות המיסים', 'מס הכנסה', 'israel tax authority'],
                'bituachleumi': [
                    'ביטוח לאומי',
                    'בטוח לאומי',
                    'המוסד לביטוח לאומי',
                    'bituach leumi',
                    'bituah leumi'
                ],
                'kvish6': ['כביש 6', 'כביש שש', 'דרך ארץ', 'מנהרות הכרמל', 'kvish 6', 'highway 6'],
                'police': ['משטרת ישראל', 'המשטרה הישראלית', 'israel police'],
                'bank': [
                    'בנק לאומי',
                    'בנק הפועלים',
                    'בנק דיסקונט',
                    'בנק מזרחי',
                    'מזרחי טפחות',
                    'הבנק הבינלאומי',
                    'הבינלאומי',
                    'דיסקונט',
                    'ישראכרט',
                    'מקס',
                    'כאל',
                    'bank leumi',
                    'bank hapoalim',
                    'bank discount',
                    'mizrahi tefahot',
                    'isracard'
                ]
            },
            'trusted_suffixes': ['.gov.il', '.muni.il', '.idf.il', '.ac.il', '.co.il', '.org.il', '.net.il', '.il']
        },
        'evidence_en': 'Says it is from an official Israeli body, but the link does not go to an official .il address.',
        'evidence_he': 'מציג את עצמו כגוף רשמי ישראלי, אך הקישור אינו מוביל לכתובת רשמית בסיומת il.'
    },
    'il_tracking_format': {
        'kind': 'struct',
        'weight': 0.12,
        'regex': None,
        'flags': ['i'],
        'target': 'raw',
        'heuristic': 'il_parcel_claim_without_tracking_token',
        'params': {
            'brand_tokens': ['דואר ישראל', 'israel post', 'israelpost'],
            'delivery_tokens': [
                'חבילה',
                'חבילת',
                'חבילתך',
                'משלוח',
                'מרכז מיון',
                'דמי מכס',
                'parcel',
                'package',
                'shipment',
                'delivery'
            ],
            'tracking_len': 13,
            'requires_url': True
        },
        'evidence_en': 'Claims to be about an Israel Post parcel but has no valid 13-character tracking number.',
        'evidence_he': 'טוען שמדובר בחבילה של דואר ישראל אך אין בו מספר מעקב תקין באורך 13 תווים.'
    },
    'otp': {
        'kind': 'rail',
        'weight': 0.5,
        'regex': r"\b(?:read|tell|give|send|text|repeat|confirm|share|provide|enter|forward|verify|need|reply(?:\s+with)?)(?:\s+(?:me|us|back|to me|to us))?(?:\s+(?:the|your|a|that|those))?(?:\s+[\w-]+){0,3}?\s+(?:(?:(?:verification|security|login|access|one[- ]?time|2fa|two[- ]?factor|auth(?:entication)?|otp)[- ]?)?(?:codes?|otps?|passcodes?)|(?:verification|security|login|one[- ]?time|2fa|two[- ]?factor)[- ]?pins?|one[- ]?time (?:code|pin|password|passcode)|verification (?:code|pin|number|text)|(?:\d|two|three|four|five|six|seven|eight|nine|ten)[\s-]?digit(?:s)?(?:\s+(?:code|otp|pin|passcode|number))?)\b|\b(?:one[- ]?time (?:code|passcode|pin)|verification (?:code|text)|2fa code|authenticat(?:ion|or) code|security code|otps?|passcodes?)(?:\s+[\w-]+){0,4}?\s+(?:send|read|give|text|forward|repeat|share)(?:\s+(?:it|them|that))(?:\s+back)?(?:\s+(?:to me|to us))?\b|\b(?:one[- ]?time (?:code|passcode|pin)|verification (?:code|text)|2fa code|authenticat(?:ion|or) code|security code|otps?|passcodes?)(?:\s+[\w-]+){0,5}?\s+(?:read|tell|give|send|text|repeat|confirm|share)(?:\s+(?:me|us))?(?:\s+(?:the|those|that))?\s+(?:numbers?|digits)\b|מסור.{0,12}(קוד|סיסמה)|שלח.{0,12}(קוד|סיסמה)|הזן.{0,12}(קוד|סיסמה)|תגיד.{0,12}הקוד",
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
    'sms_sender_id_untrust': {
        'kind': 'struct',
        'weight': 0.0,
        'regex': None,
        'flags': ['i'],
        'target': 'raw',
        'heuristic': 'sender_display_name_is_not_authoritative',
        'params': {
            'may_reduce_risk': False,
            'spoofable_channels': ['text', 'call', 'email']
        },
        'evidence_en': 'The sender name shown on a text can be faked, so it is not treated as proof of who sent it.',
        'evidence_he': 'שם השולח שמוצג בהודעה ניתן לזיוף, ולכן אינו נחשב הוכחה לזהות השולח.'
    },
    'trusted_senders': {
        'kind': 'struct',
        'weight': 0.0,
        'regex': None,
        'flags': ['i'],
        'target': 'raw',
        'heuristic': 'email_registrable_domain_on_trusted_allowlist',
        'params': {
            'channel': 'email',
            'domains': [
                'linkedin.com',
                'indeed.com',
                'glassdoor.com',
                'ziprecruiter.com',
                'gov.il',
                'israelpost.co.il',
                'leumi.co.il',
                'bankhapoalim.co.il'
            ]
        },
        'evidence_en': 'Comes from a verified, well-known sender domain, so ordinary wording is not treated as a scam on its own.',
        'evidence_he': 'מגיע מדומיין שולח מוכר ומאומת, ולכן ניסוח רגיל אינו נחשב הונאה בפני עצמו.'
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
    'coinbase',
    'israelpost',
    'bituachleumi',
    'isracard'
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
    'ezpass',
    'isracard'
]

# ---- host DATA lists (D-07, Phase 5 URL threat-intelligence) --------------
# feed_intel.py reads these to bound a feed-cache hit BEFORE it becomes a Signal
# (URL-03): SHARED_HOSTS discounts a hit on a shortener/CDN/shared host by
# feed_sharedhost_cap; HIGH_TRUST_ALLOWLIST suppresses a hit on a major trusted
# domain entirely. DATA so the on-device JS engine caps/suppresses the same way
# (DATA-05) — edit detection-data/indicators.yaml, never this file.
SHARED_HOSTS = [
    'bit.ly',
    'tinyurl.com',
    't.co',
    'goo.gl',
    'ow.ly',
    'is.gd',
    'buff.ly',
    'rebrand.ly',
    'cutt.ly',
    'shorturl.at',
    'tiny.cc',
    'rb.gy',
    'pages.dev',
    'web.app',
    'firebaseapp.com',
    'github.io',
    'blogspot.com',
    'wordpress.com',
    'weebly.com',
    'netlify.app',
    'vercel.app',
    'herokuapp.com',
    'glitch.me',
    'repl.co',
    'ngrok.io',
    'sites.google.com',
    'storage.googleapis.com',
    's3.amazonaws.com',
    'azurewebsites.net'
]

HIGH_TRUST_ALLOWLIST = [
    'google.com',
    'microsoft.com',
    'apple.com',
    'amazon.com',
    'paypal.com',
    'facebook.com',
    'cloudflare.com',
    'github.com',
    'wikipedia.org',
    'gov.il'
]

# BARE_HOST_TLDS (FIX-7): the TLDs under which url_intel reads a SCHEMELESS host
# in running text as a link. NOT the Public Suffix List and not the IANA root
# zone — an unlisted TLD just means the bare host is not extracted, which is the
# pre-FIX-7 behaviour, so a stale list degrades to the status quo, never to a
# false alarm. Shared with the JS engine so the phone reads links the same way.
BARE_HOST_TLDS = [
    'com',
    'org',
    'net',
    'edu',
    'gov',
    'mil',
    'int',
    'info',
    'biz',
    'name',
    'pro',
    'mobi',
    'co',
    'zip',
    'mov',
    'xyz',
    'top',
    'club',
    'click',
    'link',
    'live',
    'cam',
    'rest',
    'country',
    'kim',
    'work',
    'gq',
    'cf',
    'ml',
    'tk',
    'ga',
    'app',
    'dev',
    'page',
    'site',
    'online',
    'store',
    'shop',
    'cloud',
    'tech',
    'space',
    'website',
    'digital',
    'agency',
    'email',
    'support',
    'help',
    'services',
    'security',
    'systems',
    'solutions',
    'network',
    'company',
    'group',
    'center',
    'world',
    'today',
    'life',
    'news',
    'media',
    'finance',
    'capital',
    'credit',
    'cash',
    'money',
    'bank',
    'insurance',
    'loan',
    'care',
    'health',
    'legal',
    'vip',
    'buzz',
    'icu',
    'fit',
    'host',
    'wiki',
    'blog',
    'shopping',
    'delivery',
    'il',
    'uk',
    'de',
    'fr',
    'es',
    'nl',
    'pl',
    'se',
    'dk',
    'fi',
    'cz',
    'gr',
    'pt',
    'ie',
    'ch',
    'ru',
    'ua',
    'tr',
    'cn',
    'jp',
    'kr',
    'hk',
    'tw',
    'sg',
    'au',
    'nz',
    'ca',
    'mx',
    'br',
    'ar',
    'cl',
    'za',
    'eg',
    'sa',
    'ae'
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

HEBREW_FINAL_FORM = {
    "\u05da": 'כ',
    "\u05dd": 'מ',
    "\u05df": 'נ',
    "\u05e3": 'פ',
    "\u05e5": 'צ',
}

TRANSLIT = {}

# ---- convenience lookups -------------------------------------------------
FAMILY_BY_ID = {f["id"]: f for f in FAMILIES}
CATEGORIES = [
    'account_takeover',
    'advance_fee',
    'crypto',
    'deception',
    'employment',
    'extortion',
    'impersonation',
    'investment',
    'malware',
    'marketplace',
    'romance'
]


def eras_span() -> tuple[int, int]:
    """(earliest first_seen, current year) — the "30 years of scams" view."""
    from datetime import date
    years = [f["era"][0] for f in FAMILIES]
    return (min(years), date.today().year)
