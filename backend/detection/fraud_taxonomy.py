"""FraudSafe fraud taxonomy — a knowledge base of scam families spanning ~30 years.

This is the substantive "memory" of the detection engine: the recurring scam
archetypes from the mid-1990s (advance-fee letters, fax/email lottery wins)
through to 2020s AI voice clones, pig-butchering crypto, and QR "quishing".

Each family is data, not code — the engine (engine.py) scores messages against
these patterns and the adaptive layer (adaptive.py) extends them at runtime as
new campaigns are reported. Adding a family or a locale is a data edit here, not
an engine change (see the Technical Architecture doc, "data-driven rules").

Field guide for each family:
  id            stable slug (used in verdicts, telemetry, learned weights)
  name          human label
  category      grouping (impersonation, advance_fee, romance, investment, ...)
  era           (first_seen_year, still_active_bool) — for the "30 years" view
  channels      where it typically arrives
  base_weight   how strongly a solid match implies fraud (0..1)
  patterns      regexes; each hit contributes evidence
  payment_rails the "how they take the money" tells (also strong signals)
  tactics       social-engineering levers it leans on
  action        the recommended-action key the engine maps to
  explain_en/he one calm, plain-language sentence
"""
from __future__ import annotations

# Cross-cutting money-movement tells. Almost every scam ends at one of these;
# their presence sharply raises confidence regardless of family.
PAYMENT_RAILS = {
    # NOTE: "card"/"code" need an optional trailing "s" INSIDE the boundary —
    # \bgift ?card\b does not match "gift cards" (the plural's "s" blocks \b).
    "gift_card": r"\b(gift ?cards?|itunes|google play|steam cards?|amazon cards?|voucher codes?|redeem codes?)\b|כרטיס(י|ים)?\s?(מתנה|גוגל|אמזון|נטענ)|גוגל\s?פליי|קוד\s?מימוש",
    "wire": r"\b(wire transfer|western union|moneygram|bank transfer|swift|iban|routing number|sort code)\b"
            r"|\bwire\s+(the\s+|your\s+)?(balance|funds|money|payment)\b"
            r"|\b(transfer|move|send)\s+(the\s+|your\s+)?(balance|funds|money|savings|payment)\s+(to|via|now|today)\b",
    "crypto": r"\b(bitcoin|btc|ethereum|eth|usdt|tether|crypto|wallet address|binance|coinbase|metamask|seed phrase)\b",
    # "bit" (the Israeli payment app) is matched only as the Hebrew ביט (with an
    # optional ב/ל/מ prefix, e.g. בביט "in Bit") or with explicit app context —
    # the bare English word "bit" is far too common.
    "p2p_app": r"\b(zelle|venmo|cash ?app|paypal friends|revolut|paybox|bit app|e[- ]?transfers?|interac|email money transfer)\b|(?<![א-ת])[בלמ]?ביט(?![א-ת])",
    "prepaid": r"\b(prepaid|reload|greendot|paysafe|steam wallet)\b",
    "bank_details": r"\b(account number|card number|cvv|full card details|card details|expiry date|"
                    r"online banking (password|login|credentials|details)|banking (password|credentials))\b",
    # OTP THEFT = a request to REVEAL/enter a one-time code, not the informational
    # delivery of one. "Your verification code is 481920" (legit inbound OTP) must
    # NOT match; "read/send/reply me the code" (scam) must. Solicitation verb req'd.
    "otp": (r"\b(send|share|give|read|tell|provide|confirm|enter|forward|verify|need|repeat|reply(\s+with)?)"
            r"(\s+me|\s+us)?(\s+the|\s+your|\s+a)?(\s+[\w-]+){0,3}?"
            r"\s+(codes?|otp|passcodes?|pins?)\b"
            r"|מסור.{0,12}(קוד|סיסמה)|שלח.{0,12}(קוד|סיסמה)|הזן.{0,12}(קוד|סיסמה)|תגיד.{0,12}הקוד"),
    # Credential harvest = asking you to REVEAL a password/login (not "enter it on
    # your login screen", which is legitimate UI language — reveal verbs only).
    "credential_harvest": (r"\b(send|share|give|tell|forward|provide|read)(\s+me|\s+us)?(\s+your|\s+the)?"
            r"(\s+[\w-]+){0,2}?\s+(passwords?|logins?|usernames?|passphrases?|credentials?)\b"
            r"|מסור.{0,12}(סיסמה|שם משתמש|פרטי התחברות)|שלח.{0,12}(סיסמה|פרטי התחברות)"),
    # "screen share" AND the more natural "share your screen" (reversed order).
    # Tool list covers the current scammer favourites, not just the classics.
    "remote_access": r"\b(anydesk|teamviewer|ultraviewer|rustdesk|supremo|splashtop|zoho assist|"
                     r"screen ?connect|connectwise|logmein|goto ?assist|"
                     r"remote (access|desktop|support)|quick assist|screen ?share|share (your |the )?screen)\b",
    # Old-style UK premium-rate ("PRS") smishing: a call to a 09xx/0871 number or
    # an explicit per-minute cost is itself the money-movement tell — the "payment"
    # is billed straight to the victim's phone bill, no card or link needed.
    "premium_rate_call": r"\bcall\s?0?9(0|6)\d{7,8}\b|\b0?871\d{7}\b|\bcost\s?\d+p\s?(/|per)\s?min(ute)?s?\b",
}

# Social-engineering levers (Cialdini-style) scored independently of family.
TACTIC_SIGNALS = {
    "urgency": (r"\b(urgent|immediately|right away|within \d+ (min|hour|day)|act now|expires?|expiring|"
                r"last (chance|warning)|final notice|deadline|today only|24 hours|48 hours|suspend(ed|ing)?)\b", 0.28,
                "It pressures you to act fast so you won't stop to think.",
                "זה לוחץ עליך לפעול מהר כדי שלא תעצור לחשוב."),
    "authority": (r"\b(official|government|federal|irs|hmrc|police|court|legal action|law enforcement|"
                  r"tax office|social security|immigration|customs|the bank'?s? (security|fraud) team)\b", 0.22,
                  "It leans on an authority's name to make you comply.",
                  "זה נשען על שם של רשות כדי לגרום לך לציית."),
    "secrecy": (r"\b(don'?t tell|keep (this|it) (secret|confidential|between us)|do not (share|discuss|mention)|"
                r"stay on the (phone|line)|don'?t hang up|don'?t contact)\b", 0.30,
                "It tells you to keep it secret and stay isolated — so no one warns you.",
                "זה אומר לך לשמור בסוד ולהישאר מבודד — כדי שאף אחד לא יזהיר אותך."),
    "scarcity": (r"\b(limited (time|offer|slots)|only \d+ left|exclusive|selected|lucky (winner|few)|while stocks last)\b", 0.18,
                 "It manufactures scarcity to rush your decision.",
                 "זה ממציא מחסור כדי לזרז את ההחלטה שלך."),
    "fear": (r"\b(arrest(ed)?|warrant|lawsuit|penalt|fine|deport|account (closed|frozen|blocked)|"
             r"legal (action|consequences)|criminal|owe|debt)\b", 0.24,
             "It uses fear of loss or punishment to override your judgement.",
             "זה משתמש בפחד מהפסד או עונש כדי לעקוף את שיקול הדעת שלך."),
    "reward": (r"\b(you('?ve| have) (won|been selected)|congratulations|prize|reward|refund|compensation|"
               r"inheritance|grant|free (gift|money|iphone|vacation))\b", 0.20,
               "It dangles a reward you never earned to draw you in.",
               "זה מנופף בפרס שמעולם לא הרווחת כדי למשוך אותך."),
    "trust_build": (r"\b(i love you|my dear|soulmate|god ?bless|dear (beloved|friend)|trust me|we have a connection)\b", 0.18,
                    "It builds false intimacy or trust before the ask.",
                    "זה בונה אינטימיות או אמון מזויפים לפני הבקשה."),
    "platform_switch": (r"\b((message|contact|chat with|add) me on (whatsapp|telegram|signal|viber)|"
                        r"(move|continue|let'?s talk) (this |our )?(chat |conversation )?(to|on) (whatsapp|telegram|signal)|"
                        r"my (whatsapp|telegram) (number|id) is)\b|"
                        r"(עבור|נמשיך|תכתוב לי) ב?(וואטסאפ|טלגרם)", 0.30,
                        "It pushes the conversation onto WhatsApp/Telegram — off the platform that could protect or ban them.",
                        "זה דוחף את השיחה לוואטסאפ/טלגרם — הרחק מהפלטפורמה שיכולה להגן עליך או לחסום אותם."),
}

# ---- The families ---------------------------------------------------------
FAMILIES = [
    {
        "id": "advance_fee_419", "name": "Advance-fee / 'Nigerian prince'",
        "category": "advance_fee", "era": (1994, True), "channels": ["email"],
        "base_weight": 0.55,
        "patterns": [r"\b(next of kin|beneficiary|dormant account|late (mr|mrs|dr)|deceased client|"
                     r"transfer.{0,20}(fund|sum)|million (usd|dollars|pounds)|barrister|attorney to the late|"
                     r"business proposal|100%\s*(risk[- ]?free|confidential)|reconfirm your)\b",
                     r"\b(honou?rable|God[- ]fearing|assist me to (transfer|move)|percentage for your assistance)\b"],
        "payment_rails": ["wire"], "tactics": ["reward", "secrecy", "trust_build"],
        "action": "payment_redirection",
        "explain_en": "A stranger offers you a share of a huge sum if you help move money — the classic advance-fee scam. There is no money.",
        "explain_he": "זר מציע לך חלק מסכום ענק אם תעזור להעביר כסף — הונאת התשלום-מראש הקלאסית. אין כסף.",
    },
    {
        "id": "lottery_prize", "name": "Lottery / prize win",
        "category": "advance_fee", "era": (1995, True), "channels": ["email", "text", "call"],
        "base_weight": 0.5,
        # D-07: the trailing boundary after זכית must be the explicit Hebrew form.
        # An ASCII \b there is Unicode-aware in Python (so it correctly refuses to
        # match inside זכיתי) but ASCII-only in JS, where every Hebrew letter is a
        # NON-word character — so the boundary inverts and fires mid-word. Same
        # source, two different meanings, no error anywhere. See tools/compile_detection.py.
        "patterns": [r"\b(you('?ve| have) won|winning notification|lucky winner|claim your (prize|winnings|reward)|"
                     r"lottery|sweepstake|raffle|ballot|promo(tion)? draw|microsoft award|coca[- ]?cola award)\b",
                     r"\b(processing fee|release fee|claim fee|handling charge) .{0,20}(prize|winnings)\b",
                     r"זכית(?![א-ת])|זכייה|הגרלה|פרס.{0,10}(כספי|גדול)?|ממש את הפרס|דמי\s?(טיפול|מימוש|שחרור).{0,15}(פרס|זכייה)?"],
        "payment_rails": ["gift_card", "wire", "prepaid"], "tactics": ["reward", "urgency"],
        "action": "lottery_prize",
        "explain_en": "It says you won a lottery or prize you never entered, then asks for a fee to release it. You can't win what you never entered.",
        "explain_he": "זה אומר שזכית בהגרלה או בפרס שמעולם לא נרשמת אליהם, ואז מבקש עמלה לשחרור. אי אפשר לזכות במה שלא נרשמת אליו.",
    },
    {
        "id": "premium_rate_smishing", "name": "Premium-rate 'claim your prize' text",
        "category": "advance_fee", "era": (2003, True), "channels": ["text"],
        "base_weight": 0.4,
        # The classic 2000s-2010s UK competition/PRS smishing text: a vague prize
        # or "account statement" plus a reply/call mechanism that bills the victim's
        # phone. Generic hooks (not the exact wording of any one text) so this
        # covers the whole family, not just a memorized sample.
        "patterns": [r"\b(txt|text) [a-z]{2,10} to \d{4,6}\b",
                     r"\bcall\s?0?9(0|6)\d{7,8}\b",
                     r"\bcost\s?\d+p\s?(/|per)\s?min(ute)?s?\b",
                     r"\b(account statement|un-?redeemed points)\b.{0,80}\bidentifier code\b",
                     r"\b(special|exclusive|free) (prize|gift|cinema pass|membership)\b.{0,40}\bcall\b"],
        "payment_rails": ["premium_rate_call"], "tactics": ["reward", "urgency", "scarcity"],
        "action": "lottery_prize",
        "explain_en": "It offers a prize, then tells you to call or text a special number. That number charges you a lot, just for answering.",
        "explain_he": "זה מנופף בפרס או 'תגמול חשבון' ודוחף אותך להתקשר או לשלוח הודעה למספר יקר במיוחד — אתה מחויב רק על התגובה.",
    },
    {
        "id": "phishing_bank", "name": "Bank / account phishing",
        "category": "impersonation", "era": (1996, True), "channels": ["email", "text"],
        "base_weight": 0.45,
        # "secure your account" alone is too generic — a real self-service notice
        # ("if you didn't do this, secure your account from the Settings menu")
        # says it too. Only trip on it alongside a link/urgent call-to-action.
        "patterns": [r"\b(verify your (account|identity|details)|confirm your (password|login|account|identity|details)|"
                     r"account (has been )?(locked|suspended|limited|on hold|restricted)|unusual (activity|sign[- ]?in|login)|"
                     r"update your (details|information|payment|card|payment method)|re[- ]?activate|"
                     r"log ?in to (verify|confirm))\b",
                     r"secure your account.{0,35}(here|now|immediately|http|www\.|link|click|tap)",
                     r"זוהתה כניסה חשודה|אמת את (זהותך|חשבונך|פרטיך)|חשבונך (ננעל|הוגבל|הושעה)|"
                     r"עדכן את פרטי (הכרטיס|התשלום|החשבון)"],
        "payment_rails": ["bank_details", "otp"], "tactics": ["authority", "urgency", "fear"],
        "action": "impersonation:bank",
        "explain_en": "It pretends to be your bank and pushes you to 'verify' or 'unlock' your account via a link. Banks never do this.",
        "explain_he": "זה מתחזה לבנק שלך ודוחף אותך 'לאמת' או 'לשחרר' את החשבון דרך קישור. בנקים לעולם לא עושים זאת.",
    },
    {
        "id": "smishing_delivery", "name": "Fake parcel / delivery",
        "category": "impersonation", "era": (2013, True), "channels": ["text"],
        "base_weight": 0.42,
        # A bare "your package was delivered" is a legit notice — require the
        # scam context (a fee, a link, held/reschedule) near the parcel word.
        "patterns": [r"\b(parcel|package|shipment|delivery|courier)\b.{0,45}"
                     r"(fee|pay\b|charge|customs|held|re[- ]?deliver|re[- ]?schedul|"
                     r"verify|confirm|incomplete|invalid|https?://|bit\.ly|update your)",
                     r"\b(re[- ]?schedule delivery|redelivery|held at (our )?(depot|warehouse|customs)|"
                     r"address (is )?(incomplete|invalid)|(customs|shipping|redelivery|service) (fee|charge))\b",
                     r"\b(royal mail|usps|fedex|ups|dhl|an post|evri|hermes|dpd)\b.{0,40}(fee|pay|link|track|deliver)"],
        "payment_rails": ["bank_details", "p2p_app"], "tactics": ["urgency", "reward"],
        "action": "delivery_parcel",
        "explain_en": "A fake delivery text asks for a small fee or your details to free a parcel. It is one of the most common scams today.",
        "explain_he": "הודעת משלוח מזויפת מבקשת עמלה קטנה או את הפרטים שלך כדי 'לשחרר' חבילה — מהודעות ההונאה הנפוצות ביותר כיום.",
    },
    {
        "id": "gov_impersonation_tax", "name": "Tax / government impersonation",
        "category": "impersonation", "era": (2000, True), "channels": ["call", "text", "email"],
        "base_weight": 0.48,
        # Require a THREAT/PAYMENT context — a bare "HMRC: your return was received,
        # no action needed" (legitimate) must not trip the family.
        "patterns": [r"\b(arrest warrant|court (summons|order)|deportation|outstanding (tax|fine|debt))\b",
                     r"\b(irs|hmrc|tax office|social security|national insurance|customs|benefits? office)\b"
                     r".{0,45}(pay|owe|fine|penalt|arrest|warrant|immediately|press \d|verify|click|"
                     r"suspend|legal action|gift ?card|back tax)",
                     # Jury-duty shakedown: a bare "you have jury duty" reminder is
                     # legitimate — only the missed-appearance/bond framing is the scam.
                     r"\b((missed|failed to (appear|report) for) jury (duty|service)|bench warrant|"
                     r"failure to appear.{0,30}(warrant|fine|bond))\b",
                     # "Your identity was used in a crime" opener (money-laundering /
                     # phantom-hacker style cases built on panic about YOUR name).
                     r"\byour (identity|ssn|social security number|id number?) (was|has been) "
                     r"(used|linked|involved|compromised) in\b"],
        "payment_rails": ["gift_card", "wire", "crypto", "prepaid"], "tactics": ["authority", "fear", "urgency"],
        "action": "impersonation:government",
        "explain_en": "It pretends to be the tax office. It threatens a fine or arrest unless you pay now. Real offices never do this.",
        "explain_he": "זה מתחזה לרשות מס או גוף ממשלתי ומאיים בקנסות או מעצר אם לא תשלם עכשיו. רשויות לעולם לא דורשות תשלום כך.",
    },
    {
        "id": "tech_support", "name": "Tech-support scam",
        "category": "impersonation", "era": (2008, True), "channels": ["call", "email", "web"],
        "base_weight": 0.5,
        "patterns": [r"\b(microsoft|windows|apple) (support|security|technician|team)\b",
                     r"\b(your (computer|device|pc) (is|has been) (infected|hacked|compromised|at risk)|"
                     r"virus detected|suspicious activity on your (device|computer)|error codes?|"
                     r"call (this|the) number (now|immediately|urgently|to (cancel|fix|verify|refund))|"
                     r"your subscription .{0,20}(renew(ed|s|al)?|auto[- ]?renew(ed|s|al)?|charged))\b"],
        "payment_rails": ["remote_access", "gift_card", "bank_details"], "tactics": ["fear", "authority", "urgency"],
        "action": "remote_access",
        "explain_en": "It claims your device is infected and wants you to call, install remote-access software, or pay. Real tech firms don't cold-contact you.",
        "explain_he": "זה טוען שהמכשיר שלך נגוע ורוצה שתתקשר, תתקין תוכנת גישה מרחוק או תשלם. חברות טכנולוגיה אמיתיות לא יוצרות קשר יזום.",
    },
    {
        "id": "romance", "name": "Romance scam",
        "category": "romance", "era": (2000, True), "channels": ["dm", "email", "text"],
        "base_weight": 0.4,
        "patterns": [r"\b(i love you|my love|my dear|soulmate|never felt this way|we have a connection|"
                     r"can'?t (video ?call|meet)|stuck (abroad|overseas)|on an? (oil rig|deployment|mission)|"
                     r"widow(er)?|army (general|doctor)|need (money|help) to (come|travel|clear customs))\b"],
        "payment_rails": ["gift_card", "crypto", "wire", "p2p_app"], "tactics": ["trust_build", "reward"],
        "action": "romance",
        "explain_en": "Someone builds a romance online, then invents an emergency needing money. Genuine partners you've never met don't ask for cash.",
        "explain_he": "מישהו בונה קשר רומנטי אונליין, ואז ממציא מקרה חירום שדורש כסף. בני זוג אמיתיים שמעולם לא פגשת לא מבקשים מזומן.",
    },
    {
        "id": "pig_butchering", "name": "Pig-butchering / crypto romance-investment",
        "category": "investment", "era": (2019, True), "channels": ["dm", "text"],
        "base_weight": 0.5,
        "patterns": [r"\b(wrong number|is this (still )?\w+\?|sorry to bother)\b",
                     r"\b(guaranteed (returns?|profit)|\d+% (daily|weekly|monthly|return)|"
                     r"my (uncle|mentor|teacher) (in|is a) (crypto|trading|finance)|"
                     r"exclusive (trading|investment) (platform|signal|group)|"
                     r"withdraw your profit|small (deposit|fee) to (unlock|withdraw))\b"],
        "payment_rails": ["crypto", "p2p_app"], "tactics": ["trust_build", "reward", "scarcity"],
        "action": "payment_redirection",
        "explain_en": "A friendly 'wrong number' chat slowly leads you to a fake crypto app. It shows fake profits you can never take out.",
        "explain_he": "צ'אט ידידותי של 'טעות במספר' מנווט אותך לאט לעבר אפליקציית השקעות קריפטו מזויפת שמציגה רווחים מזויפים שלעולם לא תוכל למשוך.",
    },
    {
        "id": "investment_ponzi", "name": "Investment / Ponzi / HYIP",
        "category": "investment", "era": (1996, True), "channels": ["email", "dm", "web"],
        "base_weight": 0.45,
        "patterns": [r"\b(high[- ]?yield|guaranteed (returns?|income|profit)|risk[- ]?free (investment|profit)|"
                     r"double your (money|investment)|\d+% (guaranteed|per (day|week|month)|daily|weekly|monthly)|"
                     r"passive income|forex signals?|binary options|get rich|financial freedom)\b",
                     # The WhatsApp/Telegram "VIP stock group" wave: an unsolicited
                     # invite to a private trading group run by a "professor" whose
                     # assistant adds you. Ordinary group invites don't match.
                     r"\b(vip|exclusive|private) (stock|share|trading|investment|crypto|wealth|signal)s?[^.]{0,20}(group|channel|community|class)\b",
                     r"\b(professor|mentor|analyst)'?s? [^.]{0,15}assistant\b"],
        "payment_rails": ["crypto", "wire", "p2p_app"], "tactics": ["reward", "scarcity", "trust_build"],
        "action": "payment_redirection",
        "explain_en": "It promises guaranteed or unrealistic returns. Real investments can't guarantee profit; this is how Ponzi and 'get-rich' scams hook people.",
        "explain_he": "זה מבטיח תשואות מובטחות או לא ריאליות. השקעות אמיתיות לא יכולות להבטיח רווח; כך הונאות פונזי ו'להתעשר מהר' לוכדות אנשים.",
    },
    {
        "id": "crypto_giveaway", "name": "Crypto giveaway / impersonation",
        "category": "investment", "era": (2018, True), "channels": ["dm", "web", "email"],
        "base_weight": 0.5,
        "patterns": [r"\b(send \d+ (btc|eth|usdt) .{0,15}(receive|get back) \d+|"
                     r"(elon|musk|tesla|binance|coinbase) .{0,15}(giveaway|airdrop|double)|"
                     r"claim your (airdrop|tokens?|free crypto)|connect your wallet to (claim|verify)|"
                     r"seed phrase|recovery phrase)\b"],
        "payment_rails": ["crypto"], "tactics": ["reward", "authority", "urgency"],
        "action": "payment_redirection",
        "explain_en": "It impersonates a celebrity or exchange promising to double any crypto you send, or asks for your wallet/seed phrase. Both drain your funds.",
        "explain_he": "זה מתחזה לסלב או בורסה ומבטיח להכפיל כל קריפטו שתשלח, או מבקש את הארנק/משפט השחזור שלך. שניהם מרוקנים את הכספים שלך.",
    },
    {
        "id": "bec_invoice", "name": "Business email compromise / invoice fraud",
        "category": "impersonation", "era": (2013, True), "channels": ["email"],
        "base_weight": 0.5,
        "patterns": [r"\b(change (of )?bank (details|account)|updated (banking|payment) (details|information)|"
                     r"new (account|beneficiary) details|remit(tance)? to|kindly (process|arrange) (the )?payment|"
                     r"outstanding invoice|wire the (funds|payment)|are you (at your desk|available)\?)\b",
                     r"\b(ceo|cfo|director|managing director)\b.{0,40}(urgent|confidential|payment|transfer|gift ?card)",
                     # Payroll diversion: "update MY direct deposit" (first person, an
                     # imposter emailing payroll). "Review YOUR direct deposit in the
                     # portal" is normal HR language and must not match.
                     r"\b(update|change) my direct deposit\b"],
        "payment_rails": ["wire", "bank_details", "gift_card"], "tactics": ["authority", "urgency", "secrecy"],
        "action": "payment_redirection",
        "explain_en": "It poses as a boss or supplier asking to redirect a payment or 'update' bank details — business email compromise. Verify by phone on a known number.",
        "explain_he": "זה מתחזה לבוס או ספק ומבקש להפנות תשלום או 'לעדכן' פרטי בנק — פריצה לדוא\"ל עסקי. אמת בטלפון במספר מוכר.",
    },
    {
        "id": "family_emergency", "name": "Grandparent / family emergency",
        "category": "impersonation", "era": (2008, True), "channels": ["call", "text"],
        "base_weight": 0.45,
        "patterns": [r"\b(grandma|grandpa|nan|mum|mom|dad)\b.{0,30}(it'?s me|new number|in trouble|accident|"
                     r"arrested|hospital|bail|need money|don'?t tell)\b",
                     # the caller identifying THEMSELVES as the relative ("it's your grandson")
                     r"\b(it'?s|this is) your (grandson|granddaughter|grandchild|son|daughter|niece|nephew)\b",
                     r"\b(i (lost|broke|dropped) my phone|my phone (broke|is broken|got (broken|damaged)|died)|"
                     r"this is my (new|temporary) number|save my new number|"
                     r"(texting|messaging|writing)( you)? from a friend'?s phone|using a friend'?s phone|"
                     r"borrowed (a |someone'?s )?phone|"
                     r"i'?m in (trouble|jail|hospital)|need (money|help) (urgently|right now))\b",
                     # Hebrew: a family word AND a trouble/money cue must BOTH be present
                     # somewhere in the message (either order) — not "אמא" alone, which
                     # appears in countless ordinary texts ("Hi mom, running late").
                     r"(?=.*(סבתא|סבא|אמא|אבא))(?=.*(זה אני|זו אני|מספר חדש|בצרה|תאונה|בבית חולים|"
                     r"איבדתי את הטלפון|נשבר לי הטלפון|כסף|₪|דחוף))",
                     r"אני בצרה|(שלחי|שלח|תשלח|שתעבירי|תעביר).{0,15}(כסף|קודים|₪)"],
        "payment_rails": ["gift_card", "wire", "p2p_app"], "tactics": ["fear", "urgency", "secrecy", "trust_build"],
        "action": "impersonation:bank",
        "explain_en": "Someone claims to be a relative in trouble on a 'new number' needing money fast and secretly. Call your family member on their real number to check.",
        "explain_he": "מישהו טוען שהוא קרוב משפחה בצרה מ'מספר חדש' שזקוק לכסף מהר ובסתר. התקשר לבן המשפחה במספר האמיתי שלו כדי לבדוק.",
    },
    {
        "id": "otp_social_eng", "name": "One-time-code / OTP theft",
        "category": "account_takeover", "era": (2015, True), "channels": ["call", "text"],
        "base_weight": 0.55,
        "patterns": [r"\b(read (out|me)?.{0,20}code|share (the|your) code|what('?s| is) the code|"
                     r"tell me the.{0,15}code|confirm the code (we|i) (sent|texted)|the code (we|i) (just )?(sent|texted)|"
                     r"do not share this code with anyone .{0,30}(unless|but))\b"],
        "payment_rails": ["otp"], "tactics": ["authority", "urgency", "secrecy"],
        "action": "credential_otp",
        "explain_en": "It asks you to read out a one-time code — the key to your account. No genuine staff will ever ask for it; sharing it hands over your account.",
        "explain_he": "זה מבקש שתקריא קוד חד-פעמי — המפתח לחשבון שלך. אף גורם אמיתי לא יבקש זאת; שיתוף מוסר את החשבון שלך.",
    },
    {
        "id": "sim_swap", "name": "SIM-swap social engineering",
        "category": "account_takeover", "era": (2017, True), "channels": ["call", "text"],
        "base_weight": 0.4,
        "patterns": [r"\b(port(ing)? your number|sim (swap|replacement|card)|upgrade your sim|"
                     r"activate (your )?(new|e)?sim|network upgrade requires|your number will be (deactivated|ported))\b"],
        "payment_rails": ["otp", "bank_details"], "tactics": ["authority", "urgency"],
        "action": "credential_otp",
        "explain_en": "It tries to move your phone number to a new SIM card. Then they can steal the codes that are sent to you.",
        "explain_he": "זה מנסה לגרום לך לאשר העברת מספר הטלפון לסים חדש — החלפת סים שמאפשרת להם ליירט את הקודים שלך.",
    },
    {
        "id": "sextortion", "name": "Sextortion / blackmail",
        "category": "extortion", "era": (2014, True), "channels": ["email", "dm"],
        "base_weight": 0.5,
        "patterns": [r"\b(i (have|recorded|filmed) .{0,20}(video|footage|webcam)|i know your password|"
                     r"i('?ve| have) been watching|"
                     # teen-targeted variants pay via apps/cards, not just bitcoin
                     r"pay .{0,15}(bitcoin|btc|cash ?app|venmo|zelle|gift ?cards?) .{0,15}(or|otherwise|in \d+)|"
                     r"i will (send|leak|expose|release|post|share) .{0,30}(to (all )?your (contacts|friends|family|followers)|video|school)|"
                     r"(or|otherwise) i('?ll| will)? (send|post|share|leak|expose) .{0,40}(followers|school|contacts|friends|family))\b"],
        "payment_rails": ["crypto", "p2p_app", "gift_card"], "tactics": ["fear", "urgency", "secrecy"],
        "action": "extortion",
        "explain_en": "It threatens to expose embarrassing material unless you pay. These threats are almost always an empty bluff — don't pay, don't reply.",
        "explain_he": "זה מאיים לחשוף חומר מביך אם לא תשלם. האיומים האלה כמעט תמיד בלוף ריק — אל תשלם, אל תגיב.",
    },
    {
        "id": "ransomware_lure", "name": "Ransomware / malware lure",
        "category": "malware", "era": (2013, True), "channels": ["email"],
        "base_weight": 0.4,
        "patterns": [r"\b(open the attach(ed|ment)|enable (macros|content|editing)|"
                     r"view (your )?(invoice|document|voicemail|fax) .{0,15}attach|"
                     r"your (files|documents) (have been|are) encrypted|download to (view|unlock))\b"],
        "payment_rails": ["crypto"], "tactics": ["urgency", "authority"],
        "action": "_danger",
        "explain_en": "It pushes you to open a file you did not expect. Opening it can put a virus on your device. Do not open it.",
        "explain_he": "זה דוחף אותך לפתוח קובץ מצורף או להפעיל מאקרו — דרך נפוצה להתקין תוכנה זדונית או כופרה. אל תפתח קבצים מצורפים לא צפויים.",
    },
    {
        "id": "job_scam", "name": "Employment / task-scam",
        "category": "advance_fee", "era": (2005, True), "channels": ["email", "text", "dm"],
        "base_weight": 0.42,
        "patterns": [r"\b(work from home|remote (job|position|role|work) .{0,25}(no experience|no interview|\$\d+/(hour|hr|day))|"
                     r"earn \$?\d+ .{0,10}(per day|weekly|from home)|part[- ]?time (job|task)s?|"
                     r"we (found|reviewed|received) your (resume|cv|application)|job offer|"
                     r"(complete|do) simple tasks|rate (products|apps|hotels)|"
                     r"reshipping|process payments on our behalf|mystery shopper|"
                     r"pay .{0,10}(a |an )?(onboarding|registration|training|starter) fee)\b"],
        "payment_rails": ["crypto", "wire", "gift_card", "bank_details"], "tactics": ["reward", "trust_build"],
        "action": "payment_redirection",
        "explain_en": "It offers easy high pay for a job you did not apply for. Then it asks for money or your bank details. Real jobs never do this.",
        "explain_he": "זה מציע שכר גבוה קל למשימות פשוטות או עבודה שלא הגשת אליה מועמדות, ואז מבקש כסף או פרטי בנק, או מנצל אותך להעברת כספים גנובים.",
    },
    {
        "id": "rental_scam", "name": "Rental / marketplace / overpayment",
        "category": "marketplace", "era": (2006, True), "channels": ["email", "web", "dm"],
        "base_weight": 0.4,
        "patterns": [r"\b(deposit to (hold|secure) the (flat|apartment|room|car)|i'?m (currently )?(abroad|overseas|out of town)|"
                     r"can'?t (show|meet) in person|use (a )?shipping (agent|company)|"
                     r"i'?ll send (a )?(cheque|check) for more|overpay|refund the difference|"
                     r"pay (via|with|through) (gift ?card|zelle|wire) to (reserve|confirm))\b"],
        "payment_rails": ["wire", "p2p_app", "gift_card"], "tactics": ["urgency", "trust_build", "scarcity"],
        "action": "payment_redirection",
        "explain_en": "A cheap listing wants a deposit before you can see it. Or a buyer overpays and asks for money back. Both are common frauds.",
        "explain_he": "מודעה טובה מדי מבקשת פיקדון לפני שתוכל לראות, או ש'הקונה' משלם ביתר ומבקש החזר — הונאת שוק/השכרה קלאסית.",
    },
    {
        "id": "accidental_transfer", "name": "'Sent you money by mistake' reversal scam",
        "category": "marketplace", "era": (2019, True), "channels": ["text", "dm"],
        # Deliberately BELOW the critical-danger floor (0.40): a genuine friend's
        # "oops, sent you $20 by mistake" is textually identical, so this reads as
        # caution — enough to make the user pause and verify inside the app.
        "base_weight": 0.36,
        "patterns": [r"\b(sent|transferred|paid) you [^.]{0,20}(by (mistake|accident)|in error)\b",
                     r"\baccidentally (sent|transferred|paid) you\b",
                     r"\b(that was (my|a) mistake|wrong (person|number))[^.]{0,30}(send|pay|transfer|give) (it|the money) back\b",
                     r"העברתי לך בטעות|שלחתי לך בטעות"],
        "payment_rails": ["p2p_app", "wire"], "tactics": ["urgency", "trust_build"],
        "action": "payment_redirection",
        "explain_en": "Someone says they sent you money by mistake and asks you to send it back. The 'mistake' payment often comes from a stolen card, and the money you return comes out of your own pocket.",
        "explain_he": "מישהו אומר שהעביר לך כסף בטעות ומבקש שתחזיר אותו. התשלום 'בטעות' מגיע לרוב מכרטיס גנוב, והכסף שתחזיר ייצא מהכיס שלך.",
    },
    {
        "id": "charity_disaster", "name": "Fake charity / disaster appeal",
        "category": "impersonation", "era": (2005, True), "channels": ["email", "text", "web"],
        "base_weight": 0.35,
        "patterns": [r"\b(donate (now|today) to (help|support)|urgent appeal|disaster relief|"
                     r"victims of (the )?(earthquake|flood|war|hurricane)|every (dollar|pound) helps|"
                     r"tax[- ]?deductible donation)\b"],
        "payment_rails": ["crypto", "gift_card", "p2p_app"], "tactics": ["urgency", "reward"],
        "action": "payment_redirection",
        "explain_en": "It exploits a disaster or cause to rush a donation, often via untraceable methods. Give only through the charity's official website.",
        "explain_he": "זה מנצל אסון או מטרה כדי לזרז תרומה, לרוב בשיטות בלתי ניתנות למעקב. תרום רק דרך האתר הרשמי של העמותה.",
    },
    {
        "id": "refund_overpay", "name": "Refund / 'you were overcharged' scam",
        "category": "impersonation", "era": (2016, True), "channels": ["call", "email"],
        "base_weight": 0.42,
        "patterns": [r"\b(refund .{0,20}(overcharg|subscription|renewal|antivirus|order)|"
                     r"we (accidentally )?(refunded|sent) you too much|"
                     r"log ?in to your bank to (receive|confirm) (the|your) refund|"
                     r"install .{0,15}(to process|for) (the|your) refund)\b"],
        "payment_rails": ["remote_access", "bank_details"], "tactics": ["reward", "authority"],
        "action": "remote_access",
        "explain_en": "It says you are owed a refund. Then it tricks you into paying back money you were never sent. There was no refund.",
        "explain_he": "זה טוען שמגיע לך החזר, ואז מכניס אותך לבנקאות מקוונת או גישה מרחוק ומרמה אותך 'להחזיר' תשלום ביתר שמעולם לא קרה.",
    },
    {
        "id": "subscription_trap", "name": "Free-trial / subscription trap",
        "category": "deception", "era": (2010, True), "channels": ["web", "email"],
        "base_weight": 0.28,
        "patterns": [r"\b(free trial .{0,20}(just pay|shipping)|you will be (auto[- ]?)?(billed|charged) .{0,15}(unless|after)|"
                     r"cancel any ?time .{0,15}(before|within)|risk[- ]?free trial|only pay (postage|shipping))\b"],
        "payment_rails": ["bank_details"], "tactics": ["reward", "scarcity"],
        "action": "_caution",
        "explain_en": "A 'free' trial quietly enrols you in recurring charges. Read the small print before entering card details.",
        "explain_he": "ניסיון 'חינם' רושם אותך בשקט לחיובים חוזרים. קרא את האותיות הקטנות לפני הזנת פרטי כרטיס.",
    },
    {
        "id": "quishing_qr", "name": "QR-code scam ('quishing')",
        "category": "impersonation", "era": (2021, True), "channels": ["text", "email", "physical"],
        "base_weight": 0.4,
        "patterns": [r"\b(scan (the|this) qr( ?code)?|scan to (pay|verify|park|confirm|log ?in)|"
                     r"qr code (to|for) (payment|parking|penalty|refund))\b"],
        "payment_rails": ["bank_details", "crypto"], "tactics": ["authority", "urgency"],
        "action": "_danger",
        "explain_en": "It asks you to scan a QR code that leads to a fake payment or login page. Don't scan QR codes from texts, emails, or stickers on machines.",
        "explain_he": "זה מבקש שתסרוק קוד QR שמוביל לעמוד תשלום או התחברות מזויף. אל תסרוק קודי QR מהודעות, אימיילים או מדבקות על מכונות.",
    },
    {
        "id": "deepfake_voice", "name": "AI voice-clone / deepfake call",
        "category": "impersonation", "era": (2023, True), "channels": ["call"],
        "base_weight": 0.45,
        "patterns": [r"\b(it'?s me,? .{0,15}(mum|dad|son|daughter|boss)|you (must )?recognise my voice|"
                     r"i can'?t talk long|i'?m in (trouble|an accident) .{0,20}(send|need) money)\b"],
        "payment_rails": ["wire", "gift_card", "crypto"], "tactics": ["fear", "urgency", "trust_build", "secrecy"],
        "action": "impersonation:bank",
        "explain_en": "Scammers can now clone a loved one's or boss's voice from seconds of audio. If a call demands urgent money, hang up and call the real person back.",
        "explain_he": "רמאים יכולים כעת לשכפל קול של אדם אהוב או בוס משניות של אודיו. אם שיחה דורשת כסף דחוף, נתק והתקשר חזרה לאדם האמיתי.",
    },
    {
        "id": "virtual_kidnapping", "name": "Virtual kidnapping / ransom call",
        "category": "extortion", "era": (2015, True), "channels": ["call", "text"],
        "base_weight": 0.55,
        # AI voice cloning has supercharged this: a screaming "child" then a
        # "kidnapper" demanding ransom before you can check. The loved one is
        # almost always safe at home. Sibling of deepfake_voice/family_emergency.
        "patterns": [r"\bwe (have|took|are holding|'?ve got) your (son|daughter|child|kid|wife|husband|"
                     r"mother|father|mom|dad|grand(son|daughter|child))\b",
                     r"\bif you (ever )?want to see (him|her|them|your \w+) (again|alive)\b",
                     r"\b(pay|send) (the |a )?ransom\b",
                     r"\b(don'?t|do not) (call|contact|tell|involve) the (police|cops|authorities)\b",
                     r"(בתך|בנך|הילד שלך|הילדה שלך) (אצלנו|בידינו)|אם (אתה רוצה|תרצה) לראות (אותו|אותה) שוב"],
        "payment_rails": ["wire", "crypto", "p2p_app"], "tactics": ["fear", "urgency", "secrecy"],
        "action": "payment_redirection",
        "explain_en": "A caller claims they are holding a loved one and demands money right now. These calls are staged to cause panic — your loved one is almost always safe. Call them directly on their own number.",
        "explain_he": "מתקשר טוען שהוא מחזיק באדם יקר לך ודורש כסף מיד. השיחות האלה מבוימות כדי ליצור בהלה — יקירך כמעט תמיד בטוח. התקשר אליו ישירות למספר שלו.",
    },
    {
        "id": "toll_fine", "name": "Fake toll / traffic-fine text",
        "category": "impersonation", "era": (2023, True), "channels": ["text"],
        "base_weight": 0.42,
        "patterns": [r"\b(unpaid (toll|road ?toll|congestion charge)|outstanding (toll|fine|penalty charge)|"
                     r"(e[- ]?zpass|sunpass|dartford|m6 toll|clean air) .{0,20}(pay|link|fee)|"
                     r"final reminder .{0,15}(toll|fine) .{0,15}(before|to avoid))\b",
                     # The 2025-26 wave impersonates the DMV and state toll brands and
                     # threatens licence suspension. A real DMV renewal reminder has no
                     # pay-now/threat context, so that context is required here.
                     r"\b(dmv|department of motor vehicles)\b.{0,45}(pay|fine|ticket|penalt|suspend|final notice|link|http)",
                     r"\b(fastrak|fas ?trak|txtag|i-?pass|peach pass|toll ?way|turnpike)\b.{0,30}(pay|balance|due|fee|link|http)",
                     r"\b(licen[cs]e|registration) (suspension|(will|may) be suspended)\b"],
        "payment_rails": ["bank_details"], "tactics": ["authority", "urgency", "fear"],
        "action": "impersonation:government",
        "explain_en": "A text claims you owe a tiny toll or fine and links to a fake payment page to harvest your card. Check directly with the real toll operator.",
        "explain_he": "הודעה טוענת שאתה חייב אגרה או קנס זעום ומקשרת לעמוד תשלום מזויף לגניבת הכרטיס. בדוק ישירות מול מפעיל האגרה האמיתי.",
    },
    {
        "id": "account_verify_2fa", "name": "Login / '2FA reset' phishing",
        "category": "account_takeover", "era": (2012, True), "channels": ["email", "text"],
        "base_weight": 0.38,   # below the critical floor: a bare login-notice is caution, not danger
        "patterns": [r"\b(new (sign[- ]?in|login|device) (detected|to your account)|"
                     r"was this you\??|reset your (password|2fa|two[- ]?factor)|"
                     r"your (apple id|google account|facebook|instagram|paypal) (was|has been) (locked|limited|disabled))\b"],
        "payment_rails": ["otp", "bank_details"], "tactics": ["fear", "authority", "urgency"],
        "action": "impersonation:bank",
        "explain_en": "It warns of a suspicious login and links you to a fake sign-in page to steal your password. Go to the app or site directly, not via the link.",
        "explain_he": "זה מזהיר על התחברות חשודה ומקשר אותך לעמוד התחברות מזויף לגניבת הסיסמה. היכנס לאפליקציה או לאתר ישירות, לא דרך הקישור.",
    },
    {
        "id": "debt_collection", "name": "Fake debt collection",
        "category": "extortion", "era": (2010, True), "channels": ["call", "email"],
        "base_weight": 0.38,
        "patterns": [r"\b(outstanding debt|you owe|final demand|debt collector|"
                     r"legal action will be taken|pay (now|today) to avoid (court|bailiff|marshals)|"
                     r"settle (the|your) (account|balance) (immediately|today))\b"],
        "payment_rails": ["gift_card", "wire", "prepaid", "p2p_app"], "tactics": ["fear", "authority", "urgency"],
        "action": "impersonation:government",
        "explain_en": "It demands immediate payment for a debt you may not owe, threatening court or arrest. Real collectors provide written proof and never demand gift cards.",
        "explain_he": "זה דורש תשלום מיידי על חוב שאולי אינך חייב, ומאיים בבית משפט או מעצר. גובים אמיתיים מספקים הוכחה בכתב ולעולם לא דורשים כרטיסי מתנה.",
    },
    {
        "id": "utility_impersonation", "name": "Utility / energy provider impersonation",
        "category": "impersonation", "era": (2011, True), "channels": ["call", "text", "email"],
        "base_weight": 0.36,
        "patterns": [r"\b(your (electricity|gas|water|energy|utility) .{0,20}(overdue|disconnect|cut off)|"
                     r"pay .{0,15}to avoid disconnection|meter (upgrade|reading) required|"
                     r"energy (rebate|grant|refund) .{0,15}(claim|apply))\b"],
        "payment_rails": ["bank_details", "gift_card", "p2p_app"], "tactics": ["fear", "urgency", "authority"],
        "action": "impersonation:government",
        "explain_en": "It threatens to cut off your power or water within hours unless you pay now. Real providers warn you in writing first.",
        "explain_he": "זה מאיים לנתק את השירותים שלך תוך שעות אם לא תשלם מיד. ספקים נותנים הודעה בכתב ולא דורשים תשלום מיידי.",
    },
    {
        "id": "puppy_goods_nondelivery", "name": "Non-delivery / fake goods (pets, tickets, electronics)",
        "category": "marketplace", "era": (2004, True), "channels": ["web", "dm", "email"],
        "base_weight": 0.34,
        "patterns": [r"\b(puppy|pet|kitten) .{0,20}(shipping|delivery|crate|insurance) fee\b",
                     r"\b(concert|festival|match) tickets? .{0,20}(below face value|urgent sale|can'?t make it)\b",
                     r"\b(pay (via|with) (gift ?card|zelle|crypto|wire) .{0,15}(to (reserve|hold|ship)))\b"],
        "payment_rails": ["p2p_app", "gift_card", "crypto", "wire"], "tactics": ["scarcity", "reward", "trust_build"],
        "action": "payment_redirection",
        "explain_en": "It sells a pet or item far too cheaply and wants payment up front. The item never arrives.",
        "explain_he": "זה מוכר פריט (חיה, כרטיסים, גאדג'ט) בזול מדי ומבקש תשלום מראש בשיטות בלתי ניתנות למעקב — הסחורה לעולם לא מגיעה.",
    },
    {
        "id": "loan_grant_advance", "name": "Loan / grant advance-fee",
        "category": "advance_fee", "era": (2003, True), "channels": ["email", "text", "call"],
        "base_weight": 0.4,
        "patterns": [r"\b(guaranteed (loan|approval)|no credit check|pre[- ]?approved (loan|grant)|"
                     r"government grant .{0,15}(you qualify|approved)|"
                     r"pay .{0,15}(insurance|processing|advance) fee .{0,15}(to release|before) (the )?(loan|grant|funds))\b",
                     # "$6,400 subsidy / relief program" robotexts: a dollar amount plus
                     # qualify/claim language. Real agencies don't text you windfalls.
                     r"\b(you (qualify|are eligible)|check your eligibility) (for|to claim)[^.]{0,25}[\$£€]?\d[\d,]*[^.]{0,25}(subsidy|relief|stimulus|grant|rebate)\b",
                     r"\bclaim your[^.]{0,15}(relief|stimulus|subsidy|rebate) (payment|check|funds)\b"],
        "payment_rails": ["gift_card", "wire", "prepaid"], "tactics": ["reward", "authority"],
        "action": "payment_redirection",
        "explain_en": "It offers a guaranteed loan or grant but demands an upfront 'fee' to release it. Legitimate lenders deduct fees from the loan; they never ask first.",
        "explain_he": "זה מציע הלוואה או מענק מובטחים אך דורש 'עמלה' מראש לשחרורם. מלווים לגיטימיים מנכים עמלות מההלוואה; הם לעולם לא מבקשים קודם.",
    },
    {
        "id": "recovery_scam", "name": "Recovery / 'get your money back' scam",
        "category": "advance_fee", "era": (2015, True), "channels": ["call", "email", "dm"],
        "base_weight": 0.42,
        "patterns": [r"\b(we can (help you )?recover (your )?(lost )?(funds|money|crypto)|"
                     r"(funds?|fund)[- ]recovery (agency|service|specialist)|"
                     r"(get|recover) (your |the )?(lost )?money back|"
                     r"pay .{0,15}(fee|tax|commission) .{0,15}(to release|before) .{0,15}(recovered|your) funds|"
                     r"pay .{0,10}\d{1,3}%.{0,15}(release|recovery) fee|"
                     r"we recovered your (lost )?(money|funds))\b"],
        "payment_rails": ["crypto", "wire", "gift_card"], "tactics": ["reward", "trust_build", "authority"],
        "action": "payment_redirection",
        "explain_en": "It targets past scam victims, promising to recover lost money for an upfront fee — a second scam layered on the first. No genuine service works this way.",
        "explain_he": "זה מכוון לקורבנות הונאה קודמים, ומבטיח להשיב כסף אבוד תמורת עמלה מראש — הונאה שנייה על הראשונה. אף שירות אמיתי לא פועל כך.",
    },
    {
        "id": "fake_invoice_saas", "name": "Fake invoice / renewal (antivirus, domain, listing)",
        "category": "deception", "era": (2009, True), "channels": ["email"],
        "base_weight": 0.34,
        "patterns": [r"\b(your (subscription|licen[cs]e|domain|antivirus|membership) (will|has) (auto[- ]?)?(renew|expire)|"
                     r"invoice (attached|for renewal)|(geek ?squad|norton|mcafee|paypal) .{0,20}(renewal|charged|\$\d+)|"
                     r"to cancel .{0,15}call \+?\d)\b",
                     # Callback phishing: "didn't authorize this charge? call <number>".
                     # A real notice says "call the number on the back of your card" —
                     # no inline digits — so digits are required here.
                     r"\b(if you (did not|didn'?t) (make|authori[sz]e|recogni[sz]e|place)[^.]{0,40}call [^.]{0,15}\d{3}|"
                     r"to (dispute|cancel|refund)[^.]{0,20}call [^.]{0,12}\d{3})"],
        "payment_rails": ["bank_details", "remote_access"], "tactics": ["fear", "authority"],
        "action": "remote_access",
        "explain_en": "A fake invoice says you've been charged for a renewal you don't recognise, with a number to 'cancel' that leads to a scammer. Don't call it.",
        "explain_he": "חשבונית מזויפת אומרת שחויבת על חידוש שאינך מזהה, עם מספר 'לביטול' שמוביל לרמאי. אל תתקשר אליו.",
    },
    {
        "id": "safe_account", "name": "'Safe account' / APP transfer fraud",
        "category": "impersonation", "era": (2016, True), "channels": ["call", "text"],
        "base_weight": 0.55,
        "patterns": [r"\b(move|transfer|send) (your )?(money|funds|savings|balance|cash) to "
                     r"(a|the|this|our|your)?\s?(new )?(safe|secure|holding|protected|different) account\b",
                     r"\btransfer (your )?(money|funds|savings|balance) (for your )?(safety|security|protection)\b",
                     r"\bfor your (safety|security),? (please )?(move|transfer)\b",
                     r"\byour account (is|has been) compromised .{0,25}(move|transfer)\b",
                     r"\b(we('?ll| will) keep your money safe|your money is at risk .{0,25}(transfer|move))\b",
                     # Phantom-hacker coaching: scammers script the victim to lie to
                     # their own bank. Nobody legitimate ever says this.
                     r"\b(don'?t|do not) tell the (bank|teller|cashier|branch)\b",
                     r"\bif (the (bank|teller)|they|anyone) asks?,? (say|tell them)\b",
                     # Hebrew: "transfer ... to a safe/secure account" — the critical
                     # family had no Hebrew coverage at all.
                     r"(העבר|תעביר|להעביר).{0,30}לחשבון (בטוח|מאובטח)"],
        "payment_rails": ["wire", "bank_details"], "tactics": ["authority", "fear", "urgency", "secrecy"],
        "action": "impersonation:bank",
        "explain_en": "Someone posing as your bank or police says your account is compromised and tells you to move your money to a 'safe account'. That account is theirs. Banks never do this.",
        "explain_he": "מישהו שמתחזה לבנק או למשטרה אומר שהחשבון שלך נפרץ ומורה להעביר כסף ל'חשבון בטוח'. החשבון הזה שלהם. בנקים לעולם לא עושים זאת.",
    },
    {
        "id": "il_bituach_leumi", "name": "Israel National Insurance (Bituach Leumi) impersonation",
        "category": "impersonation", "era": (2018, True), "channels": ["text", "call"],
        "base_weight": 0.45,
        "patterns": [r"ביטוח לאומי|בטוח לאומי|מענק|החזר.{0,10}(מס|כספי)|זכאות.{0,10}(מענק|תשלום)|עדכן.{0,10}פרטי.{0,10}חשבון",
                     r"\b(bituach leumi|national insurance)\b.{0,30}(grant|refund|update|claim|link)"],
        "payment_rails": ["bank_details"], "tactics": ["authority", "reward", "urgency"],
        "action": "impersonation:government",
        "explain_en": "It pretends to be Bituach Leumi and offers a grant or refund through a link. The link steals your bank details. The real office never does this.",
        "explain_he": "מתחזה לביטוח הלאומי ומציע מענק או החזר דרך קישור כדי לגנוב את פרטי הבנק שלך. המוסד אינו גובה פרטים כך.",
    },
    {
        "id": "il_post", "name": "Israel Post / delivery (Hebrew)",
        "category": "impersonation", "era": (2019, True), "channels": ["text"],
        "base_weight": 0.42,
        # A plain "your package was delivered, thanks" (legitimate) must not match —
        # require a held/fee/payment/link context.
        "patterns": [r"חבילה.{0,15}(ממתינה|מעוכבת|בבית הדואר)|דמי.{0,10}(מכס|משלוח|שחרור)|"
                     r"עדכן.{0,10}כתובת.{0,10}(למסירה|משלוח)|החבילה שלך.{0,15}(ממתינה|מעוכבת|תשלום|מכס)|"
                     r"דואר ישראל.{0,30}(תשלום|דמי|קישור|לחץ|עדכן|מכס|http)"],
        "payment_rails": ["bank_details"], "tactics": ["urgency"],
        "action": "delivery_parcel",
        "explain_en": "A Hebrew fake 'Israel Post' text says a parcel is held and asks for a customs fee or your details. Check on the official Israel Post app or site.",
        "explain_he": "הודעת 'דואר ישראל' מזויפת אומרת שחבילה מעוכבת ומבקשת דמי מכס או פרטים. בדוק באפליקציה או באתר הרשמי של דואר ישראל.",
    },
    {
        "id": "il_police_fine", "name": "Israel Police / traffic-fine impersonation (Hebrew)",
        "category": "impersonation", "era": (2020, True), "channels": ["text", "call"],
        "base_weight": 0.44,
        "patterns": [r"משטרת ישראל|דו.?ח.{0,10}(תנועה|חניה)|קנס.{0,10}(תנועה|לתשלום)|"
                     r"צו.{0,10}(מעצר|בית משפט)|תשלום.{0,10}(דו.?ח|קנס).{0,15}(מיידי|היום)"],
        "payment_rails": ["bank_details", "p2p_app"], "tactics": ["authority", "fear", "urgency"],
        "action": "impersonation:government",
        "explain_en": "It pretends to be the police or a traffic fine and tells you to pay now through a link. Real fines are never paid by a text link.",
        "explain_he": "מתחזה למשטרת ישראל או לרשות דוחות ודורש תשלום מיידי דרך קישור. קנסות אמיתיים אינם נגבים בקישור בהודעה.",
    },
    {
        "id": "il_marketplace", "name": "Israel marketplace (Yad2 / Facebook) scam (Hebrew)",
        "category": "marketplace", "era": (2019, True), "channels": ["dm", "text", "web"],
        "base_weight": 0.4,
        "patterns": [r"יד2|יד שנייה|לוח.{0,10}מודעות|שליח.{0,10}(יבוא|יגיע)|"
                     r"תשלום.{0,10}(מקדמה|מראש).{0,15}(לשמור|להבטיח)|קישור.{0,10}תשלום.{0,10}מאובטח|"
                     r"bit\.ly.{0,15}(תשלום|pay)"],
        "payment_rails": ["p2p_app", "bank_details"], "tactics": ["urgency", "trust_build", "scarcity"],
        "action": "payment_redirection",
        "explain_en": "A second-hand marketplace 'buyer' or 'seller' pushes a fake secure-payment link or an advance deposit. Deal in person and never click their payment link.",
        "explain_he": "'קונה' או 'מוכר' בלוח יד שנייה דוחף קישור תשלום מזויף או מקדמה. בצע עסקה פנים אל פנים ולעולם אל תלחץ על קישור התשלום שלהם.",
    },
    {
        "id": "loyalty_points", "name": "Expiring points / miles / rewards",
        "category": "deception", "era": (2017, True), "channels": ["email", "text"],
        "base_weight": 0.34,
        "patterns": [r"\b(your (points|miles|rewards|cashback) (are|will) expir|"
                     r"redeem your \d+[, ]?\d* (points|miles)|loyalty (points|reward) .{0,15}(expire|claim)|"
                     r"(amex|airline|credit card) (points|miles) .{0,15}(expire|redeem now))\b"],
        "payment_rails": ["bank_details"], "tactics": ["urgency", "reward", "scarcity"],
        "action": "impersonation:bank",
        "explain_en": "It warns your points or miles are about to expire and links to a fake redemption page to steal your login. Check in the real app, not via the link.",
        "explain_he": "מזהיר שהנקודות או המיילים שלך עומדים לפוג ומקשר לעמוד מימוש מזויף לגניבת ההתחברות. בדוק באפליקציה האמיתית, לא דרך הקישור.",
    },
    {
        "id": "health_insurance", "name": "Health-insurance / Medicare / Kupat Holim scam",
        "category": "impersonation", "era": (2015, True), "channels": ["call", "text", "email"],
        "base_weight": 0.38,
        "patterns": [r"\b(medicare|medicaid|health insurance|new (medicare|health) card|"
                     r"your (coverage|benefits) (will|has) (lapse|expire|been updated)|"
                     r"confirm your (medicare|insurance|policy) number)\b",
                     r"קופת חולים|כרטיס.{0,10}(מגן|בריאות)|עדכון.{0,10}ביטוח.{0,10}בריאות"],
        "payment_rails": ["bank_details"], "tactics": ["authority", "fear", "urgency"],
        "action": "impersonation:government",
        "explain_en": "It impersonates a health insurer, Medicare, or Kupat Holim to get your policy or ID number 'to keep coverage active'. They don't cold-call for this.",
        "explain_he": "מתחזה לקופת חולים או מבטח בריאות כדי להשיג את מספר הפוליסה או תעודת הזהות שלך 'כדי לשמור על הכיסוי'. הם לא מתקשרים יזום לשם כך.",
    },
    {
        "id": "prize_spin", "name": "Spin-to-win / you're the visitor scam",
        "category": "advance_fee", "era": (2016, True), "channels": ["web", "text"],
        "base_weight": 0.36,
        "patterns": [r"\b(spin (the wheel|to win)|you('?re| are) (today'?s|our) (\d+(st|th)|lucky) (visitor|winner)|"
                     r"claim your (free )?(iphone|prize|gift) .{0,15}(spin|answer|survey)|"
                     r"congratulations you have been chosen)\b"],
        "payment_rails": ["bank_details", "prepaid"], "tactics": ["reward", "scarcity", "urgency"],
        "action": "lottery_prize",
        "explain_en": "A pop-up or text says you 'won' a spin/prize or are the lucky visitor, then asks for card details for 'shipping'. It's a data-harvesting trap.",
        "explain_he": "חלון קופץ או הודעה אומרים ש'זכית' בסיבוב או פרס או שאתה המבקר בר-המזל, ואז מבקשים פרטי כרטיס ל'משלוח'. זו מלכודת לאיסוף מידע.",
    },
    {
        "id": "task_scam", "name": "Paid-task / app-review job scam",
        "category": "employment", "era": (2022, True), "channels": ["text", "dm"],
        "base_weight": 0.45,
        # Patterns are split so a real task scam earns multiple hits and outranks
        # the overlapping pig-butchering "deposit to unlock" tell.
        "patterns": [r"\b((easy|simple) (daily )?tasks?|complete (orders|tasks).{0,20}(commission|earn))\b",
                     r"\bearn \$?\d+ ?(-|to) ?\$?\d+ (a |per )?(day|hour|week)\b",
                     r"\b(like|review|rate) (videos|products|apps|hotels|songs).{0,30}(paid|earn|money|commission)\b",
                     r"\bwork from (home|your phone).{0,30}(no experience|flexible|part[- ]time)\b",
                     r"\b(deposit|top ?up).{0,25}(unlock|next level|higher level|withdraw)\b",
                     r"משימות פשוטות|הרווח \d+.{0,10}ביום|לייקים בתשלום|עבודה מהבית.{0,20}(בלי ניסיון|מהנייד)"],
        "payment_rails": ["crypto", "p2p_app"], "tactics": ["reward", "trust_build", "scarcity"],
        "action": "payment_redirection",
        "explain_en": "A 'paid tasks' job pays a little at first. Then it asks you to deposit money to earn more. The deposit is the scam.",
        "explain_he": "'עבודת משימות' שמשלמת סכומים קטנים בהתחלה, ואז דורשת הפקדה כדי 'לשחרר' רווחים גדולים — ההפקדה היא ההונאה.",
    },
    {
        "id": "wallet_drainer", "name": "Crypto wallet drainer / fake airdrop",
        "category": "crypto", "era": (2021, True), "channels": ["dm", "web", "email"],
        "base_weight": 0.5,
        "patterns": [r"\b(claim your (free )?(airdrop|tokens?|nft)|connect your wallet|"
                     r"validate your wallet|wallet (sync|verification|migration)|"
                     r"(seed|recovery) phrase|sign (this )?transaction|approve.{0,20}(token|contract)|"
                     r"your (wallet|assets) (will be|are) (suspended|lost) unless)\b",
                     r"חבר את הארנק|ביטול.{0,10}ארנק|משפט (השחזור|הזרע)"],
        "payment_rails": ["crypto"], "tactics": ["urgency", "reward", "fear"],
        "action": "credential_otp",
        "explain_en": "It wants you to connect your wallet or enter your secret wallet words. Doing so hands over everything in your wallet.",
        "explain_he": "רוצה שתחבר ארנק, תחתום על עסקה או תזין משפט שחזור בשביל 'אירדרופ' או 'אימות' — פעולה כזו מוסרת את כל תוכן הארנק.",
    },
    {
        "id": "social_media_phish", "name": "Social account 'violation' / verification phishing",
        "category": "impersonation", "era": (2019, True), "channels": ["email", "dm"],
        "base_weight": 0.42,
        "patterns": [r"\b(your (instagram|facebook|tiktok|x|twitter|youtube|whatsapp|snapchat|linkedin|telegram) account.{0,45}"
                     r"(violat|suspend|disabl|delet|restrict|deactivat)|copyright (infringement|violation) (report|notice)|"
                     r"(apply|eligible) for (the )?(blue|verified) badge|appeal (form|within \d+ hours)|"
                     r"community guidelines? .{0,20}(violation|strike))\b",
                     # "Is this you in this video?" account-stealing worm — a link is
                     # required, so a friend genuinely asking about a video stays safe.
                     r"\bis (this|that) (really )?you in (this|the|that) (video|photo|pic(ture)?)\b"
                     r".{0,45}(https?://|www\.|bit\.ly|t\.co|click|tap here|link)",
                     r"חשבון ה(אינסטגרם|פייסבוק|טיקטוק|וואטסאפ) שלך.{0,20}(יושעה|הופר|נחסם)"],
        "payment_rails": ["bank_details", "otp"], "tactics": ["authority", "urgency", "fear"],
        "action": "credential_otp",
        "explain_en": "A fake 'violation' or 'verified badge' notice pushes you to a look-alike login page to steal your social account. Platforms notify you in-app, not by DM.",
        "explain_he": "הודעת 'הפרה' או 'תג מאומת' מזויפת דוחפת לעמוד התחברות דמוי-אמיתי כדי לגנוב את החשבון. הפלטפורמות מודיעות בתוך האפליקציה, לא בהודעה פרטית.",
    },
    {
        "id": "celeb_endorsement", "name": "Deepfake celebrity investment ad",
        "category": "investment", "era": (2023, True), "channels": ["web", "dm", "email"],
        "base_weight": 0.45,
        "patterns": [r"\b(elon musk|celebrity|famous (investor|billionaire)).{0,40}(investment|platform|giveaway|secret)\b",
                     r"\b(as seen on|endorsed by).{0,30}(shark tank|dragons'? den|the news)\b",
                     r"\b(quantum|instant|automated) (ai )?trading (app|platform|system)\b",
                     r"\bturn \$?\d+ into \$?\d+\b",
                     r"(אלון מאסק|מפורסם|איש עסקים מפורסם).{0,30}(השקעה|פלטפורמה)|הפוך \d+.{0,10}ל-?\d+"],
        "payment_rails": ["crypto", "wire"], "tactics": ["authority", "reward", "scarcity"],
        "action": "payment_redirection",
        "explain_en": "A fake celebrity advert promises a sure-win trading app. Celebrities do not do this. The app just keeps your money.",
        "explain_he": "המלצת סלבריטי מזויפת (לרוב מיוצרת ב-AI) על פלטפורמת מסחר 'מובטחת'. סלבריטאים לא ממליצים על השקעות; הפלטפורמה גוזלת את ההפקדה.",
    },
    {
        "id": "booking_travel", "name": "Fake booking / hotel payment verification",
        "category": "impersonation", "era": (2023, True), "channels": ["email", "text", "dm"],
        "base_weight": 0.42,
        "patterns": [r"\b(your (booking|reservation) (will be|has been) (cancell?ed|suspended)|"
                     r"(booking|airbnb|expedia|hotels?)\.?com?.{0,30}(verify|confirm) (your )?(card|payment)|"
                     r"property (has )?requested (additional )?verification|"
                     r"confirm your (stay|reservation) within \d+ hours)\b",
                     r"ההזמנה שלך (תבוטל|בוטלה)|אמת את (הכרטיס|התשלום).{0,20}הזמנה"],
        "payment_rails": ["bank_details"], "tactics": ["urgency", "fear", "authority"],
        "action": "impersonation:bank",
        "explain_en": "A fake booking-cancellation notice (often sent through hacked hotel accounts) asks you to 're-verify' your card. Pay only inside the official app or site.",
        "explain_he": "הודעת ביטול-הזמנה מזויפת (לרוב דרך חשבונות מלון פרוצים) מבקשת 'לאמת מחדש' את הכרטיס. שלם רק בתוך האפליקציה או האתר הרשמיים.",
    },
]

# Convenience lookups
FAMILY_BY_ID = {f["id"]: f for f in FAMILIES}
CATEGORIES = sorted({f["category"] for f in FAMILIES})


def eras_span() -> tuple[int, int]:
    from datetime import date
    years = [f["era"][0] for f in FAMILIES]
    return (min(years), date.today().year)
