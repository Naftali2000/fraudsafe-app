/* GENERATED FILE - DO NOT EDIT.
 *
 * Compiled from the detection-data/ single source of truth by
 * tools/compile_detection.py. Hand-edit detection-data/*.yaml and re-run:
 *
 *     py tools/compile_detection.py
 *
 * Any change made here directly is destroyed by the next compile, and the CI
 * drift gate ("Detection-data drift gate") fails the build the moment this file
 * stops matching the source it was generated from.
 *
 * This is the on-device (Capacitor WebView) half of the detection knowledge
 * base. Every pattern here was linted for Python-re vs JS-RegExp portability at
 * compile time - notably, an ASCII \b is never allowed next to a Hebrew letter,
 * because JS word boundaries are ASCII-only and would fire mid-word. Weights are
 * emitted as the identical numbers the Python engine uses, so the two engines
 * score a message the same way.
 *
 * Loads with no build step: CommonJS `require` under Node, or a plain
 * <script src> that publishes globalThis.FRAUDSAFE_TAXONOMY in the browser.
 * File encoding is UTF-8.
 */

"use strict";

const FRAUDSAFE_TAXONOMY = (function () {
  const SOURCE_VERSIONS = {
    "indicators": 1,
    "normalize": 1,
    "tactics": 1,
    "taxonomy": 1
  };

  const FAMILIES = [
    {
      "id": "otp_social_eng",
      "name": "One-time-code / OTP theft",
      "nameHe": "גניבת קוד חד-פעמי (OTP)",
      "category": "account_takeover",
      "subcategory": "otp_theft",
      "regions": ["global", "IL"],
      "era": {
        "firstSeen": 2015,
        "active": true
      },
      "channels": ["call", "text"],
      "riskTier": "danger",
      "baseWeight": 0.55,
      "paymentRails": ["otp"],
      "urlIndicators": [],
      "linguisticIndicators": [],
      "tactics": ["authority", "urgency", "secrecy"],
      "aliases": [],
      "action": "credential_otp",
      "explainEn": "It asks you to read out a one-time code — the key to your account. No genuine staff will ever ask for it; sharing it hands over your account.",
      "explainHe": "זה מבקש שתקריא קוד חד-פעמי — המפתח לחשבון שלך. אף גורם אמיתי לא יבקש זאת; שיתוף מוסר את החשבון שלך."
    },
    {
      "id": "safe_account",
      "name": "'Safe account' / APP transfer fraud",
      "nameHe": "הונאת 'חשבון בטוח' (העברה בהנחיית תוקף)",
      "category": "impersonation",
      "subcategory": "bank_impersonation",
      "regions": ["global", "IL"],
      "era": {
        "firstSeen": 2016,
        "active": true
      },
      "channels": ["call", "text"],
      "riskTier": "danger",
      "baseWeight": 0.55,
      "paymentRails": ["wire", "bank_details"],
      "urlIndicators": [],
      "linguisticIndicators": [],
      "tactics": ["authority", "fear", "urgency", "secrecy"],
      "aliases": [],
      "action": "impersonation:bank",
      "explainEn": "Someone posing as your bank or police says your account is compromised and tells you to move your money to a 'safe account'. That account is theirs. Banks never do this.",
      "explainHe": "מישהו שמתחזה לבנק או למשטרה אומר שהחשבון שלך נפרץ ומורה להעביר כסף ל'חשבון בטוח'. החשבון הזה שלהם. בנקים לעולם לא עושים זאת."
    },
    {
      "id": "smishing_delivery",
      "name": "Fake parcel / delivery",
      "nameHe": "הודעת משלוח או חבילה מזויפת",
      "category": "impersonation",
      "subcategory": "delivery",
      "regions": ["global"],
      "era": {
        "firstSeen": 2013,
        "active": true
      },
      "channels": ["text"],
      "riskTier": "danger",
      "baseWeight": 0.42,
      "paymentRails": ["bank_details", "p2p_app"],
      "urlIndicators": [],
      "linguisticIndicators": [],
      "tactics": ["urgency", "reward"],
      "aliases": [],
      "action": "delivery_parcel",
      "explainEn": "A fake delivery text asks for a small fee or your details to free a parcel. It is one of the most common scams today.",
      "explainHe": "הודעת משלוח מזויפת מבקשת עמלה קטנה או את הפרטים שלך כדי 'לשחרר' חבילה — מהודעות ההונאה הנפוצות ביותר כיום."
    }
  ];

  // Patterns are constructed at load time: a non-portable regex throws here,
  // loudly, instead of silently never matching on a victim's phone.
  FAMILIES[0].patterns = [new RegExp("\\b(read (out|me)?.{0,20}code|share (the|your) code|what('?s| is) the code|tell me the.{0,15}code|confirm the code (we|i) (sent|texted)|the code (we|i) (just )?(sent|texted)|do not share this code with anyone .{0,30}(unless|but))\\b", "i")];
  FAMILIES[1].patterns = [new RegExp("\\b(move|transfer|send) (your )?(money|funds|savings|balance|cash) to (a|the|this|our|your)?\\s?(new )?(safe|secure|holding|protected|different) account\\b", "i"), new RegExp("\\btransfer (your )?(money|funds|savings|balance) (for your )?(safety|security|protection)\\b", "i"), new RegExp("\\bfor your (safety|security),? (please )?(move|transfer)\\b", "i"), new RegExp("\\byour account (is|has been) compromised .{0,25}(move|transfer)\\b", "i"), new RegExp("\\b(we('?ll| will) keep your money safe|your money is at risk .{0,25}(transfer|move))\\b", "i"), new RegExp("\\b(don'?t|do not) tell the (bank|teller|cashier|branch)\\b", "i"), new RegExp("\\bif (the (bank|teller)|they|anyone) asks?,? (say|tell them)\\b", "i"), new RegExp("(העבר|תעביר|להעביר).{0,30}לחשבון (בטוח|מאובטח)", "i")];
  FAMILIES[2].patterns = [new RegExp("\\b(parcel|package|shipment|delivery|courier)\\b.{0,45}(fee|pay\\b|charge|customs|held|re[- ]?deliver|re[- ]?schedul|verify|confirm|incomplete|invalid|https?://|bit\\.ly|update your)", "i"), new RegExp("\\b(re[- ]?schedule delivery|redelivery|held at (our )?(depot|warehouse|customs)|address (is )?(incomplete|invalid)|(customs|shipping|redelivery|service) (fee|charge))\\b", "i"), new RegExp("\\b(royal mail|usps|fedex|ups|dhl|an post|evri|hermes|dpd)\\b.{0,40}(fee|pay|link|track|deliver)", "i")];

  const PAYMENT_RAILS = {
    "bank_details": new RegExp("\\b(account number|card number|cvv|full card details|card details|expiry date|online banking (password|login|credentials|details)|banking (password|credentials))\\b", "i"),
    "credential_harvest": new RegExp("\\b(send|share|give|tell|forward|provide|read)(\\s+me|\\s+us)?(\\s+your|\\s+the)?(\\s+[\\w-]+){0,2}?\\s+(passwords?|logins?|usernames?|passphrases?|credentials?)\\b|מסור.{0,12}(סיסמה|שם משתמש|פרטי התחברות)|שלח.{0,12}(סיסמה|פרטי התחברות)", "i"),
    "crypto": new RegExp("\\b(bitcoin|btc|ethereum|eth|usdt|tether|crypto|wallet address|binance|coinbase|metamask|seed phrase)\\b", "i"),
    "gift_card": new RegExp("\\b(gift ?cards?|itunes|google play|steam cards?|amazon cards?|voucher codes?|redeem codes?)\\b|כרטיס(י|ים)?\\s?(מתנה|גוגל|אמזון|נטענ)|גוגל\\s?פליי|קוד\\s?מימוש", "i"),
    "otp": new RegExp("\\b(send|share|give|read|tell|provide|confirm|enter|forward|verify|need|repeat|reply(\\s+with)?)(\\s+me|\\s+us)?(\\s+the|\\s+your|\\s+a)?(\\s+[\\w-]+){0,3}?\\s+(codes?|otp|passcodes?|pins?)\\b|מסור.{0,12}(קוד|סיסמה)|שלח.{0,12}(קוד|סיסמה)|הזן.{0,12}(קוד|סיסמה)|תגיד.{0,12}הקוד", "i"),
    "p2p_app": new RegExp("\\b(zelle|venmo|cash ?app|paypal friends|revolut|paybox|bit app|e[- ]?transfers?|interac|email money transfer)\\b|(?<![א-ת])[בלמ]?ביט(?![א-ת])", "i"),
    "premium_rate_call": new RegExp("\\bcall\\s?0?9(0|6)\\d{7,8}\\b|\\b0?871\\d{7}\\b|\\bcost\\s?\\d+p\\s?(/|per)\\s?min(ute)?s?\\b", "i"),
    "prepaid": new RegExp("\\b(prepaid|reload|greendot|paysafe|steam wallet)\\b", "i"),
    "remote_access": new RegExp("\\b(anydesk|teamviewer|ultraviewer|rustdesk|supremo|splashtop|zoho assist|screen ?connect|connectwise|logmein|goto ?assist|remote (access|desktop|support)|quick assist|screen ?share|share (your |the )?screen)\\b", "i"),
    "wire": new RegExp("\\b(wire transfer|western union|moneygram|bank transfer|swift|iban|routing number|sort code)\\b|\\bwire\\s+(the\\s+|your\\s+)?(balance|funds|money|payment)\\b|\\b(transfer|move|send)\\s+(the\\s+|your\\s+)?(balance|funds|money|savings|payment)\\s+(to|via|now|today)\\b", "i"),
  };
  const RAIL_WEIGHT = {
    "bank_details": 0.35,
    "credential_harvest": 0.46,
    "crypto": 0.38,
    "gift_card": 0.42,
    "otp": 0.5,
    "p2p_app": 0.3,
    "premium_rate_call": 0.34,
    "prepaid": 0.36,
    "remote_access": 0.5,
    "wire": 0.32
  };
  const RAIL_TEXT = {
    "bank_details": {
      "en": "Asks for full card or online-banking details — never share these.",
      "he": "מבקש פרטי כרטיס מלאים או בנקאות מקוונת — לעולם אל תשתף אותם."
    },
    "credential_harvest": {
      "en": "Asks you to reveal your password or login — never share these; real staff never ask.",
      "he": "מבקש שתחשוף את הסיסמה או ההתחברות שלך — לעולם אל תשתף; גורם אמיתי לעולם לא מבקש."
    },
    "crypto": {
      "en": "Wants payment in cryptocurrency, which is fast and irreversible — a scammer favourite.",
      "he": "רוצה תשלום בקריפטו, שהוא מהיר ובלתי הפיך — מועדף על רמאים."
    },
    "gift_card": {
      "en": "Asks for payment in gift cards — a hallmark of scams; no real business is paid this way.",
      "he": "מבקש תשלום בכרטיסי מתנה — סימן מובהק להונאה; אף עסק אמיתי לא מקבל תשלום כך."
    },
    "otp": {
      "en": "Asks for a one-time / verification code — the key to your account. Never share it.",
      "he": "מבקש קוד חד-פעמי / אימות — המפתח לחשבון שלך. לעולם אל תשתף."
    },
    "p2p_app": {
      "en": "Requests payment via an instant app (Zelle, Venmo, Cash App) where money can't be recovered.",
      "he": "מבקש תשלום דרך אפליקציה מיידית (זל, וונמו) שבה לא ניתן לשחזר כסף."
    },
    "premium_rate_call": {
      "en": "Pushes you to call or text a premium-rate number, which charges you just for responding.",
      "he": "דוחף אותך להתקשר או לשלוח הודעה למספר יקר במיוחד, שגובה תשלום רק על התגובה."
    },
    "prepaid": {
      "en": "Asks for prepaid or reload cards — untraceable, a classic scam payment method.",
      "he": "מבקש כרטיסים נטענים מראש — בלתי ניתנים למעקב, שיטת תשלום קלאסית בהונאות."
    },
    "remote_access": {
      "en": "Wants you to install remote-access software or share your screen — this hands over your device.",
      "he": "רוצה שתתקין תוכנת גישה מרחוק או תשתף מסך — זה מוסר את המכשיר שלך."
    },
    "wire": {
      "en": "Pushes a wire transfer (Western Union / bank wire) that can't be recalled once sent.",
      "he": "דוחף העברה בנקאית (ווסטרן יוניון / העברה) שלא ניתן לבטל לאחר השליחה."
    }
  };

  const TACTIC_SIGNALS = {
    "authority": { re: new RegExp("\\b(official|government|federal|irs|hmrc|police|court|legal action|law enforcement|tax office|social security|immigration|customs|the bank'?s? (security|fraud) team)\\b", "i"), weight: 0.22, en: "It leans on an authority's name to make you comply.", he: "זה נשען על שם של רשות כדי לגרום לך לציית." },
    "fear": { re: new RegExp("\\b(arrest(ed)?|warrant|lawsuit|penalt|fine|deport|account (closed|frozen|blocked)|legal (action|consequences)|criminal|owe|debt)\\b", "i"), weight: 0.24, en: "It uses fear of loss or punishment to override your judgement.", he: "זה משתמש בפחד מהפסד או עונש כדי לעקוף את שיקול הדעת שלך." },
    "platform_switch": { re: new RegExp("\\b((message|contact|chat with|add) me on (whatsapp|telegram|signal|viber)|(move|continue|let'?s talk) (this |our )?(chat |conversation )?(to|on) (whatsapp|telegram|signal)|my (whatsapp|telegram) (number|id) is)\\b|(עבור|נמשיך|תכתוב לי) ב?(וואטסאפ|טלגרם)", "i"), weight: 0.3, en: "It pushes the conversation onto WhatsApp/Telegram — off the platform that could protect or ban them.", he: "זה דוחף את השיחה לוואטסאפ/טלגרם — הרחק מהפלטפורמה שיכולה להגן עליך או לחסום אותם." },
    "reward": { re: new RegExp("\\b(you('?ve| have) (won|been selected)|congratulations|prize|reward|refund|compensation|inheritance|grant|free (gift|money|iphone|vacation))\\b", "i"), weight: 0.2, en: "It dangles a reward you never earned to draw you in.", he: "זה מנופף בפרס שמעולם לא הרווחת כדי למשוך אותך." },
    "scarcity": { re: new RegExp("\\b(limited (time|offer|slots)|only \\d+ left|exclusive|selected|lucky (winner|few)|while stocks last)\\b", "i"), weight: 0.18, en: "It manufactures scarcity to rush your decision.", he: "זה ממציא מחסור כדי לזרז את ההחלטה שלך." },
    "secrecy": { re: new RegExp("\\b(don'?t tell|keep (this|it) (secret|confidential|between us)|do not (share|discuss|mention)|stay on the (phone|line)|don'?t hang up|don'?t contact)\\b", "i"), weight: 0.3, en: "It tells you to keep it secret and stay isolated — so no one warns you.", he: "זה אומר לך לשמור בסוד ולהישאר מבודד — כדי שאף אחד לא יזהיר אותך." },
    "trust_build": { re: new RegExp("\\b(i love you|my dear|soulmate|god ?bless|dear (beloved|friend)|trust me|we have a connection)\\b", "i"), weight: 0.18, en: "It builds false intimacy or trust before the ask.", he: "זה בונה אינטימיות או אמון מזויפים לפני הבקשה." },
    "urgency": { re: new RegExp("\\b(urgent|immediately|right away|within \\d+ (min|hour|day)|act now|expires?|expiring|last (chance|warning)|final notice|deadline|today only|24 hours|48 hours|suspend(ed|ing)?)\\b", "i"), weight: 0.28, en: "It pressures you to act fast so you won't stop to think.", he: "זה לוחץ עליך לפעול מהר כדי שלא תעצור לחשוב." },
  };

  // Brand-impersonation lists (D-03b), in AUTHORED order — both consumers
  // iterate and break on the first hit, so position is behavior.
  const SENDER_BRANDS = [
    "paypal",
    "apple",
    "microsoft",
    "amazon",
    "google",
    "netflix",
    "facebook",
    "whatsapp",
    "fedex",
    "barclays",
    "chase",
    "wellsfargo",
    "leumi",
    "hapoalim",
    "binance",
    "coinbase"
  ];
  const URL_BRANDS = [
    "paypal",
    "apple",
    "microsoft",
    "amazon",
    "google",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "fedex",
    "ups",
    "dhl",
    "usps",
    "royalmail",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "hsbc",
    "barclays",
    "citibank",
    "leumi",
    "hapoalim",
    "mizrahi",
    "israelpost",
    "bituachleumi",
    "irs",
    "binance",
    "coinbase",
    "metamask",
    "ezpass"
  ];

  // Anti-evasion tables, compiled from the SAME detection-data/normalize.yaml
  // the Python normalizer uses (DATA-05). Keys are escaped codepoints so an
  // invisible or look-alike character cannot hide in this file.
  const NORMALIZE = {
    homoglyph: { "\u0391": "A", "\u0395": "E", "\u039a": "K", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03b1": "a", "\u03b9": "i", "\u03bc": "u", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u0405": "S", "\u0406": "I", "\u0408": "J", "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0423": "Y", "\u0425": "X", "\u0430": "a", "\u0435": "e", "\u043a": "k", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u044c": "b", "\u0455": "s", "\u0456": "i", "\u0458": "j", "\u0475": "v", "\u04bb": "h", "\u04cf": "l", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u2170": "i", "\u217c": "l" },
    invisible: { "\u00ad": "", "\u180e": "", "\u200b": "", "\u200c": "", "\u200d": "", "\u200e": "", "\u200f": "", "\u202a": "", "\u202b": "", "\u202c": "", "\u202d": "", "\u202e": "", "\u2060": "", "\u2066": "", "\u2067": "", "\u2068": "", "\u2069": "", "\ufeff": "" },
    leet: { "\u0024": "s", "\u0030": "o", "\u0031": "l", "\u0033": "e", "\u0034": "a", "\u0035": "s", "\u0037": "t", "\u0038": "b", "\u0040": "a" },
    hebrewFinalForm: {  },
    translit: {  },
  };

  const FAMILY_BY_ID = {};
  for (const f of FAMILIES) FAMILY_BY_ID[f.id] = f;
  const CATEGORIES = ["account_takeover", "impersonation"];

  // RegExp objects are deliberately NOT frozen: a global/sticky regex writes
  // its own lastIndex during exec(), which throws on a frozen object in strict
  // mode. Their containers are frozen, so the graph is still tamper-evident.
  const deepFreeze = (o) => {
    if (o && typeof o === "object" && !Object.isFrozen(o) && !(o instanceof RegExp)) {
      Object.freeze(o);
      for (const k of Object.keys(o)) deepFreeze(o[k]);
    }
    return o;
  };

  return deepFreeze({ SOURCE_VERSIONS, FAMILIES, FAMILY_BY_ID, PAYMENT_RAILS,
    RAIL_WEIGHT, RAIL_TEXT, TACTIC_SIGNALS, SENDER_BRANDS, URL_BRANDS,
    NORMALIZE, CATEGORIES });
})();

if (typeof module !== "undefined" && module.exports) {
  module.exports = FRAUDSAFE_TAXONOMY;
} else if (typeof globalThis !== "undefined") {
  globalThis.FRAUDSAFE_TAXONOMY = FRAUDSAFE_TAXONOMY;
}
