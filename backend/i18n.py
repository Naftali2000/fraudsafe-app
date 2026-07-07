"""Bilingual strings + recommended-action templates (English + Hebrew).

Hebrew is a launch language with full RTL support. Adding a language is a matter
of extending these dicts — no engine changes (see Phase 4 localization).
"""
from __future__ import annotations

STRINGS = {
    "en": {
        "safe_explanation": "Nothing here looks like a scam. No pressure, no suspicious links, no requests for money or codes.",
        "safe_action": "Looks fine. Still, if anything feels off, contact the company using a number you already trust.",
        "generic_danger_explanation": "This message shows several signs of a scam.",
        "guardian_blocked_explanation": "This sender was already blocked — by you or by your family guardian — after a previous scam attempt.",
        "guardian_blocked_action": "Don't reply and don't tap anything. Delete it. Your shield already knows this attacker.",
    },
    "he": {
        "safe_explanation": "שום דבר כאן לא נראה כמו הונאה. אין לחץ, אין קישורים חשודים, ואין בקשות לכסף או לקודים.",
        "safe_action": "נראה תקין. עדיין, אם משהו מרגיש לא בסדר, פנה לחברה דרך מספר שאתה כבר סומך עליו.",
        "generic_danger_explanation": "הודעה זו מציגה כמה סימנים של הונאה.",
        "guardian_blocked_explanation": "השולח הזה כבר נחסם — על ידך או על ידי המגן המשפחתי — אחרי ניסיון הונאה קודם.",
        "guardian_blocked_action": "אל תגיב ואל תלחץ על כלום. מחק את זה. המגן שלך כבר מכיר את התוקף הזה.",
    },
}

# Action templates keyed by tactic, with a fallback by risk level.
ACTIONS = {
    "en": {
        "impersonation:bank": "Don't tap any link. Call your bank using the number on the back of your card.",
        "impersonation:government": "Don't pay or reply. Contact the agency directly through their official website.",
        "payment_redirection": "Do not send any money. Stop and verify with the person or company through a number you already know.",
        "credential_otp": "Never share the code or your password. Hang up or delete this — no real staff will ever ask for it.",
        "remote_access": "Do not install anything or give access. Hang up now and turn off your device if unsure.",
        "secrecy": "Don't keep this secret. Talk to someone you trust before doing anything.",
        "romance": "Do not send money. Genuine partners don't ask for cash. Talk to a trusted friend about this.",
        "lottery_prize": "Ignore it and don't pay any 'fee'. You can't win a lottery you never entered.",
        "extortion": "Don't pay and don't reply. These threats are almost always empty. Save the message and tell someone you trust.",
        "delivery_parcel": "Don't tap the link or pay a fee. Check directly on the courier's official app or website.",
        "urgency": "Slow down. The urgency is the trick. Verify through a channel you already trust before acting.",
        "_danger": "Don't tap any link, reply, or share details. Verify through a number or app you already trust.",
        "_caution": "Be careful. Don't tap links or share details until you've verified who this really is.",
    },
    "he": {
        "impersonation:bank": "אל תלחץ על אף קישור. התקשר לבנק שלך דרך המספר שבגב הכרטיס.",
        "impersonation:government": "אל תשלם ואל תגיב. פנה לרשות ישירות דרך האתר הרשמי שלה.",
        "payment_redirection": "אל תשלח כסף. עצור ואמת מול האדם או החברה דרך מספר שאתה כבר מכיר.",
        "credential_otp": "לעולם אל תשתף את הקוד או הסיסמה. נתק או מחק — גורם אמיתי לעולם לא יבקש זאת.",
        "remote_access": "אל תתקין דבר ואל תיתן גישה. נתק עכשיו וכבה את המכשיר אם אינך בטוח.",
        "secrecy": "אל תשמור זאת בסוד. דבר עם מישהו שאתה סומך עליו לפני שתעשה משהו.",
        "romance": "אל תשלח כסף. בני זוג אמיתיים לא מבקשים מזומן. שתף חבר שאתה סומך עליו.",
        "lottery_prize": "התעלם ואל תשלם שום 'עמלה'. אי אפשר לזכות בהגרלה שמעולם לא נרשמת אליה.",
        "extortion": "אל תשלם ואל תגיב. האיומים האלה כמעט תמיד ריקים. שמור את ההודעה וספר למישהו שאתה סומך עליו.",
        "delivery_parcel": "אל תלחץ על הקישור ואל תשלם עמלה. בדוק ישירות באפליקציה או באתר הרשמי של חברת המשלוחים.",
        "urgency": "האט. הדחיפות היא הטריק. אמת דרך ערוץ שאתה כבר סומך עליו לפני שתפעל.",
        "_danger": "אל תלחץ על קישור, אל תגיב ואל תשתף פרטים. אמת דרך מספר או אפליקציה שאתה כבר סומך עליו.",
        "_caution": "היזהר. אל תלחץ על קישורים ואל תשתף פרטים עד שתאמת מי זה באמת.",
    },
}


def t(key: str, lang: str) -> str:
    return STRINGS.get(lang, STRINGS["en"]).get(key, STRINGS["en"].get(key, key))


def action_for(tactic: str | None, level: str, lang: str) -> str:
    table = ACTIONS.get(lang, ACTIONS["en"])
    if tactic and tactic in table:
        return table[tactic]
    return table["_danger"] if level == "danger" else table["_caution"]
