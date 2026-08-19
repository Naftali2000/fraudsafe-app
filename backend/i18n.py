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
        "otp_redacted_explanation": "Your phone hid this message so we could not check it. If it was a verification code, or someone is asking you to read them a code, that is a scam.",
        "otp_redacted_action": "Never share a code, password or PIN. If unsure, call the company using a number you already trust.",
    },
    "he": {
        "safe_explanation": "שום דבר כאן לא נראה כמו הונאה. אין לחץ, אין קישורים חשודים, ואין בקשות לכסף או לקודים.",
        "safe_action": "נראה תקין. עדיין, אם משהו מרגיש לא בסדר, פנה לחברה דרך מספר שאתה כבר סומך עליו.",
        "generic_danger_explanation": "הודעה זו מציגה כמה סימנים של הונאה.",
        "guardian_blocked_explanation": "השולח הזה כבר נחסם — על ידך או על ידי המגן המשפחתי — אחרי ניסיון הונאה קודם.",
        "guardian_blocked_action": "אל תגיב ואל תלחץ על כלום. מחק את זה. המגן שלך כבר מכיר את התוקף הזה.",
        "otp_redacted_explanation": "הטלפון שלך הסתיר את ההודעה הזו כך שלא יכולנו לבדוק אותה. אם זה היה קוד אימות, או שמישהו מבקש שתקריא לו קוד, זו הונאה.",
        "otp_redacted_action": "לעולם אל תמסור קוד, סיסמה או קוד PIN. אם אינך בטוח, התקשר לחברה במספר שאתה כבר סומך עליו.",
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
        # D-09 — the highest-stakes string in this product. The reader is very
        # often a 14-year-old boy, alone, at the worst hour of his life, who has
        # been told his life is over unless he pays in the next twenty minutes.
        # This is deliberately NOT the `extortion` line above, for two reasons:
        #
        #   1. It would be FALSE. The adult mass-mailer is a bluff worked off a
        #      breach list — there is no video. In financial sextortion of a minor
        #      the offender genuinely holds an image the child sent. Telling that
        #      child "these threats are almost always empty" is a lie he can
        #      immediately disprove, and the moment he disproves it he stops
        #      believing the rest of the advice too.
        #   2. A child in this position does not need market advice about a bluff.
        #      He needs to be told he is not in trouble and it is not his fault,
        #      because shame and the fear of punishment are what stop him telling
        #      an adult — and not telling an adult is what has killed dozens of
        #      teenage boys (NCMEC/Thorn; catalog §C2).
        #
        # Hence reassurance FIRST, then the three actions, in the order a panicking
        # reader needs them: don't pay (paying does not end it — offenders keep
        # extorting after payment), keep the messages (they are the evidence a
        # report is built on), and route to a trusted adult plus a real channel.
        #
        # The channels named here are deliberately ones we are sure of:
        # report.cybertip.org is NCMEC's CyberTipline report form. Nothing else is
        # named, and no number is invented — an invented hotline in this string
        # sends a child in crisis to a dead end, which is D-12 (honesty) at its
        # highest possible cost.
        "crisis:sextortion_minor": "Not your fault. You're not in trouble. Don't pay. Keep the messages. Tell a trusted adult now, and report it at report.cybertip.org.",
        "delivery_parcel": "Don't tap the link or pay a fee. Check directly on the courier's official app or website.",
        # ---- channel-aware actions -------------------------------------------------
        # These exist because an action has to be something the reader can actually DO
        # on the channel they are on. Telling someone in a phone call "don't tap any
        # link" names nothing they can see; telling someone reading an email to "hang
        # up now" names nothing they can do. Both used to happen — deepfake_voice (a
        # call) and fake_invoice_saas (an email) shared bank/remote-access text written
        # for the other medium. tests/test_action_coherence.py now fails the build on it.
        "impersonation:voice": "Hang up. Call the person or company back on a number you already have — never one they just gave you.",
        "impersonation:bank_call": "No real bank or police officer will ask you to move your money. Hang up and call your bank on the number on your card.",
        "crisis:family_emergency": "Don't send money or gift cards. Hang up and call your relative on a number you already have. Tell someone you trust.",
        "crisis:kidnapping": "Don't send money. Ask them something only your family would know, and get someone else to call your relative right now. Then call the police.",
        "deception:fake_offer": "Don't tap the link or enter any details. Open the company's own app, or type their address yourself, and check there.",
        "qr_code": "Don't scan the code. If it says it is from a company, open their app or type their address yourself.",
        "malware_file": "Don't open the attachment and don't allow anything it asks for. Delete the message.",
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
        # See the English note above. The Israeli channel is מוקד 105 — the
        # national hotline for protecting children online, reached by dialling
        # 105. It is named because it is real, correctly named, and free to call;
        # no other number is given and none is guessed.
        "crisis:sextortion_minor": "זו לא אשמתך ואתה לא בצרות. אל תשלם. אל תמחק את ההודעות. ספר עכשיו למבוגר שאתה סומך עליו, והתקשרו יחד למוקד 105.",
        "delivery_parcel": "אל תלחץ על הקישור ואל תשלם עמלה. בדוק ישירות באפליקציה או באתר הרשמי של חברת המשלוחים.",
        "impersonation:voice": "נתק. התקשר חזרה לאדם או לחברה במספר שכבר יש לך — לעולם לא במספר שהם נתנו לך עכשיו.",
        "impersonation:bank_call": "שום בנק אמיתי ושום שוטר אמיתי לא יבקש ממך להעביר כסף. נתק והתקשר לבנק שלך במספר שמופיע על הכרטיס.",
        "crisis:family_emergency": "אל תשלח כסף ואל תקנה כרטיסי מתנה. נתק והתקשר לקרוב שלך במספר שכבר יש לך. ספר למישהו שאתה סומך עליו.",
        "crisis:kidnapping": "אל תשלח כסף. שאל שאלה שרק המשפחה שלך יודעת את התשובה עליה, ובקש ממישהו אחר להתקשר לקרוב שלך עכשיו. אחר כך התקשר למשטרה.",
        "deception:fake_offer": "אל תלחץ על הקישור ואל תמלא פרטים. פתח את האפליקציה של החברה, או הקלד את הכתובת שלה בעצמך, ובדוק שם.",
        "qr_code": "אל תסרוק את הקוד. אם כתוב שהוא מחברה מוכרת, פתח את האפליקציה שלה או הקלד את הכתובת בעצמך.",
        "malware_file": "אל תפתח את הקובץ המצורף ואל תאשר שום דבר שהוא מבקש. מחק את ההודעה.",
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
