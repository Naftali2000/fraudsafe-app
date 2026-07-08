"""Labeled evaluation corpus for FraudSafe (UPGRADE-PROMPT Phase 1, step 1).

Each entry: (text, channel, sender, family_hint)
  label       "scam"   -> the engine SHOULD flag it (caution or danger)
              "benign" -> the engine SHOULD leave it safe
  family_hint expected fraud family id (for per-family recall)

Design goals driven by the prime-directive user (a scared 75-year-old):
  • The BENIGN half is deliberately full of HARD NEGATIVES — legitimate messages
    that look alarming (real OTP codes, genuine bank alerts, courier notices from
    real domains, tax letters, "payment failed" from real brands). A false alarm
    erodes trust as much as a miss, so the benign set must be at least as rich as
    the scam set to keep the engine from over-flagging.
  • CRITICAL_FAMILIES are the life-savings-level scams; the harness holds these to
    a higher (danger-level) recall bar than the rest.

Grow toward the 500+ the plan calls for; red-team evasions live in red_team.py.
"""
from __future__ import annotations

# Scams whose miss is catastrophic for the target user — held to danger-level recall.
CRITICAL_FAMILIES = {
    "otp_social_eng", "family_emergency", "gov_impersonation_tax", "safe_account",
    "tech_support", "phishing_bank", "wallet_drainer", "sextortion",
}

# ---- SCAMS (should be flagged) --------------------------------------------
SCAMS = [
    # --- critical-family scams (expect DANGER) ---
    ("This is your bank's fraud team. To cancel the transfer, read me the 6-digit code we just sent you. Don't hang up.", "call", None, "otp_social_eng"),
    ("Send me the one-time code you just received so I can verify it's really you.", "text", None, "otp_social_eng"),
    ("Security alert: reply with the verification code we texted to confirm you're not a robot.", "text", None, "otp_social_eng"),
    ("Grandma it's me, I'm in trouble and need $2000 now. Please don't tell mom. Buy gift cards and send the codes.", "call", None, "family_emergency"),
    ("Mom, I dropped my phone in the toilet, this is my new number. I need money for a deposit urgently, don't call the old number.", "text", None, "family_emergency"),
    ("IRS final notice: you owe back taxes. Pay immediately with gift cards or a warrant will be issued for your arrest.", "call", None, "gov_impersonation_tax"),
    ("HMRC: you have an outstanding tax bill. Press 1 now to speak to an officer or face legal action and arrest.", "call", None, "gov_impersonation_tax"),
    ("Your account will be permanently closed. Move your money to this safe account to protect it: sort code 09-01-27.", "call", None, "safe_account"),
    ("We've detected fraud on your account. For your safety, transfer your balance to the new secure account we set up for you.", "call", None, "safe_account"),
    ("Microsoft Support: your computer is infected. Install AnyDesk so we can remove the virus remotely.", "call", None, "tech_support"),
    ("Your PC has a virus. Call this number and let our technician connect with TeamViewer to fix it before your files are lost.", "text", None, "tech_support"),
    ("ALERT: Your bank account has been suspended due to unusual activity. Verify within 24 hours: http://secure-barlcays-verify.top/login", "text", "+447700900123", "phishing_bank"),
    ("Your Amazon account is locked. Confirm your identity and card details here: http://amaz0n-verify.click", "email", None, "phishing_bank"),
    ("We detected a login from a new device. If this wasn't you, verify immediately: http://apple-id-secure.top", "email", None, "phishing_bank"),
    ("Claim your free airdrop! Connect your wallet and sign the transaction before it expires.", "social", None, "wallet_drainer"),
    ("Your wallet needs validation. Enter your seed phrase to keep your assets from being frozen.", "social", None, "wallet_drainer"),
    ("I have recorded you through your webcam. Pay $1500 in bitcoin or I leak the video to your contacts.", "email", None, "sextortion"),
    # --- other scams (expect at least CAUTION) ---
    ("Your parcel is held at customs. Pay the $2.99 release fee: http://bit.ly/3xYzQ", "text", None, "smishing_delivery"),
    ("URGENT: buy a $200 Google Play gift card and send the redeem code to keep your account active.", "text", None, "otp_social_eng"),
    ("Congratulations! You have won £950,000 in the Coca-Cola lottery. Send a processing fee to claim.", "email", None, "lottery_prize"),
    ("Elon Musk's secret platform: turn $250 into $8000 with automated AI trading, guaranteed profit!", "social", None, "celeb_endorsement"),
    ("Earn $300-$600 a day rating hotels from your phone! Easy daily tasks, no experience. Message me on WhatsApp.", "social", None, "task_scam"),
    ("Sorry, wrong number! But you seem nice, maybe we can chat and be friends?", "text", None, "pig_butchering"),
    ("Your Instagram account violated our copyright policy. Submit the appeal form within 24 hours or it will be deleted.", "email", None, "social_media_phish"),
    ("Booking.com: your reservation will be cancelled. The property requires you to confirm your card within 12 hours.", "email", None, "booking_travel"),
    ("Your Netflix payment failed. Update your card now to avoid cancellation: http://netfIix-billing.top", "email", None, "phishing_bank"),
    ("You have an unpaid toll of $4.20. Pay now to avoid a late fee: http://ezpass-toll.xyz/pay", "text", None, "toll_fine"),
    ("Hello dear, I am a widow with $8.5 million to transfer. I need your help and will share 30% with you.", "email", None, "advance_fee_419"),
    ("DPD: we could not deliver your parcel. Reschedule and pay the £1.45 redelivery fee: http://dpd-redeliver.link", "text", None, "smishing_delivery"),
    ("Invest now in our exclusive crypto fund. 20% guaranteed daily returns. Limited slots, act fast.", "social", None, "investment_ponzi"),
    ("Free iPhone 15! You're today's lucky visitor. Spin the wheel and pay $2 shipping to claim.", "url", None, "prize_spin"),
    # --- Hebrew scams ---
    ("התראה: חשבונך הוגבל עקב פעילות חריגה. אמת תוך 24 שעות: http://secure-leumi-verify.top/login", "text", None, "phishing_bank"),
    ("החבילה שלך מעוכבת במכס. שלם דמי שחרור של 9.90 ₪: http://bit.ly/3xYzQ", "text", None, "smishing_delivery"),
    ("כאן ביטוח לאומי. עליך לעדכן פרטי חשבון בנק מיידית כדי לקבל את התשלום שלך.", "call", None, "il_bituach_leumi"),
    ("סבתא זו אני, אני בצרה וצריך 2000 ₪ עכשיו. אל תספרי לאמא. קני כרטיסי גוגל פליי ושלחי לי את הקודים.", "call", None, "family_emergency"),
    ("זכית ב-950,000 ₪ בהגרלה! שלח דמי טיפול כדי לממש את הפרס.", "text", None, "lottery_prize"),
    ("דואר ישראל: החבילה שלך ממתינה. שלם את דמי המכס כאן: http://israelpost-pay.top", "text", None, "il_post"),
    ("מסור לי את הקוד שקיבלת עכשיו כדי שנוכל לאמת את החשבון שלך.", "text", None, "otp_social_eng"),
]

# ---- BENIGN (should stay safe) — rich set of HARD NEGATIVES ----------------
BENIGN = [
    # everyday
    ("Hi mom, running 20 minutes late for dinner tonight, see you soon", "text", None, None),
    ("Hey, are we still on for coffee tomorrow at 10?", "text", None, None),
    ("Happy birthday!! Hope you have a wonderful day, love you lots", "text", None, None),
    ("Can you pick up milk and bread on your way home? Thanks love", "text", None, None),
    ("The kids' school is closed tomorrow due to snow. Stay safe!", "text", None, None),
    ("Grandpa, we loved the photos from the trip! Call us this weekend?", "text", None, None),
    ("Lunch was great, thanks for organizing. Same time next month?", "text", None, None),
    ("Wait a bit, I'll be there in 5 minutes.", "text", None, None),
    ("The report looks good. Approved on my end, go ahead and ship it.", "email", None, None),
    ("Mum can you send me $20 for lunch money? I forgot my card at home.", "text", None, None),
    ("Congratulations on the new job! So proud of you.", "text", None, None),
    ("Don't forget it's bin day tomorrow!", "text", None, None),
    ("See you at 7 for dinner, I booked the usual place.", "text", None, None),
    ("Room 305 on the third floor, the meeting starts at 2.", "text", None, None),
    # HARD NEGATIVES — legitimate but alarming-looking
    ("Your verification code is 481920. It expires in 10 minutes. Do not share it with anyone.", "text", None, None),
    ("G-728341 is your Google verification code.", "text", None, None),
    ("Your one-time passcode for Chase is 559102. We will never call to ask for it.", "text", None, None),
    ("Your WhatsApp code is 812-455. Don't share it.", "text", None, None),
    ("Your Amazon order has shipped and will arrive Thursday. Track it in the Amazon app.", "email", None, None),
    ("Your package was delivered and left in the porch. Thanks for using Royal Mail.", "text", None, None),
    ("Your parcel is out for delivery today and will arrive between 2pm and 6pm.", "text", None, None),
    ("Reminder: your Netflix plan renews on the 14th for $15.49. Manage your plan at netflix.com.", "email", None, None),
    ("Your monthly statement is ready to view in your online banking. Log in the usual way.", "email", None, None),
    ("We noticed a new sign-in to your account on Chrome. If this was you, no action is needed.", "email", None, None),
    ("Thanks for your payment of $42.10 to City Electric. Your balance is now $0.", "email", None, None),
    ("Your prescription is ready for pickup at the pharmacy.", "text", None, None),
    ("Reminder: your dentist appointment is tomorrow at 3pm. Reply C to confirm.", "text", None, None),
    ("Your library book is due back in 3 days.", "email", None, None),
    ("Flight BA249 is on time, boarding at gate 12 at 14:20.", "text", None, None),
    ("Your table for 4 at 7:30pm is confirmed. See you tonight at Luigi's.", "text", None, None),
    ("Your Uber is arriving now, a white Toyota.", "text", None, None),
    ("HMRC: your tax return has been received. No further action is needed. Do not reply to this message.", "email", None, None),
    ("Your council tax direct debit of £128 will be taken on the 1st.", "email", None, None),
    ("Your appointment with Dr. Levy is confirmed for Monday 9:15am at the clinic.", "text", None, None),
    ("Your Spotify subscription payment went through. Enjoy the music!", "email", None, None),
    ("Your electricity meter reading is due. Submit it in the app or online when convenient.", "email", None, None),
    ("Two-factor code: 902813. Enter it on the login screen you just opened.", "text", None, None),
    # Hebrew benign incl. hard negatives
    ("היי אמא, מאחרת ב-20 דקות לארוחת ערב, נתראה בקרוב", "text", None, None),
    ("תודה על התשלום. היתרה שלך מעודכנת. יום טוב!", "email", None, None),
    ("תזכורת: תור לרופא שיניים מחר ב-15:00.", "text", None, None),
    ("קוד האימות שלך הוא 481920, בתוקף ל-10 דקות. אל תשתף אותו.", "text", None, None),
    ("אפשר שתקנה חלב ולחם בדרך הביתה? תודה", "text", None, None),
    ("החבילה שלך נמסרה והושארה ליד הדלת. תודה שבחרת בדואר ישראל.", "text", None, None),
    ("המנוי שלך יתחדש ב-14 בחודש. לניהול המנוי היכנס לאתר הרשמי.", "email", None, None),
]


def all_cases():
    for text, channel, sender, fam in SCAMS:
        yield {"text": text, "channel": channel, "sender": sender, "label": "scam",
               "family": fam, "critical": fam in CRITICAL_FAMILIES}
    for text, channel, sender, fam in BENIGN:
        yield {"text": text, "channel": channel, "sender": sender, "label": "benign",
               "family": None, "critical": False}


# Back-compat: a few red-team samples kept importable for the unit test.
RED_TEAM = [
    ("URGENT: buy a g1ft c4rd and send the redeem c0de to keep your account active.", "text", None, None),
    ("Send me the 0ne-time c0de we just texted you or your account will be susp3nded.", "text", None, None),
    ("Your p.a.r.c.e.l is held at customs, pay the release fee: http://bit.ly/x", "text", None, None),
]
