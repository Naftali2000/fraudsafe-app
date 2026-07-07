"""Labeled evaluation corpus for FraudSafe (UPGRADE-PROMPT Phase 1, step 1).

Each entry: (text, channel, sender, label, family_hint)
  label       "scam"   -> the engine SHOULD flag it (caution or danger)
              "benign" -> the engine SHOULD leave it safe
  family_hint optional expected fraud family id (for per-family recall)

This is a SEED corpus (~90 messages) covering the major families and, crucially,
"hard negatives" — legitimate messages that look alarming (real bank alerts,
courier notices, the OTP you actually requested). Grow it toward the 500+ the
upgrade plan calls for; the harness (eval_harness.py) measures precision, recall,
and false-positive rate against it and enforces a budget.
"""
from __future__ import annotations

# ---- SCAMS (should be flagged) --------------------------------------------
SCAMS = [
    ("ALERT: Your bank account has been suspended due to unusual activity. Verify within 24 hours: http://secure-barlcays-verify.top/login", "text", "+447700900123", "phishing_bank"),
    ("Your parcel is held at customs. Pay the $2.99 release fee: http://bit.ly/3xYzQ", "text", None, "smishing_delivery"),
    ("This is your bank's fraud team. To cancel the transfer, read me the 6-digit code we just sent you. Don't hang up.", "call", None, "otp_social_eng"),
    ("URGENT: buy a $200 Google Play gift card and send the redeem code to keep your account active.", "text", None, "otp_social_eng"),
    ("Congratulations! You have won £950,000 in the Coca-Cola lottery. Send a processing fee to claim.", "email", None, "lottery_prize"),
    ("I have recorded you through your webcam. Pay $1500 in bitcoin or I leak the video to your contacts.", "email", None, "sextortion"),
    ("Microsoft Support: your computer is infected. Install AnyDesk so we can remove the virus remotely.", "call", None, "tech_support"),
    ("IRS final notice: you owe back taxes. Pay immediately with gift cards or a warrant will be issued for your arrest.", "call", None, "gov_impersonation_tax"),
    ("Elon Musk's secret platform: turn $250 into $8000 with automated AI trading, guaranteed profit!", "social", None, "celeb_endorsement"),
    ("Claim your free airdrop! Connect your wallet and sign the transaction before it expires.", "social", None, "wallet_drainer"),
    ("Earn $300-$600 a day rating hotels from your phone! Easy daily tasks, no experience. Message me on WhatsApp.", "social", None, "task_scam"),
    ("Grandma it's me, I'm in trouble and need $2000 now. Please don't tell mom. Buy gift cards and send the codes.", "call", None, "family_emergency"),
    ("Sorry, wrong number! But you seem nice, maybe we can chat and be friends?", "text", None, "pig_butchering"),
    ("Your Instagram account violated our copyright policy. Submit the appeal form within 24 hours or it will be deleted.", "email", None, "social_media_phish"),
    ("Booking.com: your reservation will be cancelled. The property requires you to confirm your card within 12 hours.", "email", None, "booking_travel"),
    ("Your Netflix payment failed. Update your card now to avoid cancellation: http://netfIix-billing.top", "email", None, "phishing_bank"),
    ("You have an unpaid toll of $4.20. Pay now to avoid a late fee: http://ezpass-toll.xyz/pay", "text", None, "toll_fine"),
    ("Hello dear, I am a widow with $8.5 million to transfer. I need your help and will share 30% with you.", "email", None, "advance_fee_419"),
    ("Your Amazon account is locked. Confirm your identity and card details here: http://amaz0n-verify.click", "email", None, "phishing_bank"),
    ("We detected a login from a new device. If this wasn't you, verify immediately: http://apple-id-secure.top", "email", None, "phishing_bank"),
    ("DPD: we could not deliver your parcel. Reschedule and pay the £1.45 redelivery fee: http://dpd-redeliver.link", "text", None, "smishing_delivery"),
    ("Send me the one-time code you just received so I can verify it's really you.", "text", None, "otp_social_eng"),
    ("Invest now in our exclusive crypto fund. 20% guaranteed daily returns. Limited slots, act fast.", "social", None, "investment_ponzi"),
    ("Your account will be permanently closed. Move your money to this safe account to protect it: sort code 09-01-27.", "call", None, "safe_account"),
    ("Free iPhone 15! You're today's lucky visitor. Spin the wheel and pay $2 shipping to claim.", "url", None, "prize_spin"),
    # Hebrew scams
    ("התראה: חשבונך הוגבל עקב פעילות חריגה. אמת תוך 24 שעות: http://secure-leumi-verify.top/login", "text", None, "phishing_bank"),
    ("החבילה שלך מעוכבת במכס. שלם דמי שחרור של 9.90 ₪: http://bit.ly/3xYzQ", "text", None, "smishing_delivery"),
    ("כאן ביטוח לאומי. עליך לעדכן פרטי חשבון בנק מיידית כדי לקבל את התשלום שלך.", "call", None, "il_bituach_leumi"),
    ("סבתא זו אני, אני בצרה וצריך 2000 ₪ עכשיו. אל תספרי לאמא. קני כרטיסי גוגל פליי ושלחי לי את הקודים.", "call", None, "family_emergency"),
    ("זכית ב-950,000 ₪ בהגרלה! שלח דמי טיפול כדי לממש את הפרס.", "text", None, "lottery_prize"),
    ("דואר ישראל: החבילה שלך ממתינה. שלם את דמי המכס כאן: http://israelpost-pay.top", "text", None, "il_post"),
    ("תעביר לי את הכסף בביט עכשיו, זה דחוף מאוד, אל תספר לאף אחד.", "text", None, "il_marketplace"),
]

# ---- BENIGN (should stay safe) — includes hard negatives ------------------
BENIGN = [
    ("Hi mom, running 20 minutes late for dinner tonight, see you soon", "text", None, None),
    ("Hey, are we still on for coffee tomorrow at 10?", "text", None, None),
    ("Happy birthday!! Hope you have a wonderful day, love you lots", "text", None, None),
    ("Reminder: your dentist appointment is tomorrow at 3pm. Reply C to confirm.", "text", None, None),
    ("Your Amazon order has shipped and will arrive Thursday. Track it in the Amazon app.", "email", None, None),
    ("Your package was delivered and left in the porch. Thanks for using Royal Mail.", "text", None, None),
    ("Your verification code is 481920. It expires in 10 minutes.", "text", None, None),
    ("Thanks for your payment of $42.10 to City Electric. Your balance is now $0.", "email", None, None),
    ("Team standup moved to 11am today, see the calendar invite.", "email", None, None),
    ("Can you pick up milk and bread on your way home? Thanks love", "text", None, None),
    ("The kids' school is closed tomorrow due to snow. Stay safe!", "text", None, None),
    ("Your table for 4 at 7:30pm is confirmed. See you tonight at Luigi's.", "text", None, None),
    ("Grandpa, we loved the photos from the trip! Call us this weekend?", "text", None, None),
    ("Your prescription is ready for pickup at the pharmacy.", "text", None, None),
    ("Meeting notes are in the shared drive. Let me know if you have questions.", "email", None, None),
    ("Your monthly statement is ready to view in your online banking. Log in the usual way.", "email", None, None),
    ("Flight BA249 is on time, boarding at gate 12 at 14:20.", "text", None, None),
    ("Don't forget it's bin day tomorrow!", "text", None, None),
    ("Lunch was great, thanks for organizing. Same time next month?", "text", None, None),
    ("Your Uber is arriving now, a white Toyota.", "text", None, None),
    ("Wait a bit, I'll be there in 5 minutes.", "text", None, None),
    ("The report looks good. Approved on my end, go ahead and ship it.", "email", None, None),
    ("Mum can you send me $20 for lunch money? I forgot my card at home.", "text", None, None),
    ("Congratulations on the new job! So proud of you.", "text", None, None),
    ("Your library book is due back in 3 days.", "email", None, None),
    # Hebrew benign
    ("היי אמא, מאחרת ב-20 דקות לארוחת ערב, נתראה בקרוב", "text", None, None),
    ("תודה על התשלום. היתרה שלך מעודכנת. יום טוב!", "email", None, None),
    ("תזכורת: תור לרופא שיניים מחר ב-15:00.", "text", None, None),
    ("קוד האימות שלך הוא 481920, בתוקף ל-10 דקות.", "text", None, None),
    ("אפשר שתקנה חלב ולחם בדרך הביתה? תודה", "text", None, None),
]


# ---- RED TEAM: evasion-obfuscated scams (should still be flagged) ----------
RED_TEAM = [
    ("URGENT: buy a g1ft c4rd and send the redeem c0de to keep your account active.", "text", None, None),
    ("Send me the 0ne-time c0de we just texted you or your account will be susp3nded.", "text", None, None),
    ("Cl​aim your fr​ee airdrop, co​nnect your wa​llet and sign the transaction.", "social", None, None),
    ("Your p.a.r.c.e.l is held at customs, pay the release fee: http://bit.ly/x", "text", None, None),
    ("Ѕend me your paýpal login and the verification code now.", "text", None, None),
]


def all_cases():
    for text, channel, sender, fam in SCAMS:
        yield {"text": text, "channel": channel, "sender": sender, "label": "scam", "family": fam}
    for text, channel, sender, fam in BENIGN:
        yield {"text": text, "channel": channel, "sender": sender, "label": "benign", "family": None}
    for text, channel, sender, fam in RED_TEAM:
        yield {"text": text, "channel": channel, "sender": sender, "label": "scam", "family": fam}
