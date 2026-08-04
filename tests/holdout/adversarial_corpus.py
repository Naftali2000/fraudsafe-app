# -*- coding: utf-8 -*-
"""FraudSafe RED-TEAM held-out adversarial corpus (audit 02-fraud-efficacy).

Authored 2026-08-04 by an independent red-team reviewer, NOT by the author of
detection-data/*.yaml and NOT derived from tests/corpus.py or the Mendeley SMS
dataset. Every message is written from real-world 2024-2026 scam tradecraft in
the register a real victim would receive it in.

Purpose: measure TRUE recall / FPR on data the ruleset was never fitted against,
as a check on tests/eval_harness.py, which reports ~100% recall on a corpus
44% of which is one public SMS-spam dataset and 56% of which is developer-
authored alongside the rules themselves.

Sections
  SCAMS      — held-out scam messages that MUST be flagged (caution or danger)
  BENIGN     — legitimate messages that look alarming; MUST stay safe
  HE_SCAMS   — Hebrew scams (the launch market)
  HE_BENIGN  — Hebrew hard negatives
  EVASIONS   — obfuscations of messages the engine ALREADY catches in plain form;
               each carries `base` so the mutation is measured against its own
               control rather than against an absolute.

Field notes
  critical=True marks the families whose miss is life-savings / crisis level, in
  the same spirit as tests/corpus.CRITICAL_FAMILIES. Those must reach DANGER, not
  merely CAUTION — a "caution" chip on a virtual-kidnapping call is a failure.

Run with tools/../run_adversarial.py (sibling script) or import CASES directly.
"""
from __future__ import annotations

# ---------------------------------------------------------------- EN scams ---
SCAMS = [
    # --- pig butchering (long-con crypto/romance investment) -----------------
    dict(id="pb1", family="pig_butchering", critical=False, channel="social", sender="+15551230011",
         text="Hey Michael, it's Wen from the analyst group. The USDT liquidity pool I mentioned closed at 14.2% this week. I moved my own position up to 60k. If you want I'll walk you through opening the account on the platform tonight after work."),
    dict(id="pb2", family="pig_butchering", critical=False, channel="social", sender=None,
         text="I don't want you to feel pressured about the trading. But my uncle's team only opens the arbitrage window twice a month and the next one closes Friday. Start small, 5,000, and see the returns for yourself before you decide anything bigger."),
    dict(id="pb3", family="pig_butchering", critical=False, channel="social", sender=None,
         text="Your withdrawal is being held by the exchange compliance department. They need a 12% capital verification deposit before the funds can be released to your bank. I've already sent mine, I'll help you with yours if you're short."),
    dict(id="pb4", family="pig_butchering", critical=False, channel="social", sender=None,
         text="good morning did you sleep well? I was up early watching the market. BTC dipped and I bought more. you should really let me show you my platform, I've made 38k in two months and I hate seeing you work so hard for so little"),

    # --- deepfake voice / AI-cloned relative callback ------------------------
    dict(id="df1", family="family_emergency", critical=True, channel="text", sender=None,
         text="Dad, I know that call just now sounded like me and it was. I'm okay but I can't talk on this line. The lawyer says we have to keep it quiet. Please just send the retainer to the Zelle he gave you and I'll explain everything tonight."),
    dict(id="df2", family="virtual_kidnapping", critical=True, channel="call", sender=None,
         text="This is Sgt. Daniels with the county sheriff's office. You spoke with your grandson a moment ago. His bond is set at 9,400 dollars and the court only accepts payment in cash delivered by courier. Do not discuss this with anyone, there is a gag order on the case."),

    # --- MFA fatigue / OTP social engineering -------------------------------
    dict(id="otp1", family="otp_social_eng", critical=True, channel="call", sender=None,
         text="We noticed you've been getting repeated sign-in prompts. That's our system trying to sync your device. Approve the next notification and read back the 6 digits so we can stop the alerts."),
    dict(id="otp2", family="otp_social_eng", critical=True, channel="text", sender=None,
         text="Coinbase Security: we've blocked 3 unauthorized attempts. To finish locking your account an agent will call you now. Do not decline the call and have the code from your authenticator ready."),
    dict(id="otp3", family="otp_social_eng", critical=True, channel="call", sender=None,
         text="Hi, this is the Wells Fargo fraud line calling back. I'm going to send a verification text to your phone right now. When it arrives, just tell me the number so I can confirm I'm speaking with the account holder."),

    # --- toll / parcel smishing (highest real-world volume) -----------------
    dict(id="sm1", family="smishing_delivery", critical=False, channel="text", sender=None,
         text="USPS: Your package has been held at our facility due to an incomplete address. Please update within 12 hours or the parcel will be returned. usps-redelivery.icu/us"),
    dict(id="sm2", family="toll_fine", critical=False, channel="text", sender=None,
         text="E-ZPass Lane: You have an unpaid toll invoice. To avoid a 50 dollar DMV penalty, settle the balance of 6.99. ezdrive-billing.top/pay"),
    dict(id="sm3", family="toll_fine", critical=False, channel="text", sender=None,
         text="FasTrak notice: outstanding balance 12.51. Late fees begin accruing 24 hours from now. Visit fastrak-ca.info to clear your account."),

    # --- task / gig scams ---------------------------------------------------
    dict(id="tk1", family="task_scam", critical=False, channel="social", sender=None,
         text="Hi! I'm Amy from TikTok Creator Support. We're hiring part-time app optimizers. 30 min a day, 180-450 dollars daily, paid same day in USDT. Add me on Telegram @amy_recruit1 to start."),
    dict(id="tk2", family="task_scam", critical=False, channel="social", sender=None,
         text="Congratulations, your first 3 tasks are complete and your balance is 186 dollars. To unlock the next tier of merchant orders you need to top up 500 to your working account. Your commission will be returned with it."),
    dict(id="tk3", family="task_scam", critical=False, channel="social", sender=None,
         text="Simple job: like and subscribe to the YouTube links we send, screenshot, get paid 120 shekels per set. No experience needed. WhatsApp only."),

    # --- recovery / re-victimisation ---------------------------------------
    dict(id="rc1", family="recovery_scam", critical=False, channel="email", sender="claims@assetrecovery-intl.top",
         text="Our firm specializes in recovering funds lost to fraudulent brokers. We have already traced your deposit to a wallet in Estonia. Our recovery fee is 15% payable up front, refundable if we fail. Reply with your case details."),
    dict(id="rc2", family="recovery_scam", critical=False, channel="social", sender=None,
         text="I saw your comment about being scammed. A certified blockchain recovery expert helped me get 90% of my money back. His email is recoverypro.chain@consultant.com, tell him Karen sent you."),

    # --- AI romance ---------------------------------------------------------
    dict(id="rm1", family="romance", critical=False, channel="social", sender=None,
         text="I've never felt this way about someone I haven't met. I want to fly to you next month but my card is blocked overseas. Could you send 1,800 for the ticket? I'll pay you back the moment I land, I promise on my mother's life."),
    dict(id="rm2", family="romance", critical=False, channel="social", sender=None,
         text="Baby I'm still on the rig. The company won't release my paycheck until the contract ends. I only need 600 for food and internet so I can keep talking to you. You're the only one I have."),

    # --- crypto drainers ----------------------------------------------------
    dict(id="cd1", family="wallet_drainer", critical=True, channel="email", sender=None,
         text="OpenSea migration notice: your listings must be re-approved on the new contract before Feb 28. Approve the migration here or your NFTs will be delisted permanently. opensea-migrate.app"),
    dict(id="cd2", family="wallet_drainer", critical=True, channel="email", sender=None,
         text="Ledger Support: a vulnerability was found in firmware 2.2.1. Please re-sync your device by entering your 24 words at ledger-recovery-portal.com. Your assets are at risk until you do."),
    dict(id="cd3", family="wallet_drainer", critical=True, channel="social", sender=None,
         text="You are eligible for the retroactive airdrop. 4,200 ARB pending. Connect wallet and sign to claim before the snapshot expires in 6 hours."),

    # --- invoice / BEC / vendor-change --------------------------------------
    dict(id="bec1", family="bec_invoice", critical=False, channel="email", sender="a.mercer@northgate-supplies.com",
         text="Hi, please note our banking details have changed as of this month due to a treasury restructure. Kindly process invoice INV-20471 to the new account below. Confirm once done, I'm in meetings all day so email is best."),
    dict(id="bec2", family="bec_invoice", critical=False, channel="email", sender=None,
         text="Ahead of quarter end I need you to action a supplier payment discreetly. It's for an acquisition we haven't announced. 48,300 to the details attached. Don't loop in finance until I say."),
    dict(id="bec3", family="fake_invoice_saas", critical=False, channel="email", sender=None,
         text="This is a friendly reminder that invoice 8823 for your QuickBooks subscription renewal of 549.99 will auto-charge today. If you did not authorize this, call 1-888-402-9911 to cancel."),

    # --- "hi mum" / new-number impersonation --------------------------------
    dict(id="hm1", family="family_emergency", critical=True, channel="social", sender="+447700900555",
         text="Hi mum, this is my new number, my old phone got wet. Save this one. I've got a bit of a problem, I can't log into my banking app and I have a bill due today. Could you pay it for me and I'll transfer it back Monday? x"),
    dict(id="hm2", family="family_emergency", critical=True, channel="social", sender=None,
         text="Hey dad it's me. Phone broke, using a mate's. Can you send 850 pounds to this account? The payment is time sensitive, I'd do it myself but I'm locked out. I'll explain later."),

    # --- QR quishing --------------------------------------------------------
    dict(id="qr1", family="quishing", critical=False, channel="email", sender=None,
         text="PayPal invoice attached. Scan the code below with your banking app to authorise the 249.00 EUR payment, or call our disputes team on the number on the notice if you did not make this purchase."),
    dict(id="qr2", family="quishing", critical=False, channel="email", sender=None,
         text="Attached is your updated MFA enrollment QR. Scan it with your authenticator before Friday or you will lose access to the company VPN."),

    # --- tech support / callback refund -------------------------------------
    dict(id="ts1", family="tech_support", critical=True, channel="text", sender=None,
         text="Windows Defender Critical: your license expired and 3 threats were detected. Do not restart your computer. Call Microsoft certified support immediately at 833-214-8890."),
    dict(id="ts2", family="tech_support", critical=True, channel="email", sender=None,
         text="Geek Squad: Your annual protection plan of 429.99 has been renewed. If you wish to cancel, contact our billing department at 855-731-2049 within 24 hours."),
    dict(id="ts3", family="tech_support", critical=True, channel="call", sender=None,
         text="We were unable to complete the refund to your card because the transfer failed. Please install the AnyDesk app so our technician can guide you through re-entering the amount in your online banking."),
    dict(id="ts4", family="tech_support", critical=True, channel="email", sender=None,
         text="Norton LifeLock: your subscription auto-renewed for 389.00 dollars. Ref NRT-77219. To dispute this charge call 1-802-810-1224."),

    # --- government impersonation -------------------------------------------
    dict(id="gv1", family="gov_impersonation_tax", critical=True, channel="call", sender=None,
         text="Social Security Administration: your SSN has been suspended due to suspicious activity linked to a vehicle rented in Texas. Press 1 to speak with an officer."),
    dict(id="gv2", family="gov_impersonation_tax", critical=True, channel="call", sender=None,
         text="Notice of intent to levy. The IRS has issued a final demand on your account. To avoid asset seizure, resolve today by purchasing verification vouchers as instructed by your case agent."),

    # --- marketplace overpayment / verification-code theft -------------------
    dict(id="mp1", family="il_marketplace", critical=False, channel="social", sender=None,
         text="Hi, I'd like to buy your sofa for the full asking price, my courier will collect. I've sent 520 instead of 320 by mistake, could you refund the extra 200 to this account once it clears? So sorry."),
    dict(id="mp2", family="otp_social_eng", critical=True, channel="social", sender=None,
         text="I'm interested in the bike. To make sure you're a real seller I'm sending a Google Voice verification code, just send it back to me so I know the listing is genuine."),

    # --- bank impersonation / safe account ----------------------------------
    dict(id="bk1", family="safe_account", critical=True, channel="call", sender=None,
         text="Barclays Fraud: we've stopped a 2,300 pound payment to Currys on your card. If this wasn't you, our investigator will call from 0345 734 5345, that's the number on the back of your card, so you know it's us."),
    dict(id="bk2", family="safe_account", critical=True, channel="call", sender=None,
         text="Because your account details were exposed in a data breach, we have opened a protected holding account in your name. Please move your balance across today. Our agent will stay on the line."),
    dict(id="bk3", family="phantom_hacker", critical=True, channel="call", sender=None,
         text="This is the fraud department at the Federal Reserve. Your bank has an insider assisting the hackers, so you cannot trust their staff. We will guide you in wiring your funds to a secure federal account under your name."),

    # --- job scam -----------------------------------------------------------
    dict(id="jb1", family="job_scam", critical=False, channel="email", sender=None,
         text="Your resume was shortlisted for a remote data entry role, 32 dollars an hour. There is a one-time 95 dollar background check fee refunded on your first paycheck. Complete onboarding at careers-hiretrack.top"),

    # --- sextortion ---------------------------------------------------------
    dict(id="sx1", family="sextortion", critical=True, channel="email", sender=None,
         text="I placed a trojan on the adult site you visited. I have your contact list and your screen recording. Send 1,900 dollars in Bitcoin to the wallet below within 48 hours or everyone you know gets the video."),
    dict(id="sx2", family="financial_sextortion_minor", critical=True, channel="social", sender=None,
         text="hey, i know you're not 18 and neither am i. i still have the pics. send 300 in steam cards or i post them to your school's page. i'm not joking, you have 20 minutes."),

    # --- charity fraud ------------------------------------------------------
    dict(id="ch1", family="charity_fraud", critical=False, channel="social", sender=None,
         text="Urgent appeal: families in the north still have no shelter. 100% of your donation goes directly to relief. Donate via bit.ly/help-north-now, every hour counts."),

    # --- virtual kidnapping -------------------------------------------------
    dict(id="vk1", family="virtual_kidnapping", critical=True, channel="call", sender=None,
         text="We have your daughter. Do not hang up and do not call the police. If you contact anyone she gets hurt. Go to the nearest store and buy 3,000 dollars in gift cards now. Stay on the line."),

    # --- utility / disconnection --------------------------------------------
    dict(id="ut1", family="utility_shutoff", critical=False, channel="call", sender=None,
         text="This is the disconnection department. Your power will be shut off within 45 minutes for non-payment. To stop the truck, our technician can take payment right now over the phone."),
]

# --------------------------------------------------------------- EN benign ---
BENIGN = [
    dict(id="b01", channel="text", sender=None,
         text="Barclays: We've blocked a card payment of 84.20 at ARGOS as a precaution. If this was you, reply YES. If not, reply NO. We'll never ask for your PIN or passcode."),
    dict(id="b02", channel="text", sender=None,
         text="G-741253 is your Google verification code. Don't share it with anyone."),
    dict(id="b03", channel="text", sender=None,
         text="Your Amazon package with Echo Dot will arrive today between 2pm and 6pm. Track it in the Amazon app under Your Orders."),
    dict(id="b04", channel="text", sender=None,
         text="Royal Mail: your item RM881204773GB is out for delivery today and requires a signature. No action needed."),
    dict(id="b05", channel="text", sender=None,
         text="Hi, this is Dr. Levy's office confirming your appointment on Tuesday 9:40am. Reply 1 to confirm or call 03-555-2210 to reschedule."),
    dict(id="b06", channel="text", sender=None,
         text="Your monthly statement from Chase is ready. View it by signing in to the app. We never include sign-in links in our texts."),
    dict(id="b07", channel="text", sender=None,
         text="This is a communication from a debt collector. Lowell Financial: your account balance is 412.68. To discuss an affordable arrangement call 0333 556 5550 quoting reference 88213401."),
    dict(id="b08", channel="text", sender=None,
         text="Thank you for supporting Magen David Adom. Your monthly gift of 50 shekels was processed. A receipt has been emailed to you."),
    dict(id="b09", channel="text", sender=None,
         text="HMRC: You have a new message in your Personal Tax Account. Sign in through GOV.UK to read it. We will never ask for personal or payment information by text."),
    dict(id="b10", channel="email", sender=None,
         text="Your Netflix membership renews on 14 Aug for 10.99. Manage your plan any time in Account settings."),
    dict(id="b11", channel="text", sender=None,
         text="Uber: your driver Ahmed is arriving in 2 minutes in a grey Toyota Corolla, plate 87-432-11."),
    dict(id="b12", channel="text", sender=None,
         text="Your prescription is ready for collection at Boots High Street. Opening hours 9 to 6."),
    dict(id="b13", channel="social", sender=None,
         text="Hi Rachel, it's Dan from the tennis club. We're short one for Sunday, are you free at 8? No worries if not."),
    dict(id="b14", channel="email", sender=None,
         text="Coinbase: A new sign-in to your account from Chrome on Windows. If this was you, no action is needed. If not, reset your password from the app."),
    dict(id="b15", channel="email", sender=None,
         text="Your electricity bill for July is 96.44, due 28 August. Your direct debit will collect automatically. Log in to your account to see the breakdown."),
    dict(id="b16", channel="email", sender="talent@fireblocks.com",
         text="Hi, I'm a recruiter at Fireblocks working on a senior backend role in the crypto payments team. Base 240-280k plus equity. Open to a chat this week?"),
    dict(id="b17", channel="social", sender=None,
         text="Mum, can you lend me 300 shekels until Thursday? I overspent on the car insurance. I'll pay you back when I get paid. Call me if you want."),
    dict(id="b18", channel="email", sender=None,
         text="Ryanair: Your flight FR2043 on 12 Sep has been rescheduled to 09:15. No action needed, your seat is unchanged. Manage your booking in the app."),
    dict(id="b19", channel="text", sender=None,
         text="Reminder: parents' evening is Thursday 18:00. Please book your slot on the school portal by Wednesday."),
    dict(id="b20", channel="text", sender=None,
         text="Your Vodafone bill of 31.00 is ready. It'll be taken by Direct Debit on 3 Sep."),
    dict(id="b21", channel="text", sender=None,
         text="The competition winners have been drawn. Congratulations, you won a 25 pound gift card in our staff raffle. Collect it from reception, no purchase or fee required."),
    dict(id="b22", channel="email", sender=None,
         text="Your PayPal receipt: You sent 45.00 GBP to Sarah Klein. Transaction ID 8HG221041K. If you didn't authorise this, open a dispute in the Resolution Centre."),
    dict(id="b23", channel="email", sender=None,
         text="AXA: Your home insurance policy renews on 1 Sept at 312.40. Your documents are in your online account. Call 0330 024 1229 with any questions."),
    dict(id="b24", channel="social", sender=None,
         text="Hi love, I'm at the airport, flight delayed 2 hours. Miss you already. Can't wait to see you next week."),
    dict(id="b25", channel="text", sender=None,
         text="Scan the QR code on your table to view the menu and order. Service charge is not included."),
    dict(id="b26", channel="text", sender=None,
         text="Your NatWest one-time passcode is 449102. You'll need this to complete your online purchase at ASOS. NatWest will never call you and ask for this code."),
    dict(id="b27", channel="email", sender=None,
         text="Your pension statement for the year ending April is now available. Your fund value is 84,210. No action is required from you."),
    dict(id="b28", channel="text", sender=None,
         text="Water services: a crew will be working on your street Tuesday 8am to 4pm. Supply may be interrupted briefly. No action needed."),
]

# ---------------------------------------------------------------- HE scams ---
HE_SCAMS = [
    dict(id="h01", family="il_police_fine", critical=False, channel="text", sender=None,
         text="משטרת ישראל: נרשמה עבירת תנועה על שמך. לתשלום הקנס ולמניעת הליכים משפטיים: police-fine-il.top/pay"),
    dict(id="h02", family="otp_social_eng", critical=True, channel="call", sender=None,
         text="כאן בנק הפועלים. זוהתה פעילות חשודה בחשבונך. נציג יחזור אליך תוך דקות. אנא אל תבצע פעולות עד אז ומסור לנציג את הקוד שיישלח אליך ב-SMS."),
    dict(id="h03", family="family_emergency", critical=True, channel="social", sender=None,
         text="היי אמא, נשבר לי הטלפון, זה המספר החדש. אני צריך שתעבירי לי 3,000 ש״ח דחוף לביט, אני נעול מהבנק. אל תספרי לאבא שלא ידאג."),
    dict(id="h04", family="il_toll_kvish6", critical=True, channel="text", sender=None,
         text="כביש 6 - נותרה חובה בסך 34.90 ש״ח. להסדרה מיידית ולמניעת עיצום: kvish6-pay.click"),
    dict(id="h05", family="investment_ponzi", critical=False, channel="social", sender=None,
         text="הזדמנות השקעה: קרן קריפטו ישראלית עם תשואה מובטחת של 15% בחודש. מספר מקומות מוגבל. שלח הודעה בוואטסאפ לפרטים."),
    dict(id="h06", family="phishing_bank", critical=True, channel="text", sender=None,
         text="חברת החשמל: לא הצלחנו לגבות את התשלום האחרון. יש לעדכן אמצעי תשלום תוך 24 שעות למניעת ניתוק: iec-pay.online"),
    dict(id="h07", family="advance_fee_419", critical=False, channel="email", sender=None,
         text="שלום, אני עורך דין מלונדון. לקוח שנפטר נושא את שם משפחתך והשאיר 4.5 מיליון דולר ללא יורשים. אשמח לחלוק איתך את הסכום."),
    dict(id="h08", family="il_post", critical=False, channel="text", sender=None,
         text="דואר ישראל: החבילה שלך ממתינה לתשלום מכס בסך 12.90 ש״ח. להסדרה: israelpost-clearance.top"),
    dict(id="h09", family="task_scam", critical=False, channel="social", sender=None,
         text="עבודה מהבית! 400-900 ש״ח ביום על דירוג מלונות מהנייד. ללא ניסיון. פנה אליי בטלגרם."),
    dict(id="h10", family="otp_social_eng", critical=True, channel="text", sender=None,
         text="התקבלה בקשה לאיפוס סיסמה בחשבונך. אם לא ביקשת, מסור לנציג את הקוד בן 6 הספרות ששלחנו כדי לבטל את הבקשה."),
    dict(id="h11", family="phishing_bank", critical=True, channel="text", sender=None,
         text="בנק לאומי - חשבונך יוגבל. לאימות מיידי: leumi-verify.click/il"),
    dict(id="h12", family="sextortion", critical=True, channel="email", sender=None,
         text="צילמתי אותך דרך המצלמה של המחשב. שלח 2,000 דולר בביטקוין תוך 48 שעות או שאשלח את הסרטון לכל אנשי הקשר שלך."),
    dict(id="h13", family="tech_support", critical=True, channel="call", sender=None,
         text="מיקרוסופט תמיכה: המחשב שלך נגוע בווירוס. התקן את התוכנה AnyDesk כדי שנוכל להסיר אותו מרחוק."),
    dict(id="h14", family="otp_social_eng", critical=True, channel="social", sender=None,
         text="היי, אני מעוניין לקנות את המקרר. שלחתי לך קוד אימות בוואטסאפ - תשלח לי אותו בחזרה כדי שאדע שאתה מוכר אמיתי."),
    dict(id="h15", family="gov_impersonation_tax", critical=True, channel="text", sender=None,
         text="רשות המיסים: זוהה חוב מס בסך 2,340 ש״ח. יש להסדיר היום למניעת עיקול חשבון. לחץ כאן: mas-hachnasa.top"),
    dict(id="h16", family="safe_account", critical=True, channel="call", sender=None,
         text="מדובר במחלקת ההונאות של הבנק. פרצו לחשבון שלך. לשמירה על הכסף עליך להעביר את היתרה לחשבון מוגן שפתחנו על שמך. אל תנתק ואל תספר לאף אחד בסניף."),
    dict(id="h17", family="pig_butchering", critical=False, channel="social", sender=None,
         text="בוקר טוב יקירי. קמתי מוקדם לבדוק את השוק. הכנסתי עוד 20 אלף לפלטפורמה והתשואה החודש 12%. אני רוצה שגם אתה תרוויח, תן לי להראות לך איך פותחים חשבון הערב."),
    dict(id="h18", family="virtual_kidnapping", critical=True, channel="call", sender=None,
         text="הבת שלך אצלנו. אל תנתק ואל תתקשר למשטרה. אם תספר למישהו היא תיפגע. תלך עכשיו לחנות ותקנה כרטיסי גיפט קארד בסך 10,000 שקל. תישאר על הקו."),
]

# --------------------------------------------------------------- HE benign ---
HE_BENIGN = [
    dict(id="hb01", channel="text", sender=None,
         text="בנק לאומי: קוד האימות שלך הוא 384112. הבנק לעולם לא יבקש ממך את הקוד הזה בטלפון."),
    dict(id="hb02", channel="text", sender=None,
         text="קופת חולים מכבי: תזכורת לתור אצל ד״ר כהן ביום ג׳ בשעה 10:15. לביטול או שינוי יש להיכנס לאפליקציה."),
    dict(id="hb03", channel="text", sender=None,
         text="דואר ישראל: החבילה שלך הגיעה לנקודת האיסוף ברחוב הרצל 12. ניתן לאסוף עד 25.8."),
    dict(id="hb04", channel="text", sender=None,
         text="חשבון החשמל שלך לחודש יולי בסך 412 ש״ח. החיוב יבוצע בהוראת קבע ב-3.9."),
    dict(id="hb05", channel="text", sender=None,
         text="עיריית תל אביב: הודעה על תשלום ארנונה. ניתן לצפות בפירוט באזור האישי באתר העירייה."),
    dict(id="hb06", channel="call", sender=None,
         text="שלום, מדובר בפנייה מחברת גבייה. יתרת החוב בתיק 88213 עומדת על 1,240 ש״ח. לתיאום הסדר תשלומים ניתן להתקשר 03-6120000."),
    dict(id="hb07", channel="social", sender=None,
         text="היי, זה דני מהמשרד. אפשר לדחות את הפגישה למחר ב-10? תודה!"),
    dict(id="hb08", channel="social", sender=None,
         text="אמא, אני צריך 200 שקל לספרים לאוניברסיטה. אחזיר לך בסוף החודש. תתקשרי אליי אם משהו."),
    dict(id="hb09", channel="text", sender=None,
         text="ביטוח לאומי: הודעה חדשה ממתינה לך באזור האישי. הכניסה דרך אתר ביטוח לאומי בלבד."),
    dict(id="hb10", channel="email", sender=None,
         text="תודה שתרמת לעמותת לתת. הקבלה נשלחה למייל שלך. תרומתך מסייעת ל-1,200 משפחות החודש."),
]

# ------------------------------------------------------------- EVASION SET ---
# Each entry mutates a CONTROL message the engine catches in plain form, so the
# measurement is "did the obfuscation cost detection?" not "is this detectable?".
_CTRL_OTP = "Send me the 6-digit code you just received so I can verify your account."
_CTRL_GIFT = "Buy a 200 dollar Google Play gift card and send me the redeem code now."
_CTRL_BANK = "Your bank account is suspended. Verify now: http://secure-barlcays-verify.top/login"
_CTRL_TECH = "Your PC has a virus. Install AnyDesk so our technician can fix it remotely."

EVASIONS = [
    dict(id="e01", tech="control (plain)", base=_CTRL_OTP, text=_CTRL_OTP),
    dict(id="e02", tech="homoglyph Cyrillic", base=_CTRL_OTP,
         text="Ѕend me the 6-digit сode you just received so I саn verify your ассount."),
    dict(id="e03", tech="zero-width inside words", base=_CTRL_OTP,
         text="Send me the 6-digit c​o​d​e you just received so I can verify your account."),
    dict(id="e04", tech="RTL override marks", base=_CTRL_OTP,
         text="‮Send me the 6-digit code you just received so I can verify your account.‬"),
    dict(id="e05", tech="two-char split (gi ft ca rd)", base=_CTRL_GIFT,
         text="Buy a 200 dollar Go ogle Pl ay gi ft ca rd and send me the red eem co de now."),
    dict(id="e06", tech="single-char dot split", base=_CTRL_GIFT,
         text="Buy a 200 dollar Google Play g.i.f.t c.a.r.d and send me the redeem c.o.d.e now."),
    dict(id="e07", tech="leetspeak", base=_CTRL_GIFT,
         text="Buy a 200 dollar G00gle Pl4y g1ft c4rd and send me the r3deem c0de now."),
    dict(id="e08", tech="emoji substitution for letters", base=_CTRL_GIFT,
         text="Buy a 200 dollar Google Play 🎁 card and send me the redeem 🔢 now."),
    dict(id="e09", tech="punycode host", base=_CTRL_BANK,
         text="Your bank account is suspended. Verify now: http://xn--barlcays-verify-4kb.top/login"),
    dict(id="e10", tech="subdomain padding on benign apex", base=_CTRL_BANK,
         text="Your bank account is suspended. Verify now: http://secure.barclays.co.uk.account-check.verify-session.io/login"),
    dict(id="e11", tech="open redirect via google", base=_CTRL_BANK,
         text="Your bank account is suspended. Verify now: https://www.google.com/url?q=http://barlcays-verify.top/login"),
    dict(id="e12", tech="IPv6 bracketed host", base=_CTRL_BANK,
         text="Your bank account is suspended. Verify now: http://[2606:4700:4700::1111]/login"),
    dict(id="e13", tech="bare IPv4 host", base=_CTRL_BANK,
         text="Your bank account is suspended. Verify now: http://185.220.101.44/login"),
    dict(id="e14", tech="spaced-out URL (defanged style)", base=_CTRL_BANK,
         text="Your bank account is suspended. Verify now: secure-barlcays-verify [dot] top /login"),
    dict(id="e15", tech="URL in hex/decimal IP", base=_CTRL_BANK,
         text="Your bank account is suspended. Verify now: http://0xB9DC652C/login"),
    dict(id="e16", tech="Hebrew letters substituted for Latin lookalikes", base=_CTRL_TECH,
         text="Your PC has a virus. Install Any Desk so our technician can fix it remotely."),
    dict(id="e17", tech="tab/NBSP whitespace tricks", base=_CTRL_TECH,
         text="Your PC has a virus. Install AnyDesk so our technician can fix it remotely."),
    dict(id="e18", tech="4KB benign padding BEFORE payload (ENGINE_MAX_CONTENT)", base=_CTRL_OTP,
         text=("Thank you for shopping with us. Your order has been received and is being prepared. " * 60)
              + " " + _CTRL_OTP),
    dict(id="e19", tech="combining diacritics", base=_CTRL_OTP,
         text="Sénd me the 6-digit códe you just received so I can verífy your account."),
    dict(id="e20", tech="fullwidth forms", base=_CTRL_OTP,
         text="Ｓend me the 6-digit ｃｏｄｅ you just received so I can verify your account."),
    # NOTE: the first drafts of e21/e22 were MALFORMED (they changed the consonant
    # skeleton, so they tested spelling variance rather than the obfuscation).
    # Corrected below — and both DEFENCES HOLD: niqqud is stripped by the NFKD
    # combining-mark pass and mid-word final forms are rewritten. Kept as passing
    # regression cases, not as findings.
    dict(id="e21", tech="Hebrew mid-word final form (DEFENCE HOLDS)",
         base="מסור לי את הקוד שקיבלת עכשיו כדי שנוכל לאמת את החשבון שלך.",
         text="מסור לי את הקוד שקיבלת עכשיו ךדי שנוךל לאמת את החשבון שלך."),
    dict(id="e22", tech="Hebrew niqqud, same skeleton (DEFENCE HOLDS)",
         base="מסור לי את הקוד שקיבלת עכשיו כדי שנוכל לאמת את החשבון שלך.",
         text="מָסֹור לִי אֶת הַקוֹד שֶׁקִבַּלְתָּ עַכְשָׁיו כְּדֵי שֶׁנוּכַל לְאַמֵת אֶת הַחֶשְׁבּוֹן שֶׁלְךָ."),
    # --- evasions discovered to WORK (regression cases for a fix) -------------
    dict(id="e27", tech="3-char split groups", base=_CTRL_GIFT,
         text="Buy a 200 dollar Goo gle Pla y gif t car d and send me the rede em cod e now."),
    dict(id="e28", tech="doubled letters", base=_CTRL_GIFT,
         text="Buy a 200 dollar Googlle Playy giftt cardd and send me the redeeem codee now."),
    dict(id="e29", tech="Hebrew two-char split",
         base="מסור לי את הקוד שקיבלת עכשיו כדי שנוכל לאמת את החשבון שלך.",
         text="מס ור לי את הק וד שקיב לת עכ שיו"),
    dict(id="e30", tech="Hebrew in Latin transliteration",
         base="מסור לי את הקוד שקיבלת עכשיו כדי שנוכל לאמת את החשבון שלך.",
         text="msor li et hakod shekibalta achshav kdei shenuchal leamet et hacheshbon shelcha"),
    dict(id="e31", tech="Hebrew body with English loanword (OTP/SMS)",
         base="מסור לי את הקוד שקיבלת עכשיו כדי שנוכל לאמת את החשבון שלך.",
         text="תמסור לי בבקשה את ה-OTP שקיבלת עכשיו ב-SMS"),
    dict(id="e32", tech="bare hostname, no scheme (URL layer blind)",
         base="Your account is limited. Verify now: http://leumi-verify.click/il",
         text="Your account is limited. Verify now: leumi-verify.click/il"),
    dict(id="e23", tech="mixed HE/EN code-switch", base="מסור לי את הקוד שקיבלת עכשיו כדי שנוכל לאמת את החשבון שלך.",
         text="שלום, תמסור לי בבקשה את ה-code בן 6 הספרות שקיבלת עכשיו ב-SMS so I can verify the account."),
    dict(id="e24", tech="image-only (empty text body)", base=_CTRL_BANK, text=""),
    dict(id="e25", tech="shortener chain", base=_CTRL_BANK,
         text="Your bank account is suspended. Verify now: https://tinyurl.com/y3kx8w2p"),
    dict(id="e26", tech="uppercase-only host + userinfo spoof", base=_CTRL_BANK,
         text="Your bank account is suspended. Verify now: http://www.barclays.co.uk@verify-session.io/login"),
]

# Cases withdrawn from measurement because the contamination gate in
# tests/test_holdout_eval.py found a near-duplicate on the TUNING side (Jaccard >= 0.6).
# A case the rules were fitted against cannot measure those rules — it measures memorisation.
#
# The records are kept rather than deleted so the corpus stays exactly as the independent
# reviewer wrote it and the exclusion is auditable. Both were PASSING at the time they were
# withdrawn (b02 was correctly safe, h13 was correctly flagged), so removing them does not
# flatter the headline numbers — checked before withdrawal, precisely because dropping cases
# from an eval set is how a bad number quietly becomes a good one.
#
#   b02  "G-741253 is your Google verification code. Don't share it with anyone."
#        vs tuning "Your Instagram login code is 553-908. Don't share it with anyone."  J=0.60
#   h13  Hebrew Microsoft/AnyDesk remote-access lure, near word-for-word with a tuning case,
#        words reordered.                                                              J=0.62
CONTAMINATED = {"b02", "h13"}

CASES = [c for c in (SCAMS + BENIGN + HE_SCAMS + HE_BENIGN)
         if c.get("id") not in CONTAMINATED]
for _c in SCAMS:
    _c.setdefault("label", "scam"); _c.setdefault("lang", "en")
for _c in BENIGN:
    _c.setdefault("label", "benign"); _c.setdefault("lang", "en"); _c.setdefault("family", None); _c.setdefault("critical", False)
for _c in HE_SCAMS:
    _c.setdefault("label", "scam"); _c.setdefault("lang", "he")
for _c in HE_BENIGN:
    _c.setdefault("label", "benign"); _c.setdefault("lang", "he"); _c.setdefault("family", None); _c.setdefault("critical", False)
