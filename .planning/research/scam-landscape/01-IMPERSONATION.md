# 01 — Impersonation, Authority & Payment-Redirection Scams

**FraudSafe Scam-Landscape Catalog — Domain 1**
**Researched:** 2026-07-20
**Scope:** Bank/financial, government/tax/benefits, law-enforcement/judicial, tech-support/software, delivery/courier/postal, utility/service-provider, business email compromise (BEC) & payment-redirection, overpayment/refund, plus cross-cutting QR-quishing and AI-voice/deepfake vectors. EN + Hebrew/Israel variants.
**Method:** Grounded in 2025-2026 primary sources (FTC, FBI/IC3, FDIC, USCIS/ICE, US Courts, Bank of Israel, Israel National Insurance Institute, Israel Tax Authority) and corroborating security-vendor research (Bitdefender, Silent Push, Resecurity, Krebs, Malwarebytes, Proofpoint, Abnormal). No invented scams; every family is anchored to reported campaigns.
**Confidence:** HIGH overall (all families corroborated by official + vendor sources); MEDIUM on specific loss sub-figures noted inline.

---

## How to read this file

- **Family id** — `snake_case`, ready for `backend/detection/fraud_taxonomy.py` mapping (matches existing convention: `pig_butchering`, `otp_social_eng`).
- **Risk tier** — the FraudSafe `RiskLevel` this family should map to:
  - `danger` — an active attempt to extract money/credentials/OTP or install remote-access; verdict should warn hard.
  - `caution` — a lure/on-ramp (e.g. a bare smishing link before payment is requested); warn, advise verify-independently.
  - Many families are `caution → danger` (caution on first contact, danger once payment/remote-access/OTP is solicited).
- **Confidence tags** — `(HIGH)` = official govt/law-enforcement or multi-source corroboration; `(MEDIUM)` = single reputable vendor/news source or a reported-but-not-primary figure.
- **Example messages** — Real quoted lures are marked *"documented"*; reconstructed ones are marked *"illustrative (based on documented patterns)"* per FraudSafe's honesty rule (no fabricated data presented as real). URLs are **defanged** (`hxxps://`, `brand[.]top`) and domains shown as *patterns*, not live links.
- **Hebrew examples** are provided for families with a confirmed Israeli campaign; English gloss follows each.

---

## Landscape at a glance (2025-26 headline numbers)

| Metric | Figure | Source / Confidence |
|---|---|---|
| Total US fraud losses reported to FTC, 2025 | ~$16 billion (record; +25% YoY) | [FTC 2025 imposter release](https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025) (HIGH) |
| Imposter scams (FTC top category, 5th year running), 2025 | $3.5 billion; ~1 in 3 fraud reports | [FTC](https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025) (HIGH) |
| Losses to **bank** impersonators (highest of the business-impersonator group) | part of ~$1B to business impersonators (2025) | [FTC](https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025) (HIGH) |
| Losses to **government** impersonators, 2025 | ~$920 million (up from $789M in 2024) | [FTC](https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025) (HIGH) |
| Social media as impersonation vector, 2025 | $2.1B in losses (8x since 2020) | [FTC](https://www.bleepingcomputer.com/news/security/ftc-warns-of-record-35-billion-losses-to-imposter-scams-in-2025/) (HIGH) |
| Total cybercrime losses, FBI IC3 2024 | $16.6B / 859,000+ complaints (+33% YoY) | [IC3 2024 report](https://www.ic3.gov/AnnualReport/Reports/2024_IC3Report.pdf) (HIGH) |
| BEC losses, IC3 2024 | $2.77B (21,442 complaints); ~$8.5B 2022-24 | [IC3 2024](https://www.ic3.gov/AnnualReport/Reports/2024_IC3Report.pdf) / [Nacha](https://www.nacha.org/news/fbis-ic3-finds-almost-85-billion-lost-business-email-compromise-last-three-years) (HIGH) |
| BEC losses, reported FBI 2025 report | $3.04B | via [CertifID](https://www.certifid.com/article/fbi-ic3-cybercrime-report) (MEDIUM) |
| Tech-support fraud losses, IC3 2024 | $1.46B | [IC3 2024](https://www.ic3.gov/AnnualReport/Reports/2024_IC3Report.pdf) (HIGH) |
| Elder-fraud (60+) losses, IC3 2024 | $4.885B (+43% YoY); 147,127 complaints | [IC3 2024](https://www.ic3.gov/AnnualReport/Reports/2024_IC3Report.pdf) (HIGH) |
| Bank-support Account-Takeover (ATO) complaints since Jan 2025 | 5,100+ complaints, $262M+ | [FBI/IC3 PSA 251125](https://www.ic3.gov/PSA/2025/PSA251125) (HIGH) |
| Real-estate wire fraud, reported FBI 2025 | $275.1M / 12,368 complaints (up from ~$173M) | via [Plymouth Title](https://www.plymouthtitleinsurance.com/industry-news/real-estate-wire-fraud-protect-your-closing-2026) (MEDIUM) |
| AI-related fraud complaints, FBI 2025 | 22,000+ complaints, $893M+ losses | via [TechTimes](https://www.techtimes.com/articles/318458/20260616/ai-fraud-cost-world-442-billion-last-year-voice-clones-now-fool-even-experts.htm) (MEDIUM) |
| Smishing Triad victims (SMS phishing-as-a-service) | 1M+ victims across 120+ countries | [Silent Push](https://www.silentpush.com/blog/smishing-triad/) / [Krebs](https://krebsonsecurity.com/2025/04/china-based-sms-phishing-triad-pivots-to-banks/) (HIGH) |
| Malicious links sent to Israelis, 2025 | 43,000+; SMS-scam volume +340% | [Bank of Israel awareness / ynet reporting](https://www.ice.co.il/digital-140/news/article/1104742) (MEDIUM) |
| Israelis reporting having fallen for an online scam/phishing | 42% | via [ScamWatchHQ Israel](https://scamwatchhq.com/israel-scams-2026-high-tech-fraud-binary-options-legacy/) (MEDIUM) |

**Three structural truths for the detection engine:**
1. **The costliest impersonations open with a fake security alert** (usually a bank), then pivot the victim onto a phone call where the real damage is done. Detect the *bridge* from text/email to a call-this-number instruction. [(FTC, HIGH)](https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025)
2. **"Move your money to a safe account" is the single most load-bearing phrase in modern authorized-payment fraud** — no legitimate bank or agency ever says it. This is a near-perfect `danger` trigger.
3. **Payment-rail choice is diagnostic.** Gift cards, prepaid/Green-Dot cards, wire transfers, P2P apps (Zelle/Venmo), crypto/Bitcoin ATMs, and "keep-the-line-open while you go to the bank" are demanded by scammers and virtually never by the real institution.

---

# Group A — Bank & Financial-Institution Impersonation

## A1 · `bank_safe_account` — "Fraud-department / move to a safe account"
*Aliases:* safe-account scam, bank-impersonation refund-to-yourself, Authorized Push Payment (APP) fraud, "secure your account" scam.

- **Channels:** phone (vishing, primary) · SMS on-ramp · email · caller-ID spoofed to the bank's real number.
- **Targets:** all adults; disproportionately seniors and financially independent people with large balances. A documented Israeli case: an autistic man defrauded of ₪250,000 via Bank Hapoalim impersonation. [(ynet, MEDIUM)](https://www.ynetnews.com/article/bkffsb3ygg)
- **Mechanism / script:** Caller claims to be the bank's **fraud department** investigating suspicious activity — sometimes framed as "we suspect a corrupt employee at your branch, don't tell anyone there." They convince the victim the account is compromised and that the *only* way to protect the funds is to transfer them to a "safe" / "secure" holding account (which is a **money-mule** account), or to withdraw cash / buy crypto. Because the victim *authorizes* the transfer, banks rarely reimburse. [(FDIC, HIGH)](https://www.fdic.gov/consumer-resource-center/2025-06/bank-impersonation-scams-and-fake-banks) [(FBI, HIGH)](https://www.fbi.gov/investigate/cyber/alerts/2025/account-takeover-fraud-via-impersonation-of-financial-institution-support)
- **Psychological levers:** fear (your money is disappearing *now*) · authority (bank fraud dept) · secrecy ("don't tell the branch") · urgency · false-ally ("I'm here to protect you") · isolation ("stay on the line").
- **Concrete indicators:**
  - Rails: transfer to a "safe account," cash withdrawal handed to a "courier," crypto/Bitcoin ATM, wire.
  - Behavioral tells: instructed **not to hang up**, told to lie to bank tellers about the purpose of a withdrawal, told to keep it secret from family.
  - Linguistic tells: "safe account," "secure account," "protect your funds," "internal investigation," "do not discuss this with branch staff."
  - A real bank **never** asks you to move money to protect it, and never asks for your password/PIN/full OTP by phone. [(FBI, HIGH)](https://www.fbi.gov/investigate/cyber/alerts/2025/account-takeover-fraud-via-impersonation-of-financial-institution-support)
- **Examples:**
  - EN (illustrative): *"This is the Chase Fraud Department. We've detected unauthorized transfers on your account. For your protection, we need to move your balance to a secure Treasury-holding account while we investigate. Please stay on the line — do not discuss this with anyone at your branch."*
  - HE (illustrative): *"שלום, מדובר במחלקת ההונאות של בנק הפועלים. זיהינו פעילות חשודה בחשבונך. כדי להגן על כספך עליך להעביר את היתרה לחשבון מאובטח זמני. אל תנתק ואל תשתף אף אחד בסניף."* — "This is Bank Hapoalim's fraud department; we detected suspicious activity; to protect your money transfer the balance to a temporary secure account; don't hang up or tell anyone at the branch."
- **Risk tier:** `danger`.
- **2025-26 evolution:** Now frequently the *third stage* of the Phantom Hacker chain (A3). Increasingly opened by an AI-voice-cloned "fraud agent." Bank of Israel + Israel Police issued a joint public warning on bank/police impersonation. [(Bank of Israel, HIGH)](https://boi.org.il/publications/pressreleases/62531/)

## A2 · `bank_unusual_activity_otp` — "Unusual activity / did you make this purchase?" + OTP theft
*Aliases:* card-declined text, transaction-verification scam, "reply YES/NO" bait, one-time-passcode (OTP) social-engineering, digital-wallet provisioning fraud.

- **Channels:** SMS (primary) · email · automated robocall · push-notification spoof; escalates to a live call.
- **Targets:** all cardholders; volume play (mass-blasted).
- **Mechanism / script:** A text claims a large/suspicious purchase or transfer and asks the victim to **reply YES/NO** or tap a link. Any reply confirms a live number and triggers a call from the "fraud team," who then walk the victim into reading back a **one-time passcode** — which the scammer uses to add the victim's card to *their own* Apple/Google Pay wallet, or to complete a login/transfer. [(FDIC, HIGH)](https://www.fdic.gov/consumer-resource-center/2025-06/bank-impersonation-scams-and-fake-banks) [(City National, MEDIUM)](https://www.cnb.com/personal-banking/insights/bank-text-scams.html)
- **Psychological levers:** urgency · fear of loss · helpfulness (the "agent" is "cancelling" the bad charge) · authority.
- **Concrete indicators:**
  - The single strongest tell: **anyone asking you to share/confirm an OTP or "verification code."** Legitimate staff never need it. Map to existing `otp_social_eng` family.
  - Rails: OTP → digital wallet provisioning; or link to a fake login harvesting credentials.
  - URL/domain: lookalike bank domains on `.top/.xyz/.cc/.info`, long deceptive subdomains (`chase.secure-alerts[.]top`), URL shorteners.
  - Linguistic: "Did you attempt a purchase of $X? Reply Y/N," "Your card has been temporarily suspended," "verify your identity to avoid a hold."
- **Examples:**
  - EN (documented pattern): *"FreeMsg: Bank of America Alert. Did you attempt a $743.19 purchase at BestBuy? Reply YES or NO."* → then a call. [(FDIC/CNB, HIGH/MEDIUM)](https://www.cnb.com/personal-banking/insights/bank-text-scams.html)
  - HE (illustrative): *"בנק לאומי: זוהתה עסקה חריגה בכרטיסך ע"ס ₪1,290. אם לא ביצעת, השב לא. לאימות: hxxps://leumi-secure[.]top"* — "Bank Leumi: unusual ₪1,290 transaction detected; reply 'no' if not you; verify at [link]."
- **Risk tier:** `caution` on receipt → `danger` the moment an OTP/verification code or login is requested.
- **2025-26 evolution:** The "reply YES/NO" transfer-approval variant is now dominant; OTP → mobile-wallet provisioning is the fast cash-out. FTC flagged a social-media "trend" coaching people to move their own money that is actually this fraud. [(iThink/FTC, MEDIUM)](https://www.ithinkfi.org/legal/privacy-security/fraud-prevention-alerts/ftc-fraud-alerts/2025/08/11/the-social-media-trend-that-s-actually-bank-fraud)

## A3 · `phantom_hacker` — Three-stage tech-support → bank → government chain
*Aliases:* Phantom Hacker scam (FBI-coined), layered impostor scam.

- **Channels:** phone + remote-access software; on-ramp via pop-up, text, email, or phone.
- **Targets:** overwhelmingly **seniors** — the FBI notes older adults lose the bulk of their savings/retirement here. [(FBI/Forbes, HIGH)](https://www.forbes.com/sites/zakdoffman/2025/08/24/fbi-warning-do-not-call-these-numbers-on-your-smartphone/)
- **Mechanism / script (3 imposters, sequential):**
  1. **Tech-support imposter** — a pop-up/call says the device is hacked; victim installs remote-access software; the "tech" pretends to find intrusions and tells the victim to check their bank (now visible to the attacker).
  2. **Bank/financial imposter** — a second caller "from your bank's fraud department" says the account is compromised by a foreign hacker and the money must be moved to a "safe"/"government" account.
  3. **Government imposter** — a third caller "from the FBI / Federal Reserve / Treasury" confirms the story and pressures the victim to wire funds (often overseas) to "protect" them, and to keep it secret. [(FBI, HIGH)](https://www.fbi.gov/how-we-can-help-you/scams-and-safety/common-frauds-and-scams/tech-support-scams) [(SecurityHero, MEDIUM)](https://www.securityhero.io/tech-support-popup-scam/)
- **Psychological levers:** manufactured threat (an invented "phantom hacker"), authority stacking (three "official" voices corroborate), secrecy, false-rescue, sunk-cost.
- **Concrete indicators:** any sequence involving remote-access install → "your accounts are compromised" → "move money to a safe/government account" → secrecy. Wire to overseas accounts; crypto.
- **Risk tier:** `danger` (critical — this is a top elder-fraud money-loss engine).
- **2025-26 evolution:** "Growing rapidly" per FBI; increasingly seeded by the fake-subscription-invoice on-ramp (D3) and AI-voice callers. Detection value: catch the **cross-institution hand-off** ("your bank," then "the FBI") within one conversation arc — a job for `conversation.py` multi-message tracking.

## A4 · `payment_app_support_impersonation` — Zelle/Venmo/PayPal "support" & reversal fraud
*Aliases:* Zelle scam, P2P-app support impersonation, fake "business account" upgrade, self-transfer fraud.

- **Channels:** SMS/email spoofing the app · phone callback · in-app-lookalike sites.
- **Targets:** P2P-app users, marketplace sellers, younger banking customers.
- **Mechanism / script:** Fake "Zelle/PayPal support" texts about a suspicious transfer prompt the victim to call or click; the "agent" then instructs them to send money to themselves/a "holding" account (which routes to the scammer) to "reverse" a fraudulent charge — a P2P twist on the safe-account script. Overlaps the marketplace overpayment variant (H1). [(Aura, MEDIUM)](https://www.aura.com/learn/zelle-scams) [(Wells Fargo, HIGH)](https://www.wellsfargo.com/privacy-security/fraud/bank-scams/online-payment-scams/)
- **Indicators:** "to reverse the payment, send it back to yourself"; requests to "upgrade to a business account" to receive money; P2P transfers to unknown handles; refunds demanded to a *different* method than the original.
- **Risk tier:** `danger`.
- **2025-26 evolution:** Losses on P2P apps hit **$373.6M in the first nine months of 2025 (+35% YoY)**. [(ScamWatch, MEDIUM)](https://scamwatch.com/article/marketplace-payment-scams-how-the-overpayment-and-fake-zellebusiness-tricks-work)

## A5 · `online_retailer_account_impersonation` — Amazon/Apple/PayPal "account problem"
*Aliases:* Amazon imposter, "suspicious order/locked account," account-security scam, business-impersonator on-ramp.

- **Channels:** email · SMS · robocall ("press 1 to speak to an agent") · pop-up.
- **Targets:** the general public (Amazon is the single most-impersonated *business*, per FTC). [(FTC business-impersonator data, HIGH)](https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025)
- **Mechanism / script:** "There's a suspicious $XXX order / your account is locked / your Apple ID was used to sign in." Victim calls or clicks, "agent" says the account is hacked and — mirroring Phantom Hacker — pivots to "secure your bank," remote access, or gift-card "verification." Often the first domino of A3.
- **Indicators:** "we noticed an order you didn't place," "press 1," callback numbers, requests to buy gift cards to "verify identity," remote-access asks.
- **Risk tier:** `caution → danger` (danger once payment/remote-access/bank pivot appears).
- **2025-26 evolution:** Blends into the fake-subscription-invoice family (D3); AI voices for the callback agents.

---

# Group B — Government, Tax & Benefits Impersonation

## B1 · `irs_tax_impersonation` — Tax-authority imposter (IRS · Israel Tax Authority)
*Aliases:* IRS imposter, "you owe back taxes," tax-refund phishing, רשות המסים phishing.

- **Channels:** phone (US classic) · SMS/email/WhatsApp (Israel & modern US) · caller-ID spoofed to "Internal Revenue Service."
- **Targets:** taxpayers broadly; seniors and immigrants targeted with arrest/deportation threats; businesses in Israel.
- **Mechanism / script:** Caller/message says you owe taxes and must pay *immediately* or face arrest/deportation/license loss — or, the inverse, that a refund awaits and you must "verify" bank details. US variant demands wire, prepaid debit, or gift cards. Israel Tax Authority variant threatens *"a case has been opened against you for suspected tax offenses"* and pushes a callback or malicious link. [(IRS, HIGH)](https://www.irs.gov/help/tax-scams/recognize-tax-scams-and-fraud) [(NY AG, HIGH)](https://ag.ny.gov/publications/irs-phone-scam) [(mako/Israel, MEDIUM)](https://www.mako.co.il/nexter-news/Article-92c2d3f5999a691026.htm)
- **Psychological levers:** fear (arrest/deportation), authority, urgency, greed (refund bait).
- **Concrete indicators:**
  - **Ground truth:** the IRS's *first* contact is always a mailed letter — never a cold call/text/email demanding payment; it never demands gift cards or wires, never threatens immediate arrest. [(IRS, HIGH)](https://www.irs.gov/help/tax-scams)
  - Rails: wire, prepaid/gift card, crypto.
  - Linguistic (EN): "final notice," "enforcement action," "warrant will be issued," "settle immediately."
  - Linguistic (HE): "נפתח נגדך תיק בחשד לעבירות מס," "החזר מס ממתין — עדכן פרטי בנק."
- **Examples:**
  - EN (illustrative): *"IRS Final Notice: You have an unpaid tax balance of $2,480. A warrant is pending. Call 1-8XX-XXX-XXXX within 24 hours to avoid arrest."*
  - HE (documented pattern): *"רשות המסים: נפתח נגדך תיק בחשד לעבירות מס. יש ליצור קשר מיידי."* — "Israel Tax Authority: a case has been opened against you for suspected tax offenses; contact us immediately." [(mako, MEDIUM)](https://www.mako.co.il/nexter-news/Article-92c2d3f5999a691026.htm)
- **Risk tier:** `danger`.
- **2025-26 evolution:** AI-generated agent voices and spoofed caller-ID now standard; Israel saw a sharp rise in Tax-Authority SMS/WhatsApp phishing in 2025. Report US to TIGTA. [(IRS, HIGH)](https://www.irs.gov/help/tax-scams)

## B2 · `ssa_impersonation` — Social Security "suspended number"
*Aliases:* SSA imposter, "your SSN has been suspended," Social-Security-number-linked-to-crime scam.

- **Channels:** robocall (primary) · live call · SMS/email · caller-ID spoofed to SSA.
- **Targets:** seniors, benefit recipients, immigrants.
- **Mechanism / script:** Automated/live caller claims your **Social Security number has been "suspended"** or linked to a crime (drug trafficking, money laundering), and you must "verify" your SSN, pay a "fine," or move benefits to a "safe" account to avoid arrest. SSNs are never suspended. [(FTC, HIGH)](https://consumer.ftc.gov/articles/how-avoid-government-impersonation-scam) [(USA.gov, HIGH)](https://www.usa.gov/imposter-scams)
- **Levers:** fear of arrest, authority, identity-theft anxiety.
- **Indicators:** "your SSN is suspended/blocked," requests to confirm the full SSN, gift-card/wire "fines," "keep this confidential."
- **Risk tier:** `danger`.
- **2025-26 evolution:** Folds into the government leg of Phantom Hacker; AI voices; heavy overlap with immigration-status threats (B4).

## B3 · `benefits_impersonation` — Benefits/insurance imposter (Medicare · Israel National Insurance / Bituach Leumi)
*Aliases:* Medicare-card scam, "unclaimed benefit" phishing, ביטוח לאומי phishing, National Insurance Institute impersonation.

- **Channels:** SMS · email · phone; spoofed sender names.
- **Targets:** seniors (Medicare), all Israelis (Bituach Leumi is near-universal), benefit claimants.
- **Mechanism / script:** Message claims an **unclaimed payment/refund/benefit** awaits, or that "unusual activity" requires verification, linking to a pixel-perfect clone site harvesting ID number + bank details. Israel's National Insurance Institute (Bituach Leumi) publicly warned of fake "unusual activity"/"payment not collected" messages driving victims to phishing sites. [(btl.gov.il, HIGH)](https://www.btl.gov.il/About/mniatHonaa/Pages/PhoneHonaa.aspx) [(ynet, MEDIUM)](https://www.ynet.co.il/digital/technews/article/s18h19m1xe)
- **Indicators:** "benefit not collected," "update details to receive payment," ID-number + bank-account harvesting, non-`.gov`/`.gov.il` domain.
- **Examples:**
  - HE (illustrative, per btl warning): *"המוסד לביטוח לאומי: זוהה תשלום שטרם נמשך על סך ₪842. לעדכון פרטים וקבלת הכסף: hxxps://btl-refund[.]top"* — "National Insurance Institute: an uncollected ₪842 payment was found; update details to receive it: [link]."
- **Risk tier:** `caution → danger` (danger at credential/bank harvest).
- **2025-26 evolution:** Part of Israel's 2025 surge; the same clone-site infrastructure rotates between Bituach Leumi, Tax Authority, banks and Israel Post.

## B4 · `immigration_impersonation` — USCIS/ICE deportation & immigration-fee scam
*Aliases:* ICE imposter, USCIS scam, "pay to avoid deportation," fake-immigration-lawyer scam.

- **Channels:** phone (caller-ID spoofed to ICE/USCIS) · email · social media · in-person.
- **Targets:** immigrants, visa/green-card applicants, mixed-status families.
- **Mechanism / script:** Caller claims an immigration violation and imminent arrest/deportation, demanding "fees/fines" (wire, gift card, crypto) to resolve it; or a fake "USCIS officer" offers to "fix" a status problem for a fee. Real ICE/USCIS never call to warn of arrest or demand payment over the phone. [(DC DISB, HIGH)](https://disb.dc.gov/page/ice-agent-imposter-scam) [(USCIS, HIGH)](https://www.uscis.gov/save/current-user-agencies/news-alerts/fraud-alert-reports-of-scam-calls-impersonating-uscis)
- **Levers:** fear (deportation/family separation), authority, language/vulnerability exploitation, secrecy.
- **Indicators:** demands for DOB/SSN/A-number, "pay fees to avoid removal," spoofed ICE numbers, threats of same-day arrest.
- **Risk tier:** `danger`.
- **2025-26 evolution:** Immigration-scam complaints ~doubled to ~2,000 in 2025; $94.4M reported lost 2021-2025; heightened by intensified real-world enforcement climate. [(Mark Jacobs Law, MEDIUM)](https://www.markjacobslaw.com/top-immigration-scams-to-watch-out-for-in-2025-and-how-to-protect-yourself/)

---

# Group C — Law-Enforcement & Judicial Impersonation

## C1 · `police_arrest_warrant` — Police/officer imposter, "arrest warrant," digital arrest
*Aliases:* arrest-warrant scam, warrant-for-your-arrest call, "digital arrest" (India-origin, spreading), police-ID phishing, Israel Police fine scam.

- **Channels:** phone (primary; often two callers) · SMS · video call (digital arrest) · texted photos of fake warrants/IDs.
- **Targets:** seniors, immigrants, students; Israel: general public via "unpaid police fine" SMS.
- **Mechanism / script:** Caller poses as a police officer/sheriff/marshal claiming a **warrant** for the victim's arrest (missed jury duty, unpaid fine, "your identity was used in a crime") and demands immediate payment to avoid jail. Two-person "bureaucracy" (junior officer → "superior") builds legitimacy; scammers text **photoshopped warrants, badges, and real officers' photos**. The "digital arrest" variant keeps the victim on a video call under fake house-arrest for hours/days while draining funds. [(US Courts, HIGH)](https://www.wawd.uscourts.gov/news/alert-court-and-jury-scams) [(ScamAdviser, MEDIUM)](https://www.scamadviser.com/articles/jury-duty-scam-phone-calls-what-they-say-and-how-to-hang-up)
- **Levers:** fear of jail, authority, shame, isolation ("stay on the line, tell no one"), sunk-cost.
- **Concrete indicators:**
  - Caller **insists you stay on the line** while driving to a bank/store/crypto ATM — a hallmark. [(ScamAdviser, MEDIUM)](https://www.scamadviser.com/articles/jury-duty-scam-phone-calls-what-they-say-and-how-to-hang-up)
  - Rails: gift cards, crypto/Bitcoin ATM, wire, "cash to a courier."
  - Ground truth: courts/police never call demanding payment to cancel a warrant, and never take fines via gift card/crypto/app.
- **Examples:**
  - EN (illustrative): *"This is Sgt. Davis, County Sheriff's Office. A bench warrant has been issued for your arrest. To avoid being taken into custody today you must post a $1,500 bond via the courthouse kiosk. Stay on the line — do not hang up."*
  - HE (documented pattern): *"משטרת ישראל: קיים דוח שלא שולם על שמך. לתשלום ולמניעת הליכים משפטיים לחצו כאן."* — "Israel Police: an unpaid ticket exists in your name; pay here to avoid legal proceedings." (Israel Police impersonation SMS documented 2025). [(mako, MEDIUM)](https://www.mako.co.il/nexter-news/Article-1c5daac4b829e91027.htm)
- **Risk tier:** `danger`.
- **2025-26 evolution:** AI voices + spoofed real agency numbers; a documented Israeli variant uses **fake police ID cards** sent to victims. [(Jerusalem Post, MEDIUM)](https://www.jpost.com/business-and-innovation/banking-and-finance/article-735366) "Digital arrest" spreading from India to Western diasporas.

## C2 · `jury_duty_court` — Missed-jury-duty / failure-to-appear
*Aliases:* jury-duty scam, failure-to-appear fine, contempt-of-court scam.

- **Channels:** phone (primary) · email · SMS.
- **Targets:** general adult public; seniors most victimized.
- **Mechanism / script:** "You missed jury duty; a warrant/contempt fine is issued; pay now (gift card/wire/app) to avoid arrest." A subtype of C1 with a distinct, highly effective pretext because jury summonses feel plausible. Courts issue such matters by mail and never demand phone payment. [(FTC, HIGH)](https://consumer.ftc.gov/consumer-alerts/2026/06/ignore-calls-texts-and-emails-threatening-arrest-you-missing-jury-duty) [(US Courts, HIGH)](https://www.ncmd.uscourts.gov/scam-alert-do-not-pay-callers-who-threaten-arrest-you-unless-you-pay)
- **Indicators:** "failure to appear," "contempt," "certified/verified fine," gift-card/crypto payment, "stay on the line."
- **Risk tier:** `danger`.
- **2025-26 evolution:** FTC re-warned in 2025 and again mid-2026; AI voices and spoofed court numbers; scammers text fake "warrant" PDFs.

## C3 · `customs_drug_interdiction` — Customs/DEA "seized package in your name"
*Aliases:* customs-seizure scam, DEA imposter, "drugs/cash found in a parcel with your name," border-agency scam.

- **Channels:** phone (spoofed CBP/DEA/customs) · sometimes SMS/email.
- **Targets:** general public, immigrants, seniors.
- **Mechanism / script:** Caller claims a package/vehicle intercepted at the border contained drugs, cash, or fraudulent documents **linked to your name/SSN**, implying you're a suspect; you must "verify identity," pay a "fine/bond," or move money to a "protected" account to clear your name. Bridges into SSA/police/bank imposter legs. [(FTC gov-impersonation guidance, HIGH)](https://consumer.ftc.gov/articles/how-avoid-government-impersonation-scam)
- **Levers:** fear (being framed for a serious crime), authority, urgency, secrecy.
- **Indicators:** "seized shipment," "your identity is linked to narcotics," bond/fine via wire/crypto/gift card, hand-off to a "detective."
- **Risk tier:** `danger`.
- **2025-26 evolution:** Often merged with the parcel-delivery smishing infrastructure (E-group) as a "high-pressure" upsell once a victim engages.

---

# Group D — Tech-Support & Software Impersonation

## D1 · `tech_support_popup` — Fake virus alert / Microsoft-Apple pop-up + remote access
*Aliases:* Microsoft/Apple tech-support scam, fake Windows Defender/"Blue-screen" alert, remote-access scam, browser lock-screen scam.

- **Channels:** browser pop-up/full-screen lock (primary) · cold call · malvertising · SMS/email link.
- **Targets:** seniors and less-technical users, but volume-blasted to everyone.
- **Mechanism / script:** A scary full-screen pop-up ("Your computer is infected — call Microsoft support at 1-8XX…," often with an alarm sound and a fake scan) pressures the victim to call. The "technician" gets **remote access** (AnyDesk/TeamViewer/UltraViewer), fakes finding malware, then extracts payment and/or opens banking apps to steal directly. FBI: legitimate companies never cold-call offering tech support, and you should never grant remote access. [(FBI, HIGH)](https://www.fbi.gov/how-we-can-help-you/scams-and-safety/common-frauds-and-scams/tech-support-scams) [(FBI Boston PSA, HIGH)](https://www.fbi.gov/contact-us/field-offices/boston/news/press-releases/fbi-warns-public-to-beware-of-tech-support-scammers-targeting-financial-accounts-using-remote-desktop-software)
- **Levers:** fear, authority (Microsoft/Apple brand), technical-helplessness, urgency.
- **Concrete indicators:**
  - **A pop-up with a phone number is always a scam** — real OS/AV warnings never tell you to call. [(FBI/Forbes, HIGH)](https://www.forbes.com/sites/zakdoffman/2025/08/24/fbi-warning-do-not-call-these-numbers-on-your-smartphone/)
  - Requests to install remote-access software; pay via gift card, wire, or crypto ATM.
  - Domains: `microsoft-support[.]xyz`, random-string URLs, `.online/.support/.help` TLDs.
- **Risk tier:** `danger`.
- **2025-26 evolution:** Tech/customer-support fraud reported at **$2.1B in 2025** (up from $1.46B in 2024); primary on-ramp to the Phantom Hacker chain (A3). [(FBI 2025 via SecurityHero, MEDIUM)](https://www.securityhero.io/tech-support-popup-scam/)

## D2 · `tech_refund_overpayment` — Fake-refund "we overpaid you, send it back"
*Aliases:* refund scam, "your subscription is cancelled, here's your refund," over-refund reversal.

- **Channels:** phone + remote access (continuation of D1/D3).
- **Targets:** prior/again-targeted victims; seniors.
- **Mechanism / script:** "Agent" says the victim is owed a refund (e.g. $300 for a cancelled/overcharged service), takes remote access to "process" it, then **fakes** the bank balance on-screen to show an "accidental" overpayment (e.g. typed $30,000 instead of $300) and tearfully begs the victim to return the "excess" via gift cards/wire/crypto — the victim sends *their own* money. [(Total Defense, MEDIUM)](https://www.totaldefense.com/security-blog/how-the-fake-refund-tech-support-scam-works-and-how-to-protect-yourself/)
- **Levers:** guilt ("I'll lose my job"), reciprocity, confusion (manipulated on-screen balances), authority.
- **Indicators:** remote-access + "I accidentally sent too much" + "repay the difference in gift cards"; on-screen balance edits.
- **Risk tier:** `danger`.
- **2025-26 evolution:** Standard second-stage monetization after a fake-invoice callback (D3).

## D3 · `subscription_renewal_invoice` — Fake renewal invoice (Geek Squad/Norton/McAfee/PayPal) callback phishing
*Aliases:* Geek Squad renewal scam, Norton/McAfee auto-renew invoice, PayPal-invoice tech-support scam, callback/TOAD (telephone-oriented attack delivery) phishing.

- **Channels:** email (primary; often a *real* PayPal invoice) · attached PDF invoice · SMS.
- **Targets:** the general public; seniors over-represented; brands chosen because the "service" is invisible/forgettable.
- **Mechanism / script:** An "invoice" says a subscription (antivirus, Geek Squad protection) is **auto-renewing for hundreds of dollars**; a phone number is embedded "to cancel." No malicious link is needed — the victim *calls*, reaching a scammer who "cancels/refunds" by demanding bank info and remote access (feeding into D1/D2). The **PayPal variant abuses real PayPal invoicing**, so the email passes authentication and lands in the inbox legitimately. [(Malwarebytes, HIGH)](https://www.malwarebytes.com/blog/news/2025/10/fake-paypal-invoice-from-geek-squad-is-a-tech-support-scam) [(Intego, MEDIUM)](https://www.intego.com/mac-security-blog/fake-invoice-scams-norton-mcafee-paypal-and-more/) [(FTC, HIGH)](https://consumer.ftc.gov/consumer-alerts/2022/10/how-recognize-fake-geek-squad-renewal-scam)
- **Levers:** loss-aversion (stop a charge you don't remember authorizing), urgency (renews today), plausibility (invisible service).
- **Concrete indicators:**
  - **A number in the body of an unexpected invoice = callback-phishing tell.** No link necessarily present (defeats link scanners).
  - Round-ish large amounts ($329.99, $499.00), "auto-renewal," "call to cancel within 24h."
  - Real-sender paradox: genuine PayPal/DocuSign/Housecall-Pro infrastructure abused to pass SPF/DKIM.
- **Examples:**
  - EN (documented pattern): *"Geek Squad — Order Confirmation. Your annual protection plan will auto-renew for $412.99. To cancel or request a refund call 1-8XX-XXX-XXXX."* [(FTC/Malwarebytes, HIGH)](https://consumer.ftc.gov/consumer-alerts/2022/10/how-recognize-fake-geek-squad-renewal-scam)
- **Risk tier:** `caution → danger` (danger once the victim is steered to call and grant access/pay).
- **2025-26 evolution:** Microsoft, PayPal, DocuSign and Geek Squad are the most-faked brands in 2025 callback phishing; abuse of legitimate invoicing platforms (PayPal, Housecall Pro) is the key 2025 escalation because it bypasses email authentication and link filters. [(Malwarebytes 2025, HIGH)](https://www.malwarebytes.com/blog/news/2025/07/microsoft-paypal-docusign-and-geek-squad-faked-in-callback-phishing-scams)

---

# Group E — Delivery, Courier & Postal Impersonation

> These three families share infrastructure — the **Smishing Triad / "Lighthouse" phishing-as-a-service** kits (Chinese eCrime; 1M+ victims, 120+ countries; 600+ templates spoofing 400+ brands; subscriptions from $200/mo). Google sued the operators in Nov 2025, alleging a ~$1B "Lighthouse" platform. [(Silent Push, HIGH)](https://www.silentpush.com/blog/smishing-triad/) [(Krebs, HIGH)](https://krebsonsecurity.com/2025/04/china-based-sms-phishing-triad-pivots-to-banks/) [(CNBC, HIGH)](https://www.cnbc.com/2025/11/12/google-e-zpass-usps-text-scam-phishing-suit.html)

## E1 · `delivery_redelivery_fee` — Missed-parcel / redelivery-fee smishing (USPS · Royal Mail · Israel Post · DHL/FedEx/UPS)
*Aliases:* missed-delivery scam, "reschedule your package," fake tracking, postal smishing, דואר ישראל smishing.

- **Channels:** SMS/iMessage/RCS (primary) · email · WhatsApp (Israel).
- **Targets:** everyone (online shoppers); volume play. Seniors and busy shoppers convert best.
- **Mechanism / script:** "Your package couldn't be delivered — click to reschedule/confirm address," leading to a pixel-perfect clone of the carrier that harvests personal + card data (and a small "redelivery fee" to capture the card). [(Resecurity, HIGH)](https://www.resecurity.com/blog/article/smishing-triad-targeted-usps-and-us-citizens-for-data-theft)
- **Levers:** anticipation (an expected package), low-stakes urgency (small fee lowers guard), curiosity.
- **Concrete indicators:**
  - Sent from random Gmail/iCloud addresses or foreign numbers via iMessage/RCS (bypasses carrier SMS filtering).
  - Domains: `usps-redelivery[.]top`, `israelpost-track[.]xyz`, brand-plus-verb on cheap TLDs (`.top/.xyz/.cyou/.vip/.icu/.shop`); long deceptive subdomains.
  - Package "held" for a tiny fee ($0.30–$3 / ₪3–₪13).
- **Examples:**
  - EN (documented pattern): *"USPS: Your package is waiting for delivery. Please confirm your address here: hxxps://usps-redelivery[.]top"* [(Silent Push/Resecurity, HIGH)](https://www.resecurity.com/blog/article/smishing-triad-targeted-usps-and-us-citizens-for-data-theft)
  - HE (illustrative): *"דואר ישראל: חבילתך ממתינה במרכז המיון עקב כתובת שגויה. לעדכון ומסירה: hxxps://israelpost-il[.]top"* — "Israel Post: your package is held at the sorting center due to a wrong address; update to receive it: [link]."
- **Risk tier:** `caution` (bare lure) → `danger` (at card/credential entry).
- **2025-26 evolution:** Continuous, rotating brand campaigns; Israel Post is a top spoofed brand in Israel's 2025 surge, and Russian actors were reported impersonating Israel Post and Yad2 among hundreds of brands. [(ynet, MEDIUM)](https://www.ynet.co.il/digital/technews/article/hjoyfvaih)

## E2 · `customs_import_fee` — Parcel customs/handling-fee scam
*Aliases:* customs-fee smishing, import-duty phishing, "pay VAT/handling to release your parcel."

- **Channels:** SMS/WhatsApp/email.
- **Targets:** people ordering from abroad (esp. Israel, UK, EU where genuine customs/handling fees are common).
- **Mechanism / script:** Exploits the *real* practice of postal operators charging customs/handling on overseas parcels: a fake message demands a small customs/VAT payment via a clone site to "release" the package, capturing card details. Explicitly documented in Israel, where Israel Post genuinely bills customs/agency fees — scammers piggyback on that expectation. [(mishpati/Israel, MEDIUM)](https://www.mishpati.co.il/article/122052)
- **Indicators:** "customs/VAT/handling fee due," small amounts, clone postal/customs domains, urgency ("held / will be returned").
- **Examples:**
  - HE (illustrative): *"דואר ישראל: חבילתך מעוכבת במכס. נדרש תשלום דמי מכס וטיפול ₪12.90 לשחרור: hxxps://customs-il[.]top"* — "Israel Post: your parcel is held in customs; pay ₪12.90 customs & handling to release: [link]."
- **Risk tier:** `caution → danger`.
- **2025-26 evolution:** Central to Israel's 2025 postal-impersonation wave; the low, believable fee is the conversion trick.

## E3 · `toll_dmv_traffic_fine` — Unpaid-toll / E-ZPass / DMV / traffic-fine smishing
*Aliases:* toll scam, E-ZPass/SunPass/FasTrak/I-PASS smishing, DMV text scam, toll-violation/"final notice" scam.

- **Channels:** SMS/iMessage/RCS (primary).
- **Targets:** drivers, mass-blasted by state; recipients often don't even use the named toll road.
- **Mechanism / script:** "You have an unpaid toll / traffic fine / DMV violation of $X.XX; pay immediately or face late fees, license suspension, or legal action," linking to a clone toll/DMV site harvesting card + personal data. Impersonates real operators (E-ZPass NJ, SunPass FL, FasTrak CA, I-PASS IL) and state DMVs (CA, FL, NC, DC…). [(NJCCIC, HIGH)](https://www.cyber.nj.gov/threat-landscape/phishing-online-scams/sms-scams/smishing-at-scale-a-deep-dive-into-toll-violation-text-scams) [(The Hacker News, HIGH)](https://thehackernews.com/2025/04/chinese-smishing-kit-behind-widespread.html)
- **Levers:** urgency, escalation threats (license suspension/arrest), small believable amount, authority.
- **Concrete indicators:**
  - Threats of "license suspension," "registration hold," or "legal action" over a **tiny toll**.
  - Domains: `ezpass-toll[.]top`, `<state>dmv-gov[.]xyz`, `.top/.cc/.xin/.vip` TLDs; foreign-number/iMessage delivery.
  - Recipient frequently isn't in the named state — mass-blast tell.
- **Examples:**
  - EN (documented pattern): *"E-ZPass: You have an outstanding toll of $6.99. To avoid a late fee and license suspension, pay now: hxxps://ezpass-vh[.]top"* [(NJCCIC/Bitdefender, HIGH)](https://www.bitdefender.com/en-us/blog/labs/operation-road-trap)
- **Risk tier:** `caution → danger`.
- **2025-26 evolution:** Bitdefender's "Operation Road Trap" tracked **79,000+ messages across 40 campaigns** impersonating DMVs/tolls/parking worldwide (Dec 2025 → active Apr 2026). The DMV-violation variant is the newest twist (adds arrest/license threats). Google's Nov 2025 "Lighthouse" suit specifically named E-ZPass/USPS text campaigns. [(Bitdefender, HIGH)](https://www.bitdefender.com/en-us/blog/labs/operation-road-trap) [(CNBC, HIGH)](https://www.cnbc.com/2025/11/13/google-text-scam-phishing-e-zpass-usps.html)

---

# Group F — Utility & Service-Provider Impersonation

## F1 · `utility_shutoff` — Electric/gas/water "disconnect-in-hours" scam
*Aliases:* utility imposter, shutoff/disconnect scam, overdue-bill scam, Israel Electric Corporation (חברת החשמל) impersonation.

- **Channels:** phone (primary; spoofed utility number) · SMS · email; sometimes in-person "meter" visits.
- **Targets:** households and (heavily) small businesses (restaurants pressured during peak hours); seniors.
- **Mechanism / script:** Caller claims the bill is overdue and service will be **disconnected within the hour** unless immediate payment is made — via **prepaid/Green-Dot card**, wire, gift card, or crypto. High-pressure countdown prevents verification. Real utilities give 10–30 days' written disconnection notice and offer payment plans. [(MN AG, HIGH)](https://www.ag.state.mn.us/Consumer/Publications/UtilityShutOffScams.asp) [(Michigan AG, HIGH)](https://www.michigan.gov/consumerprotection/protect-yourself/consumer-alerts/scams/utility-imposter-scams)
- **Levers:** urgency (imminent loss of power/heat), fear, business-disruption pressure.
- **Concrete indicators:** "disconnection within 30–60 minutes," "buy a prepaid card and read me the number," refusal to send written notice, demand to pay a "reconnection technician" en route.
- **Examples:**
  - EN (illustrative): *"This is your electric utility. Your account is 3 months past due and service will be disconnected in 45 minutes. To stop it, purchase a $300 prepaid card and call back with the number."*
  - HE (illustrative): *"חברת החשמל: נרשם חוב בחשבונך. אספקת החשמל תנותק תוך שעה אם לא יבוצע תשלום מיידי: hxxps://iec-pay[.]top"* — "Israel Electric Corp: a debt was recorded; power will be cut within an hour without immediate payment: [link]."
- **Risk tier:** `danger`.
- **2025-26 evolution:** AI voice-cloning added; PG&E logged **2,500+ scam attempts in 2025 (~$190K losses, ~$1,000 avg/victim)**; Israel Electric Corporation is a documented 2025 phishing brand. [(Hiya/PG&E, MEDIUM)](https://blog.hiya.com/consistent-scam-year-utility-scam/) [(ynetnews, MEDIUM)](https://www.ynetnews.com/business/article/bkadqxyxel)

---

# Group G — Business Payment-Redirection (BEC family)

> BEC is the highest-dollar category here — **$2.77B (IC3 2024) / reported $3.04B (2025)**, ~$8.5B cumulative 2022-24. Nearly all losses route through a manager-level approver. [(IC3 2024, HIGH)](https://www.ic3.gov/AnnualReport/Reports/2024_IC3Report.pdf) [(Nacha, HIGH)](https://www.nacha.org/news/fbis-ic3-finds-almost-85-billion-lost-business-email-compromise-last-three-years)

## G1 · `bec_ceo_fraud` — Executive impersonation (wire / gift-card)
*Aliases:* CEO fraud, whaling-payment, "urgent wire," boss gift-card scam.

- **Channels:** email (lookalike/spoofed/compromised) · SMS · voice (increasingly AI-cloned) · rarely chat apps.
- **Targets:** finance/AP staff, executive assistants, new/junior employees eager to please.
- **Mechanism / script:** Attacker poses as the CEO/CFO (often "traveling/in a meeting, can't talk") and requests an **urgent confidential wire** or a batch of **gift cards** for a "surprise/reward/closing." Prior recon on org charts and comms style makes it convincing; timing exploits executive absence. Gift cards are the anonymous, irreversible cash-out for lower-value hits. [(Abnormal, HIGH)](https://abnormal.ai/glossary/ceo-fraud) [(Commerce Bank, MEDIUM)](https://www.commercebank.com/business/trends-and-insights/2025/recognizing-business-email-compromise-scams)
- **Levers:** authority (the boss), urgency, confidentiality ("keep this between us"), eagerness-to-please.
- **Concrete indicators:** lookalike domain (`ceo@company-inc[.]co` vs `.com`), reply-to mismatch, "I'm in a meeting — just text me," secrecy, gift-card requests, first-time payee + urgency.
- **Examples:**
  - EN (illustrative): *"Are you at your desk? I'm going into a board meeting and need you to process an urgent wire to a new vendor before 3pm. Keep this confidential until it's done — I'm counting on you."*
- **Risk tier:** `danger`.
- **2025-26 evolution:** Voice-cloned/deepfake CEOs now bypass "does this sound like the boss?" checks — the $25.6M Hong Kong deepfake-video-call case is the canonical warning. Recommend pre-agreed **code words** + out-of-band verification. [(CybelAngel, MEDIUM)](https://cybelangel.com/blog/deepfake-ceo-fraud-how-voice-cloning-targets-us-executives/)

## G2 · `bec_vendor_invoice` — Vendor/supplier invoice fraud & bank-detail change
*Aliases:* supplier-invoice fraud, vendor-email compromise (VEC), "our banking details have changed," fake-invoice fraud.

- **Channels:** email (often a genuinely **compromised** vendor mailbox) · attached invoice PDFs.
- **Targets:** AP departments; any business that pays suppliers by transfer.
- **Mechanism / script:** Attackers compromise or spoof a trusted vendor, silently monitor real invoice threads for weeks, then send a legitimate-looking invoice with **"updated" bank details**, diverting scheduled payments. Multi-stage and multi-party — the highest-yield BEC subtype. [(Proofpoint, HIGH)](https://www.proofpoint.com/us/blog/cybersecurity-essentials/understanding-bec-scams-supplier-invoicing-fraud)
- **Levers:** trust (existing relationship), routine (a real expected invoice), plausibility (thread hijack).
- **Concrete indicators:** mid-relationship bank-account change, slight domain/display-name drift, new remittance to a different bank/country, pressure to pay before due date, reply-to divergence.
- **Risk tier:** `danger`.
- **2025-26 evolution:** BEC email volume +15% in 2025; multi-persona and thread-hijack tradecraft increasingly common. [(LevelBlue, MEDIUM)](https://www.levelblue.com/blogs/spiderlabs-blog/bec-email-trends-attacks-up-15-in-2025/)

## G3 · `bec_payroll_diversion` — Direct-deposit / payroll diversion
*Aliases:* payroll-diversion scam, direct-deposit change fraud, HR-impersonation payroll scam.

- **Channels:** email (spoofed employee or HR) · HR self-service portal phishing.
- **Targets:** HR/payroll staff; the impersonated party is a regular employee or HR.
- **Mechanism / script:** Attacker (posing as an employee, or as HR) requests a **change of direct-deposit bank details** just before payroll runs, rerouting the salary to a mule/prepaid account. Low-tech, low-value-per-hit but high-volume. [(Proofpoint, HIGH)](https://www.proofpoint.com/us/blog/cybersecurity-essentials/understanding-bec-scams-payroll-diversion)
- **Indicators:** "please update my direct deposit before this cycle," personal/free email domain, reluctance to call, timing right before payday, new account at a neobank/prepaid card.
- **Risk tier:** `danger`.
- **2025-26 evolution:** Reported as a *dominant* 2025 BEC subtype alongside multi-persona attacks. [(LevelBlue, MEDIUM)](https://www.levelblue.com/blogs/spiderlabs-blog/bec-trends-payroll-diversion-dominates-and-sneaky-multi-persona-attacks-emerge)

## G4 · `realestate_wire_fraud` — Closing / mortgage-payoff wire fraud
*Aliases:* real-estate wire fraud, closing-wire diversion, title/escrow BEC, mortgage-payoff fraud, "updated wiring instructions."

- **Channels:** email (compromised/spoofed agent, title co., attorney, lender) · sometimes text/call follow-up.
- **Targets:** homebuyers (down-payment/closing funds), sellers, title/escrow companies — life-savings-scale losses.
- **Mechanism / script:** Fraudsters infiltrate/spoof the transaction email thread, monitor to closing, then send **"updated" wire instructions** just before funds move — diverting the buyer's closing funds or the mortgage payoff to a mule account. Often undiscovered until the real lender/seller reports non-receipt. [(NAR, HIGH)](https://www.nar.realtor/wire-fraud) [(CertifID, MEDIUM)](https://www.certifid.com/article/wire-fraud-real-estate)
- **Levers:** urgency (closing deadline), trust (known parties), infrequency (buyers don't know normal wire process), high stakes.
- **Concrete indicators:** any *last-minute change* to wire instructions; email-only instructions; lookalike domains; new account/bank; pressure to wire without a call-back to a **known** number. "$42 of every $100 wired is gone permanently." [(Plymouth, MEDIUM)](https://www.plymouthtitleinsurance.com/industry-news/real-estate-wire-fraud-protect-your-closing-2026)
- **Examples:**
  - EN (illustrative): *"Per our last call, our bank updated the escrow account. Please disregard the prior wire instructions and use the attached updated details. We must have funds today to stay on schedule."*
- **Risk tier:** `danger`.
- **2025-26 evolution:** Reported **$275.1M / 12,368 complaints in 2025** (up from ~$173M). Mitigation: verbally confirm instructions via an independently sourced number; banks may recall wires only within ~24–72h. [(Plymouth, MEDIUM)](https://www.plymouthtitleinsurance.com/industry-news/real-estate-wire-fraud-protect-your-closing-2026)

---

# Group H — Consumer Payment-Redirection & Overpayment

## H1 · `overpayment_refund` — Marketplace overpayment / fake-check / fake-Zelle
*Aliases:* overpayment scam, fake-check refund, "I sent too much — refund the difference," fake-Zelle business-upgrade, marketplace-seller scam.

- **Channels:** marketplace chat (Facebook Marketplace, Craigslist, OfferUp) · email · SMS · P2P apps.
- **Targets:** private sellers (and sometimes buyers), gig/service providers, landlords.
- **Mechanism / script:** "Buyer" overpays with a **fake check** or a reversible/fraudulent P2P payment, then asks the seller to **refund the difference** (for "shipping/customs/an accident") before the original payment bounces — the seller loses the refund *and* the goods. The fake-Zelle variant sends a spoofed "Zelle" email saying the seller must "upgrade to business" (pay a fee) to receive funds, then asks for that fee back. [(ScamWatch, MEDIUM)](https://scamwatch.com/article/marketplace-payment-scams-how-the-overpayment-and-fake-zellebusiness-tricks-work) [(Duke FCU, MEDIUM)](https://www.dukefcu.org/resources/overpayment-scams)
- **Levers:** greed/relief (a quick sale), reciprocity, time-pressure, trust in "payment received" screenshots.
- **Concrete indicators:** overpayment + refund-the-excess; refund demanded to a *different* method/account than the original; reliance on **screenshots/emails** rather than settled funds; "upgrade to business account" to receive money.
- **Risk tier:** `danger`.
- **2025-26 evolution:** P2P-app scam losses **$373.6M in first 9 months of 2025 (+35% YoY)**; fake-Zelle-business variant now as common as the classic bad-check overpayment. [(ScamWatch, MEDIUM)](https://scamwatch.com/article/marketplace-payment-scams-how-the-overpayment-and-fake-zellebusiness-tricks-work)

## H2 · `consumer_refund_scam` — "You're owed a refund" bank/retailer refund lure
*Aliases:* refund-verification scam, "click to claim your refund," overpaid-bill refund phishing.

- **Channels:** email · SMS · pop-up · robocall.
- **Targets:** general public; seniors.
- **Mechanism / script:** A message claims the victim is **owed a refund** (bank overcharge, retailer return, utility credit, "class-action") and must "verify" bank/card details or log in to a clone site to receive it — harvesting credentials or seeding a remote-access/refund-reversal (see D2). The benign "refund" framing lowers guard vs. threat-based scams.
- **Levers:** greed/relief (free money), low perceived risk, curiosity.
- **Indicators:** unsolicited "refund ready," "confirm bank details to receive," clone-site login, mismatch between claimed sender and domain.
- **Risk tier:** `caution → danger` (danger at credential/bank capture or remote-access pivot).
- **2025-26 evolution:** Frequently the friendly-face on-ramp to tech-refund (D2) and bank-impersonation (A-group) chains.

---

# Group I — Cross-cutting delivery vectors (ride on top of the families above)

## I1 · `quishing_qr_payment` — Malicious QR / quishing
*Aliases:* QR-code phishing, quishing, parking-meter QR sticker scam, QR-in-email phishing.

- **Channels:** physical QR stickers (parking meters, EV chargers, flyers, restaurant tables) · QR in emails/letters/posters · QR on fake invoices.
- **Targets:** drivers/parkers, travelers, anyone scanning to pay; also enterprise inboxes (QR to bypass link filters).
- **Mechanism / script:** A fraudulent QR (often a sticker placed **over** a legitimate one) opens a lookalike payment/login page harvesting card or credentials; victim "pays" the scammer, gets no service (and sometimes a real ticket too). Also used in email to smuggle phishing links past scanners. [(FTC/Fox/KTLA, MEDIUM)](https://www.foxnews.com/tech/beware-new-sneaky-parking-qr-code-scam)
- **Levers:** convenience/habit, physical-world trust, invisibility of the destination URL.
- **Concrete indicators:** a QR sticker **pasted over** another; typosquat destination (`poybyphone` vs `paybyphone` — one letter off); random-string domains; physical QR that demands card entry. Advice: use the official app/kiosk, never a physical QR to pay. [(9News, MEDIUM)](https://www.9news.com/article/money/consumer/steve-on-your-side/cherry-creek-quishing-scam-stickers-parking-signs/73-d537d8ab-392d-46d9-959d-8854267a5217)
- **Risk tier:** `caution → danger` (danger at card/credential entry).
- **2025-26 evolution:** Redondo Beach found fake QR stickers on ~150 meters; QR fraud reportedly >20% of UK online scams; a top-growing vector into all the payment families above (esp. E/F). [(KTLA, MEDIUM)](https://ktla.com/news/california/why-parking-meter-qr-codes-cant-always-be-trusted/)

## I2 · `ai_voice_deepfake` — AI voice-clone / deepfake impersonation
*Aliases:* voice-cloning scam, deepfake vishing, synthetic-voice CEO fraud, deepfake video-call fraud.

- **Channels:** phone/voicemail · video call · social-media audio.
- **Targets:** finance staff (CEO/CFO clones), families (relative-in-distress clones), bank customers (cloned "fraud agents").
- **Mechanism / script:** A voice cloned from **~3 seconds** of scraped audio impersonates a boss, official, bank agent, or relative to authorize transfers or extract info. The deepfake **video-call** variant (multiple synthetic "colleagues") drove the $25.6M Hong Kong transfer. This is a *lever/vector* that supercharges A1, A3, C1, G1, and I3 rather than a standalone pretext. [(ABA, MEDIUM)](https://www.americanbar.org/groups/senior_lawyers/resources/voice-of-experience/2025-september/ai-cloned-voice-scam/) [(Norton, MEDIUM)](https://us.norton.com/blog/online-scams/top-5-ai-and-deepfakes-2025)
- **Concrete indicators:** urgent money request "in the voice of" someone known; refusal/inability to switch to video or answer a **pre-agreed code word**; slight audio artifacts; caller rushes and discourages verification.
- **Risk tier:** `danger` when tied to a money/credential ask.
- **2025-26 evolution:** FBI 2025: **22,000+ AI-fraud complaints, $893M+**; deepfake vishing reportedly **+1,600% in Q1 2025**. Mitigation to surface in verdicts: **agree a family/» team code word**; verify out-of-band. [(TechTimes, MEDIUM)](https://www.techtimes.com/articles/318458/20260616/ai-fraud-cost-world-442-billion-last-year-voice-clones-now-fool-even-experts.htm)

## I3 · `family_emergency_grandparent` — Relative-in-distress / bail (impersonating a relative + police/lawyer)
*Aliases:* grandparent scam, "I'm in jail, send bail," family-emergency scam, virtual-kidnapping.

- **Channels:** phone (primary; increasingly AI-cloned) · SMS ("Mom, this is my new number") · messaging apps.
- **Targets:** grandparents/parents; emotionally-driven, elder-skewed. (Overlaps the relationship-scam domain doc — cross-reference — but included here for its authority-impersonation leg: a fake **police officer / lawyer / bail bondsman** usually joins the call.)
- **Mechanism / script:** Caller claims a grandchild/child is in jail/hospital/kidnapped and needs **immediate secret money** (bail, medical, ransom); a second actor poses as a police officer, public defender, or lawyer to add authority and demand gift cards/cash-courier/crypto/wire, insisting on secrecy "for legal reasons." [(ABA voice-clone, MEDIUM)](https://www.americanbar.org/groups/senior_lawyers/resources/voice-of-experience/2025-september/ai-cloned-voice-scam/)
- **Levers:** panic/love, secrecy, authority (the "officer/lawyer"), urgency.
- **Concrete indicators:** "don't tell Mom/Dad," bail/medical money via gift card or cash courier, "new number," refusal to let you call the relative back.
- **Risk tier:** `danger`.
- **2025-26 evolution:** AI voice-cloning turned this from a hit-or-miss "guess who" into a high-conviction attack (e.g. a Florida mother lost $15,000 to a cloned-daughter "bail" call in 2025). [(TechTimes/ABA, MEDIUM)](https://www.techtimes.com/articles/318458/20260616/ai-fraud-cost-world-442-billion-last-year-voice-clones-now-fool-even-experts.htm)

---

# Cross-cutting reference tables (for the detection engine)

### Payment rails demanded (diagnostic — legitimate institutions rarely use these)
| Rail | Seen in families | Why scammers love it |
|---|---|---|
| Gift cards (Apple/Google/Amazon/Steam) | CEO fraud, IRS/SSA/police, tech-support, utility | Anonymous, irreversible, victim reads numbers over phone |
| Prepaid / Green-Dot debit | Utility, IRS, tech-support | Same as gift cards; sold in every store |
| Wire transfer (domestic/overseas) | Real-estate, BEC, Phantom Hacker, bank safe-account | Fast, hard to recall after 24–72h |
| P2P apps (Zelle/Venmo/PayPal) | Bank/payment-app, overpayment, marketplace | Instant, often treated as authorized/irreversible |
| Crypto / Bitcoin ATM | Police/arrest, Phantom Hacker, SSA, investment cross-over | Irreversible, pseudonymous, "government-grade" pretext |
| "Move to a safe/holding account" | Bank safe-account, Phantom Hacker | Victim *authorizes* it → banks rarely reimburse |
| OTP / one-time code read-back | Bank OTP, account-takeover | Enables wallet provisioning / login without the password |
| Cash to a courier | Police, grandparent, safe-account | No paper trail; couriers are local mules |

### URL / domain / sender patterns
- **Lookalike/typosquat:** one-letter-off brand (`poybyphone`, `micros0ft`, `usps-redelivery`).
- **Brand-plus-verb on cheap TLDs:** `.top .xyz .cyou .vip .icu .shop .cc .win .online .support` (Smishing Triad staple).
- **Deceptive subdomains:** real brand pushed left of the real registrable domain (`usps.com.track-id823[.]xyz`).
- **Gov/bank mismatch:** real bodies use `.gov` / `.gov.il` / the bank's exact primary domain; scams use `.com/.info/.top` variants.
- **Delivery channel evasion:** iMessage/RCS/WhatsApp from random Gmail/iCloud addresses or foreign numbers (bypasses carrier SMS spam filters).
- **Legitimate-platform abuse:** real PayPal/DocuSign/Housecall-Pro invoices carrying scam callback numbers (passes SPF/DKIM).
- **Callback-only (no link):** an unexpected invoice whose only action is "call this number."
- **QR:** physical sticker over a real code; QR embedded in email/PDF to dodge link scanners.

### Linguistic tells (EN)
"Safe account" · "secure your funds" · "do not tell the bank/your family" · "stay on the line" · "verify your identity/OTP" · "final notice / warrant / enforcement action" · "your SSN has been suspended" · "auto-renew / call to cancel" · "updated wire instructions" · "reply YES/NO" · "press 1" · "sent too much — refund the difference" · "disconnected within the hour."

### Linguistic tells (HE)
"חשבון מאובטח" · "פעילות חריגה/חשודה" · "אמת/י את זהותך" · "החבילה ממתינה / מעוכבת במכס" · "דמי מכס / דמי טיפול" · "נפתח נגדך תיק" · "דוח שלא שולם" · "השירות ינותק" · "תשלום מיידי" · "לחצו כאן."

### Psychological levers (map to `tactic:` signals)
Fear (arrest/loss/shutoff) · Authority (bank/gov/police/boss) · Urgency/scarcity (countdown) · Secrecy/isolation ("tell no one," "stay on the line") · False-ally/rescue ("I'm protecting you") · Reciprocity/guilt (fake-refund, "I'll lose my job") · Greed/relief (refund, quick sale) · Trust-of-relationship (vendor/relative/known thread) · Sunk-cost (keep paying to fix earlier "problem").

---

# 2025-26 Evolution Summary (what changed, why it matters for detection)

1. **AI voice/deepfake went mainstream** across CEO fraud, bank-agent, police, and grandparent scams — "does it sound like them?" is no longer a valid check. Detection must lean on **behavioral/context signals** (rail, secrecy, urgency, out-of-band-verify absence), not voice authenticity. [(FBI 2025, MEDIUM)](https://www.techtimes.com/articles/318458/20260616/ai-fraud-cost-world-442-billion-last-year-voice-clones-now-fool-even-experts.htm)
2. **Smishing industrialized** via Chinese phishing-as-a-service (Smishing Triad / Lighthouse): 1M+ victims, 400+ spoofed brands, iMessage/RCS delivery to dodge SMS filters; toll→DMV→bank pivots. Google's Nov 2025 lawsuit signals scale (~$1B platform). [(Silent Push/CNBC, HIGH)](https://www.silentpush.com/blog/smishing-triad/)
3. **Callback / TOAD phishing (no link)** rose sharply (Geek Squad/Norton/PayPal invoices) — defeats URL scanners; the "phone number in an unexpected invoice" is now a first-class detection feature. [(Malwarebytes 2025, HIGH)](https://www.malwarebytes.com/blog/news/2025/07/microsoft-paypal-docusign-and-geek-squad-faked-in-callback-phishing-scams)
4. **Multi-stage "chain" impersonation** (Phantom Hacker; toll→arrest; account-alert→fraud-dept→"FBI") is the norm for high-value elder losses — argues for **conversation-arc tracking**, not single-message scoring.
5. **"Safe account" authorized-push-payment fraud** is the reimbursement-proof end-state most bank/gov/police scams funnel toward — the highest-priority `danger` phrase-cluster.
6. **Legitimate-infrastructure abuse** (real PayPal invoicing, spoofed-but-real agency caller-IDs, hijacked vendor threads) erodes sender-authentication as a defense.
7. **Israel specifically:** 2025 saw a documented surge (43,000+ malicious links; SMS scams +340%), with Israel Post/customs, banks (Hapoalim/Leumi/Discount), National Insurance Institute (Bituach Leumi), Tax Authority, Israel Electric Corp, and Israel Police all heavily impersonated across SMS/WhatsApp — validating FraudSafe's HE-first design. [(Bank of Israel, HIGH)](https://boi.org.il/publications/pressreleases/62531/) [(ynet, MEDIUM)](https://www.ice.co.il/digital-140/news/article/1104742)

---

# Coverage Checklist (flat family list for taxonomy mapping)

> Ready to seed / cross-check against `backend/detection/fraud_taxonomy.py`. IDs are `snake_case`; suggested default risk tier in parentheses.

**A — Bank & financial impersonation**
- [ ] `bank_safe_account` (danger)
- [ ] `bank_unusual_activity_otp` (caution→danger)
- [ ] `phantom_hacker` (danger)
- [ ] `payment_app_support_impersonation` (danger)
- [ ] `online_retailer_account_impersonation` (caution→danger)

**B — Government / tax / benefits impersonation**
- [ ] `irs_tax_impersonation` (danger)
- [ ] `ssa_impersonation` (danger)
- [ ] `benefits_impersonation` (caution→danger)
- [ ] `immigration_impersonation` (danger)

**C — Law-enforcement & judicial impersonation**
- [ ] `police_arrest_warrant` (danger)
- [ ] `jury_duty_court` (danger)
- [ ] `customs_drug_interdiction` (danger)

**D — Tech-support & software impersonation**
- [ ] `tech_support_popup` (danger)
- [ ] `tech_refund_overpayment` (danger)
- [ ] `subscription_renewal_invoice` (caution→danger)

**E — Delivery / courier / postal impersonation**
- [ ] `delivery_redelivery_fee` (caution→danger)
- [ ] `customs_import_fee` (caution→danger)
- [ ] `toll_dmv_traffic_fine` (caution→danger)

**F — Utility / service-provider impersonation**
- [ ] `utility_shutoff` (danger)

**G — Business payment-redirection (BEC)**
- [ ] `bec_ceo_fraud` (danger)
- [ ] `bec_vendor_invoice` (danger)
- [ ] `bec_payroll_diversion` (danger)
- [ ] `realestate_wire_fraud` (danger)

**H — Consumer payment-redirection & overpayment**
- [ ] `overpayment_refund` (danger)
- [ ] `consumer_refund_scam` (caution→danger)

**I — Cross-cutting vectors**
- [ ] `quishing_qr_payment` (caution→danger)
- [ ] `ai_voice_deepfake` (danger; lever/vector amplifying A1, A3, C1, G1, I3)
- [ ] `family_emergency_grandparent` (danger; overlaps relationship-scam domain)

**Total: 28 fraud families** across 8 impersonation groups + 3 cross-cutting vectors.

---

## Sources (grouped by confidence)

### Primary / official (HIGH)
- FTC — [2025 imposter-scam report ($3.5B)](https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025); [government-impersonation guidance](https://consumer.ftc.gov/articles/how-avoid-government-impersonation-scam); [jury-duty alert](https://consumer.ftc.gov/consumer-alerts/2026/06/ignore-calls-texts-and-emails-threatening-arrest-you-missing-jury-duty); [Geek Squad renewal alert](https://consumer.ftc.gov/consumer-alerts/2022/10/how-recognize-fake-geek-squad-renewal-scam); [4-fold rise in impersonation losses among older adults](https://www.ftc.gov/news-events/news/press-releases/2025/08/ftc-data-show-more-four-fold-increase-reports-impersonation-scammers-stealing-tens-even-hundreds)
- FBI / IC3 — [2024 IC3 Annual Report](https://www.ic3.gov/AnnualReport/Reports/2024_IC3Report.pdf); [Account-Takeover PSA 251125](https://www.ic3.gov/PSA/2025/PSA251125); [ATO alert](https://www.fbi.gov/investigate/cyber/alerts/2025/account-takeover-fraud-via-impersonation-of-financial-institution-support); [Tech-support scams](https://www.fbi.gov/how-we-can-help-you/scams-and-safety/common-frauds-and-scams/tech-support-scams); [BEC](https://www.fbi.gov/how-we-can-help-you/scams-and-safety/common-frauds-and-scams/business-email-compromise); [Money mules](https://www.fbi.gov/how-we-can-help-you/scams-and-safety/common-frauds-and-scams/money-mules); [Boston tech-support/remote-access PSA](https://www.fbi.gov/contact-us/field-offices/boston/news/press-releases/fbi-warns-public-to-beware-of-tech-support-scammers-targeting-financial-accounts-using-remote-desktop-software)
- FDIC — [Bank-impersonation scams & fake banks](https://www.fdic.gov/consumer-resource-center/2025-06/bank-impersonation-scams-and-fake-banks)
- IRS — [Tax scams](https://www.irs.gov/help/tax-scams); [Recognize tax scams & fraud](https://www.irs.gov/help/tax-scams/recognize-tax-scams-and-fraud)
- USCIS — [USCIS-impersonation fraud alert](https://www.uscis.gov/save/current-user-agencies/news-alerts/fraud-alert-reports-of-scam-calls-impersonating-uscis); DC DISB — [ICE-imposter scam](https://disb.dc.gov/page/ice-agent-imposter-scam)
- US Courts — [Court/jury/warrant scam alerts](https://www.wawd.uscourts.gov/news/alert-court-and-jury-scams); [NC MDNC](https://www.ncmd.uscourts.gov/scam-alert-do-not-pay-callers-who-threaten-arrest-you-unless-you-pay)
- NJCCIC — [Toll-violation smishing deep-dive](https://www.cyber.nj.gov/threat-landscape/phishing-online-scams/sms-scams/smishing-at-scale-a-deep-dive-into-toll-violation-text-scams); [BEC guidance](https://www.cyber.nj.gov/guidance-and-best-practices/resources-for-businesses-government/don-t-be-fooled-ways-to-prevent-bec-victimization)
- State AGs / regulators — [MN AG utility scams](https://www.ag.state.mn.us/Consumer/Publications/UtilityShutOffScams.asp); [Michigan AG utility imposters](https://www.michigan.gov/consumerprotection/protect-yourself/consumer-alerts/scams/utility-imposter-scams); [NY AG IRS phone scam](https://ag.ny.gov/publications/irs-phone-scam)
- Nacha — [$8.5B BEC 2022-24](https://www.nacha.org/news/fbis-ic3-finds-almost-85-billion-lost-business-email-compromise-last-three-years); NAR — [Wire fraud](https://www.nar.realtor/wire-fraud)
- **Israel (official/near-official):** Bank of Israel — [impersonation warning](https://www.boi.org.il/information/public-enquiries-unit/warning_public/), [BoI + Israel Police joint warning](https://boi.org.il/publications/pressreleases/62531/); National Insurance Institute (Bituach Leumi) — [fraud-prevention / phone-fraud page](https://www.btl.gov.il/About/mniatHonaa/Pages/PhoneHonaa.aspx)

### Vendor / security-research (HIGH — multi-source corroborated)
- Smishing Triad / Lighthouse — [Silent Push](https://www.silentpush.com/blog/smishing-triad/), [Krebs on Security](https://krebsonsecurity.com/2025/04/china-based-sms-phishing-triad-pivots-to-banks/), [Resecurity (USPS)](https://www.resecurity.com/blog/article/smishing-triad-targeted-usps-and-us-citizens-for-data-theft), [The Hacker News](https://thehackernews.com/2025/04/chinese-smishing-kit-behind-widespread.html)
- Bitdefender — ["Operation Road Trap" toll/DMV smishing](https://www.bitdefender.com/en-us/blog/labs/operation-road-trap)
- Google lawsuit coverage — [CNBC (suit filed)](https://www.cnbc.com/2025/11/12/google-e-zpass-usps-text-scam-phishing-suit.html), [CNBC (shut down)](https://www.cnbc.com/2025/11/13/google-text-scam-phishing-e-zpass-usps.html)
- Callback/invoice phishing — [Malwarebytes (PayPal/Geek Squad)](https://www.malwarebytes.com/blog/news/2025/10/fake-paypal-invoice-from-geek-squad-is-a-tech-support-scam), [Malwarebytes (multi-brand callback)](https://www.malwarebytes.com/blog/news/2025/07/microsoft-paypal-docusign-and-geek-squad-faked-in-callback-phishing-scams)
- BEC — [Proofpoint (supplier-invoice)](https://www.proofpoint.com/us/blog/cybersecurity-essentials/understanding-bec-scams-supplier-invoicing-fraud), [Proofpoint (payroll)](https://www.proofpoint.com/us/blog/cybersecurity-essentials/understanding-bec-scams-payroll-diversion), [Abnormal (CEO fraud)](https://abnormal.ai/glossary/ceo-fraud)

### Secondary / news / single-source (MEDIUM — figures flagged inline)
- FTC/IC3 recap: [BleepingComputer](https://www.bleepingcomputer.com/news/security/ftc-warns-of-record-35-billion-losses-to-imposter-scams-in-2025/), [CyberScoop](https://cyberscoop.com/fbi-ic3-cybercrime-report-2024-key-statistics-trends/), [CertifID (FBI 2025 breakdown)](https://www.certifid.com/article/fbi-ic3-cybercrime-report)
- Tech-support/Phantom Hacker: [Forbes/FBI](https://www.forbes.com/sites/zakdoffman/2025/08/24/fbi-warning-do-not-call-these-numbers-on-your-smartphone/), [SecurityHero](https://www.securityhero.io/tech-support-popup-scam/), [Total Defense (fake refund)](https://www.totaldefense.com/security-blog/how-the-fake-refund-tech-support-scam-works-and-how-to-protect-yourself/), [Intego (fake invoices)](https://www.intego.com/mac-security-blog/fake-invoice-scams-norton-mcafee-paypal-and-more/)
- Bank-text/OTP: [City National Bank](https://www.cnb.com/personal-banking/insights/bank-text-scams.html), [FTC via iThink](https://www.ithinkfi.org/legal/privacy-security/fraud-prevention-alerts/ftc-fraud-alerts/2025/08/11/the-social-media-trend-that-s-actually-bank-fraud)
- Jury/arrest: [ScamAdviser](https://www.scamadviser.com/articles/jury-duty-scam-phone-calls-what-they-say-and-how-to-hang-up)
- Real-estate wire: [Plymouth Title](https://www.plymouthtitleinsurance.com/industry-news/real-estate-wire-fraud-protect-your-closing-2026), [CertifID](https://www.certifid.com/article/wire-fraud-real-estate)
- Overpayment/Zelle: [ScamWatch](https://scamwatch.com/article/marketplace-payment-scams-how-the-overpayment-and-fake-zellebusiness-tricks-work), [Aura](https://www.aura.com/learn/zelle-scams), [Wells Fargo](https://www.wellsfargo.com/privacy-security/fraud/bank-scams/online-payment-scams/)
- Utility: [Hiya](https://blog.hiya.com/consistent-scam-year-utility-scam/)
- Immigration: [Mark E. Jacobs Law](https://www.markjacobslaw.com/top-immigration-scams-to-watch-out-for-in-2025-and-how-to-protect-yourself/)
- QR/quishing: [KTLA](https://ktla.com/news/california/why-parking-meter-qr-codes-cant-always-be-trusted/), [Fox News](https://www.foxnews.com/tech/beware-new-sneaky-parking-qr-code-scam), [9News](https://www.9news.com/article/money/consumer/steve-on-your-side/cherry-creek-quishing-scam-stickers-parking-signs/73-d537d8ab-392d-46d9-959d-8854267a5217)
- AI voice/deepfake: [TechTimes](https://www.techtimes.com/articles/318458/20260616/ai-fraud-cost-world-442-billion-last-year-voice-clones-now-fool-even-experts.htm), [ABA](https://www.americanbar.org/groups/senior_lawyers/resources/voice-of-experience/2025-september/ai-cloned-voice-scam/), [CybelAngel](https://cybelangel.com/blog/deepfake-ceo-fraud-how-voice-cloning-targets-us-executives/), [Norton](https://us.norton.com/blog/online-scams/top-5-ai-and-deepfakes-2025)
- BEC trends: [LevelBlue (up 15%)](https://www.levelblue.com/blogs/spiderlabs-blog/bec-email-trends-attacks-up-15-in-2025/), [LevelBlue (payroll-diversion dominates)](https://www.levelblue.com/blogs/spiderlabs-blog/bec-trends-payroll-diversion-dominates-and-sneaky-multi-persona-attacks-emerge)
- **Israel (news/analysis):** [ynetnews (BoI warns, urges national authority)](https://www.ynetnews.com/business/article/bkadqxyxel); [ynetnews (₪250k Hapoalim impersonation case)](https://www.ynetnews.com/article/bkffsb3ygg); [ynetnews (social-security phishing)](https://www.ynetnews.com/business/article/rkmxfr7ygx); [ynet (Bituach Leumi fake message)](https://www.ynet.co.il/digital/technews/article/s18h19m1xe); [ynet (Russian actors spoof Israel Post/Yad2)](https://www.ynet.co.il/digital/technews/article/hjoyfvaih); [Jerusalem Post (fake police-ID phishing)](https://www.jpost.com/business-and-innovation/banking-and-finance/article-735366); [mako (Tax Authority threat SMS)](https://www.mako.co.il/nexter-news/Article-92c2d3f5999a691026.htm); [mako (new spreading SMS fraud)](https://www.mako.co.il/nexter-news/Article-1c5daac4b829e91027.htm); [ice.co.il (bank/Apple Pay danger SMS)](https://www.ice.co.il/digital-140/news/article/1104742); [mishpati (phishing identify guide)](https://www.mishpati.co.il/article/122052); [ScamWatchHQ Israel 2026](https://scamwatchhq.com/israel-scams-2026-high-tech-fraud-binary-options-legacy/)

---

*End of Domain 01 — Impersonation, Authority & Payment-Redirection. Next domains in the catalog (separate files) should cover: investment/crypto & pig-butchering, romance/relationship, phishing/credential-harvesting & malware, marketplace/shopping & fake-goods, lottery/prize/advance-fee, employment/task/mule-recruitment, and charity/disaster scams.*
