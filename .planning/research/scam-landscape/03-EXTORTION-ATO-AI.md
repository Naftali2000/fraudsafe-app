# FraudSafe Scam Landscape — Part 03: Account-Takeover, Extortion, Crypto-Native & AI-Enabled Scams + Channel-Specific Attack Forms

**Domain owner:** ATO / extortion / crypto / AI / channel forms
**Compiled:** 2026-07-20
**Coverage:** 28 scam families/forms across 6 clusters, plus a cross-cutting detection-signal layer
**Languages in scope:** English (primary) + Hebrew (Israel market)
**Status:** Authoritative source taxonomy for the FraudSafe detection engine

---

## 0. How to read this document

Each family/form entry captures a fixed schema so the detection engine can consume it uniformly:

- **Canonical name + aliases** — the label plus every synonym seen in the wild
- **Channels** — where the attack is delivered
- **Target victims** — who is preferentially hit
- **Mechanism / script** — the step-by-step play
- **Psychological levers** — the manipulation primitives exploited
- **Concrete indicators** — *rails* (payment methods), URL/QR/domain patterns, linguistic tells; these are the detectable signals
- **Example messages** — 1–3 short samples (EN + Hebrew where relevant)
- **Risk tier** — see scale below
- **2025–26 evolution** — what changed recently
- **Sources** — inline links with confidence

### Risk tier scale

| Tier | Meaning |
|------|---------|
| **CRITICAL** | High prevalence AND high per-victim loss AND largely irreversible (wire/crypto/gift-card exfiltration) |
| **HIGH** | Significant prevalence or loss; often irreversible |
| **MEDIUM** | Meaningful harm but lower loss or more reversible / more detectable |
| **LOW-MED** | Emerging or niche, or high-volume but low conversion |

### Confidence tags (applied to sources inline)

- **[HIGH]** — government/regulator (FBI/IC3, FTC, FCC, NCMEC, Bank of Israel, Israel Police) or primary vendor threat-intel with data
- **[MEDIUM]** — reputable security vendor / mainstream press corroborated by another source
- **[LOW]** — single secondary source, or synthesized/representative example (flagged as such)

### Headline domain statistics (2025 reporting year, US unless noted)

- Total US cyber-enabled fraud losses ~**$20.9–21B**; IC3 received **1,008,597** complaints (up from 859,532 in 2024). [FBI IC3 2025 Annual Report](https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf) **[HIGH]**
- **First-ever dedicated AI-fraud section** in IC3 history: **22,364** complaints, ~**$893M** losses. [FBI press release](https://www.fbi.gov/news/press-releases/cryptocurrency-and-ai-scams-bilk-americans-of-billions) **[HIGH]**
- Seniors (60+) lost ~**$7.7B** (up 59% in losses YoY); AI-specific senior losses **>$352M**. [HousingWire summary of IC3](https://www.housingwire.com/articles/fbi-seniors-cybercrime-2025/) **[HIGH]**
- Cryptocurrency complaints: **181,565** totaling **>$11B**. [FBI IC3 2025](https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf) **[HIGH]**
- Sextortion = **2nd most-reported** scam in US 2025: **>75,000** complaints, **>$44M** losses (+68% YoY). [Our Rescue / IC3 data](https://ourrescue.org/resources/child-exploitation/sextortion/online-sextortion-targeting-teens-surges-nationwide) **[MEDIUM]**
- Vishing surged **442%** in 2025; AI voice-scam volume up **>1,200%**. [DeepStrike vishing stats 2025](https://deepstrike.io/blog/vishing-statistics-2025) **[MEDIUM]**
- Text-scam (smishing) reported losses **$470M** in 2024, ~$100M more than prior year; package lures the #1 category. [FTC consumer alert](https://consumer.ftc.gov/consumer-alerts/2025/04/think-text-message-usps-it-could-be-scam) **[HIGH]**
- Crypto wallet-drainer losses **~$1.93B in 6 months** (one tracker); browser-extension design-flaw draining **$713M in 2025**. [PhishDestroy](https://phishdestroy.io/crypto-drainer-anatomy) / [CryptoSlate](https://cryptoslate.com/how-browser-extensions-expose-your-crypto-to-a-fatal-design-flaw-that-the-industry-ignored-bleeding-713m-in-2025/) **[MEDIUM]**

> **Israel market note:** In 2025 the most-impersonated brand in Israeli phishing was **Highway 6 / Kvish 6** (~19.5%), followed by **banks & credit companies (~12%)**, **Israel Post (~10%)**, **Tax Authority (~3.25%)**, and **El Al (~3%)**. [Walla / Israel Police warning](https://tech.walla.co.il/item/3475627) **[MEDIUM]**

---

# CLUSTER A — Account Takeover (ATO) & Authentication Attacks

The unifying goal: seize control of an account (bank, email, crypto exchange, social, messaging) by defeating or stealing the second factor. ATO drew **>5,100 IC3 complaints in 2025 with >$262M losses** as a standalone category. [CybelAngel](https://cybelangel.com/blog/otp-bots-2fa-telegram/) **[MEDIUM]**

## A1. OTP / 2FA social-engineering ("read me the code")

- **Canonical name:** OTP interception via social engineering
- **Aliases:** "read me the code" scam, one-time-passcode phishing, verification-code theft, 2FA relay (manual)
- **Channels:** Phone call + live SMS/app OTP; often initiated by SMS or email; sometimes in-app chat
- **Target victims:** Anyone with SMS/app 2FA on a valuable account; broad consumer base; frequently marketplace sellers, bank and crypto-exchange customers
- **Mechanism / script:** Attacker already holds the victim's password (from a breach/phish) OR is triggering a "forgot password/recovery" flow. The system sends a legitimate OTP to the victim. The scammer, posing as fraud/security staff, calls or texts and urgently asks the victim to "confirm/read back the code to secure your account." Victim reads it; attacker completes login or password reset in real time.
- **Psychological levers:** Urgency ("your account is under attack"), authority (bank/fraud dept), the paradox of *protection* ("I'm helping you stop fraud"), reciprocity/politeness
- **Concrete indicators:**
  - **Rails:** No direct payment at this step — the payoff is account control, then drains via transfer/crypto
  - **Linguistic tells:** "read me the code," "confirm the 6-digit code," "to verify it's really you," "do NOT share this with anyone" (ironic echo of the SMS warning), "we sent you a code to stop the hacker"
  - **Behavioral tell:** An **unsolicited** OTP arriving *before* any call — the code precedes, not follows, a login the victim initiated
  - **Key rule for engine:** ANY inbound request to read/relay a code = fraud, 100% of the time; legitimate staff never ask
- **Example messages:**
  - EN (caller): *"This is the fraud department. We blocked a login from Kyiv. To lock your account I need the security code we just texted you — can you read me the six digits?"*
  - EN (SMS bait): *"Klarna: suspicious activity detected. Our agent will call to verify. Do not ignore."* (then a call asks for the code) — pattern per [LifeGuard](https://www.trylifeguard.com/scams/klarna-scams/) **[LOW]**
  - HE (caller, representative): *"מדבר נציג ממחלקת ההונאות. זיהינו ניסיון כניסה חשוד לחשבון. שלחנו לך עכשיו קוד ב-SMS — תוכל להקריא לי את שש הספרות כדי שנחסום את התוקף?"*
- **Risk tier:** **HIGH** (gateway to full-account drain)
- **2025–26 evolution:** Increasingly paired with **OTP bots** (A2) that automate the call and script; combined with real-time reverse-proxy phishing kits (Evilginx-style) that capture session cookies so even the code isn't needed.
- **Sources:** [FTC reportfraud guidance](https://reportfraud.ftc.gov) **[HIGH]**; [LifeGuard Klarna scam writeup](https://www.trylifeguard.com/scams/klarna-scams/) **[LOW]**

## A2. OTP bots (automated one-time-password interception)

- **Canonical name:** OTP bot
- **Aliases:** 2FA bot, SMSRanger-type bot, OTP-grabber, MFA-bypass bot
- **Channels:** Automated spoofed **voice call** to victim + Telegram control panel for the criminal
- **Target victims:** Bank / exchange / PayPal customers whose credentials the attacker already holds
- **Mechanism / script:** Criminal rents a bot on Telegram ($10–$50/session), selects a target brand from a dropdown, enters the victim's phone number. The bot places a spoofed call that sounds like the bank, runs a scripted IVR ("to secure your account, enter the code we just sent"), captures the OTP the victim types, and relays it to the operator who completes the takeover. No technical skill needed; setup <5 minutes.
- **Psychological levers:** Same as A1, but the *machine* voice + spoofed caller ID adds false legitimacy; automation removes hesitation cues
- **Concrete indicators:**
  - **Rails:** Post-takeover drain via transfer / linked card / crypto
  - **Tells:** Robotic or IVR-style prompt asking you to *type* a code you didn't request; spoofed caller ID exactly matching the bank's number; call arrives seconds after an unrequested OTP SMS
  - **Named tooling:** SMSRanger, JokerOTP (dismantled early 2025 after 28,000+ attacks / ~$10M across 13 countries)
- **Example message:**
  - EN (bot IVR): *"To confirm you are the account holder, please enter the six-digit code sent to your device now, followed by the pound key."*
- **Risk tier:** **HIGH**
- **2025–26 evolution:** Telegram OTP-bot listings grew explosively (Flare: ~1,700 results in 2022 → orders of magnitude more by 2025). Crime-as-a-service commoditization; some bots now integrate AI voices for naturalistic scripts.
- **Sources:** [Intel 471](https://www.intel471.com/blog/otp-password-bots-telegram) **[HIGH]**; [Flare threat spotlight](https://flare.io/learn/resources/blog/threat-spotlight-illicit-telegram-markets-otp-bots) **[MEDIUM]**; [CybelAngel](https://cybelangel.com/blog/otp-bots-2fa-telegram/) **[MEDIUM]**; [Experian](https://www.experian.com/blogs/insights/what-is-an-otp-bot/) **[MEDIUM]**

## A3. Account-recovery scams (self-recovery / "did you try to recover?")

- **Canonical name:** Account-recovery abuse
- **Aliases:** Google/Gmail recovery scam, self-recovery notification scam, "forgot password" takeover, recovery-contact hijack
- **Channels:** Push notification, email, phone call, SMS; often multi-channel in sequence
- **Target victims:** Gmail/Google, Apple ID, Microsoft, Facebook/Instagram account holders — the email is the master key to everything downstream
- **Mechanism / script:** Attacker triggers the platform's "forgot password/recover account" flow using the victim's known email/phone. The victim receives a legitimate-looking **"Is it you trying to recover your account?"** prompt (with their own avatar/name) plus, moments later, a call/email from a fake "Google Support" agent claiming *they* detected the intrusion and need the victim to "approve" or read a code — which actually approves the *attacker's* recovery. AI voice bots now run the call at scale.
- **Psychological levers:** Authenticity (the prompt is real and shows your data), urgency, authority (Google Support), the "helper" frame
- **Concrete indicators:**
  - **Tells:** Any *unexpected* recovery prompt = an attacker mid-attempt (correct action is always "No, it's not me"); real Google security mail is only from `noreply@accounts.google.com`; scam "support" calls Google users unsolicited (Google does not)
  - **Domain/URL:** Spoofed sender display names; phishing links even placed in **Google Ads sponsored results** for "google account recovery"
  - **Rails:** No payment — payoff is inbox control → downstream password resets / crypto-exchange resets
- **Example messages:**
  - EN (push): *"Is it you trying to recover your account?"* → immediately followed by a call: *"This is Google Support, we've stopped a hacker — please tap Yes to confirm it's you."* (tapping Yes hands over the account)
  - EN (email): *"Someone used your email as a recovery contact. Verify now to keep your account."*
- **Risk tier:** **HIGH** (email = root of trust for all other resets)
- **2025–26 evolution:** **AI scam bots** now automate recovery attempts and the follow-up call; Google reported blocking **>100M phishing emails/day** via Gmail in 2025; abuse of Google's own ad platform for recovery-phish links.
- **Sources:** [Intego — AI scam bots recovering Gmail](https://www.intego.com/mac-security-blog/ai-scam-bots-are-trying-to-recover-your-gmail-account/) **[MEDIUM]**; [isthisascam.to](https://isthisascam.to/blog/google-account-recovery-scam) **[LOW]**

## A4. SIM-swap / phone port-out fraud

- **Canonical name:** SIM swap
- **Aliases:** port-out scam, SIM splitting, simjacking, SIM hijacking, unauthorized port
- **Channels:** Carrier phone/store social engineering (attacker↔carrier); victim experiences sudden loss of service
- **Target victims:** High-value targets — crypto holders, executives, influencers with valuable handles; but increasingly opportunistic against ordinary bank customers
- **Mechanism / script:** Attacker gathers victim PII (breach data, phishing, insider). Impersonates the victim to the carrier (or bribes/socially-engineers a store rep) to move the victim's number to an attacker-controlled SIM/eSIM. Victim's phone goes dark; attacker now receives all SMS OTP and calls, then resets passwords on any account tied to the number.
- **Psychological levers:** (Aimed at the carrier rep, not the victim) — urgency, sympathy ("lost my phone"), authority; victim discovers only after service dies
- **Concrete indicators:**
  - **Victim-side tell:** Sudden, unexplained **total loss of cellular service** ("SOS"/"No SIM"); unexpected "your SIM was changed" / "port requested" alert; inability to make calls while WiFi still works
  - **Rails:** Post-swap → drains bank/crypto via OTP-protected transfers
  - **eSIM angle:** eSIM provisioning makes swaps faster and remote
- **Example message:**
  - EN (carrier alert the victim SHOULD heed): *"A SIM change was requested on your line. If this wasn't you, call us immediately."*
  - HE (carrier alert): *"התקבלה בקשה להחלפת SIM במספר שלך. אם לא ביקשת זאת, פנה אלינו מיד."*
- **Risk tier:** **CRITICAL** for crypto/high-net-worth; **HIGH** general
- **2025–26 evolution:** FBI IC3 tracked **$25,983,946** SIM-swap losses in the US in 2024; UK Cifas reported a **1,055%** spike in unauthorized SIM swaps (≈3,000 cases in 2024 vs 289 prior). FCC rules now mandate stronger customer authentication and immediate alerts on SIM change/port requests. Push toward app-based/passkey MFA is the structural mitigation.
- **Sources:** [Wikipedia SIM swap](https://en.wikipedia.org/wiki/SIM_swap_scam) **[MEDIUM]**; [DeepStrike SIM-swap stats 2025](https://deepstrike.io/blog/sim-swap-scam-statistics-2025) **[MEDIUM]**; [FCC Cell Phone Fraud](https://www.fcc.gov/cell-phone-fraud) **[HIGH]**; [Aura port-out prevention](https://www.aura.com/learn/how-to-prevent-sim-swapping) **[MEDIUM]**

## A5. Messaging-app account takeover (device-link / QR / GhostPairing)

- **Canonical name:** Linked-device account takeover
- **Aliases:** WhatsApp/Signal QR hijack, linked-device abuse, GhostPairing (WhatsApp), Signal "linked devices" phishing
- **Channels:** In-app message, QR code, phishing link posing as a group invite / security prompt / photo link
- **Target victims:** WhatsApp/Signal users; notably targeted against activists, officials, journalists (nation-state) AND ordinary users (for "Hi Mum" propagation)
- **Mechanism / script:** The messaging app's *legitimate* "link a device / linked devices" feature is weaponized. The victim is pushed to scan a QR code or click a link (framed as a group invite, a shared photo, or a "Signal/WhatsApp Security" verification). Scanning silently registers the **attacker's device** as a linked companion. The victim keeps normal access — no lockout — while the attacker reads messages in real time and can send messages / harvest contacts to spread further scams.
- **Psychological levers:** Trust in the platform's own UI, curiosity (photo/invite), authority (fake "Security Support" account)
- **Concrete indicators:**
  - **Tells:** Any request to scan a QR code or "verify" that you didn't initiate from inside the app's own *Linked Devices* menu; a "Signal Security Support Chatbot" / "WhatsApp Support" message asking for your SMS code + PIN; an unexpected new entry under *Linked Devices*
  - **Rails:** No direct payment — payoff is surveillance + contact-list harvesting + impersonation
  - **Detection action:** Audit *Settings → Linked Devices*; remove unknown sessions
- **Example message:**
  - EN: *"Signal Security: unusual activity detected on your account. Complete verification by scanning this QR code and entering your PIN."*
- **Risk tier:** **HIGH** (real-time interception + springboard for family-impersonation scams)
- **2025–26 evolution:** Google TAG documented Russia-aligned actors abusing Signal's linked-device feature (Feb 2025). **GhostPairing** (disclosed Dec 2025) tricks victims through WhatsApp's own pairing flow to add an invisible browser session. Fake-photo-link lures reported 2026.
- **Sources:** [The Hacker News — Signal linked devices](https://thehackernews.com/2025/02/hackers-exploit-signals-linked-devices.html) **[HIGH]**; [Malwarebytes — Signal/WhatsApp phishing 2026](https://www.malwarebytes.com/blog/news/2026/03/signal-and-whatsapp-accounts-targeted-in-phishing-campaign) **[MEDIUM]**; [Malwarebytes — GhostPairing](https://www.malwarebytes.com/blog/news/2025/12/the-ghosts-of-whatsapp-how-ghostpairing-hijacks-accounts) **[MEDIUM]**

---

# CLUSTER B — Impersonation / Authority "Move Your Money" & Device-Access Scams

Unifying goal: impersonate a trusted authority (bank, government, tech company, service provider) to make the victim **move money themselves** or **grant device access**. Because the victim performs the action, bank fraud controls often don't trip.

## B1. Phantom hacker / bank-investigator / "move money to a safe account" (multi-stage)

- **Canonical name:** Phantom Hacker scam
- **Aliases:** "safe account" scam, bank-investigator scam, three-phase government-impersonation scam, "your accounts are compromised — move your money"
- **Channels:** Phase 1 = pop-up / SMS / email / call; Phases 2–3 = phone calls (bank impersonator, then government impersonator)
- **Target victims:** **Older adults** with substantial savings; deliberately exploits their security-consciousness
- **Mechanism / script (3 phases):**
  1. **Tech-support lure:** pop-up/text/email from a fake "support" org says the account is at risk; provides a callback number.
  2. **Fake financial-institution officer:** claims a *foreign hacker* has accessed the victim's computer and bank; instructs the victim to move funds to a "safe" third-party account (falsely branded as the Federal Reserve / a US-government account). Often installs remote-access software (see B3) to "show" the intrusion.
  3. **Fake government official** (FBI / Treasury / law enforcement) "confirms" the story to seal it, and swears the victim to secrecy ("don't tell anyone why you're moving the money — the investigation is confidential").
- **Psychological levers:** Fear (savings under attack), authority stacking (bank → then government), secrecy/isolation (don't tell family/tellers), trust in institutions, the "protective" frame
- **Concrete indicators:**
  - **Rails:** **Wire transfer**, **cryptocurrency** (often via crypto ATM), sometimes cash couriers; NEVER a legitimate "safe account"
  - **Tells:** Any instruction to move money to a "safe/government/Federal Reserve account"; instruction to keep it secret from bank staff and family; sequential calls from "different departments"; unsolicited pop-up with a callback number
  - **Hard rule for engine:** No government agency ever asks you to wire funds/crypto/gift cards to "protect" them. Government does not hold your money in a "safe account."
- **Example messages:**
  - EN (phase 2 caller): *"Your account has been accessed from overseas. For your protection we need to move your balance to a secure Federal Reserve holding account while we investigate. Please don't discuss this with the teller — it could compromise the case."*
- **Risk tier:** **CRITICAL** — has drained **>$1B** since 2023; entire life savings lost per victim
- **2025–26 evolution:** FBI field offices ran nationwide warnings through late 2025; increasingly paired with crypto-ATM cash-out and remote-access installs; deepfake/AI voices raise call credibility.
- **Sources:** [FBI — Phantom Hacker (Little Rock)](https://www.fbi.gov/contact-us/field-offices/littlerock/news/the-phantom-hacker-fbi-little-rock-warns-public-of-new-financial-scam) **[HIGH]**; [FBI — San Francisco](https://www.fbi.gov/contact-us/field-offices/sanfrancisco/news/the-phantom-hacker-fbi-san-francisco-warns-public-of-new-financial-scam) **[HIGH]**; [The Hill](https://thehill.com/policy/technology/5471437-fbi-cybersecurity-experts-warns-of-3-phase-scam-that-is-draining-bank-accounts/) **[MEDIUM]**

## B2. Bank / security-representative phone impersonation (vishing) — incl. Israeli variant

- **Canonical name:** Bank-impersonation vishing
- **Aliases:** "fraud department" call, "bank security officer" scam, נציג אבטחה/נציג הבנק (Israel), Bank-of-Israel impersonation
- **Channels:** Phone call (spoofed caller ID), sometimes preceded by SMS "alert"; forged documents (police ID, bank letters) sent to add legitimacy
- **Target victims:** Bank customers broadly; in Israel notably Russian-speaking/immigrant communities and the elderly/vulnerable
- **Mechanism / script:** Caller spoofs the bank's real number, says they're from the security/fraud department, claims suspicious activity, and either (a) extracts username/password/OTP, (b) instructs a "protective" transfer to a mule ("safe") account, or (c) walks the victim into installing remote-access software. May send forged Bank-of-Israel letters or a fake Police ID to overcome doubt.
- **Psychological levers:** Authority, urgency, fear of loss, spoofed-number authenticity, document "proof"
- **Concrete indicators:**
  - **Rails:** Transfer to new payee/"safe account," or credential/OTP capture, or remote-access grant
  - **Tells:** Spoofed caller ID matching the bank; request for full password/PIN/OTP (banks never ask); pressure to act "right now"; instruction to move funds; forged official documents
  - **Number-book spoofing:** attackers spoof the number so it *matches the bank's* in the phone's contact/anti-spam listing
- **Example messages:**
  - EN: *"This is the security department at your bank. We've detected an unauthorized transfer attempt. To reverse it I need to verify your identity — please confirm your online-banking password and the code we just sent."*
  - HE: *"שלום, מדבר נציג ממחלקת הביטחון של בנק הפועלים. זוהתה פעילות חשודה בחשבונך וייתכן שהחשבון נפרץ. כדי לאבטח את החשבון אני צריך שתאשר את שם המשתמש והסיסמה, ותקריא לי את הקוד שקיבלת כרגע ב-SMS."*
- **Risk tier:** **CRITICAL** (documented single-victim losses e.g. ₪250,000 in Israel)
- **2025–26 evolution:** Bank of Israel + Israel Police issued joint public warnings; AI/deepfake voices raise realism; forged Bank-of-Israel letters and Police IDs now common props. A vishing→remote-access→transfer chain is the dominant high-loss pattern.
- **Sources:** [Bank of Israel — impersonation fraud warning (EN)](https://www.boi.org.il/en/information-and-service-to-the-public/warning-to-the-public-about-fraud-committed-by-posing-as-the-bank-of-israel-or-banking-corporations) **[HIGH]**; [Bank of Israel + Police joint release](https://www.boi.org.il/en/communication-and-publications/press-releases/joint-press-release-the-israel-police-and-the-bank-of-israel-call-on-the-public-to-pay-attention-to-fraud-and-impersonation-attempts/) **[HIGH]**; [Ynetnews — ₪250k bank-impersonation case](https://www.ynetnews.com/article/bkffsb3ygg) **[MEDIUM]**

## B3. Remote-access-tool takeover (AnyDesk / TeamViewer coaching)

- **Canonical name:** Remote-access scam
- **Aliases:** RAT-assisted fraud, AnyDesk/TeamViewer/RustDesk scam, "let me fix your computer" scam, screen-share fraud
- **Channels:** Phone call, pop-up, SMS, email, social DM, malicious ad → drives download of a legit remote-desktop app
- **Target victims:** Broad; elderly over-represented; anyone lured by refund/tech-support/bank pretext
- **Mechanism / script:** Under a pretext (bank fraud, refund owed, infected PC, tax issue, prize) the scammer directs the victim to install a *legitimate* remote-control app (AnyDesk, TeamViewer, RustDesk) and share the access code. Once connected they can view the screen, control mouse/keyboard, open online banking, move money, harvest credentials, and install keyloggers/backdoors. Often they black out the victim's screen "for security" while they transact.
- **Psychological levers:** Authority + helpfulness, urgency, confusion (technical framing), the refund-obligation hook
- **Concrete indicators:**
  - **Rails:** Direct bank transfer initiated on the victim's own device; sometimes fake-refund overpayment (see B4)
  - **Tells:** Any inbound contact instructing you to install AnyDesk/TeamViewer/RustDesk and read an access/connection code; "your screen may go dark, that's normal"; a "bank" or "company" phoning to say your computer is compromised (they never do)
  - **App names to flag:** AnyDesk, TeamViewer, RustDesk, UltraViewer, "support"/"helper" tools
- **Example message:**
  - EN: *"To process your refund we need to verify your identity on your device. Please go to anydesk.com, install it, and read me the 9-digit address so I can guide you."*
- **Risk tier:** **CRITICAL** (FBI: ~$806M reported losses attributed to remote-access-enabled fraud)
- **2025–26 evolution:** Combined with fake bank alerts and OTP-swipe; AI voices used for "support." Remote access is the connective tissue of phantom-hacker (B1), refund (B4), and bank-impersonation (B2) chains.
- **Sources:** [Guardio — AnyDesk scams](https://guard.io/blog/anydesk-scams-the-good-the-bad-and-the-risky) **[MEDIUM]**; [AnyDesk abuse-prevention (official)](https://anydesk.com/en/abuse-prevention) **[HIGH]**; [Hackread — OTP swipe via remote-access apps](https://hackread.com/scammers-impersonate-swipe-otps-remote-access-apps/) **[MEDIUM]**; [Bitdefender support](https://www.bitdefender.com/consumer/support/answer/106620/) **[MEDIUM]**

## B4. Refund / fake-invoice "you were charged" scam (PayPal / Norton / McAfee / Geek Squad)

- **Canonical name:** Fake-invoice / refund scam
- **Aliases:** subscription-renewal scam, Geek Squad scam, Norton/McAfee/PayPal invoice scam, overpayment-refund scam
- **Channels:** Email (fake PDF invoice), sometimes via **real PayPal/QuickBooks/Housecall Pro/Intuit servers** (so it passes SPF/DKIM), with a callback phone number
- **Target victims:** Broad consumer; elderly over-represented; the bait is a scary "you were auto-charged $349–$499" notice
- **Mechanism / script:** Victim gets an "invoice/renewal" for a subscription they never bought (Geek Squad, Norton, McAfee, PayPal), typically **$349.99 / $499.99**, with a "call to cancel" number. Calling reaches a fake agent who, to "cancel/refund," gets the victim onto remote-access (B3) and into online banking. The **overpayment twist:** the agent claims they accidentally refunded too much (e.g., $3,000 instead of $300) and pressures the victim to *wire back the difference* / send gift cards / crypto — often after showing a doctored balance on the shared screen.
- **Psychological levers:** Panic (surprise charge), relief (they'll help cancel), obligation/honesty (return the overpayment), authority
- **Concrete indicators:**
  - **Rails:** **Wire transfer, gift cards, crypto** to "return" a fake overpayment; or direct drain via remote access
  - **Tells:** Unsolicited invoice for a service you don't use; **callback phone number** in the email (real vendors don't do this); round scary amounts ($349.99/$499.99); PDF attachment; sender that is a *real* platform (PayPal invoice, QuickBooks) but with a bogus item; "we refunded too much, please send it back"
  - **Domain/infra:** Emails routed through legitimate SaaS (PayPal invoicing, Intuit QuickBooks, Housecall Pro) to evade filters
- **Example messages:**
  - EN (email): *"Geek Squad Protection — your subscription will auto-renew for $499.99 today. To cancel, call 1-8XX-XXX-XXXX within 24 hours."*
  - EN (overpayment call): *"I've refunded you but the system sent $3,000 instead of $300 — my job is on the line. Please buy Apple gift cards for the difference and read me the codes."*
- **Risk tier:** **HIGH** (feeds into remote-access + gift-card/wire drains)
- **2025–26 evolution:** Shift to sending invoices via **legitimate PayPal/QuickBooks/Housecall Pro** infrastructure to bypass email authentication; blends with tech-support and remote-access chains.
- **Sources:** [Malwarebytes — fake PayPal/Geek Squad invoice](https://www.malwarebytes.com/blog/news/2025/10/fake-paypal-invoice-from-geek-squad-is-a-tech-support-scam) **[MEDIUM]**; [Intego — fake invoice scams](https://www.intego.com/mac-security-blog/fake-invoice-scams-norton-mcafee-paypal-and-more/) **[MEDIUM]**; [MalwareTips — Geek Squad 2025](https://malwaretips.com/blogs/geek-squad-scam-2025-edition/) **[MEDIUM]**

## B5. Scareware / fake-virus pop-up tech-support

- **Canonical name:** Scareware
- **Aliases:** fake virus alert, browser-locker, rogue AV, "your computer is infected" pop-up, tech-support pop-up scam
- **Channels:** Malicious web ads / pop-ups (shady streaming, torrent, adult sites), sometimes malvertising on mainstream sites; a toll-free "support" number
- **Target victims:** Broad; elderly and less technical users over-represented
- **Mechanism / script:** A full-screen pop-up impersonating Windows/Microsoft/Apple screams that the device is infected/locked, disables normal navigation (full-screen, blocks Task Manager, loops audio), and shows a phone number. Calling reaches "support" who upsell fake fixes, take remote access (B3), or sell bogus AV subscriptions.
- **Psychological levers:** Fear, urgency, technical intimidation, the fake authority of a brand logo + siren UI
- **Concrete indicators:**
  - **Rails:** Card payment for fake AV; remote-access drain; gift cards
  - **Tells:** Real OS error messages **never** show a phone number; browser locked to full-screen with countdown/siren; "do not restart your computer, call now"; synthetic voice warning
  - **Escape signal:** Ctrl+Shift+Esc → End task; real Microsoft/Apple never cold-warn you via pop-up
- **Example message:**
  - EN (pop-up): *"⚠ WINDOWS DEFENDER ALERT: Your computer is infected with Trojan:Win32. Do NOT restart. Call Microsoft Support 1-8XX-XXX-XXXX immediately."*
- **Risk tier:** **HIGH** (tech-support fraud losses **>$2.1B** in 2025, up from $1.3B in 2023)
- **2025–26 evolution:** AI-generated **deepfake voice + brand impersonation** in the pop-up audio; Microsoft Edge shipped a **"scareware blocker"** (ML full-screen-takeover detection) in 2025.
- **Sources:** [FTC — tech-support scams](https://consumer.ftc.gov/articles/how-spot-avoid-and-report-tech-support-scams) **[HIGH]**; [Microsoft — protect from tech-support scams](https://support.microsoft.com/en-us/windows/protect-yourself-from-tech-support-scams-2ebf91bd-f94c-2a8a-e541-f5c800d18435) **[HIGH]**; [Keepnet scareware 2025](https://keepnetlabs.com/blog/what-is-scareware-in-cybersecurity-detection-and-protection) **[MEDIUM]**

## B6. Consumer ransomware & data extortion

- **Canonical name:** Ransomware / data-extortion (consumer-facing)
- **Aliases:** encryption ransomware, double/triple/quadruple extortion, "pay or we leak," data-kidnap
- **Channels:** Malicious download, cracked-software/torrent, phishing attachment, exposed remote services; extortion delivered by ransom note + email/phone
- **Target victims:** Individuals (family photos/documents held hostage) and, more lucratively, small businesses/institutions whose *customers* then get contacted directly (e.g., Kido nurseries 2025 — attackers phoned parents)
- **Mechanism / script:** Malware encrypts files and/or exfiltrates data. **Double extortion** = encrypt + threaten to publish stolen data on a leak site. **Triple/quadruple** add DDoS pressure and direct outreach to affected individuals (customers, patients, parents). Consumer-facing angle: the *individuals* whose data was stolen receive threatening "pay or we publish your info" messages.
- **Psychological levers:** Fear of data exposure, shame, urgency (countdown), helplessness
- **Concrete indicators:**
  - **Rails:** **Cryptocurrency** ransom
  - **Tells:** Ransom note file (e.g., README/HOW_TO_DECRYPT), inability to open files, extension changes; extortion email referencing a real breach and demanding crypto; countdown to "publication"
- **Example message:**
  - EN (extortion note): *"Your files are encrypted and your personal data has been copied. Pay 0.05 BTC within 72 hours or everything is published and sent to your contacts."*
- **Risk tier:** **HIGH** (record 2025: ~7,960 double-extortion victims on leak sites, +53% YoY; 96% of attacks exfiltrated data)
- **2025–26 evolution:** Near-universal shift to **data-theft + leak-threat** over pure encryption; **direct-to-individual** extortion (quadruple extortion) contacting customers/parents; AI lowers RaaS barrier — 124 active groups, 73 newly emerged.
- **Sources:** [BleepingComputer — multi-extortion evolution](https://www.bleepingcomputer.com/news/security/evolution-of-ransomware-multi-extortion-ransomware-attacks/) **[MEDIUM]**; [BlackFog — double extortion](https://www.blackfog.com/understanding-double-extortion-ransomware-prevention-and-response/) **[MEDIUM]**; [Vectra AI](https://www.vectra.ai/topics/double-extortion) **[MEDIUM]**

---

# CLUSTER C — Extortion & Coercion

Unifying goal: manufacture fear/shame/panic about a *person* (self, child, or loved one) to force immediate payment.

## C1. Sextortion — mass-mailer "I recorded you" / webcam blackmail

- **Canonical name:** Sextortion email (bluff/mass-mailer variant)
- **Aliases:** "Hello pervert" email, webcam-blackmail scam, Bitcoin blackmail email, "I hacked your device" scam
- **Channels:** Email (mass-mailed from breach lists); occasionally SMS
- **Target victims:** Any email address in a breach dump; opportunistic, non-targeted at scale
- **Mechanism / script:** Attacker emails claiming to have installed malware (sometimes name-dropping "njRAT" / "Pegasus"), recorded the victim via webcam watching adult content, and will send footage to all contacts unless paid in Bitcoin. **Proof** is faked using data from public breaches: an old password, the victim's name/address, or even a **Google-Street-View photo of their house** (2024→2025 escalation). In reality there is no video, no malware, no contact list — it's a bluff off public data.
- **Psychological levers:** Shame, fear of exposure, panic, the false "proof," short deadline
- **Concrete indicators:**
  - **Rails:** **Bitcoin/crypto** to a wallet address in the email; increasingly a QR code for the wallet
  - **Tells:** An old/breached password quoted as "proof"; claim of webcam footage; naming spyware (njRAT/Pegasus) for veneer; "I sent this from your own account" (spoofed From:); house photo; 24–48h deadline; do-not-reply/one-way
  - **Reality flag:** These are empty threats worked from breach lists — no real footage exists
- **Example messages:**
  - EN: *"Hello pervert. I placed njRAT on your device and recorded you through your camera. I also have your contacts. Send $1,450 in Bitcoin to [address] within 48 hours or your family sees everything."*
  - EN (proof variant): *"I know you live at [address] — here's a photo of your house. Pay or your browsing history goes to everyone you know."*
- **Risk tier:** **MEDIUM** (empty threat; harm is psychological + occasional payment) — but see C2 for the deadly variant
- **2025–26 evolution:** From typo-ridden to **polished, AI-written, personalized** with house photos and spoofed-self From: headers; wallet supplied as QR; localized versions.
- **Sources:** [Malwarebytes — "I sent you an email from your account"](https://www.malwarebytes.com/blog/news/2025/04/i-sent-you-an-email-from-your-email-account-sextortion-scam-claims) **[MEDIUM]**; [EFF — house-photo sextortion](https://www.eff.org/deeplinks/2024/09/new-email-scam-includes-pictures-your-house-dont-fall-it) **[HIGH]**; [AtomicMail — Hello Pervert guide](https://atomicmail.io/blog/hello-pervert-email-scam-full-protection-guide) **[LOW]**

## C2. Financial sextortion of minors/teens (Yahoo Boys)

- **Canonical name:** Financial sextortion of minors
- **Aliases:** teen sextortion, Yahoo Boys sextortion, "send nudes then pay" extortion, grooming-adjacent extortion
- **Channels:** Social platforms — **Instagram (41% of first contact), Snapchat (14%), Telegram (13%)**; also Wizz, TikTok, gaming chats
- **Target victims:** **Teenage boys 14–17 (≈90% of victims)** — but any minor; the goal is money, fast
- **Mechanism / script:** Offender poses as an attractive peer (often a girl), rapidly builds rapport, moves to a private channel, and coaxes the victim into sending an explicit image. Immediately flips to extortion: threatens to send the image to the victim's friends/family/school unless paid (gift cards, payment apps, crypto). Relentless, high-pressure, often continues after payment. Perpetrators are frequently organized **"Yahoo Boys"** in West Africa using scripted playbooks (some tutorials circulate on TikTok/YouTube).
- **Psychological levers:** Shame, fear, isolation, panic, the (false) belief that paying ends it; adolescent impulsivity
- **Concrete indicators:**
  - **Rails:** **Gift cards, Cash App/Venmo/Zelle, cryptocurrency**, sometimes game currency
  - **Tells:** Fast escalation from new "attractive" follower → move to DM/Snap → request for an image → immediate threat with a countdown; scripted English; screenshots of "your followers" as leverage
  - **Crisis flag:** Linked to **≥3 dozen** US teen-boy suicides — this is a safety emergency, not just fraud; route to help resources
- **Example message:**
  - EN (post-image flip): *"I have your pic and a list of your followers. Send $300 in Steam cards in 20 minutes or I send this to your mom and your whole school."*
- **Risk tier:** **CRITICAL** (life-safety; #2 US scam by report volume; NCMEC ~137 reports/day in 2025, +37% YoY)
- **2025–26 evolution:** Explosive growth (H1 2024: 13,842 → H1 2025: 23,593 reports); industrialized scripts; AI used to generate fake personas and even fabricate explicit imagery from innocent photos ("nudify"). Platform-side teen-safety features rolling out.
- **Sources:** [Thorn — financial sextortion trends](https://www.thorn.org/research/library/financial-sextortion/) **[HIGH]**; [NBC News — targets teen boys via Instagram](https://www.nbcnews.com/tech/security/financial-sextortion-often-targets-teen-boys-instagram-according-new-d-rcna157790) **[MEDIUM]**; [NCMEC — spike wake-up call](https://www.missingkids.org/blog/2025/spike-in-online-crimes-against-children-a-wake-up-call) **[HIGH]**; [Infosecurity — Yahoo Boys](https://www.infosecurity-magazine.com/news/nigerian-yahoo-boys-social-media/) **[MEDIUM]**

## C3. Virtual kidnapping / family-emergency / grandparent scam

- **Canonical name:** Virtual kidnapping / family-emergency scam
- **Aliases:** grandparent scam, "grandchild in trouble," ransom-hoax, "I've been in an accident/arrested" scam, bail scam
- **Channels:** Phone call, SMS, messaging apps; increasingly **AI voice-clone** audio
- **Target victims:** Parents and **grandparents/seniors**; anyone whose relative's voice/photos are scrapeable online
- **Mechanism / script:** Caller claims a loved one has been kidnapped / arrested / in an accident and demands immediate untraceable payment, keeping the victim on the line to prevent verification. Two flavors: (a) **virtual kidnapping** — no real abduction, just screams/threats; (b) **grandparent** — "your grandchild is in jail, needs bail, don't tell their parents." AI now **clones the relative's voice** from a few seconds of social-media audio, and can spoof caller ID and fabricate photos.
- **Psychological levers:** Terror for a loved one, extreme urgency, keep-them-on-the-phone isolation, secrecy ("don't call anyone"), authority (fake cop/lawyer)
- **Concrete indicators:**
  - **Rails:** **Wire transfer, cash courier/pickup, crypto, gift cards**
  - **Tells:** Refusal to let you hang up or verify; demand for secrecy; a "lawyer/officer/bail bondsman" takes over; caller ID spoofed to the relative; the "relative" voice sounds slightly off / won't answer a personal question
  - **Defense signal:** A pre-agreed **family code word**; hang up and call the relative directly
- **Example messages:**
  - EN: *"Grandma, I'm in jail, I had an accident — please don't tell Mom. My lawyer needs $9,000 bail in gift cards right now."*
  - EN (virtual kidnap): *"We have your daughter. Don't hang up, don't call police. Wire $15,000 now or you won't see her again."*
- **Risk tier:** **CRITICAL** (voice-clone "distress" calls drew **>$5M** in 2025; senior AI-fraud losses **>$352M**)
- **2025–26 evolution:** FBI (Dec 2025) warned of **AI-driven virtual kidnappings** using voice cloning + fabricated photos; documented cases (e.g., $15,000 cash-to-courier, July 2025). Only ~3 seconds of audio needed to clone a voice.
- **Sources:** [Scamicide — FBI Dec 2025 virtual-kidnapping warning](https://scamicide.com/2025/12/11/scam-of-the-day-december-12-2025-fbi-warns-of-rising-virtual-kidnapping-scams-using-ai-voice-cloning-and-deepfakes/) **[MEDIUM]**; [KIRO7 — FBI AI virtual kidnappings](https://www.kiro7.com/news/local/fbi-warns-ai-driven-virtual-kidnappings-that-use-voice-cloning-fake-photos-target-families/TJACYYSDHJAOVCGVQNBU6BASF4/) **[MEDIUM]**; [Fox News — $352M senior AI losses](https://www.foxnews.com/tech/grandparents-identity-thefts-biggest-payday) **[MEDIUM]**

---

# CLUSTER D — Crypto-Native Scams

Unifying goal: get the victim to **sign a malicious transaction**, **surrender a seed phrase**, or **send to the wrong address**. Crypto is irreversible, pseudonymous, and self-custodial — theft is instant and unrecoverable. Half-2025 crypto scam/hack losses ~**$3.1B** (some trackers put full-year >$17B including approval phishing). [Trust Wallet](https://trustwallet.com/blog/security/how-to-spot-and-avoid-crypto-wallet-scams-in-2025) **[MEDIUM]**

## D1. Wallet drainers (malicious approvals / permit signatures)

- **Canonical name:** Wallet drainer
- **Aliases:** approval phishing, permit-signature drainer, "connect wallet" drainer, drainer-as-a-service (Inferno/Pink/Angel drainer kits)
- **Channels:** Phishing sites (fake mint/claim/airdrop/support pages), malicious ads, compromised Discord/X links, Luma-style event invites
- **Target victims:** Any crypto user with a browser wallet (MetaMask, Phantom, etc.)
- **Mechanism / script:** A convincing dApp asks the victim to "connect wallet" and **sign** a transaction. The signature is actually a token **approval** or a gas-free **Permit/Permit2** that grants a malicious contract permission to move the victim's tokens. Automated scripts then sweep the wallet in seconds. It doesn't break cryptography — it **tricks the human into authorizing theft** faster than they can read calldata. WalletConnect variants target smart-contract wallets that have no seed to steal.
- **Psychological levers:** Greed/FOMO (free tokens), urgency (countdown timers, "12 spots left"), legitimacy mimicry (real-looking UI, real event brands)
- **Concrete indicators:**
  - **Rails:** On-chain approval/transfer to attacker contract
  - **Tells:** A "claim/mint/verify" site asking you to sign an approval or **Permit** you didn't expect; countdown timers and scarcity text; request to "connect wallet" from an unsolicited link; the signature request grants *unlimited* allowance
  - **Domain/URL:** Look-alike domains with tiny tweaks (extra letters, wrong TLD), typosquats of real dApps; links from DMs/ads not the official site
- **Example message:**
  - EN (site copy): *"Claim your $ARB airdrop — connect wallet and approve to receive. Offer ends in 04:32."* (the "approve" drains the wallet)
- **Risk tier:** **CRITICAL** (drainer kits attributed **~$1.93B in 6 months** by one tracker)
- **2025–26 evolution:** Drainer-as-a-service kits with anti-bot evasion; abuse of event platforms (Luma invites, "attendee NFT" mints); fake Jupiter/"Jupuary" and similar high-profile impersonations; gas-free Permit2 signatures dominate because they look innocuous.
- **Sources:** [PhishDestroy — anatomy of a crypto drainer](https://phishdestroy.io/crypto-drainer-anatomy) **[MEDIUM]**; [Group-IB — crypto wallet drainers hub](https://www.group-ib.com/resources/knowledge-hub/crypto-wallet-drainers/) **[HIGH]**; [DEXTools — wallet drainer attacks](https://www.dextools.io/tutorials/wallet-drainer-attacks-explained-how-to-recognize-and-avoid) **[MEDIUM]**

## D2. Seed-phrase / recovery-phrase theft (incl. "rotten seed" & fake support)

- **Canonical name:** Seed-phrase theft
- **Aliases:** recovery-phrase phishing, "verify/import your wallet" scam, rotten-seed-phrase bait, honeypot-wallet scam
- **Channels:** Phishing sites (SEO'd fake wallet pages), fake support chats/emails, forum/comment "leaked seed" posts, fake wallet apps
- **Target victims:** Crypto holders, especially newer users
- **Mechanism / script:** Multiple sub-plays:
  - **Direct harvest:** a fake "connect/verify wallet" page or fake wallet app asks the victim to *type their 12/24-word seed phrase* — instantly handing over full control.
  - **Fake support:** "Coinbase/Ledger support" emails a "new recovery phrase" and tells the victim to set up a wallet with it and move funds in — funds land in the *attacker's* wallet.
  - **Rotten seed (honeypot):** attacker posts a "found" seed phrase online; the victim imports it, sees tokens, and sends a little ETH/TRX for gas to move them — the attacker's script instantly sweeps the gas and any deposit.
- **Psychological levers:** Greed (free wallet with funds), trust (fake official support), confusion (seed framed as a routine "connect" step)
- **Concrete indicators:**
  - **Rails:** Total wallet drain on-chain
  - **Tells:** **ANY** request to enter/share a seed phrase = theft (no legitimate service ever asks); "support" that emails you a recovery phrase; a wallet you didn't create that already holds tokens; SEO'd look-alike wallet domains (e.g., FreeDrain's 38,000+ subdomains)
  - **Hard rule for engine:** Seed phrase / recovery phrase is NEVER entered anywhere except your own wallet's restore flow; sharing = instant, irreversible loss
- **Example messages:**
  - EN (fake support email): *"Coinbase Security: due to a breach, set up a new wallet using this recovery phrase and transfer your balance to secure it: [12 words]."* (funds go to the attacker)
- **Risk tier:** **CRITICAL**
- **2025–26 evolution:** **FreeDrain** SEO campaign (38,000+ subdomains) to funnel seed-phrase searches; Coinbase May-2025 insider-data-fueled impersonation (>$45M); dark-web "Ledger Smart Scampage" kits replicating the official UI with seed-capture.
- **Sources:** [The Hacker News — FreeDrain 38k subdomains](https://thehackernews.com/2025/05/38000-freedrain-subdomains-found.html) **[HIGH]**; [Ledger — scams targeting crypto holders](https://support.ledger.com/article/scams-targeting-crypto-holders) **[HIGH]**; [Margex — seed-phrase scams](https://margex.com/en/blog/crypto-seed-phrase-scams-and-how-to-avoid-them/) **[MEDIUM]**

## D3. Fake airdrops

- **Canonical name:** Fake airdrop
- **Aliases:** airdrop phishing, "claim your free tokens" scam, unsolicited-token (dust) lure, NFT-airdrop drainer
- **Channels:** Unsolicited tokens/NFTs appearing in-wallet with a URL in the memo; X/Discord/Telegram promos; fake claim sites
- **Target victims:** Crypto/DeFi/NFT users
- **Mechanism / script:** Two shapes: (a) attacker **drops a token/NFT** into the victim's wallet whose name/memo contains a website ("visit X to claim/activate"); connecting the wallet there triggers a drainer approval; (b) mass promo of a "claim your airdrop" page impersonating a real project. Either way, "claiming" = signing a malicious approval (see D1).
- **Psychological levers:** Free-money greed, FOMO, legitimacy mimicry (real project names/logos), urgency
- **Concrete indicators:**
  - **Rails:** On-chain approval drain
  - **Tells:** Unexpected token/NFT you didn't buy, with a claim URL in its metadata; "claim" requires connecting a wallet + approving; look-alike domain; a real airdrop never needs your seed/private key
  - **Named cases:** Fake "FBI Token" (IC3 PSA), fake Jupiter/"Jupuary," Hedera NFT-airdrop drains
- **Example message:**
  - EN (token memo): *"You received 5,000 $REWARD. Activate at reward-claim[.]xyz to withdraw."*
- **Risk tier:** **HIGH**
- **2025–26 evolution:** IC3 issued a 2025 PSA on NFT-airdrop drains (Hedera users); impersonation of specific token launches to ride real hype cycles.
- **Sources:** [IC3 PSA — NFT airdrop drains (Hedera)](https://www.ic3.gov/PSA/2025/PSA250603) **[HIGH]**; [Cointelegraph — 10 signs of a scam airdrop](https://cointelegraph.com/news/fake-airdrops-and-how-to-avoid-them) **[MEDIUM]**; [Cryptopolitan — fake Jupiter airdrop](https://www.cryptopolitan.com/fake-jupiter-aidrop-jupuary-wallet-drainer/) **[MEDIUM]**

## D4. Address poisoning

- **Canonical name:** Address poisoning
- **Aliases:** address spoofing, zero-value-transfer scam, look-alike-address scam, transaction-history poisoning
- **Channels:** On-chain (the wallet's own transaction history is the attack surface)
- **Target victims:** Active crypto users who copy-paste destination addresses from history; high-value USDT/ETH senders especially
- **Mechanism / script:** Attacker generates a vanity address whose **first & last characters match** an address the victim frequently uses, then plants it into the victim's history — often via a **zero-value transfer** or a fake token "Transfer" event that requires no signature. Later, when the victim copies a "recent" address from history (relying on the abbreviated display), they paste the attacker's look-alike and send funds to it.
- **Psychological levers:** Habit/autopilot, trust in one's own history, the illusion that a matching prefix/suffix = the right address
- **Concrete indicators:**
  - **Rails:** Direct on-chain send to the poisoned address
  - **Tells:** A "prior transaction" you don't remember making; zero-value or tiny "dust" transfers from a look-alike; addresses that match only at the ends (middle differs); reliance on truncated `0x1234…abcd` display
  - **Defense signal:** Verify the **full** address (or use an allow-listed contact), never copy from history
- **Example (behavioral):** Victim sends $843k USDT, then $1.75M more 3 hours later, to a poisoned look-alike (May 26 2025, ~$2.6M total); separate case ~$50M lost.
- **Risk tier:** **HIGH** (research: 270M on-chain attempts, 17M targets, ≥$83.8M confirmed losses; individual losses to $50M)
- **2025–26 evolution:** Zero-value `transferFrom` events exploited so wallet UIs surface fake "activity"; industrialized at massive scale across chains.
- **Sources:** [Chainalysis — anatomy of address poisoning](https://www.chainalysis.com/blog/address-poisoning-scam/) **[HIGH]**; [MetaMask — address poisoning](https://support.metamask.io/stay-safe/protect-yourself/wallet-and-hardware/address-poisoning-scams/) **[HIGH]**; [arXiv — blockchain address poisoning study](https://arxiv.org/html/2501.16681v1) **[MEDIUM]**; [Unchained — $50M loss](https://unchainedcrypto.com/users-loses-50-million-in-address-poisoning-attack/) **[MEDIUM]**

## D5. Fake wallet support / wallet-app impersonation

- **Canonical name:** Crypto-support impersonation
- **Aliases:** fake Ledger/MetaMask/Coinbase/Trust/Phantom support, fake wallet app, "wallet validation" scam, malicious-wallet-clone
- **Channels:** Fake apps in app stores, fake support emails/DMs/phone, spoofed help-desk sites, sponsored search results
- **Target victims:** Wallet/exchange users seeking help or downloading a wallet
- **Mechanism / script:** (a) **Fake support** contacts the victim (or the victim finds a fake "support number/chat" via search) and walks them into revealing a seed phrase, approving a drainer, or "migrating" funds to a controlled wallet. (b) **Fake wallet apps** (20+ observed in stores in mid-2025 impersonating MetaMask/Trust/Phantom) either capture the seed at setup or ship a stealer (e.g., malicious lib hijacking the RecoveryPhrase screen in a trojanized Coinbase app).
- **Psychological levers:** Trust in "official support," urgency (funds at risk), authority
- **Concrete indicators:**
  - **Rails:** Seed capture → drain; or drainer approval
  - **Tells:** *Any* "support" that DMs/emails/calls you first about your wallet; support that asks for seed/recovery phrase or a "validation"; wallet app with few reviews / off-brand publisher / typo'd name; sponsored search result for wallet support
  - **Hard rule:** Real wallet/exchange support never DMs first and never asks for your seed
- **Example message:**
  - EN (DM): *"Hi, this is MetaMask Support. We saw a failed transaction on your wallet — please validate your wallet here to restore access: [link]."*
- **Risk tier:** **CRITICAL**
- **2025–26 evolution:** Cyble tracked 20+ fake wallet apps (June 2025); App-Store-resident "FakeWallet" cryptostealer; Coinbase insider-data breach (May 2025) enabling convincing staff impersonation (>$45M).
- **Sources:** [Coinbase — tech-support & impersonation scams](https://help.coinbase.com/en/coinbase/privacy-and-security/avoid-scams/tech-support-scams) **[HIGH]**; [Securelist — FakeWallet in App Store](https://securelist.com/fakewallet-cryptostealer-ios-app-store/119474/) **[HIGH]**; [Ledger — state of crypto scams 2026](https://www.ledger.com/academy/topics/security/the-state-of-crypto-scams-in-2025) **[MEDIUM]**

---

# CLUSTER E — AI-Enabled Scams

Unifying theme: generative AI collapses the cost of *credibility* — voices, faces, personas, and fluent multilingual text at scale. IC3 broke out AI fraud for the first time in 2025 (**22,364 complaints, ~$893M**).

## E1. Deepfake voice-clone distress call (relative / "it's me")

- **Canonical name:** AI voice-clone vishing (distress)
- **Aliases:** voice-cloning scam, AI "family emergency" call, synthetic-voice grandparent scam
- **Channels:** Phone call / voicemail / voice note (WhatsApp)
- **Target victims:** Parents, grandparents, spouses — anyone whose relative has public audio
- **Mechanism / script:** Attacker scrapes 3–10 seconds of a person's voice (TikTok, Reels, voicemail greeting, YouTube), clones it, and calls a relative in the "cloned" voice claiming an emergency (accident, arrest, hospital) that needs immediate money. Overlaps heavily with virtual kidnapping (C3) — the differentiator is the *synthetic voice of a specific known person*. Caller ID often spoofed to match the relative.
- **Psychological levers:** The uncanny authenticity of a loved one's voice + panic; urgency; secrecy
- **Concrete indicators:**
  - **Rails:** Wire, cash courier, gift cards, crypto
  - **Tells:** Emotional emergency + immediate untraceable payment; won't let you verify; slight audio artifacts/latency; can't answer a personal question / code word; caller ID = relative but story is off
  - **Defense signal:** Family code word; call back on the known number
- **Example message:**
  - EN (voicemail, cloned voice): *"Mom, it's me — I crashed the car and they're taking me in. I need $8,000 for bail. Please don't tell Dad, just send it."*
- **Risk tier:** **CRITICAL** (voice-clone distress calls **>$5M** in 2025; only seconds of audio needed; experts increasingly fooled)
- **2025–26 evolution:** Cloning quality now defeats naive listeners; documented $15,000 case (July 2025); "Hi Mum" WhatsApp scam now adds cloned **voice notes**.
- **Sources:** [ABA — AI-cloned voice scam](https://www.americanbar.org/groups/senior_lawyers/resources/voice-of-experience/2025-september/ai-cloned-voice-scam/) **[MEDIUM]**; [BECU — voice cloning on the rise](https://www.becu.org/blog/voice-cloning-ai-scams-are-on-the-rise) **[MEDIUM]**; [Refog — fake family emergency](https://www.refog.com/blog/ai-voice-cloning-scams/) **[LOW]**

## E2. Deepfake video-call executive fraud (Arup-style)

- **Canonical name:** Deepfake video-conference fraud
- **Aliases:** deepfake CFO/CEO scam, synthetic-executive video call, "multi-person deepfake meeting" fraud, next-gen BEC
- **Channels:** Video conference (Zoom/Teams-style), preceded by email/chat
- **Target victims:** Finance/AP staff at companies; increasingly SMBs; also individuals in high-value transfers
- **Mechanism / script:** Attacker invites an employee to a video call populated by **deepfaked executives** (CFO + colleagues), all AI-generated, to authorize an urgent "confidential" transfer. The Arup case: a Hong Kong finance worker made **15 transfers totaling ~$25.6M** after a call where every other participant was synthetic. No systems were hacked — pure social engineering with fabricated faces/voices.
- **Psychological levers:** Authority (the "CFO" on camera), urgency + secrecy ("confidential transaction"), social proof (multiple "colleagues" present), the credibility of live video
- **Concrete indicators:**
  - **Rails:** Wire transfer to attacker/mule accounts (often multiple, split)
  - **Tells:** Video participants who won't do unscripted actions (turn head, wave hand in front of face), lip-sync/lighting artifacts, "secret/urgent" transaction bypassing normal approval, request routed off normal channels
  - **Defense signal:** Out-of-band verification via a known number; callback policy for any transfer
- **Example (scenario):** "CFO" on video: *"This acquisition is confidential — I need you to execute these 15 wires today before markets close. Don't loop in anyone else yet."*
- **Risk tier:** **CRITICAL** (single incident $25M+)
- **2025–26 evolution:** From voice-only to **full multi-party video deepfakes**; commoditizing as tooling improves; considered the frontier evolution of BEC (F6).
- **Sources:** [World Economic Forum — Arup $25M lessons](https://www.weforum.org/stories/2025/02/deepfake-ai-cybercrime-arup/) **[HIGH]**; [CFO Dive — Arup deepfake CFO](https://www.cfodive.com/news/scammers-siphon-25m-engineering-firm-arup-deepfake-cfo-ai/716501/) **[MEDIUM]**; [Adaptive Security — Arup breakdown](https://www.adaptivesecurity.com/blog/arup-deepfake-scam-attack) **[MEDIUM]**

## E3. AI-generated romance personas / deepfake romance

- **Canonical name:** AI romance scam
- **Aliases:** deepfake catfishing, AI-persona pig-butchering, "AI girlfriend/boyfriend" scam, celebrity-impersonation romance, deepfake video-verification romance
- **Channels:** Dating apps, social DMs, WhatsApp/Telegram, sometimes "video call to prove I'm real"
- **Target victims:** Lonely/isolated adults across ages; often high-net-worth or steady-income targets for long-cons; celebrity-lure targets skew older
- **Mechanism / script:** LLM chatbots run **many simultaneous** fluent, emotionally-attuned "relationships"; AI-generated profile photos defeat reverse-image search; **deepfake video calls** defeat the old "ask for a live call" safety check; celebrity likenesses (Brad Pitt, Keanu Reeves, "Dubai prince") are impersonated. The relationship is monetized via crisis asks, "investment" opportunities (pig-butchering), or gifts/crypto.
- **Psychological levers:** Loneliness, love-bombing, sunk-cost/emotional investment, hope, curated trust over weeks/months
- **Concrete indicators:**
  - **Rails:** Crypto (esp. via a "trading platform" the persona recommends — pig butchering), wire, gift cards, "customs/visa fees" to meet
  - **Tells:** Never meets in person / always a new excuse; too-fluent, always-available replies; AI-smooth photos; a video call that looks slightly off (defeats reverse-image but not physical presence); pivot to investment/crypto; celebrity claiming to DM you
  - **Defense signal:** Insist on an in-person meeting or an unpredictable live action on camera; AI can't produce a real person at a chosen place/time
- **Example message:**
  - EN: *"I can't stop thinking about you. I'd fly to you but my funds are frozen — could you help with the transfer fee? I'll pay you back when we're together."*
- **Risk tier:** **CRITICAL** (romance-scam losses **>$1.3B** in 2024; ~34% of online daters targeted; deepfake fraud +700% early 2025)
- **2025–26 evolution:** Chatbots scale one operator to hundreds of victims; deepfake video "proof"; AI-generated photos bypass reverse-image search; celebrity-deepfake variants ($850k Brad Pitt case).
- **Sources:** [Content Authenticity Initiative — AI-powered romance scams](https://contentauthenticity.org/blog/march-2025-this-month-in-generative-ai-ai-powered-romance-scams) **[MEDIUM]**; [Norton — top AI/deepfake scams 2025](https://us.norton.com/blog/online-scams/top-5-ai-and-deepfakes-2025) **[MEDIUM]**; [Bitdefender — deepfake "Dubai prince" romance](https://www.bitdefender.com/en-us/blog/hotforsecurity/ai-deepfake-romance-scam-impersonating-dubai-prince-steals-womans-savings) **[MEDIUM]**

---

# CLUSTER F — Channel-Specific Attack Forms (and how they change detection)

These are **delivery/vector forms** that cut across the families above. For a detection engine they matter because each channel offers *different signals* and *different blind spots*.

## F1. Smishing (SMS phishing)

- **Canonical name:** Smishing
- **Aliases:** SMS phishing, text-message scam, package/toll/USPS smishing
- **How it changes detection:** No sender-domain trust (just a number/short-code, easily spoofed or from throwaway VoIP); URLs are shortened/obfuscated and hard to inspect on mobile; tiny screen + on-the-go context lowers scrutiny; RCS/iMessage links bypass some carrier filters. **Detection keys on the URL + lure pattern, not the sender.**
- **Dominant 2025–26 lures:** Package/delivery ("USPS/UPS/DHL — address problem"), **toll roads** ("unpaid toll," "E-ZPass"), bank fraud alerts, "your account is suspended," and in Israel **Highway 6/Kvish 6**, **Israel Post customs**, **police traffic tickets**.
- **Concrete indicators:**
  - **URL/domain:** Look-alike/typosquat domains, non-brand TLDs (`.top`, `.xyz`, `.vip`, `.icu`, `.shop`), URL shorteners, brand name in the *path* not the *domain* (`usps.tracking-update[.]xyz`)
  - **Rails:** Fake payment page harvesting card/PII; "small fee" (customs/toll) to lower resistance
  - **Linguistic tells:** Urgency + small dollar/shekel amount + link; "final notice," "within 24/48h," "to avoid a fine/return"
- **Example messages:**
  - EN: *"USPS: your package can't be delivered due to an incomplete address. Update within 24h: usps-redelivery[.]top/track"*
  - EN (toll): *"E-ZPass: you have an unpaid toll of $6.99. Pay now to avoid a $50 penalty: ezpass-pay[.]xyz"*
  - HE (Israel Post customs): *"דואר ישראל: החבילה שלך ממתינה במחסן. נדרש תשלום מכס בסך ₪1.20 תוך 48 שעות אחרת תוחזר לשולח: [link]"*
  - HE (Highway 6): *"כביש 6: נותרה יתרת חוב בסך ₪34.90 בגין נסיעה. להסדרה מיידית ומניעת קנס: [link]"*
  - HE (police ticket): *"משטרת ישראל: נרשם לחובתך דוח תנועה. לצפייה ותשלום לחצו כאן: [link]"*
- **Risk tier:** **HIGH** (US text-scam losses **$470M** in 2024; #1 category = package)
- **Sources:** [USPIS — package smishing](https://www.uspis.gov/news/scam-article/smishing-package-tracking-text-scams) **[HIGH]**; [FTC — fake USPS texts](https://consumer.ftc.gov/consumer-alerts/2025/04/think-text-message-usps-it-could-be-scam) **[HIGH]**; [Israel Police — Israel Post SMS impersonation](https://www.gov.il/he/pages/police_7-12-21_cybercrime_israel_post_sms) **[HIGH]**; [Walla — Israel Police warning / brand stats](https://tech.walla.co.il/item/3475627) **[MEDIUM]**

## F2. Vishing / robocall

- **Canonical name:** Vishing
- **Aliases:** voice phishing, robocall scam, spoofed-caller-ID fraud, call-back phishing
- **How it changes detection:** Live voice bypasses text-based filters entirely; **caller-ID spoofing** (used in >75% of vishing) fakes bank/agency numbers; AI voices remove accent/scripting tells; "call-back" scams flip the direction (victim dials a number from an email/pop-up, so no inbound to filter). **Detection must key on script patterns and requested actions, not the number.**
- **Concrete indicators:**
  - **Rails:** OTP capture, "safe account" transfer, remote-access install, gift cards
  - **Tells:** Spoofed number matching a bank/agency; request for OTP/password/remote-access; "press 1 to speak to fraud dept"; robotic/IVR prompts to type codes; urgency + secrecy; a number to *call back* embedded in an email/invoice/pop-up
- **Example message:**
  - EN (robocall): *"This is the fraud department at your bank. We detected a $2,300 charge. Press 1 to dispute — you'll need the code we just sent."*
- **Risk tier:** **HIGH** (vishing +442% in 2025; >40% of spoofed calls impersonate financial institutions; call-back phishing +40%)
- **Sources:** [DeepStrike — vishing statistics 2025](https://deepstrike.io/blog/vishing-statistics-2025) **[MEDIUM]**; [ThreatLocker — vishing/voice cloning](https://www.threatlocker.com/blog/ai-voice-cloning-and-vishing-attacks-what-every-business-must-know) **[MEDIUM]**

## F3. Quishing (QR-code phishing)

- **Canonical name:** Quishing
- **Aliases:** QR-code scam, malicious-QR, QR-sticker fraud, QR payment scam
- **How it changes detection:** The destination URL is **hidden inside the image** — users can't read it before scanning, and mobile scanners open links frictionlessly, bypassing normal URL scrutiny. QR codes also cross the physical→digital boundary (stickers over real codes on parking meters, EV chargers, restaurant tables, mailed letters), evading email/SMS filters entirely. **Detection must decode the QR and inspect the resolved URL.**
- **Dominant 2025–26 lures:** **Parking-meter sticker overlays** (fake ParkMobile/PayByPhone → typosquat like `poybyphone`), EV chargers, fake-package "redelivery" letters with QR, restaurant-menu QR swaps, event/travel QR.
- **Concrete indicators:**
  - **URL/domain:** Decoded QR resolves to a typosquat / non-brand domain; QR is a **sticker placed over** the genuine code; QR in an unsolicited letter/email
  - **Rails:** Fake payment page (card harvest); malware download
  - **Tells:** Physical-world QR asking for payment; "scan to pay/verify"; mismatched domain after decode
- **Example (physical):** Parking meter with a sticker QR → site `poybyphone[.]com` (one letter off `paybyphone`) harvesting card details; confirmed in Redondo Beach (~150 meters), Austin (29 stations), NYC DOT advisory.
- **Risk tier:** **MEDIUM-HIGH** (FBI: fastest-growing phishing variant of the last two years)
- **Sources:** [CNBC — quishing dupes millions](https://www.cnbc.com/2025/07/27/cybersecurity-scams-quishing-qr-code-consumer-risks-hackers.html) **[MEDIUM]**; [NYC DOT — parking-meter QR advisory](https://www.nyc.gov/html/dot/html/pr2025/nyc-dot-issues-parking-meter-scam-advisory.shtml) **[HIGH]**; [BeSecurityAware — QR parking scams](https://besecurityaware.com/how-to-spot-avoid-qr-code-parking-scams/) **[MEDIUM]**

## F4. Messaging-app scams (WhatsApp / Telegram / Signal)

- **Canonical name:** Messaging-app scams
- **Aliases:** WhatsApp/Telegram/Signal fraud; sub-forms: "Hi Mum/Hi Dad" family impersonation, task/job scam, wrong-number pig-butchering opener
- **How it changes detection:** End-to-end encryption means **no content-scanning by the platform**; contact comes from unknown numbers or hijacked accounts; trust is high (perceived as a "personal" channel); links/voice-notes/Qada device-linking (see A5) all ride here. **Detection leans on conversational patterns, new-number heuristics, and requested rails.**
- **Key sub-forms:**
  - **"Hi Mum/Hi Dad":** message from an *unknown* number claiming to be your child who "lost/broke my phone," then asks to pay an "urgent bill" they can't access. Now augmented with **AI-cloned voice notes**.
  - **Task/job scam:** unsolicited "easy remote work" (like/rate/boost products); small real payments build trust; then victim must **deposit crypto to "recharge"** for higher tiers — deposits escalate and vanish. BBB: +485% in 2025, avg loss ~$9,456. Often opens on WhatsApp then moves to Telegram.
  - **Wrong-number opener:** "Hi, is this Jessica?" friendly misfire → grooming into pig-butchering investment.
- **Concrete indicators:**
  - **Rails:** Bank transfer to "help" a family member; **crypto deposits** for task/investment; gift cards
  - **Tells:** New/unknown number claiming to be a relative; "lost my phone, save this number"; unsolicited job with upfront easy money; wrong-number that keeps chatting; pivot to crypto/Telegram; urgency
  - **Defense signal:** Call the *known* number; family password; treat unsolicited jobs on WhatsApp/Telegram as fraud by default
- **Example messages:**
  - EN: *"Hi Mum, I dropped my phone in the sink and I'm texting from a mate's number. Can you save this one? I've got a bill due today but can't log into my banking app — could you pay it for me?"*
  - HE: *"אמא זה אני, הטלפון שלי נשבר ואני כותב ממספר חדש — תשמרי אותו. יש לי תשלום דחוף היום ואין לי גישה לאפליקציה של הבנק, את יכולה להעביר לי?"*
  - EN (task): *"HR Recruitment: earn ₪800–₪1,500/day doing simple app-boosting tasks from home. No experience needed. Message on WhatsApp to start."*
- **Risk tier:** **HIGH** (WhatsApp deleted 6.8M scam accounts in one action; "Hi Mum" losses rising; task scams fastest-growing 2026 employment scheme)
- **Sources:** [Bitdefender — "Hi Mom/Hi Dad"](https://www.bitdefender.com/en-us/blog/hotforsecurity/whatsapp-hi-mom-hi-dad-scam) **[MEDIUM]**; [SOFX — "Hi Mom" adds AI voice](https://www.sofx.com/experts-warn-hi-mom-whatsapp-scam-now-uses-ai-voice-impersonation/) **[LOW]**; [FTC — task scams](https://consumer.ftc.gov/consumer-alerts/2025/08/how-spot-avoid-task-scams) **[HIGH]**; [Proofpoint — pig butchers join gig economy](https://www.proofpoint.com/uk/blog/threat-insight/pig-butchers-join-gig-economy-cryptocurrency-scammers-target-job-seekers) **[HIGH]**

## F5. Social-DM scams

- **Canonical name:** Social-media direct-message scams
- **Aliases:** Instagram/Facebook/X/TikTok DM scams, hacked-friend scam, verification-lure, giveaway/impersonation DM
- **How it changes detection:** DMs arrive inside trusted social graphs (from *hacked friends* or impersonation clones); platform-brand impersonation ("Meta Support," "verify your account") is common; links go to off-platform phishing. Sextortion of minors (C2) and romance (E3) predominantly *originate* here. **Detection keys on account-age/authenticity, link destination, and the ask.**
- **Concrete indicators:**
  - **Rails:** Credential phish (account takeover), crypto/gift cards, sextortion payments
  - **Tells:** DM from a *cloned* profile of someone you follow; "you've been reported / your account will be deleted — verify here"; unsolicited investment/giveaway; sudden move to encrypted app; new follower who fast-tracks intimacy
- **Example message:**
  - EN: *"Meta Security: your account violated our terms and will be disabled in 24h. Verify here to appeal: fb-appeal-center[.]xyz"*
- **Risk tier:** **HIGH** (primary origination channel for sextortion + romance)
- **Sources:** [NBC — sextortion via Instagram](https://www.nbcnews.com/tech/security/financial-sextortion-often-targets-teen-boys-instagram-according-new-d-rcna157790) **[MEDIUM]**; [Norton — AI dating scams](https://us.norton.com/blog/online-scams/ai-online-dating-scams) **[MEDIUM]**

## F6. Email phishing mechanics (spoofing, lookalike domains, BEC)

- **Canonical name:** Email phishing / BEC
- **Aliases:** spoofing, typosquatting, homograph/homoglyph attack, display-name spoofing, business email compromise, CEO fraud, vendor/invoice-redirect fraud
- **How it changes detection:** Email offers the richest header/auth signals (SPF/DKIM/DMARC, Reply-To, Received chain) — but modern BEC **deliberately avoids** malicious links/attachments, using plain text + social pressure from **free webmail (Gmail) or look-alike domains**, defeating gateways that hunt code signatures. **Detection must combine auth-failure signals with intent/lookalike analysis.**
- **Key mechanics:**
  - **Display-name spoofing:** correct name, wrong/free address (`"CEO Jane Doe" <jane.doe.ceo@gmail.com>`)
  - **Lookalike/typosquat domains:** one-character or homoglyph swaps (`baysideslegal.com` vs `baysidelegal.com`; Cyrillic `а`); subdomain abuse (`paypal.secure-verify[.]com`)
  - **Reply-To mismatch:** From looks right, Reply-To routes to attacker
  - **Invoice/vendor redirect:** "our bank details changed, please update payment to…" (financial pretexting)
- **Concrete indicators:**
  - **Rails:** Wire transfer to new/changed account; gift cards; data disclosure
  - **Tells:** SPF/DKIM/DMARC fail; free-webmail sender for a "colleague/exec"; look-alike domain; urgent+confidential+payment-change; mismatched Reply-To; first-time payee/changed bank details
- **Example message:**
  - EN (BEC): *"Are you at your desk? I need you to process an urgent wire to a new vendor before 3pm — keep this between us, I'm in back-to-back meetings. Details attached."*
- **Risk tier:** **CRITICAL** (BEC among the costliest fraud categories; frontier merges with deepfake video E2)
- **Sources:** [Proofpoint — BEC defined](https://www.proofpoint.com/us/threat-reference/business-email-compromise) **[HIGH]**; [Microsoft Security — domain-spoofing via routing/misconfig (Jan 2026)](https://www.microsoft.com/en-us/security/blog/2026/01/06/phishing-actors-exploit-complex-routing-and-misconfigurations-to-spoof-domains/) **[HIGH]**; [Palo Alto Networks — BEC](https://www.paloaltonetworks.com/cyberpedia/what-is-business-email-compromise-bec-tactics-and-prevention) **[MEDIUM]**

---

# Cross-Cutting Detection-Signal Layer (engine cheat-sheet)

These signals recur across families and are the highest-value features for FraudSafe scoring.

### Rails (payment-method red flags — near-universal across CRITICAL families)
- **Gift cards** (Apple/Google/Steam/Amazon) — read-me-the-codes → essentially always fraud
- **Cryptocurrency / crypto ATMs** — irreversible; "safe account," ransom, investment, extortion
- **Wire transfer to a new/changed payee** — BEC, phantom-hacker, romance, kidnapping
- **P2P apps (Zelle/Venmo/Cash App)** — teen sextortion, "Hi Mum"
- **On-chain signature / seed entry** — crypto-native (drainers, seed theft)

### Universal linguistic / behavioral tells
- **Urgency + deadline** ("within 24/48h," countdown timers)
- **Secrecy / isolation** ("don't tell family / the bank / police")
- **Authority impersonation** (bank, government, tech brand, exec, "support")
- **Unsolicited inbound** requesting a code, seed, payment, or software install
- **"Read me the code" / "share the OTP / seed / PIN"** — never legitimate
- **Channel-hopping** (email→phone, SMS→WhatsApp→Telegram)
- **Too-good greed hooks** (free tokens/airdrops, easy remote jobs, celebrity romance)

### URL / domain / QR patterns
- Typosquats & homoglyphs; brand-in-path-not-domain; non-brand TLDs (`.top .xyz .vip .icu .shop`); URL shorteners; QR stickers over real codes; sponsored-search phishing; SaaS-hosted invoices (PayPal/QuickBooks) to pass auth

### AI-uplift flags (2025–26)
- Cloned voice (relative/exec) from seconds of audio
- Deepfake video-call participants (won't do unscripted motion)
- AI-photo personas (defeat reverse-image search)
- LLM-fluent, personalized, multilingual scam text at scale

### Hebrew / Israel-specific high-frequency lures
- **Kvish 6 / כביש 6** toll debt (top impersonated brand, ~19.5%)
- **Israel Post / דואר ישראל** customs-fee SMS
- **Israel Police / משטרת ישראל** traffic-ticket SMS
- **Bank / Bank of Israel / בנק ישראל** "security representative" vishing + forged letters/IDs
- **Tax Authority / רשות המסים** refund/debt phishing; **El Al**

---

# Coverage Checklist (flat list of every family/form)

**Cluster A — Account Takeover & Authentication**
1. OTP/2FA social engineering ("read me the code")
2. OTP bots (automated OTP interception)
3. Account-recovery scams (self-recovery / "did you try to recover?")
4. SIM-swap / phone port-out fraud
5. Messaging-app account takeover (device-link / QR / GhostPairing)

**Cluster B — Impersonation / "Move Your Money" & Device Access**
6. Phantom hacker / bank-investigator / "safe account" (3-phase)
7. Bank / security-representative phone impersonation (vishing; incl. Israel variant)
8. Remote-access-tool takeover (AnyDesk / TeamViewer / RustDesk)
9. Refund / fake-invoice "you were charged" (PayPal / Norton / McAfee / Geek Squad; incl. overpayment)
10. Scareware / fake-virus pop-up tech-support
11. Consumer ransomware & data extortion (double/triple/quadruple)

**Cluster C — Extortion & Coercion**
12. Sextortion — mass-mailer "I recorded you" / webcam blackmail (bluff)
13. Financial sextortion of minors/teens (Yahoo Boys; grooming-adjacent)
14. Virtual kidnapping / family-emergency / grandparent scam

**Cluster D — Crypto-Native**
15. Wallet drainers (malicious approvals / permit signatures)
16. Seed-phrase / recovery-phrase theft (incl. rotten-seed & fake support)
17. Fake airdrops
18. Address poisoning (zero-value / look-alike address)
19. Fake wallet support / wallet-app impersonation

**Cluster E — AI-Enabled**
20. Deepfake voice-clone distress call (relative / "it's me")
21. Deepfake video-call executive fraud (Arup-style)
22. AI-generated romance personas / deepfake romance

**Cluster F — Channel-Specific Attack Forms**
23. Smishing (SMS phishing)
24. Vishing / robocall
25. Quishing (QR-code phishing)
26. Messaging-app scams (WhatsApp/Telegram/Signal — "Hi Mum," task/job, wrong-number)
27. Social-DM scams (Instagram/Facebook/X/TikTok)
28. Email phishing mechanics (spoofing, lookalike domains, BEC)

**Total: 28 families/forms across 6 clusters + cross-cutting detection-signal layer.**

---

## Source confidence summary

- **[HIGH]** primary/government/regulator sources used: FBI/IC3 (2025 Annual Report, Phantom Hacker field-office alerts, virtual-kidnapping & airdrop PSAs), FTC (tech-support, task, USPS-text alerts), FCC (cell-phone fraud), NCMEC/Thorn (sextortion), Bank of Israel + Israel Police (impersonation), USPIS, NYC DOT, Microsoft Security, Coinbase/Ledger official, Group-IB, Chainalysis, MetaMask, WEF, The Hacker News (Signal), IC3 PSAs.
- **[MEDIUM]** reputable vendor/press corroborated: Malwarebytes, Intego, Proofpoint, Bitdefender, DeepStrike, Keepnet, CNBC, CFO Dive, Norton, Intel 471, Flare, Experian, Cyble.
- **[LOW]** single secondary source or synthesized examples (flagged inline): some consumer-blog guides; **all Hebrew example messages are representative reconstructions** built from documented Israeli phishing patterns (Israel Post/Police/Bank/Highway 6), not verbatim captures.

*Compiled for FraudSafe detection-engine taxonomy — Part 03 of the 2026 global scam-landscape catalog. Cross-references: see Part 01/02 for investment fraud, marketplace/purchase, romance-baseline, and impersonation-of-brand families that overlap here.*
