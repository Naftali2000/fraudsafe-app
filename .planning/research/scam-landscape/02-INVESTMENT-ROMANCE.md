# Scam Landscape 02 — Investment, Romance & Advance-Fee Long-Cons

**Domain:** Investment fraud, romance fraud, and advance-fee long-cons (the "relationship + money-over-time" scam families).
**Researched:** 2026-07-20
**Author role:** GSD phase researcher (scam-landscape catalog)
**Consumers:** `backend/detection/fraud_taxonomy.py` taxonomy, `tests/corpus.py` labeled corpus, `backend/detection/conversation.py` multi-message arc tracker, EN/HE verdict strings in `backend/i18n.py`.

---

## How to read this file

Every factual/statistical claim is tagged inline with a **source link** and a **confidence level**:

- **[HIGH]** — official primary source (FBI/IC3, FTC, INTERPOL, SEC, national regulator, UN) or multiple corroborating authoritative sources.
- **[MEDIUM]** — reputable secondary reporting (industry threat-intel, established press) or a primary figure reached via an AI-summarized search rather than the original PDF. Treat exact numbers as directional.
- **[LOW]** — single unverified source or inference; flagged for validation before it becomes a locked claim.

**Family IDs** are given in `snake_case` and, where an id already exists in `backend/detection/fraud_taxonomy.py`, it is marked `(existing)`. New ids proposed by this research are marked `(new)`. This keeps the taxonomy single-sourced and lets the planner wire families straight into the engine.

**Risk tiers** map to the engine's verdict levels:
- **CRITICAL** — money is moving *now* or the victim is mid-transfer (release fee, "recharge to withdraw", top-up-to-unlock). Should force `danger` + a "stop, do not send" action.
- **DANGER** — a clear scam ask/indicator is present (fake-platform link, guaranteed returns, gift-card ask, seed-phrase request).
- **CAUTION** — rapport/setup stage, no ask yet but pattern-consistent (wrong-number opener, unsolicited "hi dear", friendly "mentor" intro). This is the pig-butchering fattening stage — the arc tracker (`conversation.py`) should escalate CAUTION→DANGER as asks appear.

> **Note on example messages.** The short EN/HE messages below are *illustrative corpus specimens* synthesized from documented patterns, not verbatim quotes from named victims. They exist to seed `tests/corpus.py`. Statistics, by contrast, are real and cited. This respects the FraudSafe honesty constraint (no fabricated *stats/trends/feeds*; example scam text is exactly what the corpus is made of).

---

## Executive summary — 3 headline findings

1. **The category has fused into one super-family.** "Romance scam", "crypto investment scam" and "pig butchering" are no longer separate phenomena — they are one industrialized pipeline (romance/relationship grooming → fake investment platform → escalating deposits → recovery re-victimization). FBI/IC3 puts investment-fraud losses at **$4.57B (2023)** ([INTERPOL/IC3](https://thehackernews.com/2024/12/interpol-pushes-for-romance-baiting-to.html), HIGH), with 2025 secondary reporting citing **crypto investment fraud in the multi-billions** and **average pig-butchering victim loss ≈ $178K** ([WebProNews/Chainalysis](https://www.webpronews.com/pig-butcherings-billions-inside-cryptos-deadliest-scam-wave-of-2025/), MEDIUM). Detection must score the **sequence/arc**, not the single message.

2. **This is industrial, AI-augmented, and trafficking-backed.** An estimated **≈350,000 people** work (many trafficked/forced) inside Southeast-Asian scam compounds generating **$50–75B/yr** ([PBS/UN](https://www.pbs.org/newshour/world/why-southeast-asias-online-scam-industry-is-so-hard-to-shut-down), HIGH). 2025-26 evolution is defined by **deepfake video calls, AI voice cloning, LLM-scripted multilingual chat, and deepfake-celebrity ad funnels** (Elon Musk impersonated in **~32%** of social crypto scams; impersonation tactics **+1,400% YoY**) ([Optimusk/Sensity via search](https://optimusk.blog/blog/elon-musk-crypto-casino-scam/), MEDIUM). A "too-perfect" chat or a live video call is no longer proof of authenticity.

3. **The Israel/Hebrew angle is double-sided and load-bearing for this app.** Israel is historically a *global production hub* for binary-options/forex/CFD boiler rooms — the OCCRP "Scam Empire" investigation documented one Israeli-European network taking **$247M from ~27,000 victims in 30+ countries** ([Times of Israel/OCCRP](https://scamwatchhq.com/israel-scams-2026-high-tech-fraud-binary-options-legacy/), HIGH) — *and* Israeli consumers are now heavily *targeted* by crypto/romance/task cons (multiple 2025 indictments, e.g. NIS 20–25M crypto-fraud cases) ([Israel Hayom](https://www.israelhayom.co.il/news/crime/article/19261281), MEDIUM). Hebrew-language coverage with Telegram/WhatsApp-first channels and Israeli institutional framing (Bituach Leumi, Israeli banks) is essential.

---

## Cross-cutting indicators (shared across every family in this domain)

These are the highest-value engine signals because they recur across the whole super-family. Wire them as `tactic:*` / `payment:*` / `conversation:*` signals rather than per-family regexes.

### Platform-switch pattern (`tactic:platform_switch`) — [HIGH]
Nearly universal. Contact **starts** on a low-friction/discoverable surface (dating app, Instagram/Facebook DM, LinkedIn, a "wrong number" SMS, a TikTok/YouTube ad) and is **pushed to an encrypted, harder-to-moderate channel** (WhatsApp, Telegram, sometimes Signal/LINE/WeChat) within the first few messages. "Let's move to WhatsApp/Telegram" early from a stranger is one of the strongest single signals. ([SEC Investor Alert](https://www.investor.gov/introduction-investing/general-resources/news-alerts/alerts-bulletins/investor-alerts/gateway-to-investment-scams), HIGH)

### Payment rails (`payment:*`) — [HIGH]
Ranked by prevalence in this domain:
- **Crypto** — USDT (Tether), especially **TRC-20 on Tron**, plus BTC/ETH; "send to this wallet address", QR wallet codes, instructions to buy on Coinbase/Binance then transfer to an "exchange"/"broker" wallet. Irreversible; the default rail for pig-butchering, fake platforms, recovery, celebrity-giveaway. ([FBI](https://www.fbi.gov/how-we-can-help-you/victim-services/national-crimes-and-victim-resources/cryptocurrency-investment-fraud), HIGH)
- **Gift cards** — Steam, Apple, Google Play, Amazon; classic romance/advance-fee ask, read the code over chat. ([Axios/FTC](https://www.axios.com/2026/02/13/valentines-day-romance-scam-ai-deepfake), HIGH)
- **P2P apps** — Zelle, Cash App, Venmo, Revolut; also Israeli **Bit / PayBox** for HE-locale cons. ([FTC](https://consumer.ftc.gov/all-scams/job-scams), HIGH)
- **Wire / bank transfer** — advance-fee "release fees", boiler-room "deposits", inheritance. Fast-settling, hard to claw back.
- **Money-mule laundering rail** — reshipping and "receive-and-forward payment" jobs turn the *victim into the rail*.
- **Huione Guarantee / Telegram markets** — the crypto-laundering backbone for compound scams; Telegram blocked Huione Guarantee in 2025. ([Wikipedia/UN](https://en.wikipedia.org/wiki/Scam_centers_in_Cambodia), MEDIUM)

### The "money flows the wrong way" invariant (`conversation:reverse_flow`) — [HIGH]
FTC's single defining test for task/investment cons: **the moment a "job" or "platform" requires you to pay in** — a *recharge, unlock fee, tax, VIP upgrade, gas fee, deposit-to-withdraw* — to access "your" earnings, it is a scam. A small successful early withdrawal is scripted bait, not proof. ([FTC task-scam alert](https://consumer.ftc.gov/consumer-alerts/2025/08/how-spot-avoid-task-scams), HIGH)

### Fake-proof interface (`tactic:fabricated_dashboard`) — [HIGH]
Fake trading apps, dashboards, screenshots and balances showing rising profits; a legit-looking withdrawal that clears once (small) to build trust; then withdrawals freeze pending a "tax/fee". ([Moneysmart AU](https://moneysmart.gov.au/financial-scams/crypto-scams), HIGH)

### AI-augmentation tells (`tactic:ai_augmented`) — 2025-26 — [MEDIUM]
Deepfake live video calls (on-demand gestures to "prove" realness), AI voice notes, AI-generated face photos (reverse-image-clean), LLM-fluent multilingual scripts, deepfake-celebrity ad videos, fake "news article" landing pages. ([Norton](https://us.norton.com/blog/online-scams/top-5-ai-and-deepfakes-2025), MEDIUM; [CETaS/Turing](https://cetas.turing.ac.uk/publications/automating-deception-ais-evolving-role-romance-fraud), MEDIUM)

### Linguistic tells (`tactic:linguistic`) — [MEDIUM]
Love-bombing/pet names very early ("dear", "my love", "מותק", "אהובי"); refusal/excuses to meet or video-call (or a *too-perfect* call = deepfake); unsolicited wealth display; a "mentor/uncle/aunt" with an "exclusive" method; guaranteed/% returns; urgency + secrecy ("don't tell your bank/family"); scripted broken-then-fluent register shifts; time-zone/oil-rig/deployment excuses.

---

## FAMILY CATALOG

---

### 1. Pig-butchering / Romance baiting — `pig_butchering` (existing)

- **Canonical:** Pig-butchering (romance-to-crypto-investment long con).
- **Aliases/variants:** *Sha Zhu Pan* (杀猪盘, lit. "pig-slaughtering plate/dish"); **"romance baiting"** (INTERPOL's 2024 preferred, de-stigmatizing term) ([INTERPOL](https://www.interpol.int/en/News-and-Events/News/2024/INTERPOL-urges-end-to-Pig-Butchering-term-cites-harm-to-online-victims), HIGH); "financial grooming"; "investment romance scam"; "relationship investment scam" (SEC/Investor.gov term). Sub-variants: wrong-number opener, LinkedIn/professional-networking opener, crypto-mining/liquidity-pool variant, gold/forex variant.
- **Channels:** Opener on dating apps (Tinder/Bumble/Hinge), Instagram/Facebook DM, LinkedIn, X, or a **"wrong number" SMS/WhatsApp**; migrates to WhatsApp/Telegram; investment executed on a **fake trading app/site** or via a fake exchange. ([INTERPOL](https://thehackernews.com/2024/12/interpol-pushes-for-romance-baiting-to.html), HIGH)
- **Target victims:** Broad, but disproportionately **educated, financially-comfortable adults 25–55** (contrary to the "only seniors" myth) and lonely/recently-single/widowed people; seniors over-represented in *loss size*. FBI: >50% of some crypto-fraud victim cohorts are 60+. ([Forbes/FBI](https://www.forbes.com/sites/digital-assets/2025/04/25/crypto-scams-pig-butchering-and-cybercrimes-from-the-new-fbi-report/), MEDIUM)
- **Mechanism / script:** (1) Cold contact + benign chat ("oops wrong number", "you look like someone I know"). (2) **Fattening** — weeks of daily rapport, light romance/friendship, shared life details, photos, sometimes voice/deepfake video. (3) Casual mention of crypto/forex/gold profits via an "uncle/aunt/mentor" or a "signals" method. (4) Small test investment on the fake platform → shows profit → allow one small withdrawal. (5) Escalate deposits (savings, loans, retirement). (6) **The butchering** — withdrawals blocked; "you must pay tax/fee/deposit to unlock"; drain to zero. (7) Frequently followed by a **recovery scam** (see #3).
- **Psychological levers:** Trust-building/attachment, reciprocity, sunk cost, FOMO/scarcity ("window closes"), authority (fake mentor/insider), social proof (fabricated profit screenshots), isolation/secrecy.
- **Concrete indicators:** wrong-number/over-friendly cold open from a stranger; fast platform-switch to WhatsApp/Telegram; refusal to meet or a *suspiciously flawless* video call; unsolicited crypto/trading talk; screenshots of gains; **link to an app/site not in any app store**; USDT-TRC20 wallet asks; "deposit more to withdraw"; "don't tell your bank". Multi-message arc → `conversation.py` should escalate.
- **Example messages:**
  - EN (opener): *"Hi David! It's Amanda 😊 Are we still on for coffee Saturday?"* → *"Oh sorry, wrong number! But you seem nice, where are you from?"*
  - EN (hook): *"My uncle works at a crypto exchange and gives me signals. I made $8k this week. I can teach you — just start small on this app 💙"*
  - HE (opener): *"היי, זאת מיכל מהיוגה? סליחה טעות במספר 🙈 אבל נראה שאתה בנאדם נחמד, מאיפה אתה?"*
  - HE (hook): *"הדוד שלי עובד בבורסת קריפטו ונותן לי טיפים. עשיתי 30 אלף שקל החודש. בוא אלמד אותך, נתחיל בקטן באפליקציה הזאת ❤️"*
- **Risk tier:** CAUTION at opener/fattening (no ask yet) → **DANGER** once investment/platform is introduced → **CRITICAL** at deposit/"pay-to-withdraw".
- **2025-26 evolution:** Deepfake **live video calls** now defeat "ask them to video-chat" advice ([Crystal Intelligence](https://crystalintelligence.com/thought-leadership/crypto-romance-scams-in-2026-ai-and-the-new-threat/), MEDIUM). Industrialized in trafficked-labor compounds (Myanmar/Cambodia/Laos, ≈350k workers, $50–75B/yr) ([PBS/UN](https://www.pbs.org/newshour/world/why-southeast-asias-online-scam-industry-is-so-hard-to-shut-down), HIGH). Chainalysis: pig-butchering-linked wallets received **≈$9.3B in 2025**; avg victim ≈**$178K** ([WebProNews](https://www.webpronews.com/pig-butcherings-billions-inside-cryptos-deadliest-scam-wave-of-2025/), MEDIUM). INTERPOL terminology shift to "romance baiting" ([INTERPOL](https://www.interpol.int/en/News-and-Events/News/2024/INTERPOL-urges-end-to-Pig-Butchering-term-cites-harm-to-online-victims), HIGH).

---

### 2. Crypto investment scams — fake exchanges, apps & trading platforms — `crypto_investment_platform` (new; complements `investment_ponzi`)

- **Canonical:** Fraudulent crypto investment platform / fake exchange / fake trading or "mining" app.
- **Aliases/variants:** Fake exchange, cloned-broker site, "AI trading bot", "liquidity mining"/"staking pool" scam, "yield farming" con, fake wallet dApp, address-poisoning ("wallet dusting") theft.
- **Channels:** Delivered by pig-butchering chat, VIP group, celebrity ad, or search/SEO ad; also direct via Telegram/WhatsApp. Platform = a web app or an APK/TestFlight link **outside official app stores**.
- **Target victims:** Retail crypto-curious investors, pig-butchering victims, DeFi newcomers; Israeli victims prominent in 2025 indictments. ([Maariv](https://www.maariv.co.il/news/law/article-1198154), MEDIUM)
- **Mechanism / script:** Slick UI mimicking a real exchange to the pixel; deposit crypto; dashboard shows growth; one small withdrawal allowed; then withdrawals gated behind **"tax/gas/verification/synchronization" fees**; account frozen; funds gone. Address-poisoning variant: attacker seeds your history with a near-identical wallet address so you copy-paste the wrong one. ([MoneyPlan HE](https://moneyplan.co.il/הונאת-הרעלת-כתובות-בקריפטו/), MEDIUM)
- **Psychological levers:** Greed/FOMO, fabricated social proof, authority (regulator logos, fake licenses), sunk cost, technical intimidation.
- **Concrete indicators:** app/site not in App Store/Play; no real regulatory registration (check FCA/ASIC/ISA lists); "deposit-to-withdraw"/fee-to-unlock; seed-phrase or wallet-connect requests; near-duplicate wallet addresses; guaranteed/% daily returns; withdrawal "pending" forever.
- **Example messages:**
  - EN: *"Your account balance is $42,180. To process withdrawal, network requires a 15% capital-gains tax paid in USDT to the wallet below."*
  - HE: *"יתרת החשבון שלך: 156,000 ₪. למשיכה יש לשלם מס רווחי הון 15% ב-USDT לארנק הבא. לאחר התשלום המשיכה תשוחרר תוך 24 שעות."*
- **Risk tier:** **DANGER**; **CRITICAL** at any fee-to-withdraw ask.
- **2025-26 evolution:** AI-cloned UIs/interfaces, deepfake "support agents"; address-poisoning surged in 2025 ([TheMarker HE](https://www.themarker.com/markets/2025-02-27/ty-article/.highlight/00000195-4351-d56f-abb7-e3f7622e0000), MEDIUM). Americans reportedly lost **$11.37B to crypto scams in 2025 (+22% YoY)**, 60+ bearing **$4.35B** ([Norton/FBI via search](https://us.norton.com/blog/online-scams/top-5-ai-and-deepfakes-2025), MEDIUM).

---

### 3. Recovery scams (re-victimization) — `recovery_scam` (existing)

- **Canonical:** Crypto/funds "recovery" scam ("recovery room").
- **Aliases/variants:** Asset-recovery service, "fund recovery agent", fake law firm / fake regulator (FBI/SEC/CFTC/IC3 impersonation), fake blockchain-forensics "expert", chargeback-recovery scam.
- **Channels:** Unsolicited Telegram/WhatsApp/email/phone to **known prior victims** (lists traded among scammers); fake firms rank via **paid ads + SEO** cloning legit recovery services.
- **Target victims:** People who already lost money to investment/romance/crypto fraud — the single highest-intent target pool. ([NASAA](https://www.nasaa.org/78036/informed-investor-advisory-crypto-recovery-room-scams/), HIGH)
- **Mechanism / script:** "We traced/froze your stolen crypto." Show a **fake dashboard / forged court order / recovery-wallet screenshot** with your lost balance. Demand an upfront **processing / legal retainer / tax / gas / "clearance certificate"** fee; each payment unlocks a new fee; then vanish. ([GlobalLedger](https://blog.globalledger.io/research-investigations/asset-recovery-scams), HIGH)
- **Psychological levers:** Desperation, hope, authority (badges/credentials/legalese), sunk cost, urgency ("release imminent").
- **Concrete indicators:** *unsolicited* offer to recover funds; any **upfront fee**; forged government/law-firm credentials; guarantee of recovery; request for wallet access/seed phrase; crypto/wire/gift-card fee rails.
- **Example messages:**
  - EN: *"This is Agent M. Reyes, IC3 Cyber Recovery Unit. We located 0.9 BTC stolen from you. A refundable $600 clearance fee (USDT) releases the funds to your wallet."*
  - HE: *"שלום, אנחנו חברת שחזור כספים מוסמכת. איתרנו את הכסף שנגנב ממך בהונאת הקריפטו. יש להעביר דמי טיפול משפטי של 1,900 ₪ לשחרור הכספים לחשבונך."*
- **Risk tier:** **DANGER**; **CRITICAL** at fee ask. (Rule of thumb for engine: *unsolicited recovery offer + upfront fee = automatic danger.*)
- **2025-26 evolution:** IC3 logged **>10,500 recovery-scam complaints, ~$1.4B losses in 2025** ([Coincub/IC3 via search](https://coincub.com/blog/recovery-scams-crypto/), MEDIUM). AI voice/deepfake "recovery agents" and fake video testimonials from "recovered victims" ([Webopedia](https://www.webopedia.com/crypto/learn/crypto-recovery-scams/), MEDIUM).

---

### 4. Forex / binary-options / CFD / precious-metals boiler-room fraud — `forex_binary_options` (new; sibling of `investment_ponzi`)

- **Canonical:** Boiler-room investment fraud (binary options, forex, CFDs, commodities, gold/precious metals).
- **Aliases/variants:** Binary options fraud, forex/CFD fraud, "managed account" fraud, precious-metals/gold-bullion scam, "prop-firm" imposters, off-shore "brokerage".
- **Channels:** Phone (call-center "brokers"/"account managers"), email, web ads, social; increasingly WhatsApp/Telegram funnels feeding phone rooms.
- **Target victims:** *Outbound* — cross-border retail investors (US/EU/AU) called by boiler rooms; *inbound* — Israelis and others solicited by fake local brokerages. Retirees and mid-net-worth savers heavily hit.
- **Mechanism / script:** "Broker" opens a "trading account"; small initial deposit "trades" well (rigged platform); persistent upsell for bigger deposits; a "senior analyst"/"retention" agent pressures more capital; losses blamed on market; withdrawals refused; broker vanishes. Precious-metals variant: overpriced/nonexistent bullion, storage fees.
- **Psychological levers:** Authority (fake "licensed broker", suit-and-office imagery), greed, commitment/consistency, high-pressure scripts, sunk cost, shame (keeps victims paying/silent).
- **Concrete indicators:** cold call/DM from a "broker/account manager"; unregulated or off-shore entity (not on ISA/FCA/ASIC/CySEC registers); pressure to deposit fast / "market window"; a bespoke trading platform; "retention" callbacks resisting withdrawals; bonuses that lock funds.
- **Example messages:**
  - EN: *"Mr. Cohen, this is your senior account manager at Aurum Capital. The gold position is up 22%. Deposit another €5,000 in the next hour to hold the leverage."*
  - HE: *"שלום, מדבר היועץ הבכיר מחברת ההשקעות. תיק הזהב שלך עלה 22%. כדי לשמור על המינוף צריך להפקיד עוד 18,000 ₪ בשעה הקרובה."*
- **Risk tier:** **DANGER**; **CRITICAL** on active deposit pressure.
- **2025-26 evolution:** The Israel-origin binary-options industry (banned in Israel 2017) **migrated offshore** — talent/scripts/funnels resurfaced as fake forex/crypto "brokerages" in Kyiv, Tbilisi, Tirana, Sofia, Cyprus, often Israeli-run ([Times of Israel](https://www.timesofisrael.com/israeli-run-scam-in-kyiv-shows-how-binary-options-industry-has-mutated/), HIGH). OCCRP "Scam Empire" (2025): one network **$247M / ~27,000 victims / 30+ countries (2021–2024)** ([Times of Israel/OCCRP](https://scamwatchhq.com/israel-scams-2026-high-tech-fraud-binary-options-legacy/), HIGH). Israel historically employed **>10,000** in such rooms ([Times of Israel](https://www.timesofisrael.com/13-sickening-truths-about-israels-huge-binary-options-fraud/), HIGH).

---

### 5. VIP stock groups / pump-and-dump / ramp-and-dump / fake financial advisor — `stock_pump_dump` (new; note existing taxonomy already has a "vip ... group" regex under `investment_ponzi`)

- **Canonical:** Social-media stock-tip fraud (pump-and-dump / ramp-and-dump) and impersonated financial advisor.
- **Aliases/variants:** "VIP stock group", "professor/teacher" trading class, ramp-and-dump (SE-Asia term), fake Registered Investment Adviser (RIA) impersonation, "signals group", stock-tip WhatsApp/Telegram.
- **Channels:** Social ad → WhatsApp/Telegram group; the group has a "professor"/"teacher"/"analyst" plus "assistants"/shills posting fake wins.
- **Target victims:** Retail equity investors, often 40+, drawn by "insider"/AI-signal promises; also newer investors chasing low-priced/small-cap names.
- **Mechanism / script:** Free "VIP class"; the "professor" posts "AI-generated signals"; members buy a thinly-traded (often Nasdaq small-cap or micro-cap) stock the operators pre-accumulated; coordinated buying **ramps** the price; operators **dump** at the top; price collapses; members bag-hold. Fake-advisor variant claims "non-public info"/special connection (illegal even if true). ([SEC v. Morocoin](https://www.investor.gov/introduction-investing/general-resources/news-alerts/alerts-bulletins/investor-alerts/gateway-to-investment-scams), HIGH)
- **Psychological levers:** Social proof (group of "winners"), authority ("professor"), FOMO, urgency ("buy before close"), reciprocity ("free" tips).
- **Concrete indicators:** unsolicited add to a stock/crypto "VIP" group; "professor + assistant" structure; "AI signals"; a specific low-priced ticker with a buy-now-window; pressure to deploy all capital; fake screenshots of members' gains; claims of insider info.
- **Example messages:**
  - EN: *"Teacher Ray's VIP class 🎓 Today's AI signal: buy $XXXX before 10:30 EST — target +180%. Assistants will confirm your entry. Deploy full position!"*
  - HE: *"קבוצת ה-VIP של המורה רון 📈 האיתות של היום מ-AI: לקנות את המניה XXXX לפני הפתיחה — יעד +180%. העוזרות יאשרו לכם כניסה. תיכנסו עם כל התיק!"*
- **Risk tier:** CAUTION on the "free VIP group" invite → **DANGER** on a specific buy-now ticker/allocation instruction.
- **2025-26 evolution:** SEC charged multiple "clubs"/"professors" (e.g. WhatsApp "professors" defrauding **~$14M**) ([Finance Magnates](https://www.tradingview.com/news/financemagnates:0d404919f094b:0-how-professors-on-whatsapp-defrauded-investors-of-14-million/), HIGH). ~1/4 of small-tier Nasdaq IPOs since 2023 were WhatsApp-promoted then crashed/suspended ([Bloomberg](https://www.bloomberg.com/graphics/2026-wall-street-apparent-pump-and-dump-investor-scam/), MEDIUM). Canadian/US regulators flag surging **ramp-and-dump** ([CSA](https://www.securities-administrators.ca/news/investor-alert-ramp-and-dump-scams-surge-as-fraudulent-investment-groups-target-unsuspecting-investors/), HIGH; [WA DFI](https://dfi.wa.gov/consumer/alerts/whatsapp-groups-impersonating-registered-investment-advisor-firms-appears-be), HIGH).

---

### 6. Ponzi / HYIP / MLM-style investment fraud — `investment_ponzi` (existing)

- **Canonical:** Ponzi scheme / High-Yield Investment Program (HYIP) / fraudulent MLM.
- **Aliases/variants:** HYIP, "passive income" program, "staking/DeFi" Ponzi, crypto MLM, matrix/"gifting circle", "double your money" club, affiliate-recruitment pyramid.
- **Channels:** Web/landing pages, email, social, WhatsApp/Telegram communities, in-person/church/affinity groups.
- **Target victims:** Affinity groups (religious, ethnic, immigrant, professional), yield-seekers, MLM-adjacent networks; recruitment amplifies via trusted peers.
- **Mechanism / script:** Promise of fixed/high returns ("1% daily", "guaranteed 10%/mo"); early "returns" paid from new deposits (or your own money); recruitment bonuses (MLM overlay); collapses when inflows stall; often re-launches under a new name.
- **Psychological levers:** Greed, social proof, affinity/trust, authority (fake audits/licenses), recruitment reciprocity, FOMO.
- **Concrete indicators:** guaranteed/fixed returns; "risk-free"; referral/recruitment commissions; withdrawals "reinvested" or delayed; unlicensed operator; consistent returns regardless of market; pressure to recruit.
- **Example messages:**
  - EN: *"Our fund pays 1.5% DAILY, guaranteed, withdraw anytime. Refer 3 friends and unlock VIP tier. Financial freedom starts today 🚀"*
  - HE: *"הקרן שלנו משלמת 1.5% ביום, מובטח, משיכה בכל רגע. תביא 3 חברים ותעלה לדרגת VIP. החופש הכלכלי מתחיל היום 🚀"*
- **Risk tier:** **DANGER** (guaranteed-returns language should reliably fire).
- **2025-26 evolution:** Crypto "staking/DeFi/AI-fund" wrappers dominate the modern HYIP; ~30-year archetype (existing taxonomy `era: 1996`). Cross-references celebrity/AI-fund branding (#7).

---

### 7. Celebrity-endorsement & fake-news investment; crypto "giveaway" — `celeb_endorsement` (existing) + `crypto_giveaway` (existing)

- **Canonical:** Deepfake/fabricated celebrity-endorsement investment scam; "double your crypto" giveaway impersonation.
- **Aliases/variants:** "Elon Musk trading platform", **Quantum AI**, **Immediate Edge / Immediate Connect**, "Bitcoin Revolution/Era", fake-news "as seen on [outlet]" funnels, YouTube fake-"LIVE" giveaway, "send 1 ETH get 2 back", airdrop/seed-phrase drainer.
- **Channels:** Paid social/search ads, YouTube (fake live streams), fabricated news articles, X/Telegram; giveaway variant via hijacked/lookalike verified accounts.
- **Target victims:** Ad-exposed general public; **60+ heavily over-represented in losses**; crypto holders for the giveaway/drainer variant.
- **Mechanism / script:** Deepfake video/ad of Musk/Carrey/local figures "endorsing" an AI trading app promising huge returns → lead form → boiler-room callback → fake platform (see #2/#4). Giveaway variant: "send crypto to this address, get double back" or "connect wallet / enter seed phrase to claim airdrop" → instant drain.
- **Psychological levers:** Authority/celebrity halo, social proof (fake news), FOMO/urgency ("live now, ends soon"), greed.
- **Concrete indicators:** celebrity + guaranteed returns; "AI/quantum" trading brand names; "as featured in" fake press; wallet-doubling promise; seed-phrase/wallet-connect "to claim"; YouTube "LIVE" giveaway; unauthorized-provider on regulator warning lists.
- **Example messages:**
  - EN: *"🔴 LIVE: Elon Musk — 'I'm giving back to the community. Send 0.1–10 BTC to the address on screen and receive 2× instantly. First 500 only.'"*
  - EN: *"Elon's new Quantum AI made me €14,000 in a week — anyone in [Country] can join with just €250."*
  - HE: *"🔴 שידור חי: אילון מאסק מחלק לקהילה! שלחו 0.1–10 ביטקוין לכתובת שעל המסך וקבלו פי 2 מיידית. רק ל-500 הראשונים."*
- **Risk tier:** **DANGER**; CRITICAL on any send-to-wallet/seed-phrase step.
- **2025-26 evolution:** Musk impersonated in **~32%** of social crypto-scam attempts; impersonation tactics **+1,400% YoY** ([Optimusk](https://optimusk.blog/blog/elon-musk-crypto-casino-scam/), MEDIUM). Regulators in **12+ countries** (FCA, ASIC, BaFin, FSMA, Central Bank of Ireland, CNMV, AFM, FMA…) flagged **Quantum AI**; ASIC removed **11,964 scam sites (~32/day)** and **1,100+ scam ads** in 2025 ([Finance Magnates](https://www.financemagnates.com/forex/dont-trust-fake-elon-musk-encouraging-you-to-invest-warns-regulator/), HIGH; [Moneysmart AU](https://moneysmart.gov.au/financial-scams/investment-scams), HIGH). Documented individual losses **$690K** (82-yr-old) and **$1.7M** (Ontario) to Musk-deepfake scams ([AARP](https://www.aarp.org/money/scams-fraud/elon-musk-scams/), MEDIUM).

---

### 8. Romance scams (classic, non-investment) — `romance` (existing)

- **Canonical:** Online romance / confidence scam.
- **Aliases/variants:** Dating-app romance scam, widow/widower scam, **military-persona** scam, oil-rig/offshore-engineer scam, doctor/surgeon/UN-worker/peacekeeper persona, "sugar-daddy" advance-fee bait, "stranded traveler", inheritance-together hybrid. (Investment-pivot variant = pig-butchering #1.)
- **Channels:** Dating apps, Facebook/Instagram, Words-with-Friends/games, Christian/senior dating sites; migrates to WhatsApp/Google Chat/Hangouts/Telegram.
- **Target victims:** Lonely/isolated adults, **widowed/divorced, 50+ strongly represented in losses** (seniors lost **$584M** in 2025) ([HCSK](https://seniors.hcsk.org/romance-scam-against-seniors-how-to-spot-prevent-and-report-fraud/), MEDIUM); all genders.
- **Mechanism / script:** Attractive/sympathetic persona → intense love-bombing → "relationship" without ever meeting → contrived crisis (customs fee, medical emergency, stuck contract payment, travel to "finally meet") → repeated escalating money asks → new crises indefinitely.
- **Psychological levers:** Loneliness, attachment/love, sympathy, reciprocity, sunk cost, secrecy/shame, urgency (emergency framing).
- **Concrete indicators:** professes love fast; always a reason not to video/meet (or too-perfect deepfake call); story = military/oil-rig/overseas doctor; asks for **gift cards** (Steam/Apple/Google), crypto, wire, Zelle; "I'll pay you back"; wants to move off the dating app immediately.
- **Example messages:**
  - EN: *"My love, the ship's paymaster froze my account until I clear a customs charge. Can you send $500 in Steam cards? I'll repay double when I'm home to you. 😘"*
  - HE: *"אהובה שלי, אני על אסדת נפט ותקוע כי הבנק חסם לי את החשבון. תוכלי לשלוח לי כרטיסי Steam ב-500 ₪? אחזיר לך כפול כשאגיע אלייך ❤️"*
- **Risk tier:** CAUTION during love-bombing (no ask) → **DANGER** at first money/gift-card ask → CRITICAL if victim is mid-purchase.
- **2025-26 evolution:** FTC-cited **~$1.16B / ~55,600 reports / median ~$2,218** in 2025 ([Axios/FTC](https://www.axios.com/2026/02/13/valentines-day-romance-scam-ai-deepfake), MEDIUM); **63% rise** in romance-scam attempts reported by 340 FIs 2024→2025 ([TrustSphere](https://www.trustsphere.ai/post/pig-butchering-and-beyond-the-evolving-landscape-of-romance-and-investment-fraud), MEDIUM). AI: real-time **deepfake video calls**, AI voice notes, AI face photos; **~60% of 2025 romance-loss reports began on social media** ([Axios](https://www.axios.com/2026/02/13/valentines-day-romance-scam-ai-deepfake), MEDIUM). £17k Steam-card / deepfake oil-rig case ([DuckDuckGoose](https://www.duckduckgoose.ai/blog/how-deepfakes-fuel-romance-and-investment-fraud), MEDIUM).

---

### 9. Advance-fee 419 / "Nigerian prince" — `advance_fee_419` (existing)

- **Canonical:** Advance-fee fraud (419).
- **Aliases/variants:** Nigerian-prince/419, over-invoiced-contract, "trapped funds"/wealthy-benefactor, dying-widow bequest, fund-transfer partner, black-money/"wash" scam, hitman-extortion 419 variant.
- **Channels:** Email (classic), also SMS, WhatsApp, social DMs, dating-app hybrid.
- **Target victims:** Broad email/DM population; the credulous and the greedy; increasingly older users.
- **Mechanism / script:** Someone (official/banker/heir) needs help moving a large sum; you get a %; but first pay **fees/taxes/bribes/legal costs**; fees escalate; money never comes.
- **Psychological levers:** Greed, sympathy, authority, sunk cost, secrecy/urgency.
- **Concrete indicators:** unsolicited large-sum windfall; % cut for your "help"; upfront fees/taxes; wire/crypto/gift-card rails; secrecy; poor-then-formal register.
- **Example messages:**
  - EN: *"I am a bank director with an unclaimed $18.5M from a deceased client with your surname. Assist me and receive 40%. A small transfer-clearance fee applies first."*
  - HE: *"אני מנהל בבנק בחו״ל, יש חשבון נטוש של 18 מיליון דולר על שם משפחה כמו שלך. בעזרתך תקבל 40%. תחילה יש לשלם אגרת שחרור קטנה."*
- **Risk tier:** **DANGER**; CRITICAL at fee ask.
- **2025-26 evolution:** Same script, modern rails (crypto/gift cards), AI-polished multilingual copy erasing the classic "broken English" tell; migrating to WhatsApp/social DMs. ([Wikipedia](https://en.wikipedia.org/wiki/Advance-fee_scam), MEDIUM)

---

### 10. Inheritance / next-of-kin / unclaimed-funds — `inheritance_next_of_kin` (new; advance-fee sub-family)

- **Canonical:** Inheritance / unclaimed-estate advance-fee scam.
- **Aliases/variants:** Next-of-kin scam, unclaimed-funds/dormant-account scam, "distant relative left you an estate", fake-executor/probate scam, escheatment/"class-action payout" scam.
- **Channels:** Email, letter, SMS, WhatsApp; "law firm"/"executor"/"bank estate dept" personas.
- **Target victims:** General public (surname-matched), seniors especially.
- **Mechanism / script:** A phishing letter/email from a "lawyer/executor/bank" claims an unclaimed estate/insurance payout from an unknown relative; to receive it, pay **legal fees/taxes** and/or hand over **bank & ID details**.
- **Psychological levers:** Windfall greed, legitimacy (legalese, letterhead, fake court docs), urgency (deadline to claim), authority.
- **Concrete indicators:** unknown-relative windfall; upfront legal/tax fees; requests for bank/ID/KYC docs; official-looking attachments; wire/crypto payment.
- **Example messages:**
  - EN: *"Re: Estate of the late Mr. A. Katz. Our firm has traced you as sole next of kin to an unclaimed £2.3M. To release probate, remit the £1,850 estate-duty fee."*
  - HE: *"הנדון: עיזבון המנוח א׳ כ״ץ. משרדנו איתר אותך כיורש היחיד לעיזבון בלתי נתבע בסך 2.3 מיליון ליש״ט. לשחרור הצוואה יש להעביר אגרת עיזבון בסך 1,850 ליש״ט."*
- **Risk tier:** **DANGER**; CRITICAL at fee/KYC ask.
- **2025-26 evolution:** USPIS/AARP continue to flag inheritance scams as a persistent senior-targeting vector with modern crypto/wire rails and doc-forgery ([USPIS](https://www.uspis.gov/news/scam-article/inheritance-scams), HIGH; [AARP](https://www.aarp.org/money/scams-fraud/inheritance/), MEDIUM).

---

### 11. Lottery / prize / sweepstakes — `lottery_prize` (existing)

- **Canonical:** Lottery / prize / sweepstakes advance-fee scam.
- **Aliases/variants:** Foreign-lottery, "Microsoft/Coca-Cola/[brand] award", raffle/ballot win, "you've won a car/iPhone", prize-spin/wheel, publisher's-clearinghouse style.
- **Channels:** Email, SMS, WhatsApp, robocall, pop-up/prize-spin ad, social DM.
- **Target victims:** General public; seniors; non-native speakers.
- **Mechanism / script:** "You won" a lottery/prize you never entered; to release winnings, pay a **processing/tax/insurance/delivery fee** (or share bank/ID). No prize exists.
- **Psychological levers:** Windfall greed, excitement, urgency ("claim in 24h"), authority (brand names).
- **Concrete indicators:** win without entering; upfront fee/tax to "release"; brand-award framing; gift-card/wire/crypto/prepaid rails; personal-detail harvest.
- **Example messages:**
  - EN: *"CONGRATULATIONS! Your number won £950,000 in the 2026 Google Promo Draw. To claim, pay the £120 courier & insurance fee via voucher."*
  - HE: *"מזל טוב! המספר שלך זכה ב-950,000 ₪ בהגרלת גוגל 2026. לקבלת הפרס יש לשלם דמי משלוח וביטוח בסך 490 ₪ בשובר."*
- **Risk tier:** **DANGER**; CRITICAL at fee ask.
- **2025-26 evolution:** Blends with smishing and prize-spin ad funnels; AI-personalized; brand-impersonation landing pages.

---

### 12. Grant / loan-approval advance-fee — `loan_grant_advance` (existing)

- **Canonical:** Advance-fee loan / fake government-grant scam.
- **Aliases/variants:** "Guaranteed approval regardless of credit" loan, "free government/COVID/relief grant", debt-relief upfront-fee scam, credit-card-guarantee scam.
- **Channels:** SMS, email, social ads/DMs (esp. Facebook "grant winner" via hacked friend accounts), calls.
- **Target victims:** Credit-stressed, low-income, unemployed, small-business owners; students.
- **Mechanism / script:** Guaranteed loan/grant with no credit check → pay an **"application/processing/insurance/first-payment" fee** upfront → loan/grant never materializes. Facebook variant: a hacked "friend" says they got a free grant and tags an "agent".
- **Psychological levers:** Financial desperation, hope, authority (fake gov/lender), social proof (hacked-friend testimonial), urgency.
- **Concrete indicators:** guaranteed approval / no credit check; **upfront fee** for a loan/grant (legit lenders deduct from proceeds, never pre-charge); gift-card/wire/crypto fee; "free money" grant with a fee; contact via hacked friend.
- **Example messages:**
  - EN: *"You're pre-approved for a $10,000 loan — no credit check! Just pay the $199 insurance fee to release funds today."*
  - HE: *"אושרת מראש להלוואה של 40,000 ₪ — בלי בדיקת אשראי! רק לשלם דמי ביטוח 590 ₪ והכסף אצלך היום."*
- **Risk tier:** **DANGER**; CRITICAL at fee ask.
- **2025-26 evolution:** Heavy on social-ad and hacked-account "grant" funnels; crypto/gift-card fee rails ([MN AG](https://www.ag.state.mn.us/consumer/Publications/AdvanceFeeLoanSchemes.asp), HIGH).

---

### 13. Fake job offers / recruitment scams — `job_scam` (existing)

- **Canonical:** Employment/recruitment scam.
- **Aliases/variants:** Fake recruiter, "online assessor"/"remote position" scam, company-impersonation hiring, fake-check overpayment (equipment/onboarding), interview-on-Telegram scam, data-harvest "onboarding".
- **Channels:** SMS/WhatsApp/Telegram "job offer" texts, LinkedIn/Indeed lookalikes, email, social ads; interviews conducted entirely over chat.
- **Target victims:** Job-seekers, students, new grads, immigrants, WFH-seekers.
- **Mechanism / script:** Unsolicited "we're hiring, easy remote job, great pay"; fake recruiter posing as a known company; then either (a) upfront cost for "equipment/training/background check", (b) a **fake check** to buy equipment (overpayment → you wire back the difference → check bounces), or (c) **PII/bank harvest** via "onboarding forms". Often a gateway to task-scam (#14) or money-mule (#16).
- **Psychological levers:** Hope/need, authority (brand names), reciprocity, urgency ("start today"), flattery ("you're perfect for this").
- **Concrete indicators:** unsolicited job offer by text/WhatsApp; interview only on Telegram/chat; pay before you earn; overpayment check + "wire back the difference"; too-good pay for trivial work; free personal email domain; PII/bank-detail requests before hire.
- **Example messages:**
  - EN: *"Hi, this is Rachel from Amazon Talent. You're shortlisted for a remote data role, $35/hr, 3 hrs/day. Continue on Telegram @AmznHR2026 to onboard."*
  - HE: *"שלום, מדברת נועה מגיוס. יש לנו משרת דאטה מהבית, 120 ₪ לשעה, 3 שעות ביום. להמשך התהליך עברו לטלגרם @Jobs2026HR."*
- **Risk tier:** CAUTION at unsolicited offer → **DANGER** at pay-to-start / fake-check / PII ask.
- **2025-26 evolution:** Job/employment-scam losses **$90M (2020) → $501M (2024)** ([FTC](https://consumer.ftc.gov/all-scams/job-scams), HIGH); BBB job-scam reports **doubled YoY to 23,234**, median loss **~$2,300** ([ScamWatchHQ/BBB](https://scamwatchhq.com/task-scams-gamified-job-fraud-bbb-2026/), MEDIUM). FTC: "that job offer text is probably a scam" ([FTC](https://consumer.ftc.gov/consumer-alerts/2026/04/job-offer-text-probably-scam), HIGH).

---

### 14. Task scams / "like-and-earn" / gig scams — `task_scam` (new; fastest-growing 2025-26)

- **Canonical:** Task-based job scam (gamified deposit fraud).
- **Aliases/variants:** "Like-and-earn", app-rating/review tasks, "video-liking job", "product-boosting/optimization" tasks, "commission" app, "welcome bonus" task platform, hybrid-crypto task scam.
- **Channels:** Unsolicited WhatsApp/Telegram/SMS; social ads; auto-messaging bots that then push victims into a Telegram "work group".
- **Target victims:** WFH/side-gig seekers, students, homemakers, low-income, immigrants; global and Israeli.
- **Mechanism / script:** "Do simple tasks (like videos, rate products, submit reviews) for commission." A dashboard shows accumulating "earnings"; a **small first withdrawal is allowed** (bait). Then "combination/premium tasks" require the worker to **deposit their own money ("recharge/top-up/unlock") to continue and withdraw** — the deposits escalate, earnings are never withdrawable. Money flows the wrong way.
- **Psychological levers:** Easy-money hope, early-win reinforcement (variable reward/gamification), sunk cost, group social proof (shill "colleagues"), urgency ("finish tasks before reset").
- **Concrete indicators:** unsolicited "easy remote task job"; pay/recharge to unlock earnings or higher tasks; crypto (USDT) top-ups; a task "app"/site; fake earnings dashboard; shill group cheering payouts; "VIP task tier".
- **Example messages:**
  - EN: *"Part-time online job! Like TikTok videos, earn $3 each, $200+/day. No experience. Reply to start 👉 [wa.me link]"*
  - EN (the ask): *"Your account is negative on this combo task. Recharge 800 USDT to complete it and withdraw your $1,240 balance."*
  - HE: *"עבודה מהבית! לתת לייקים לסרטונים, 12 ₪ לכל אחד, 700+ ₪ ביום. בלי ניסיון. לפרטים 👉 [קישור וואטסאפ]"*
  - HE (the ask): *"החשבון שלך במינוס במשימה המשולבת. יש להטעין 2,900 ₪ ב-USDT כדי להשלים ולמשוך את היתרה של 4,300 ₪."*
- **Risk tier:** CAUTION at the unsolicited "task job" offer → **DANGER** the instant any deposit/recharge is required → CRITICAL mid-top-up.
- **2025-26 evolution:** **Fastest-growing employment scam** — task scams grew **~400% in 2024** and **doubled again** into 2025-26 ([FTC](https://consumer.ftc.gov/consumer-alerts/2025/08/how-spot-avoid-task-scams), HIGH; [Trend Micro](https://www.trendmicro.com/vinfo/us/security/news/cybercrime-and-digital-threats/unmasking-task-scams-to-prevent-financial-fallout-from-fraud), HIGH). WhatsApp+OpenAI disrupted a Cambodia-run task-scam network (auto-messages → Telegram → fake TikTok-liking tasks) in H1-2025 ([xpert.digital](https://xpert.digital/en/task-scam/), MEDIUM). Israeli ISOC guidance: *"you don't pay to work, and you don't pay to get paid."* ([ISOC IL](https://www.isoc.org.il/digital-literacy/online-safety-guides/job-scams), MEDIUM).

---

### 15. Mystery-shopper / secret-shopper (fake-check overpayment) — `mystery_shopper` (new; job-scam sub-family)

- **Canonical:** Mystery/secret-shopper scam.
- **Aliases/variants:** "Evaluate money-transfer services" scam, secret-shopper fake-check scam, "test our gift-card kiosk" variant.
- **Channels:** Email, SMS, social; mailed fake check/"first assignment".
- **Target victims:** Side-income seekers, retirees, students.
- **Mechanism / script:** Hired as a "mystery shopper"; sent a **fake check** to deposit; instructed to keep a fee and **evaluate a money-transfer/gift-card service by sending the rest** (to the scammer); check bounces days later; victim owes the bank.
- **Psychological levers:** Legit-job framing, authority (fake "assignment"), urgency (deadline to complete), the tangible "check in hand" illusion.
- **Concrete indicators:** deposit-a-check-then-send-money-onward; "evaluate Western Union/MoneyGram/gift-card kiosk by buying/sending"; keep-a-fee structure; overpayment; pressure to act before check clears.
- **Example messages:**
  - EN: *"Assignment #1: Deposit the enclosed $1,980 check, keep $300 as your fee, and evaluate our partner by wiring $1,680 via MoneyGram. Report the service rating."*
  - HE: *"משימה מס׳ 1: הפקד את ההמחאה המצורפת ע״ס 1,980 ₪, שמור 300 ₪ כשכר, והערך את שירות ההעברה שלנו ע״י שליחת 1,680 ₪. דווח על חוויית השירות."*
- **Risk tier:** **DANGER**; CRITICAL when the check is deposited / money sent onward.
- **2025-26 evolution:** Longstanding FTC "money-making opportunity" pattern, now blended with gift-card evaluation tasks ([FTC](https://consumer.ftc.gov/all-scams/money-making-opportunity-scams), HIGH).

---

### 16. Reshipping / money-mule recruitment — `money_mule_reshipping` (new; job-scam sub-family)

- **Canonical:** Reshipping ("repackaging") scam & money-mule recruitment.
- **Aliases/variants:** "Delivery operations specialist"/"quality control manager"/"logistics coordinator" reshipping job, "package-forwarding agent", "payment-processing agent"/"financial-transaction manager" money-mule job, romance-mule (recruited via romance/pig-butchering).
- **Channels:** Fake job boards, WhatsApp/Telegram, romance-scam recruitment, social ads.
- **Target victims:** WFH-seekers, new immigrants, students, romance-scam victims (recruited unknowingly).
- **Mechanism / script:** (Reshipping) "Receive parcels at home, repackage, forward to a new address" — the goods were bought with stolen cards; victim is the laundering hop, often never paid, and exposed to criminal liability. (Money-mule) "Receive payments into your bank/crypto wallet, forward minus a fee" — laundering stolen funds through the victim's account.
- **Psychological levers:** Job-need, fancy title/legitimacy, trust (esp. via romance), reciprocity, normalization ("everyone does this").
- **Concrete indicators:** job = receive & forward parcels **or** receive & forward money/crypto; use your own bank/wallet to "process payments"; reship to overseas addresses; paid a % to move money; no real employer verification; romance partner asks to route money "through" you.
- **Example messages:**
  - EN: *"Logistics role, work from home: receive packages, verify contents, re-label, and ship to the address we send. $2,500/mo + per-parcel bonus."*
  - EN (mule): *"As our payment agent, receive client transfers to your account, keep 10%, and forward the rest in USDT. Fast weekly pay!"*
  - HE: *"תפקיד לוגיסטיקה מהבית: לקבל חבילות, לבדוק תכולה, למען מחדש ולשלוח לכתובת שנעביר. 9,000 ₪ בחודש + בונוס לחבילה."*
  - HE (mule): *"כנציג תשלומים שלנו, תקבל העברות מלקוחות לחשבונך, תשמור 10% ותעביר את השאר ב-USDT. תשלום שבועי מהיר!"*
- **Risk tier:** **DANGER** (also a *legal-exposure* warning for the user, not just financial). CRITICAL once the victim's account/wallet is actively used.
- **2025-26 evolution:** Tightly coupled to compound-scam laundering and pig-butchering victim recruitment; FTC flags reshipping under job scams ([FTC](https://consumer.ftc.gov/all-scams/job-scams), HIGH). Note engine nuance: the victim may not *lose* money directly but becomes a criminal conduit — verdict copy should warn about laundering/legal risk.

---

## Israel / Hebrew locale notes (load-bearing for EN+HE app)

- **Channel skew:** Israel is WhatsApp- and Telegram-saturated; most HE-targeted cons here run on WhatsApp/Telegram first, not email. Weight `tactic:platform_switch` and messaging-app context accordingly.
- **Payment rails:** Add **Bit** and **PayBox** (Israeli P2P) alongside Zelle/Venmo; crypto asks often reference Israeli exchanges/OTC. ([TheMarker](https://www.themarker.com/markets/2025-06-22/ty-article/.premium/00000197-930a-df86-a9f7-930e17490000), MEDIUM)
- **Institutional impersonation for HE trust-building:** "financial advisor / יועץ פיננסי", Israeli banks, and (for hybrids) Bituach Leumi / רשות ניירות ערך (ISA) framing. The existing `il_bituach_leumi`, `il_police_fine`, `il_post`, `il_marketplace` families are gov/impersonation-side; this domain's HE overlay is mainly **investment (forex/crypto), romance, and task/employment**.
- **Israel as production hub (context, not consumer-targeting):** boiler-room forex/CFD/crypto operations with Israeli founders/managers persist offshore; the notorious hacker "The Analyzer" (Ehud Tenenbaum) was arrested May 2025 tied to a forex/crypto fraud org running **~20 call centers / 700+ fake "financial advisors"** ([Posta HE](https://posta.co.il/article/54456-3/), MEDIUM). Useful for corpus realism (fake-advisor scripts) even though victims are largely abroad.
- **2025 Israeli consumer crypto-fraud cases:** multiple indictments — e.g. **NIS ~20–25M** crypto-fraud rings; a family lost **~NIS 14.8M** in ETH; address-poisoning thefts rising ([Israel Hayom](https://www.israelhayom.co.il/news/crime/article/19261281), MEDIUM; [Davar](https://www.davar1.co.il/602301/), MEDIUM; [MoneyPlan](https://moneyplan.co.il/הונאת-הרעלת-כתובות-בקריפטו/), MEDIUM).
- **HE task-scam framing:** the canonical Israeli consumer-education line is *"לא משלמים כדי לעבוד, ולא משלמים כדי לקבל שכר"* ("you don't pay to work, and you don't pay to get paid") — good HE verdict copy for #13/#14 ([ISOC IL](https://www.isoc.org.il/digital-literacy/online-safety-guides/job-scams), MEDIUM).

---

## Detection-engine notes (for the planner / `fraud_taxonomy.py`)

1. **Score the arc, not the message.** Pig-butchering (#1), romance (#8), boiler-room (#4) and task scams (#14) are multi-message. `conversation.py` (`TRACKER`) should raise cumulative risk across: platform-switch → wealth/mentor talk → platform link → first deposit → pay-to-withdraw. A single "hi, wrong number" is CAUTION at most; the *sequence* is DANGER.
2. **The reverse-flow rule is the highest-precision single heuristic** in this domain: *pay-to-withdraw / recharge-to-unlock / fee-to-release* ⇒ near-certain DANGER/CRITICAL across families #1, #2, #3, #4, #9, #10, #11, #12, #14. Consider a dedicated `tactic:pay_to_withdraw` signal with high weight.
3. **Deepfake/AI can no longer be a "safe" signal.** A fluent multilingual chat or a live video call must not *lower* risk. If anything, "too perfect + investment/relationship ask" is corroborating.
4. **Recovery scams need the prior-victim heuristic:** *unsolicited offer to recover lost funds + any upfront fee = automatic DANGER.* Cheap, high-precision.
5. **Guaranteed/% returns and "VIP signals group"** are already in the taxonomy regexes; keep them but avoid over-firing on legitimate finance chatter (FPR budget) — require corroboration (platform-switch, a link, a payment rail, or an unsolicited-contact context) before DANGER.
6. **HE parity:** every regex/keyword above needs a Hebrew counterpart plus Bit/PayBox rails; normalize RTL/mixed-script per `normalize.py`.
7. **Money-mule verdict copy** should warn about *legal* exposure (laundering), not only financial loss — a distinct action string.

---

## Coverage Checklist (flat list of every family covered)

| # | Family ID | Canonical name | Category | Status vs taxonomy |
|---|-----------|----------------|----------|--------------------|
| 1 | `pig_butchering` | Pig-butchering / romance baiting (sha zhu pan) | investment/romance | existing |
| 2 | `crypto_investment_platform` | Crypto investment scam — fake exchange/app/trading platform | investment | new |
| 3 | `recovery_scam` | Recovery / "fund recovery" re-victimization scam | investment | existing |
| 4 | `forex_binary_options` | Forex / binary-options / CFD / precious-metals boiler room | investment | new |
| 5 | `stock_pump_dump` | VIP stock group / pump-and-dump / ramp-and-dump / fake advisor | investment | new (partial regex exists under `investment_ponzi`) |
| 6 | `investment_ponzi` | Ponzi / HYIP / MLM-style investment fraud | investment | existing |
| 7 | `celeb_endorsement` | Celebrity-endorsement / fake-news investment (Elon Musk / Quantum AI) | investment | existing |
| 7b | `crypto_giveaway` | Crypto "giveaway" / "double your crypto" / seed-phrase drainer | investment | existing |
| 8 | `romance` | Romance scam (dating / widow / military / oil-rig / doctor persona) | romance | existing |
| 9 | `advance_fee_419` | Advance-fee 419 / "Nigerian prince" | advance_fee | existing |
| 10 | `inheritance_next_of_kin` | Inheritance / next-of-kin / unclaimed-funds | advance_fee | new |
| 11 | `lottery_prize` | Lottery / prize / sweepstakes | advance_fee | existing |
| 12 | `loan_grant_advance` | Grant / loan-approval advance-fee | advance_fee | existing |
| 13 | `job_scam` | Fake job offers / recruitment scams | employment | existing |
| 14 | `task_scam` | Task / "like-and-earn" / gig scams | employment | new |
| 15 | `mystery_shopper` | Mystery-shopper / fake-check overpayment | employment | new |
| 16 | `money_mule_reshipping` | Reshipping / money-mule recruitment | employment | new |

**Total: 16 families (17 rows incl. `crypto_giveaway` sub-family).** New IDs proposed: `crypto_investment_platform`, `forex_binary_options`, `stock_pump_dump`, `inheritance_next_of_kin`, `task_scam`, `mystery_shopper`, `money_mule_reshipping` (7 new).

---

## Sources (grouped by confidence)

### Primary / HIGH
- FBI IC3 — Cryptocurrency Investment Fraud: https://www.fbi.gov/how-we-can-help-you/victim-services/national-crimes-and-victim-resources/cryptocurrency-investment-fraud
- INTERPOL — "romance baiting" terminology & mechanism: https://www.interpol.int/en/News-and-Events/News/2024/INTERPOL-urges-end-to-Pig-Butchering-term-cites-harm-to-online-victims
- FTC — Job scams: https://consumer.ftc.gov/all-scams/job-scams ; Task scams: https://consumer.ftc.gov/consumer-alerts/2025/08/how-spot-avoid-task-scams ; Money-making-opportunity scams: https://consumer.ftc.gov/all-scams/money-making-opportunity-scams ; Job-offer-text alert: https://consumer.ftc.gov/consumer-alerts/2026/04/job-offer-text-probably-scam
- SEC / Investor.gov — group-chat investment scams & relationship-investment scams: https://www.investor.gov/introduction-investing/general-resources/news-alerts/alerts-bulletins/investor-alerts/gateway-to-investment-scams
- NASAA — crypto recovery-room scams advisory: https://www.nasaa.org/78036/informed-investor-advisory-crypto-recovery-room-scams/
- Canadian Securities Administrators — ramp-and-dump alert: https://www.securities-administrators.ca/news/investor-alert-ramp-and-dump-scams-surge-as-fraudulent-investment-groups-target-unsuspecting-investors/
- WA DFI — WhatsApp RIA-impersonation alert: https://dfi.wa.gov/consumer/alerts/whatsapp-groups-impersonating-registered-investment-advisor-firms-appears-be
- Moneysmart AU (ASIC) — investment & crypto scams: https://moneysmart.gov.au/financial-scams/investment-scams , https://moneysmart.gov.au/financial-scams/crypto-scams
- Times of Israel — binary-options fraud coverage: https://www.timesofisrael.com/13-sickening-truths-about-israels-huge-binary-options-fraud/ , https://www.timesofisrael.com/israeli-run-scam-in-kyiv-shows-how-binary-options-industry-has-mutated/
- USPIS — inheritance scams: https://www.uspis.gov/news/scam-article/inheritance-scams
- MN AG — advance-fee loan schemes: https://www.ag.state.mn.us/consumer/Publications/AdvanceFeeLoanSchemes.asp
- PBS/UN — SE-Asia scam-compound scale: https://www.pbs.org/newshour/world/why-southeast-asias-online-scam-industry-is-so-hard-to-shut-down
- Finance Magnates — fake-Musk/regulator warnings; WhatsApp "professors": https://www.financemagnates.com/forex/dont-trust-fake-elon-musk-encouraging-you-to-invest-warns-regulator/ , https://www.tradingview.com/news/financemagnates:0d404919f094b:0-how-professors-on-whatsapp-defrauded-investors-of-14-million/

### Secondary / MEDIUM
- Chainalysis figures via WebProNews (2025 pig-butchering): https://www.webpronews.com/pig-butcherings-billions-inside-cryptos-deadliest-scam-wave-of-2025/
- Forbes/FBI 2025 crypto report: https://www.forbes.com/sites/digital-assets/2025/04/25/crypto-scams-pig-butchering-and-cybercrimes-from-the-new-fbi-report/
- Coincub/IC3 recovery-scam stats: https://coincub.com/blog/recovery-scams-crypto/ ; GlobalLedger recovery mechanics: https://blog.globalledger.io/research-investigations/asset-recovery-scams
- Axios/FTC romance 2025: https://www.axios.com/2026/02/13/valentines-day-romance-scam-ai-deepfake ; HCSK seniors: https://seniors.hcsk.org/romance-scam-against-seniors-how-to-spot-prevent-and-report-fraud/
- Crystal Intelligence (AI romance 2026): https://crystalintelligence.com/thought-leadership/crypto-romance-scams-in-2026-ai-and-the-new-threat/ ; CETaS/Turing: https://cetas.turing.ac.uk/publications/automating-deception-ais-evolving-role-romance-fraud ; DuckDuckGoose: https://www.duckduckgoose.ai/blog/how-deepfakes-fuel-romance-and-investment-fraud
- Norton AI/deepfakes 2025: https://us.norton.com/blog/online-scams/top-5-ai-and-deepfakes-2025 ; AARP Musk scams: https://www.aarp.org/money/scams-fraud/elon-musk-scams/ ; Optimusk (Sensity figures): https://optimusk.blog/blog/elon-musk-crypto-casino-scam/
- Bloomberg pump-and-dump/Nasdaq: https://www.bloomberg.com/graphics/2026-wall-street-apparent-pump-and-dump-investor-scam/
- ScamWatchHQ (Israel scams; BBB task-scam): https://scamwatchhq.com/israel-scams-2026-high-tech-fraud-binary-options-legacy/ , https://scamwatchhq.com/task-scams-gamified-job-fraud-bbb-2026/
- Trend Micro task scams: https://www.trendmicro.com/vinfo/us/security/news/cybercrime-and-digital-threats/unmasking-task-scams-to-prevent-financial-fallout-from-fraud
- TrustSphere (romance+investment landscape): https://www.trustsphere.ai/post/pig-butchering-and-beyond-the-evolving-landscape-of-romance-and-investment-fraud
- Hebrew press: Israel Hayom https://www.israelhayom.co.il/news/crime/article/19261281 ; Maariv https://www.maariv.co.il/news/law/article-1198154 ; Davar https://www.davar1.co.il/602301/ ; Posta https://posta.co.il/article/54456-3/ ; TheMarker https://www.themarker.com/markets/2025-06-22/ty-article/.premium/00000197-930a-df86-a9f7-930e17490000 ; MoneyPlan https://moneyplan.co.il/הונאת-הרעלת-כתובות-בקריפטו/ ; ISOC IL https://www.isoc.org.il/digital-literacy/online-safety-guides/job-scams ; xpert.digital https://xpert.digital/en/task-scam/

### Reference / MEDIUM-LOW (background)
- Wikipedia — Pig butchering scam: https://en.wikipedia.org/wiki/Pig_butchering_scam ; Advance-fee scam: https://en.wikipedia.org/wiki/Advance-fee_scam ; Scam centers in Cambodia: https://en.wikipedia.org/wiki/Scam_centers_in_Cambodia

---

## Confidence & freshness metadata

- **Structural claims** (mechanisms, scripts, channels, levers, indicators): **HIGH** — corroborated across official + industry sources and internally consistent.
- **Headline statistics**: **MEDIUM** — several 2025-26 dollar figures were reached via AI-summarized search rather than the original PDFs; exact numbers are directional and several are annual-figure approximations. Re-pull primary FBI/IC3 2025 Internet Crime Report and FTC 2025 Data Book before quoting any figure to end users (honesty constraint).
- **Example messages**: illustrative corpus specimens (synthesized), not verbatim victim quotes.
- **Valid until:** ~2026-08-20 for statistics (fast-moving); ~2027-01 for taxonomy/mechanics (stable). Deepfake/AI tactics evolve fastest — re-check quarterly.
