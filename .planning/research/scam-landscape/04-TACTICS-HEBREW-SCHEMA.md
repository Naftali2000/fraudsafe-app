# Cross-Cutting Layer: Tactics/Psychology, Israel/Hebrew Landscape, Detection Indicators & Taxonomy Schema

**Researched:** 2026-07-20
**Domain:** Manipulation-tactic taxonomy · Israel/Hebrew scam landscape · machine-detectable indicators · single-source YAML schema design
**Scope owner:** FraudSafe cross-family layer (feeds `backend/detection/fraud_taxonomy.py`, `engine.py`, `normalize.py`, `backend/schema.py`)
**Overall confidence:** HIGH for the Israel landscape and detection indicators (grounded in 2025–2026 National Cyber Directorate + FTC primary data and current Israeli press); HIGH for schema design (builds directly on the mapped codebase + `.planning/research/ARCHITECTURE.md` SSOT pattern); MEDIUM for a few single-vendor statistics (flagged inline).

---

## Executive Summary

FraudSafe already carries a strong cross-cutting layer: 8 Cialdini-style `TACTIC_SIGNALS`, 10 `PAYMENT_RAILS`, ~46 fraud families (several already Israel-specific), and an anti-evasion `normalize.py` that strips homoglyphs, zero-width characters, leetspeak and **bidi RTL-override characters**. This research maps what a *state-of-the-art 2026* cross-family layer needs on top of that, and — critically — where the Israeli/Hebrew coverage has empirically-important holes.

The headline findings the planner should act on:

1. **Biggest Israel-specific gap: there is no Israeli-toll / Highway-6 (Kvish 6 / כביש 6) family, yet Kvish 6 is the single most-impersonated brand in Israeli phishing — 19.5% of all impersonations in 2025**, ahead of banks+credit (12%), Israel Post (10%) and the Tax Authority (3.25%), per the National Cyber Directorate's 119 center ([Israel Hayom, 2025](https://www.israelhayom.co.il/business/consumers/article/19936394); [mako/N12](https://www.mako.co.il/nexter-news/Article-0e0541aa5257c91027.htm)). The generic `toll_fine` family only matches foreign brands (E-ZPass, DMV, FasTrak, SunPass) and cannot fire on the Hebrew Kvish 6 wave. **This is the top recommended addition.**

2. **The single most-cited Israeli detection tell is not encoded anywhere: "the link doesn't end in `.il` / `.gov.il`."** Every Israeli authority and bank repeats it (Bituach Leumi, Tax Authority, Israel Post, banks). `url_intel.py` flags *bad* TLDs (`.top`, `.xyz`) but has no positive **`.il`/`.gov.il` trust anchor** — so a message claiming to be דואר ישראל / רשות המסים / כביש 6 with a non-`.il` link gets no Israel-specific boost. Adding this cross-cutting indicator strengthens *every* Israeli impersonation family at once.

3. **The tactic vocabulary is missing 5 of the 12 levers** in scope — `social_proof`, `reciprocity`, `sunk_cost`, `isolation`, `love_bombing` — which are exactly the long-con / romance / pig-butchering levers that FraudSafe's `conversation.py` arc-tracker is built to catch. Sunk-cost in particular is the documented core of pig-butchering ([Oxford Journal of Cybersecurity, 2025](https://academic.oup.com/cybersecurity/article/12/1/tyag003/8449214)) and has no representation today.

Secondary but high-value: no dedicated **רשות המסים (Tax Authority)** Hebrew family (distinct from the National-Insurance `il_bituach_leumi` already present); thin **bank coverage** (`_BRANDS` has only `leumi`/`hapoalim` — missing Discount, Mizrahi-Tefahot, FIBI, and the credit-card issuers Isracard/Max/Cal); no awareness of **SMS sender-ID spoofing / thread-injection** (Israeli "דואר ישראל" texts thread with legitimate ones); and `normalize.py` lacks **Hebrew final-form and Hebrew↔Latin transliteration** handling (though niqqud is already stripped by its NFKD+combining filter).

---

## Part 1 — Tactics & Psychology Taxonomy (reusable cross-family vocabulary)

Manipulation levers are scored **independently of family** (see `TACTIC_SIGNALS` in `fraud_taxonomy.py` and the `_TACTICS` loop in `engine.py`), so one vocabulary attaches to every family. Below is the full 12-lever set. The **Status** column reconciles each against the current code so the planner sees exactly what to add.

Grounding: Cialdini's principles of influence (reciprocity, commitment/consistency, social proof, authority, liking, scarcity — the field-standard framework, training-grounded, HIGH) plus current scam-psychology reporting ([The Conversation, "How scammers use psychology"](https://theconversation.com/how-scammers-use-psychology-to-create-some-of-the-most-convincing-internet-cons-and-what-to-watch-out-for-207759), MEDIUM; [Psychology Today, "Why pig butchering is on the rise"](https://www.psychologytoday.com/us/blog/the-fraud-crisis/202306/pig-butchering-and-other-scams-on-the-rise), MEDIUM; [Oxford Journal of Cybersecurity 2025](https://academic.oup.com/cybersecurity/article/12/1/tyag003/8449214), HIGH; [USENIX SOUPS 2025, pig-butchering lifecycle](https://www.usenix.org/system/files/soups2025-oak-butchering.pdf), HIGH).

| Lever | Definition | How it appears in a message | Machine-detectable signal | Status in code |
|-------|------------|-----------------------------|---------------------------|----------------|
| **urgency / time-pressure** | Compress the victim's decision window so System-2 reasoning never engages | "act now", "within 24h", "expires today", "account will be suspended", HE: "מיידי", "היום בלבד", "תוך 24 שעות" | urgency keyword class near a call-to-action; time-window regex; money+deadline co-occurrence (`struct:money_urgency`) | ✅ `urgency` (w=0.28) |
| **authority impersonation** | Borrow a trusted institution's standing to compel compliance | "official", "police", "IRS/tax office", "your bank's fraud team", HE: "רשמי", "משטרה", "רשות המסים" | authority-name lexicon; sender brand-in-name vs domain mismatch (`sender:brand_mismatch`) | ✅ `authority` (w=0.22) |
| **fear / threat** | Trigger loss/punishment aversion to override judgement | "arrest warrant", "account frozen", "lawsuit", "deportation", HE: "צו מעצר", "החשבון יוקפא", "עיקול", "הוצאה לפועל" | threat lexicon; threat + payment-rail co-occurrence | ✅ `fear` (w=0.24) |
| **secrecy ("don't tell anyone")** | Keep the victim from the one conversation that would break the spell | "don't tell the bank/teller", "keep this between us", "stay on the line", HE: "אל תספר לבנק", "תישאר על הקו" | secrecy lexicon; the phantom-hacker coaching regex ("if the teller asks, say…") already in `safe_account` | ✅ `secrecy` (w=0.30) |
| **scarcity** | Manufacture limited supply/opportunity to rush the choice | "only 3 left", "exclusive", "selected few", "while stocks last", HE: "מוגבל", "בלעדי", "נבחרת" | scarcity lexicon; combines with reward/urgency | ✅ `scarcity` (w=0.18) |
| **reward / greed hook** | Dangle an unearned gain to pull the victim in | "you've won", "refund waiting", "inheritance", "free iPhone", HE: "זכית", "החזר ממתין", "ירושה" | reward lexicon; reward without prior relationship | ✅ `reward` (w=0.20) — *not in the brief's 12 but a valid, retained lever* |
| **trust-building / grooming** | Build false intimacy/credibility *before* the ask (long-con foundation) | "my dear", "we have a connection", "trust me", warm daily contact with no ask yet | trust lexicon; **arc-level**: many benign messages from one sender then a pivot (`conversation.py`) | ✅ `trust_build` (w=0.18) |
| **platform-switch** | Move the victim off a platform that could warn/ban, onto WhatsApp/Telegram | "message me on WhatsApp/Telegram", HE: "תכתוב לי בוואטסאפ", "נמשיך בטלגרם" | app-name + move-verb regex (EN+HE already present) | ✅ `platform_switch` (w=0.30) |
| **social proof** | "Everyone's doing it / already profiting" to normalize the ask | "join our VIP group, members earn daily", fake testimonials/screenshots of others' "profits", HE: "כולם כבר מרוויחים", "קבוצת VIP" | testimonial/group-invite lexicon; screenshot-of-profit (vision tier); co-occurs with investment families | ❌ **MISSING** |
| **reciprocity** | Give a small "gift"/favour so the victim feels obliged to give back | "I sent you a small bonus", a fake initial "profit" withdrawal that works, "I helped you, now help me" | small-inbound-value then request pattern; first withdrawal "succeeds" then deposit ask | ❌ **MISSING** |
| **sunk-cost** | Exploit prior commitment so the victim keeps paying to "not lose" what's in | "add a little more to unlock your withdrawal", "one more fee and you get it all back" | **arc-level**: escalating deposit requests after prior deposits; "deposit to withdraw" / "top-up to unlock" (partly in `task_scam`, `pig_butchering`) | ❌ **MISSING as a tactic** (fragments exist in family patterns) |
| **isolation** | Cut the victim off from people who'd spot the scam | "don't discuss this with family", monopolizing attention, "they won't understand us" | isolation lexicon (overlaps secrecy); arc-level contact-frequency | ❌ **MISSING** (partially subsumed by `secrecy`) |
| **love-bombing** | Overwhelm with affection/attention early to accelerate attachment (romance/pig-butchering) | rapid "I love you", "soulmate", constant messaging within days, future-faking | intensity+velocity of affection lexicon early in an arc; overlaps `trust_build` | ❌ **MISSING** (partially subsumed by `trust_build`) |

### Recommendations for Part 1

- **Add 5 tactic ids**: `social_proof`, `reciprocity`, `sunk_cost`, `isolation`, `love_bombing`, each with a regex (EN+HE), a weight, and an EN/HE evidence pair — the same shape as existing `TACTIC_SIGNALS` entries. Keep `reward` (it is a real lever even though the brief lists 12 others).
- **Two of the new levers are inherently arc-level, not single-message**: `sunk_cost` and `isolation` (and much of `love_bombing`) only become visible across a sender's message history. These belong primarily in `conversation.py`'s arc scoring, exposed as `conversation:sunk_cost` / `conversation:isolation` signals, with a *weak* single-message keyword fallback in `TACTIC_SIGNALS`. This mirrors how `trust_build` is deliberately capped by `_damp_false_positives` until a hook appears.
- **Model overlap explicitly**: `isolation ⊃ secrecy` and `love_bombing ⊃ trust_build`. To avoid double-counting in the noisy-OR fusion, treat the finer levers as *specializations* that, when they fire, *replace* (not stack on) the coarser one. Document this in the schema so the compiler can encode a `supersedes:` hint.

---

## Part 2 — Israel / Hebrew-Specific Landscape (critical: the product is bilingual)

### 2.1 The empirical shape of Israeli scams (2025), authoritative sources

The Israel National Cyber Directorate (מערך הסייבר הלאומי) "119" hotline published 2025 figures — the best primary Israeli dataset available (**HIGH**; [Israel Hayom, "31,000 fake messages"](https://www.israelhayom.co.il/business/consumers/article/19936394); [mako/N12, "Kvish 6 at the top: the most-impersonated bodies"](https://www.mako.co.il/nexter-news/Article-0e0541aa5257c91027.htm)):

| 119-center metric, 2025 | Value | YoY |
|---|---|---|
| Total reports to center 119 | ~26,500 | +55% |
| Phishing reports (most common type) | ~13,700 | +35% |
| Phishing attacks handled/blocked | 31,657 | ~7× |
| Intimidation / extortion attempts | 3,404 | +170% |
| Email / social-account breach attempts | 2,931 | −45% |
| Avg. time to block a malicious link | ~6 hours | — |

**Most-impersonated entities in Israeli phishing (2025), ranked** — the single most important table for prioritizing Israeli families:

| Rank | Impersonated brand | Share | Current FraudSafe coverage |
|------|--------------------|-------|----------------------------|
| **1** | **כביש 6 / Highway 6 (toll)** | **19.5%** | ❌ **none** (generic `toll_fine` is foreign-brand only) |
| 2 | Banks + credit-card companies | 12% | ⚠️ partial (`phishing_bank`, `safe_account` have HE; but `_BRANDS`=leumi/hapoalim only) |
| 3 | דואר ישראל / Israel Post | 10% | ✅ `il_post` |
| 4 | רשות המסים / Tax Authority | 3.25% | ❌ **none** (only National-Insurance `il_bituach_leumi`; `gov_impersonation_tax` is IRS/HMRC) |
| 5 | אל על / El Al | 3% | ❌ none (loyalty/airline app impersonation, EN-only `loyalty_points`) |

Corroborating scale (**MEDIUM**, single-vendor / aggregator figures): Guardio reported a **604% rise** in fake/phishing messages in Israel since early 2025 ([ICE](https://www.ice.co.il/social/news/article/1060734); [Maariv](https://www.maariv.co.il/economy/tech/article-1220520)). A market overview reports **42% of Israelis** targeted by online scams/phishing and **22.7%** receiving trusted-brand impersonation phishing, with the National Cyber Directorate logging **~250 deepfake reports/year** and individual deepfake losses of **₪150,000–250,000** ([ScamWatchHQ, Israel 2026](https://scamwatchhq.com/israel-scams-2026-high-tech-fraud-binary-options-legacy/)).

### 2.2 Local brand inventory the taxonomy should know

- **Banks:** Leumi (לאומי), Hapoalim (הפועלים), Discount (דיסקונט), Mizrahi-Tefahot (מזרחי טפחות), First International/FIBI (הבינלאומי), Bank Yahav (בנק יהב), Bank of Jerusalem (בנק ירושלים), Otsar Ha-Hayal, Mercantile. `_BRANDS` currently has only `leumi`, `hapoalim`.
- **Credit-card issuers:** Isracard (ישראכרט), Max (מקס, formerly Leumi Card), Cal / CAL (כאל / כרטיסי אשראי לישראל). None present.
- **Payment apps (Israeli P2P rail):** **Bit (ביט,** Bank Hapoalim, ~90% of the market**)** and **PayBox (פייבוקס,** Bank Discount**)** — together ~₪26B/yr in transfers ([Calcalist](https://www.calcalist.co.il/investing/article/hjeo0lf80); [Globes](https://www.globes.co.il/news/article.aspx?did=1001482718); [Ynet](https://www.ynet.co.il/economy/article/bjyfc5s8t)). Already matched in the `p2p_app` rail (Hebrew `ביט` with prefix handling; `paybox`). ✅
- **Postal / parcel:** דואר ישראל (Israel Post). Legit tracking number = **13 consecutive alphanumerics, no spaces/symbols** ([ESET Israel](https://www.eset.com/il/blog/home/scams/israel-post-aug-21/); [mako](https://www.mako.co.il/nexter-news/Article-69b82e3796c2971026.htm)).
- **Government bodies:** ביטוח לאומי (National Insurance / Bituach Leumi), רשות המסים / מס הכנסה (Tax Authority / Income Tax), משטרת ישראל (Police), קופות חולים (HMOs: Clalit כללית, Maccabi מכבי, Meuhedet מאוחדת, Leumit לאומית).
- **Toll / mobility:** **כביש 6 (Highway 6 / Derech Eretz),** מנהרות הכרמל (Carmel Tunnels), Pango (פנגו) / Cellopark parking.
- **Airline / loyalty:** אל על (El Al) and a benefits-app impersonation wave ([mako](https://www.mako.co.il/nexter-news/Article-02aa4e42f99cd91027.htm)).

### 2.3 Real Hebrew example messages with English glosses

Sourcing note (honesty): where a source quotes a scam **verbatim**, it is marked *[verbatim]*; where sources describe the elements (amount, wording, threat) but not a full string, the example is a **representative reconstruction** from those reported elements, marked *[reconstructed]*. Never present reconstructions to end users as captured evidence.

**(a) Kvish 6 / toll — the #1 lure** *[reconstructed from reported elements: ₪50.60 debt, "non-standard Hebrew", "transferred to enforcement/הוצאה לפועל if not paid today"; [ICE](https://www.ice.co.il/social/news/article/1060734), [Walla](https://tech.walla.co.il/item/3743319), [Maariv](https://www.maariv.co.il/economy/israel/article-1220769)]*

> **HE:** "כביש 6: נותר חוב נסיעה בסך 50.60 ₪. אם לא ישולם היום, החוב יועבר להוצאה לפועל. להסדרה: kvish6-pay.online"
> **EN gloss:** "Highway 6: an outstanding travel debt of 50.60 ILS remains. If not paid today, the debt will be transferred to enforcement (bailiff). To settle: kvish6-pay.online"
> **Tells:** small "credible" amount; enforcement/עיקול threat; non-`.il` domain; the wording is often grammatically off ("עברית לא תקנית").

**(b) Tax Authority (רשות המסים)** *[verbatim, two variants; [Nimrod Yaron & Co.](https://y-tax.co.il/phishing-scam-from-the-israel-tax-authority/)]*

> **HE:** "החזר מס בסך 1,234 ₪ ממתין לאישורך. לחץ כאן לאישור וקבלת הכספים."
> **EN gloss:** "A tax refund of 1,234 ILS awaits your approval. Click here to approve and receive the funds."

> **HE:** "משתמשך באתר רשות המסים שלך נחסם זמנית לאור פעילות חשודה. לחץ כאן לאימות ושחרור החסימה."
> **EN gloss:** "Your account on the Tax Authority site was temporarily blocked due to suspicious activity. Click here to verify and release the block."
> **Tells:** refund-reward or account-block-fear framing; link not ending in `.gov.il`; the Authority never requests passwords/ID/bank details by SMS or email ([ICE](https://www.ice.co.il/consumerism/news/article/1061565)).

**(c) Israel Post (דואר ישראל)** *[reconstructed from ESET/mako descriptions: customs-fee lure, credit-card harvest, spoofed "Israel Post" sender that threads with real messages]*

> **HE:** "דואר ישראל: חבילתך ממתינה במרכז המיון. נדרש תשלום דמי מכס בסך 9.90 ₪ לשחרור. עדכן פרטים: israelpost-il.com/pay"
> **EN gloss:** "Israel Post: your parcel is waiting at the sorting center. A customs fee of 9.90 ILS is required to release it. Update details: israelpost-il.com/pay"
> **Tells:** customs fee under the ₪75 threshold that shouldn't trigger customs; card-detail harvest; sender-ID "דואר ישראל" spoofed so it **auto-threads with legitimate past messages** — the sender name is untrustworthy.

**(d) Bank vishing — "safe account" call** *[reconstructed; corroborated by [Ynet, autistic man loses ₪250,000 to bank-impersonation call](https://www.ynetnews.com/article/bkffsb3ygg)]*

> **HE (spoken script):** "שלום, מדובר מהמחלקה למניעת הונאות בבנק הפועלים. זוהתה פעילות חשודה בחשבונך. כדי להגן על כספך, יש להעביר אותו מיד לחשבון מאובטח. אנא אל תנתק ואל תספר לפקיד בסניף."
> **EN gloss:** "Hello, this is the fraud-prevention department at Bank Hapoalim. Suspicious activity was detected on your account. To protect your money, you must transfer it immediately to a secured account. Please don't hang up and don't tell the branch clerk."
> **Tells:** authority + fear + secrecy + "safe/secure account" move — already covered by the `safe_account` family (which has Hebrew `העבר…לחשבון בטוח/מאובטח` patterns and phantom-hacker "don't tell the teller" coaching). ✅

**(e) Police (משטרת ישראל) — new email+malware variant** *[reconstructed; [mako/119 alert](https://www.mako.co.il/nexter-news/Article-05dcffb7d0efa91026.htm)]*

> **HE:** "משטרת ישראל — הזמנה לחקירה בתיק מס' 48213. לפרטי התיק לחץ כאן להורדת הפרטים."
> **EN gloss:** "Israel Police — summons to an investigation, case no. 48213. For case details, click here to download the details."
> **Tells:** the link downloads **remote-access malware (.EXE)**; uses real senior-officer names for credibility; sender not `GOV.IL`. `il_police_fine` covers the SMS/fine variant but **not** this email-malware MO — recommend broadening it or adding a `ransomware_lure`/`remote_access` cross-link with Hebrew police framing.

**(f) Family emergency / "Hi Mom" on WhatsApp** *[established Israeli variant; Hebrew already partly in `family_emergency`]*

> **HE:** "אמא זה אני, נשבר לי הטלפון ואני על מספר חדש. אני צריך שתעבירי לי דחוף כסף בביט, אסביר אחר כך."
> **EN gloss:** "Mom it's me, my phone broke and I'm on a new number. I need you to urgently send me money on Bit, I'll explain later."
> **Tells:** new-number + broken-phone + urgent Bit transfer + secrecy — `family_emergency` has Hebrew coverage (family word AND trouble/money cue required). ✅

### 2.4 Hebrew linguistic & orthographic tells (for the detection layer)

Multiple Israeli authorities cite **"עברית לא תקנית" / non-standard Hebrew** as a top phishing tell (machine-translated or foreign-authored text) — e.g., the Kvish 6 coverage and Israel Internet Association / mrmake guidance ([mrmake visual guide](https://mrmake.co.il/how-to-identify-phishing-messages-israel/)). Concrete, machine-relevant markers:

| Marker | What it looks like | Detection handling | Status |
|--------|--------------------|--------------------|--------|
| **Non-standard/MT Hebrew** | wrong prepositions, gender agreement, unnatural word order | LLM-tier (`llm_intent`) fluency check; hard to regex reliably | Not modeled — LLM-tier candidate |
| **`.il` / `.gov.il` absence** | link claims דואר ישראל/רשות המסים but domain isn't `.il` | **positive trust-anchor** signal (see Part 3) | ❌ not encoded |
| **RTL / bidi override** | invisible U+202A–202E / U+2066–2069 hiding a real extension/domain | already stripped in `normalize._INVISIBLE` | ✅ handled |
| **Niqqud insertion** | vowel points (U+05B0–U+05C7) breaking substring match | stripped by NFKD + combining-mark filter in `normalize.dehomoglyph` | ✅ handled |
| **Final vs. medial forms** | swap ך/כ, ם/מ, ן/נ, ף/פ, ץ/צ to break keyword match while staying legible | **canonicalize final↔medial** before matching | ❌ not handled |
| **Ktiv male/haser variance** | full vs. defective spelling (ביטוח vs בטוח) | regex alternation per keyword (already done ad hoc: `ביטוח לאומי|בטוח לאומי`) | ⚠️ ad hoc only |
| **Hebrew↔Latin transliteration** | "bituah leumi", "kvish 6", mixed "ביטוח leumi" | add transliteration variants to patterns; optional translit-normalizer | ❌ not handled |
| **Geresh/gershayim & quotes** | ׳ ״ vs ASCII `'` `"` in abbreviations (מס״ב, ח״ן) | normalize quote variants | ❌ not handled |
| **Mixed-script within a word** | Latin/Cyrillic char inside a Hebrew brand | homoglyph map is Cyrillic/Greek→Latin; Hebrew-context rare but possible | ⚠️ partial |

**Note on `\b` and Hebrew (also a schema/compile issue — Part 4):** Python `re` treats Hebrew letters as word characters, so `\b` works around them; **JavaScript `\b` is ASCII-only by default**, so a pattern like `\bביטוח\b` behaves differently across the two runtimes. The existing code already sidesteps this correctly for Bit using explicit boundaries `(?<![א-ת])[בלמ]?ביט(?![א-ת])`. This must become a compiler rule, not a per-author habit.

---

## Part 3 — Detection Indicators (machine-detectable, attachable to families)

Grounding for *why* these rails matter (**HIGH**, FTC primary): US consumers reported **$12.5B** lost to fraud in 2024 (+25% YoY); **bank transfer/payment ($2B) + cryptocurrency ($1.4B) together exceeded all other payment methods combined**; investment scams were the top category ($5.7B), imposter scams second ($2.95B); the share of reports involving an actual loss jumped 27%→38% ([FTC, Mar 2025](https://www.ftc.gov/news-events/news/press-releases/2025/03/new-ftc-data-show-big-jump-reported-losses-fraud-125-billion-2024)). Irreversible, fast rails are the money-movement chokepoint — which is exactly why `engine.py` weights `otp`/`remote_access` at 0.50 and `gift_card` at 0.42.

### 3.1 Payment-rail indicators (money-movement tells)

Already in `PAYMENT_RAILS` (keep, extend Israeli coverage): `gift_card`, `wire`, `crypto`, `p2p_app` (incl. Bit/PayBox HE), `prepaid`, `bank_details`, `otp`, `credential_harvest`, `remote_access`, `premium_rate_call`. Recommended additions/notes:

| Indicator | Signal | Israel note |
|-----------|--------|-------------|
| `p2p_app` | Bit/PayBox/Zelle/Venmo/Cash App/Revolut instant, irreversible | Bit is the dominant Israeli rail — ensure HE `בביט`/`בפייבוקס`/`העברה בביט` variants stay covered |
| `bank_transfer_il` *(new sub-tell)* | "העברה בנקאית", IBAN `IL##`, beneficiary swap | Israeli IBANs start `IL`; BEC/`safe_account` benefit from an IL-IBAN pattern |
| `gift_card` | iTunes/Google Play/Steam/voucher codes (+HE) | already has HE `כרטיס מתנה/גוגל/אמזון`, `גוגל פליי`, `קוד מימוש` ✅ |
| `otp` / `credential_harvest` | solicit-verb + code/password (must not fire on inbound OTP delivery) | HE solicit patterns present; keep `_OTP_DELIVERY`/`_NEG_CODE` dampers |
| `remote_access` | AnyDesk/TeamViewer/"share your screen" | add HE "שיתוף מסך", "תוכנת גישה מרחוק"; police-malware `.EXE` download is a sibling |

### 3.2 URL / domain indicators

`url_intel.py` already handles shorteners, homoglyph/typosquat, suspicious TLDs, brand-in-domain. Add:

| Indicator | Rule | Why |
|-----------|------|-----|
| **`il_official_domain` trust anchor** *(new, high value)* | brand∈{israelpost, taxes/gov, bituachleumi, kvish6, police, bank} claimed in body **AND** link's registrable domain ∉ `*.gov.il`/known `*.co.il` → strong scam boost | The #1 tell every Israeli authority publishes; cross-cuts all IL impersonation families |
| **brand-in-subdomain** | `leumi.secure-login.top`, `israelpost-il.com` | brand appears left of the registrable domain, not as it |
| **lookalike TLD / `.il` mimicry** | `israelpost.co.il.pay-now.xyz`, `-il.com`, `.co.il` look-alikes | scammers append `-il`/`il` to fake locality |
| **shortener + brand claim** | `bit.ly/...` claiming a bank/govt body | legit IL bodies link to `.il`, not shorteners |
| **homoglyph domain** | Cyrillic/Greek look-alikes (handled in `normalize` + `url_intel`) | evasion tell (`struct:evasion`) |
| **sender-ID untrust** *(new)* | treat SMS/alpha-sender display name as **non-authoritative**; do not down-weight risk just because sender="דואר ישראל" | Israeli scams spoof the sender ID so texts thread with genuine ones |

### 3.3 Linguistic / structural indicators

Already: `struct:generic_greeting`, `struct:shouting` (ALL-CAPS), `struct:money_urgency`, `struct:evasion`, `struct:link_bypass` ("reply Y then reopen"). Add for Hebrew/Israel:

- `struct:non_il_link_for_il_brand` — the structural counterpart of the URL trust-anchor (fires when body-brand is Israeli-official and no `.il` link is present).
- `struct:il_tracking_format` — Israel-Post-style parcel claim **without** a valid 13-char tracking token is more suspicious.
- `ling:non_standard_hebrew` — LLM-tier fluency flag (Haiku/Sonnet), since ungrammatical Hebrew is a top human tell but brittle to regex.
- `struct:final_form_anomaly` — post-normalization, if canonicalizing final↔medial forms changed a token that then matched a family keyword, that's an evasion tell (parallels `struct:evasion`).

---

## Part 4 — Taxonomy Schema Design (single-source, schema-validated YAML)

This section operationalizes the SSOT pattern from `.planning/research/ARCHITECTURE.md` (§"Pattern 1: Single Source of Truth compiled to multiple targets" and the `detection-data/` layout): author once as schema-validated YAML in `detection-data/`, compile deterministically to `backend/detection/_generated/taxonomy.py` **and** `frontend/detection/_generated/taxonomy.js`, gate with a "generated matches source" CI diff. The schema below is a faithful **superset** of today's `fraud_taxonomy.py` structures (`FAMILIES`, `PAYMENT_RAILS`, `TACTIC_SIGNALS`) so the first compile is behavior-preserving and the eval harness proves equivalence.

### 4.1 Design goals (reconciling comprehensive + explainable)

1. **One record per family**, self-describing, EN/HE throughout — because `Verdict`/`Signal` in `backend/schema.py` carry `text_en`+`text_he` and clients never reinterpret raw scores.
2. **Referential integrity**: families reference `tactics[]` and `indicators[]` **by id** into two sibling registries (`tactics.yaml`, `indicators.yaml`) — no free-floating strings. The compiler fails the build on a dangling reference.
3. **Separate the two senses of "pattern"**: `match[]` = machine regexes (today's `patterns`); `examples[]` = human-readable canonical messages (EN/HE) for explainability + eval seeding. The brief's "example patterns" maps to `examples[]`, not to the regexes.
4. **Locale scoping** via `regions[]` (`[global]` vs `[IL]`) so the engine can prioritize/boost by user locale and the ranking table in Part 2 becomes data-driven.
5. **Risk tier is advisory, not authoritative**: `risk_tier` (safe/caution/danger) is an authoring/eval label; the *runtime* decision stays in the orchestrator via the versioned `calibration.yaml` (per ARCHITECTURE.md Anti-Pattern 3 — don't bake thresholds into families). `base_weight` remains the numeric the engine consumes.

### 4.2 Recommended file layout (extends ARCHITECTURE.md's `detection-data/`)

```
detection-data/
├── taxonomy.yaml        # families (this schema)
├── tactics.yaml         # the 12+ levers: id, name EN/HE, weight, evidence EN/HE, supersedes
├── indicators.yaml      # rails + url + linguistic indicators: id, kind, regex/heuristic, weight, evidence EN/HE
├── normalize.yaml       # homoglyph / invisible / leet / final-form / translit tables (shared by both runtimes)
├── calibration.yaml     # fitted fusion weights + DANGER_T/CAUTION_T (versioned) — from ARCHITECTURE.md
└── schema/
    ├── taxonomy.schema.json
    ├── tactics.schema.json
    └── indicators.schema.json
```

### 4.3 Family record schema (annotated YAML)

```yaml
version: 3                              # ruleset_version — stamped into every Verdict
families:
  - id: il_toll_kvish6                  # stable snake_case slug (verdicts/telemetry/learned weights)
    names:
      en: "Israeli toll / Highway 6 (Kvish 6) fake debt"
      he: "התחזות לכביש 6 / אגרת כביש — חוב מזויף"   # NEW: first-class HE name (today `name` is EN-only)
    category: impersonation             # enum (shared with today's CATEGORIES)
    subcategory: toll                   # optional finer grouping
    regions: [IL]                       # NEW: [global] | [IL] | [US,UK] ...
    era: { first_seen: 2023, active: true }   # was the (year, bool) tuple
    channels: [text, email]             # enum ⊆ Channel in schema.py
    risk_tier: danger                   # advisory label (safe|caution|danger); NOT the runtime decision
    base_weight: 0.46                   # numeric the engine consumes (unchanged semantics)
    tactics: [authority, urgency, fear]         # → ids in tactics.yaml (validated)
    indicators:                                 # → ids in indicators.yaml (validated)
      rails: [bank_details]
      url:   [il_official_domain, brand_in_subdomain, shortener]
      linguistic: [non_standard_hebrew]
    match:                              # machine regexes (today's `patterns`)
      - pattern: 'כביש\s?6|כביש שש|דרך ארץ|כביש אגרה'
        flags: [i]
        target: [raw, normalized]       # search original AND normalize.for_matching() output
      - pattern: 'חוב.{0,15}(אגרה|נסיע)|הועבר.{0,10}(להוצאה לפועל|לעיקול)'
        flags: [i]
    examples:                           # human-readable; for explain UI + eval corpus seeding
      - lang: he
        text: "כביש 6: נותר חוב נסיעה בסך 50.60 ₪. אם לא ישולם היום, יועבר להוצאה לפועל. להסדרה: kvish6-pay.online"
        provenance: reconstructed       # verbatim | reconstructed  (honesty; never shown as captured evidence)
        source: "ice.co.il/1060734"
    variants:                           # sub-campaigns sharing id/action/core-tell (see §4.4)
      - id: kvish6_enforcement_pressure
        note: "'debt sent to enforcement (הוצאה לפועל)' wording"
        add_match:
          - pattern: 'צו עיקול|בדרך להוצאה לפועל'
            flags: [i]
    action: impersonation:government     # → recommended-action key the engine maps to
    evidence:                            # plain-language verdict text (EN/HE) — the Signal.text_*
      en: "This pretends to be the Highway 6 toll and claims a small unpaid debt to rush you to a fake payment page. Real toll charges are paid only in your verified personal area on a .il site."
      he: "זה מתחזה לאגרת כביש 6 וטוען לחוב קטן כדי לדחוף אותך לעמוד תשלום מזויף. תשלום אמיתי מתבצע רק באזור האישי המאומת באתר בסיומת il."
```

### 4.4 Representing variants

- **Variant vs. family rule of thumb:** same modus operandi + same `action` + same core tell → **variant** (nested under one family, may add `add_match` patterns and its own `examples`). Different action/tell/rail → promote to a **new family**. This keeps the family count meaningful and lets the engine report `family: il_toll_kvish6 / variant: kvish6_enforcement_pressure` for precise explanation without exploding the taxonomy.
- The engine already scores by counting pattern hits (`_match_families`); variants simply contribute their `add_match` patterns to the parent family's hit count, and the top-matching variant id rides along in the result metadata (new optional `Verdict` field `fraud_variant`, mirroring `fraud_family`).

### 4.5 Tactics & indicators registries (so families reference, not repeat)

```yaml
# tactics.yaml
tactics:
  - id: sunk_cost
    names: { en: "sunk-cost exploitation", he: "ניצול עלות שקועה" }
    weight: 0.26
    arc_level: true                      # primarily scored by conversation.py, weak single-message fallback
    match: [{ pattern: '(add|deposit|top ?up).{0,20}(to (unlock|withdraw|release))', flags: [i] }]
    evidence:
      en: "It pushes you to add more money to 'unlock' funds you already put in — the more you've paid, the harder it is to walk away."
      he: "זה דוחף אותך להוסיף עוד כסף כדי 'לשחרר' כספים שכבר הפקדת — ככל שהשקעת יותר, קשה יותר לעצור."
    supersedes: []                        # e.g. isolation `supersedes: [secrecy]` to avoid double-count
```

```yaml
# indicators.yaml
indicators:
  - id: il_official_domain
    kind: url                             # rail | url | linguistic
    heuristic: brand_claims_il_body_but_link_not_il   # implemented in url_intel; data carries params
    params: { brands: [israelpost, taxauthority, bituachleumi, kvish6, police], trusted_suffixes: [".gov.il", ".co.il"] }
    weight: 0.35
    evidence:
      en: "Claims to be an Israeli official body, but the link isn't on an official .il / .gov.il address."
      he: "מתחזה לגוף רשמי ישראלי, אך הקישור אינו בכתובת רשמית בסיומת il / gov.il."
```

### 4.6 JSON-Schema validation (Draft 2020-12)

- **Enums** for `category`, `channels` (⊆ `Channel` in `schema.py`), `risk_tier`, `regions`, indicator `kind`, and tactic ids.
- **Required**: `id`, `names.en`, `names.he`, `category`, `channels`, `base_weight`, `action`, `evidence.en`, `evidence.he`, at least one `match`.
- **`base_weight`**: `number, minimum 0, maximum 1`. **`id`**: `^[a-z0-9_]+$`, unique (uniqueness enforced by a post-load check).
- **Referential integrity** (beyond pure JSON Schema — a compiler step): every id in `tactics[]` / `indicators.*[]` resolves to a registry id; every `action` resolves to a known action key; every `supersedes` target exists.
- **Bilingual completeness gate**: reject any family/tactic/indicator missing a non-empty `he` where an `en` exists (protects the bilingual promise; `Signal.text_he` falls back to EN, but authoring should be complete).
- **Provenance gate**: every `examples[].provenance` ∈ {verbatim, reconstructed}; the eval harness may only treat `verbatim` examples as ground-truth captures.

### 4.7 Clean compilation to Python **and** JavaScript (the real pitfalls)

The compiler (`tools/compile_detection.py` per ARCHITECTURE.md) must be **deterministic** (stable key ordering, sorted families) so `git diff --exit-code` is a meaningful CI gate. Regex portability is the sharpest edge — Python `re` and JS `RegExp` overlap but diverge exactly where Hebrew lives:

| Concern | Python `re` | JS `RegExp` | Compiler rule |
|--------|-------------|-------------|---------------|
| **`\b` word boundary + Hebrew** | Hebrew = word chars (Unicode `str`), `\b` works around them | **ASCII-only by default** — `\bביטוח\b` misbehaves | **Lint & reject `\b` adjacent to Hebrew**; require explicit `(?<![א-ת])…(?![א-ת])` (as the code already does for Bit) |
| **Lookbehind `(?<!…)`** | supported | supported ES2018+ (modern WebView/Capacitor OK) | allow; document min-target ES2018 |
| **Lookahead `(?=…)`** | supported | supported everywhere | allow |
| **Named groups** | `(?P<n>…)` | `(?<n>…)` | avoid, or translate syntax in the emitter |
| **Case-insensitive `i`** | needed for Latin; Hebrew has no case | same | carry per-pattern `flags`; `i` on Hebrew is harmless |
| **Unicode normalization** | `normalize.for_matching()` (Python) | needs a JS port | put homoglyph/invisible/leet/final-form/translit tables in `normalize.yaml`; compile both runtimes from it so they de-obfuscate identically |
| **Char classes `[א-ת]`, `[£$€₪]`** | fine | fine | allow |
| **Weights/scoring** | float | float | emit identical numeric weights so JS and Python produce **identical scores** (parity eval runs the shared corpus against both) |

- **Emit shape:** `taxonomy.py` (gen) reproduces today's `FAMILIES`/`PAYMENT_RAILS`/`TACTIC_SIGNALS` module-level objects so `engine.py` imports are unchanged; `taxonomy.js` (gen) emits the equivalent frozen objects + pre-`new RegExp(...)` compiled patterns for the on-device engine.
- **Parity test:** the same eval corpus (`tests/eval_harness.py`) must pass against both the Python and JS engines — the ARCHITECTURE.md guard against "two hand-maintained engines" (Anti-Pattern 1). Verdict scores must match within a tiny epsilon.

### 4.8 Mapping to existing files (so the swap is behavior-preserving)

| Today (`fraud_taxonomy.py`) | Schema field | Change |
|---|---|---|
| `id` | `id` | same |
| `name` (EN only) | `names.en` + **`names.he`** | add HE name |
| `category` | `category` | enum-constrained |
| `era: (1994, True)` | `era: {first_seen, active}` | shape only |
| `channels` | `channels` | enum ⊆ `Channel` |
| `base_weight` | `base_weight` | same semantics |
| `patterns[]` | `match[].pattern` (+`flags`,`target`) | add explicit flags/target |
| `payment_rails[]` | `indicators.rails[]` | now id-refs into `indicators.yaml` |
| `tactics[]` | `tactics[]` | now id-refs into `tactics.yaml` |
| `action` | `action` | validated against action keys |
| `explain_en`/`explain_he` | `evidence.en`/`evidence.he` | rename |
| — | `regions[]` | **new** (locale scoping) |
| — | `risk_tier` | **new** (advisory label) |
| — | `examples[]` | **new** (human examples + provenance) |
| — | `variants[]` | **new** (sub-campaigns) |
| `PAYMENT_RAILS` dict | `indicators.yaml` (kind: rail) | moved to registry |
| `TACTIC_SIGNALS` dict | `tactics.yaml` | moved to registry (+5 new levers) |

---

## Gap Summary — Current Taxonomy vs. Recommended (for the planner)

| # | Gap | Evidence / rank | Recommended action | Priority |
|---|-----|-----------------|--------------------|----------|
| G1 | **No Israeli-toll (Kvish 6) family** | #1 impersonation, **19.5%** (Cyber Directorate 2025) | Add `il_toll_kvish6` (+ Carmel Tunnels, Pango variants); HE patterns; `impersonation:government` action | **P0 (biggest IL gap)** |
| G2 | **No `.il`/`.gov.il` domain-trust anchor** | The #1 tell every IL authority publishes | Add `il_official_domain` URL indicator; cross-cuts all IL families | **P0** |
| G3 | **5 tactic levers missing** | Cialdini + pig-butchering research | Add `social_proof`, `reciprocity`, `sunk_cost`, `isolation`, `love_bombing`; arc-level for sunk_cost/isolation | P1 |
| G4 | **No רשות המסים (Tax Authority) HE family** | 3.25% + documented wave; verbatim samples captured | Add `il_tax_authority` (distinct from National-Insurance `il_bituach_leumi`) | P1 |
| G5 | **Thin bank / no credit-card coverage** | Banks+credit = 12% (#2) | Extend `_BRANDS` + patterns: Discount, Mizrahi-Tefahot, FIBI, Isracard, Max, Cal | P1 |
| G6 | **No SMS sender-ID-spoof awareness** | Israel Post texts thread with real ones | Treat alpha-sender display name as non-authoritative (don't down-weight on brand sender) | P1 |
| G7 | **`normalize.py`: no Hebrew final-form / translit** | non-standard-Hebrew evasion | Add final↔medial canonicalization + translit table to `normalize.yaml` (niqqud already handled ✅) | P2 |
| G8 | **Police email-malware MO uncovered** | 119 alert, .EXE remote-access | Broaden `il_police_fine` or cross-link `remote_access`/`ransomware_lure` with HE police framing | P2 |
| G9 | **El Al / airline-loyalty HE uncovered** | 3% (#5) | Add HE airline/benefits-app impersonation (extend `loyalty_points`) | P3 |

---

## Sources (with confidence)

**Primary — HIGH**
- [Israel National Cyber Directorate 119-center 2025 figures — Israel Hayom, "31,000 fake messages"](https://www.israelhayom.co.il/business/consumers/article/19936394) — report volumes, YoY.
- [Most-impersonated brands ranking (Kvish 6 19.5%, banks 12%, Post 10%, Tax 3.25%, El Al 3%) — mako/N12](https://www.mako.co.il/nexter-news/Article-0e0541aa5257c91027.htm).
- [FTC 2024 fraud data — $12.5B, bank transfer $2B + crypto $1.4B, investment $5.7B, imposter $2.95B](https://www.ftc.gov/news-events/news/press-releases/2025/03/new-ftc-data-show-big-jump-reported-losses-fraud-125-billion-2024).
- [Tax Authority phishing — verbatim HE samples — Nimrod Yaron & Co.](https://y-tax.co.il/phishing-scam-from-the-israel-tax-authority/); [ICE consumer alert](https://www.ice.co.il/consumerism/news/article/1061565).
- [Israel Post smishing mechanics (sender-ID spoof, 13-char tracking) — ESET Israel](https://www.eset.com/il/blog/home/scams/israel-post-aug-21/); [mako](https://www.mako.co.il/nexter-news/Article-69b82e3796c2971026.htm).
- [Kvish 6 wave (₪50.60 debt, enforcement threat) — ICE](https://www.ice.co.il/social/news/article/1060734); [Maariv "on the way to enforcement"](https://www.maariv.co.il/economy/israel/article-1220769); [Walla](https://tech.walla.co.il/item/3743319).
- [Israel Police email-malware impersonation (119 alert) — mako](https://www.mako.co.il/nexter-news/Article-05dcffb7d0efa91026.htm).
- [Pig-butchering sunk-cost mechanics — Oxford Journal of Cybersecurity 2025](https://academic.oup.com/cybersecurity/article/12/1/tyag003/8449214); [USENIX SOUPS 2025 lifecycle](https://www.usenix.org/system/files/soups2025-oak-butchering.pdf).
- Codebase (authoritative for current state): `backend/detection/fraud_taxonomy.py`, `engine.py`, `normalize.py`, `backend/schema.py`, `.planning/research/ARCHITECTURE.md`.

**Secondary — MEDIUM**
- [ScamWatchHQ, Israel Scams 2026 — 42% targeted, 22.7% impersonation phishing, ~250 deepfakes/yr, ₪150–250k losses](https://scamwatchhq.com/israel-scams-2026-high-tech-fraud-binary-options-legacy/) (aggregator; some figures derive from Cyber Directorate).
- [Guardio 604% rise in fake messages — via Maariv](https://www.maariv.co.il/economy/tech/article-1220520) (single-vendor).
- [Bit/PayBox market scale & fees — Calcalist](https://www.calcalist.co.il/investing/article/hjeo0lf80); [Globes](https://www.globes.co.il/news/article.aspx?did=1001482718); [Ynet](https://www.ynet.co.il/economy/article/bjyfc5s8t).
- [Bank-impersonation vishing loss case — Ynetnews](https://www.ynetnews.com/article/bkffsb3ygg); [Bank of Israel fraud warning](https://www.ynetnews.com/business/article/bkadqxyxel).
- [Phishing-identification guidance (non-standard Hebrew, .il tell) — mrmake](https://mrmake.co.il/how-to-identify-phishing-messages-israel/); [Bank Leumi anti-phishing](https://english.leumi.co.il/Articles/5681/).
- Scam-psychology framing: [The Conversation](https://theconversation.com/how-scammers-use-psychology-to-create-some-of-the-most-convincing-internet-cons-and-what-to-watch-out-for-207759); [Psychology Today](https://www.psychologytoday.com/us/blog/the-fraud-crisis/202306/pig-butchering-and-other-scams-on-the-rise).

**Framework — HIGH (established, training-grounded)**
- Cialdini's principles of influence (reciprocity, commitment/consistency, social proof, authority, liking, scarcity, unity) — the field-standard tactic taxonomy underpinning `TACTIC_SIGNALS`.

---
*Cross-cutting research for FraudSafe scam-landscape catalog · part 4 of the series · 2026-07-20*
