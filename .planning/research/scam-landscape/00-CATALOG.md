# 00 — Master Fraud-Family Catalog & Taxonomy Reconciliation

**FraudSafe Scam-Landscape Catalog — Domain 0 (the reconciliation of record)**
**Compiled:** 2026-07-20
**Purpose:** The single authoritative reconciliation of the researched 2025–26 global scam landscape (docs `01`–`04`) against FraudSafe's **current** engine taxonomy (`backend/detection/fraud_taxonomy.py`, 47 families). This is the reference the Phase 2 **"Comprehensive Single-Source Fraud Knowledge Engine"** is built and verified against (**requirement DATA-06**). When the researched docs and the shipping code disagree, *this* file is the deduplicated ground truth.
**Method:** Every family across the four research docs was mapped to an existing `fraud_taxonomy.py` `id`, merged into one, or promoted to a genuine gap. Deduplication is aggressive — a researched "family" that a current family already fires on and correctly explains is a MERGE/variant, not a gap.
**Confidence:** HIGH on structure, mechanics, dedup mapping, and Israel landscape (grounded in the 4 docs + the mapped codebase). MEDIUM on dollar-figure statistics — see §5 Honesty Flags (all figures are AI-summarized and must be re-pulled from primary FBI/IC3/FTC before any figure is shown to an end user).

---

## Reconciliation at a glance

| Metric | Count | Note |
|---|---|---|
| **Current engine families** (`fraud_taxonomy.py`) | **47** | The verified baseline (IDs enumerated below) |
| Researched family/form rows across docs 01–03 | 72 | 28 (impersonation) + 16 (investment/romance) + 28 (ATO/extortion/AI/channel-forms) |
| — of which **channel-forms** (vectors, not families) | 6 | doc 03 Cluster F (smishing/vishing/quishing/messaging/social-DM/email) → map to `Channel` enum + tactics, **not** new families |
| **Unified distinct families** (after full dedup) | **65** | 47 existing + 18 genuine new |
| **Genuine NEW gaps** (missing from the 47) | **18** | The actionable output — §2 |
| Researched "new" proposals that **already exist** in the 47 | 4 | `task_scam`, `wallet_drainer`, `celeb_endorsement`, `crypto_giveaway` — docs 01/02 were written against the older *~35-family* snapshot referenced in `ARCHITECTURE.md`; the shipping engine has since grown to 47 |
| Researched families that **merge** into an existing family (aliases/variants) | ~40 | Mapped inline in §1 and §2-B |
| Non-family additions (indicators / tactics / normalize / brands) | 9 | §2-C — incl. `il_official_domain`, 5 tactic levers |

**Why reconciliation (not just "add the researched list"):** docs 01 and 02 self-report against "~35 families" and mark several ids `(new)` that are in fact **already shipping** (e.g. `task_scam` is live at `era:(2022)`; `wallet_drainer`, `celeb_endorsement`, `crypto_giveaway` all exist). Building Phase 2 straight from the doc checklists would re-add live families and double-count. This catalog is the corrected union.

---

## 1 · Unified family catalog (deduplicated)

**Legend — Status:** `EXISTING` = present in `fraud_taxonomy.py`. `NEW` = genuine gap (see §2). **Merged-from** lists the researched aliases (doc §) that dedupe into that row. **EN/HE:** which locale the family primarily serves (`both` = shared; `IL` = Israel/Hebrew-specific). Channels use the `fraud_taxonomy.py` vocabulary (`text/email/call/dm/web/image/physical`); note these do **not** all map to `schema.Channel` today — a schema-reconciliation item flagged in §4.

### A · Bank & financial-institution impersonation

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `phishing_bank` | text·email | "Verify/unlock your account" credential + OTP harvest | both | EXISTING | bank unusual-activity/"reply YES-NO"+OTP→wallet (01·A2), bank vishing (03·B2) |
| `safe_account` | call·text | "Move your money to a safe/secure account" (APP fraud) — the load-bearing danger phrase | both (HE patterns present) | EXISTING | bank_safe_account (01·A1), bank vishing (03·B2), phantom-hacker bank leg |
| `account_verify_2fa` | email·text | "New sign-in / reset your 2FA" fake login page | both | EXISTING | login/2FA-reset phishing |
| `booking_travel` | email·text·dm | Fake booking-cancellation "re-verify your card" | both | EXISTING | — |
| `loyalty_points` | email·text | "Your points/miles expire" redemption phish | both | EXISTING | El Al / airline-loyalty HE (04·G9 → sharpen as HE variant) |
| `phantom_hacker` | call·web·text | 3-stage tech-support→bank→"government" chain that drains life savings | both | **NEW** | phantom_hacker (01·A3, 03·B1) |
| `payment_app_support_impersonation` | text·email·call | Fake Zelle/Venmo/PayPal "support"; "send it back to yourself to reverse it" | EN (add Bit/PayBox HE) | **NEW** | payment_app_support (01·A4) |
| `online_retailer_account` | email·text·call | Amazon/Apple "suspicious order / account locked" → gift-card verify or bank pivot (Amazon = #1 impersonated *business*, FTC) | both | **NEW** | online_retailer_account (01·A5) |

### B · Government, tax, benefits & law-enforcement impersonation

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `gov_impersonation_tax` | call·text·email | IRS/HMRC/SSA/jury-duty/"your identity used in a crime" threat-to-pay | EN (HMRC/IRS) | EXISTING | irs_tax (01·B1), ssa (01·B2), jury_duty (01·C2), police-warrant partial (01·C1) |
| `il_bituach_leumi` | text·call | Bituach Leumi "grant/refund, update bank details" | IL | EXISTING | benefits impersonation HE (01·B3) |
| `il_police_fine` | text·call | Israel Police / traffic-fine "pay now" SMS | IL | EXISTING | police HE (01·C1); police *email-malware .EXE* MO (04·G8 → broaden) |
| `health_insurance` | call·text·email | Medicare / Kupat Holim "confirm policy number" | both | EXISTING | Medicare benefits (01·B3) |
| `debt_collection` | call·email | "You owe a debt, pay today to avoid court/arrest" | both | EXISTING | — |
| `il_tax_authority` | text·email | רשות המסים refund-approval / "account blocked" phish — distinct from National-Insurance | IL | **NEW** | il_tax_authority (04·G4) |
| `immigration_impersonation` | call·email·social | USCIS/ICE "pay fees to avoid deportation/arrest" | EN | **NEW** | immigration (01·B4) |
| `customs_drug_interdiction` | call·text | Customs/DEA "drugs/cash in a parcel with your name" → clear-your-name payment | EN | **NEW** | customs_drug_interdiction (01·C3) |

### C · Tech-support & software impersonation

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `tech_support` | call·email·web | Fake virus pop-up / "Microsoft support" → remote access | both | EXISTING | tech_support_popup (01·D1), scareware (03·B5), remote-access coaching (03·B3) |
| `refund_overpay` | call·email | "We refunded you too much — send the difference back" | both | EXISTING | tech_refund_overpayment (01·D2), refund/overpay (03·B4), consumer_refund (01·H2) |
| `fake_invoice_saas` | email | Fake Geek Squad/Norton/PayPal renewal invoice w/ callback number (no link) | both | EXISTING | subscription_renewal_invoice (01·D3), fake-invoice (03·B4) |
| `subscription_trap` | web·email | "Free trial" that quietly enrols recurring charges | both | EXISTING | — |

### D · Delivery, courier, postal & toll

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `smishing_delivery` | text | Missed-parcel/redelivery-fee smishing (USPS/DHL/FedEx) | both | EXISTING | delivery_redelivery_fee (01·E1), customs_import_fee partial (01·E2) |
| `il_post` | text | דואר ישראל held-parcel / customs-fee smishing | IL | EXISTING | Israel Post smishing HE (01·E1, 03·F1), customs HE (01·E2) |
| `toll_fine` | text | Unpaid-toll / DMV / E-ZPass smishing (**foreign brands only**) | EN | EXISTING | toll_dmv_traffic_fine (01·E3) |
| `il_toll_kvish6` | text·email | **Kvish 6 / כביש 6 fake toll-debt** — the single most-impersonated brand in Israel (19.5%); `toll_fine` cannot fire on it | IL | **NEW** | il_toll_kvish6 (04·G1, 03 Israel note) |

### E · Utility & service-provider

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `utility_impersonation` | call·text·email | "Power off in the hour unless you pay now" (prepaid/Green-Dot) | both | EXISTING | utility_shutoff (01·F1); IL Electric Corp variant |

### F · Business payment-redirection (BEC)

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `bec_invoice` | email | CEO/vendor/payroll "urgent wire / changed bank details" | EN | EXISTING | bec_ceo (01·G1), bec_vendor (01·G2), bec_payroll (01·G3), deepfake-video exec (03·E2 → variant) |
| `realestate_wire_fraud` | email·call | Closing/mortgage-payoff "updated wire instructions" — life-savings loss | EN | **NEW** | realestate_wire_fraud (01·G4) |

### G · Consumer marketplace, payment-redirection & overpayment

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `rental_scam` | email·web·dm | Rental deposit-before-viewing / buyer-overpayment refund | both | EXISTING | overpayment_refund partial (01·H1) |
| `accidental_transfer` | text·dm | "I sent you money by mistake, send it back" (below-floor caution by design) | both | EXISTING | — |
| `puppy_goods_nondelivery` | web·dm·email | Too-cheap pet/tickets/electronics, pay-up-front, never arrives | both | EXISTING | — |
| `il_marketplace` | dm·text·web | Yad2/Facebook "secure-payment link" / advance deposit | IL | EXISTING | — |
| `prize_spin` | web·text | "You're the lucky visitor / spin-to-win," card-harvest | both | EXISTING | — |

### H · Account takeover & authentication

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `otp_social_eng` | call·text | "Read me the one-time code" — 100%-of-the-time-fraud tell | both | EXISTING | OTP social-eng (03·A1), **OTP bots** (03·A2 → automated variant) |
| `sim_swap` | call·text | Port-out / "activate new SIM" number hijack | both | EXISTING | SIM-swap (03·A4) |
| `account_recovery_hijack` | web·email·call | "Is it you trying to recover your account?" — approving hands the attacker your inbox (root of trust) | both | **NEW** | account-recovery scams (03·A3) |
| `messaging_device_link_ato` | dm·image | WhatsApp/Signal "scan this QR / verify" links the *attacker's* device (GhostPairing) | both | **NEW** | messaging-app device-link ATO (03·A5) |

### I · Extortion & coercion

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `sextortion` | email·dm | Mass-mailer "I recorded you via webcam, pay Bitcoin" (bluff off breach data) | both | EXISTING | sextortion mass-mailer (03·C1) |
| `virtual_kidnapping` | call·text | "We're holding your loved one, wire ransom now" (staged) | both | EXISTING | virtual kidnapping (01·I3, 03·C3) |
| `family_emergency` | call·text | "Mom it's me, new number, send money urgently" (grandparent / Hi-Mum) | both | EXISTING | grandparent (01·I3), Hi-Mum WhatsApp (03·F4) |
| `deepfake_voice` | call | AI-cloned relative/boss voice demanding urgent money | both | EXISTING | voice-clone distress (01·I2, 03·E1) |
| `ransomware_lure` | email | "Enable macros / open the attachment / files encrypted" malware lure | both | EXISTING | ransomware delivery leg (03·B6) |
| `financial_sextortion_minor` | social·dm | Teen (esp. boys 14–17) coaxed to send an image, then extorted — **life-safety emergency**, #2 US scam by report volume | both | **NEW** | financial sextortion of minors / Yahoo Boys (03·C2) |
| `consumer_data_extortion` | email·call | "Your data was breached — pay or we publish/notify your contacts" (double/quadruple extortion, direct-to-individual) | both | **NEW** | consumer ransomware & data-extortion (03·B6) |

### J · Crypto-native

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `wallet_drainer` | dm·web·email | "Connect wallet / sign approval / enter seed for airdrop" → sweeps the wallet | both | EXISTING | wallet drainers (03·D1), seed-phrase theft (03·D2), fake airdrops (03·D3) |
| `crypto_giveaway` | dm·web·email | "Send X get 2X" celebrity/exchange giveaway + seed-phrase drainer | both | EXISTING | giveaway/airdrop (02·#7b) |
| `address_poisoning` | web·image | Look-alike wallet address planted in history via dust transfer → victim copies the wrong one | both | **NEW** | address poisoning (03·D4) — *note: on-chain/behavioral; low text-detectability* |
| `fake_wallet_support` | dm·email·call·web | Fake Ledger/MetaMask/Coinbase "support" that DMs first, asks for seed / "validate wallet" | both | **NEW** | fake wallet support / wallet-app impersonation (03·D5) |

### K · Investment, romance & advance-fee long-cons

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `pig_butchering` | dm·text | Romance→fake-crypto-platform long con; score the **arc**, not the message | both | EXISTING | romance baiting (02·#1), AI-persona romance (03·E3) |
| `romance` | dm·email·text | Classic confidence/romance (military/oil-rig/widow), crisis money asks | both | EXISTING | classic romance (02·#8), AI romance (03·E3) |
| `investment_ponzi` | email·dm·web | Guaranteed/% returns, HYIP/MLM; also holds VIP-stock & forex *fragments* today | both | EXISTING | Ponzi/HYIP (02·#6) |
| `celeb_endorsement` | web·dm·email | Deepfake Musk/"Quantum AI" endorsement funnel | both | EXISTING | celeb endorsement (02·#7) |
| `recovery_scam` | call·email·dm | "We'll recover your lost funds" for an upfront fee — re-victimization | both | EXISTING | recovery (02·#3) |
| `advance_fee_419` | email | "Nigerian prince" / trapped-funds share for a fee | both | EXISTING | 419 (02·#9), **inheritance/next-of-kin** (02·#10 → variant; `advance_fee_419` already matches "next of kin/beneficiary/dormant account") |
| `lottery_prize` | email·text·call | "You won" a lottery you never entered; pay a release fee | both | EXISTING | lottery/prize (02·#11) |
| `premium_rate_smishing` | text | Prize/"account statement" bait → call/text a premium-rate number | EN (UK-origin) | EXISTING | — |
| `loan_grant_advance` | email·text·call | Guaranteed loan/grant for an upfront "insurance/processing" fee; "$6,400 subsidy" robotext | both | EXISTING | loan/grant (02·#12) |
| `crypto_investment_platform` | dm·web | Fake exchange/app/dashboard; deposit-to-withdraw, fee-to-unlock; the pig-butchering payload | both | **NEW** | crypto_investment_platform (02·#2, 03·D adjacent) |
| `forex_binary_options` | call·email·dm | Boiler-room forex/CFD/binary/precious-metals "account manager" — Israel is the historic production hub | both (IL-relevant) | **NEW** | forex_binary_options (02·#4) — *partial regex exists under `investment_ponzi`* |
| `stock_pump_dump` | dm·web | WhatsApp/Telegram "VIP stock group / professor" ramp-and-dump; RIA impersonation | both | **NEW** | stock_pump_dump (02·#5) — *partial regex exists under `investment_ponzi`* |

### L · Employment, task & money-mule

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `job_scam` | email·text·dm | Unsolicited "remote job," pay-to-start / fake-check / PII harvest | both | EXISTING | job (02·#13), **mystery_shopper** (02·#15 → variant; already matches "mystery shopper") |
| `task_scam` | text·dm | "Like-and-earn" gamified deposit fraud; recharge-to-withdraw | both | EXISTING | task scam (02·#14) — *docs called this "new"; it is already live* |
| `money_mule_reshipping` | email·dm·text | "Receive & forward parcels/payments" — victim becomes a laundering conduit; **legal-exposure** verdict, not just financial | both | **NEW** | reshipping/money-mule (02·#16) — *distinct recommended action vs. `job_scam`* |

### M · Cross-cutting delivery vectors & other deception

| id | channels | one-liner | EN/HE | status | merged-from |
|---|---|---|---|---|---|
| `quishing_qr` | text·email·physical | Malicious QR (sticker-over-real) → fake payment/login | both | EXISTING | quishing (01·I1, 03·F3) |
| `social_media_phish` | email·dm | Instagram/Facebook "violation / verified badge" account-steal | both | EXISTING | social-DM lures (03·F5) |
| `charity_disaster` | email·text·web | Fake disaster/charity appeal via untraceable rails | both | EXISTING | — |

> **Channel-forms are NOT families.** Doc 03 Cluster F (smishing, vishing/robocall, quishing, messaging-app, social-DM, email-phishing/BEC mechanics) are **delivery vectors**. They map to the `schema.Channel` enum + tactic signals and change *which signals are available*, not *what scam it is*. Encoding them as families would double-count every lure. Quishing is the one exception already promoted to a family (`quishing_qr`) because the QR-decode step is a distinct detector action.

---

## 2 · Gap list — the actionable output

18 genuine NEW families ranked by **harm × prevalence**, then the sharpening-variants and non-family additions. Each cites its source doc.

### 2-A · Genuine new families (build these in Phase 2)

| # | Priority | id | Cluster | Why it's a gap / harm signal | Src |
|---|---|---|---|---|---|
| 1 | **P0 · life-safety** | `financial_sextortion_minor` | Extortion | **Child-safety emergency** (linked to teen-boy suicides), #2 US scam by report volume; `sextortion` targets adults with a bluff — this is a *minor*, real image, relentless, and must route to **crisis resources**, not a money verdict. Distinct action string. | 03·C2 |
| 2 | **P0 · elder** | `phantom_hacker` | Bank/Gov | Drained **>$1B since 2023**, overwhelmingly seniors' life savings; the 3-stage tech→bank→"gov" **arc** is not encoded — needs `conversation.py` cross-institution hand-off tracking, not single-message scoring. | 01·A3, 03·B1 |
| 3 | **P0 · Israel** | `il_toll_kvish6` | Delivery/toll | **#1 most-impersonated brand in Israel — 19.5% of all impersonations** (Cyber Directorate 2025), ahead of banks (12%) and Israel Post (10%). `toll_fine` matches only foreign brands (E-ZPass/DMV/FasTrak) and **cannot fire** on the Hebrew Kvish 6 wave. Add Carmel Tunnels / Pango variants. | 04·G1 |
| 4 | **P1** | `crypto_investment_platform` | Investment | The fake-exchange/dashboard **payload** of pig-butchering (crypto complaints >$11B); "deposit-to-withdraw / fee-to-unlock / fabricated dashboard" is only fragmentarily covered. | 02·#2, 03·D |
| 5 | **P1** | `realestate_wire_fraud` | BEC | Life-savings closing/payoff diversion ($275M reported); the "last-minute changed wire instructions" tell is distinct from generic `bec_invoice`. | 01·G4 |
| 6 | **P1 · Israel** | `il_tax_authority` | Government | רשות המסים refund/"account-blocked" phish (#4 IL, 3.25%) with **verbatim** HE samples; today only National-Insurance `il_bituach_leumi` and IRS/HMRC `gov_impersonation_tax` exist. | 04·G4 |
| 7 | **P1** | `account_recovery_hijack` | ATO | Email is the **root of trust** for every downstream reset; the "Is it you recovering your account?" approve-hijack is distinct from `account_verify_2fa`. | 03·A3 |
| 8 | **P1** | `payment_app_support_impersonation` | Bank | P2P-app losses $373M (+35%); "send it back to yourself to reverse it / upgrade to business" self-transfer is not covered by `refund_overpay` or `accidental_transfer`. Add Bit/PayBox HE. | 01·A4 |
| 9 | **P1** | `forex_binary_options` | Investment | Boiler-room forex/CFD/binary — **Israel is the historic production hub** (OCCRP "Scam Empire" $247M / 27k victims); only a `binary options`/`forex signals` fragment exists under `investment_ponzi`. | 02·#4 |
| 10 | **P1** | `consumer_data_extortion` | Extortion | "Pay or we leak your breached data / notify your contacts" (double/quadruple extortion) — Israel extortion reports **+170% YoY**; distinct from sexual `sextortion` and malware-delivery `ransomware_lure`. | 03·B6, 04 |
| 11 | **P2** | `stock_pump_dump` | Investment | WhatsApp/Telegram "VIP stock group / professor" ramp-and-dump + RIA impersonation; only a partial regex sits under `investment_ponzi`. | 02·#5 |
| 12 | **P2** | `immigration_impersonation` | Government | USCIS/ICE "pay to avoid deportation"; complaints ~doubled to ~2,000 in 2025; heightened enforcement climate. | 01·B4 |
| 13 | **P2** | `customs_drug_interdiction` | Law-enforcement | Customs/DEA "seized parcel/cash in your name" → clear-your-name payment; bridges into bank/SSA legs. | 01·C3 |
| 14 | **P2** | `messaging_device_link_ato` | ATO | WhatsApp/Signal linked-device (GhostPairing) real-time interception + Hi-Mum propagation; no lockout, so the victim never notices. | 03·A5 |
| 15 | **P2 · crypto CRITICAL** | `fake_wallet_support` | Crypto | Fake Ledger/MetaMask/Coinbase "support" that DMs first and asks for the seed; high-precision rule ("real support never DMs first / never asks seed"). | 03·D5 |
| 16 | **P2** | `online_retailer_account` | Bank/retail | Amazon is the **#1 impersonated business** (FTC); "suspicious order / account locked" → gift-card verify or bank pivot has no dedicated family. | 01·A5 |
| 17 | **P2 · legal-exposure** | `money_mule_reshipping` | Employment | Victim becomes a criminal **laundering conduit** — the recommended-action copy must warn about laundering/criminal liability, which `job_scam` does not. | 02·#16 |
| 18 | **P3** | `address_poisoning` | Crypto | Look-alike-address / zero-value-dust poisoning ($83M+ confirmed, individual $50M); genuinely novel but **on-chain/behavioral** — low detectability from a text message, so treat as an educational/verify-full-address signal. | 03·D4 |

### 2-B · Sharpening variants (dedupe INTO an existing family — do **not** create a new id)

These researched "families" already fire the parent and classify correctly; add them as nested `variants[]` (per §4.4) only to sharpen the *explanation*, not as new families:

| Researched item | Merges into | Note |
|---|---|---|
| bank "reply YES/NO" + OTP→wallet provisioning (01·A2) | `phishing_bank` + `otp_social_eng` | digital-wallet-provisioning cash-out is a new *evolution*, same classification |
| OTP bots / automated IVR OTP-grab (03·A2) | `otp_social_eng` | automated variant; same "read/enter the code" tell |
| SSA "SSN suspended" (01·B2) | `gov_impersonation_tax` | already matches "social security" |
| Police warrant / "digital arrest" (01·C1) | `gov_impersonation_tax` (EN) / `il_police_fine` (HE) | add "digital arrest" video-call variant note |
| inheritance / next-of-kin / unclaimed-estate (02·#10) | `advance_fee_419` | already matches next-of-kin/dormant-account; add probate/escheatment wording |
| mystery-shopper fake-check (02·#15) | `job_scam` | already matches "mystery shopper"; add fake-check-overpayment wording |
| seed-phrase theft (03·D2) + fake airdrops (03·D3) | `wallet_drainer` | already matches seed/recovery-phrase/airdrop |
| deepfake video-call exec fraud / Arup (03·E2) | `bec_invoice` (+ `deepfake_voice`) | "next-gen BEC," same action = urgent-confidential wire |
| El Al / airline-loyalty HE (04·G9) | `loyalty_points` | add HE airline/benefits-app patterns |
| Israel Post *customs-fee* (01·E2) | `il_post` / `smishing_delivery` | already covered |

### 2-C · Non-family additions (indicators, tactics, normalize, brands) — required for the gaps above to fire

| # | Priority | Add | Kind | Why | Src |
|---|---|---|---|---|---|
| N1 | **P0** | `il_official_domain` | URL indicator | **The #1 tell every Israeli authority publishes:** brand∈{israelpost, taxauthority, bituachleumi, kvish6, police, bank} claimed in body **AND** link's registrable domain ∉ `*.gov.il`/known `*.co.il` → strong scam boost. `url_intel.py` flags *bad* TLDs but has **no positive `.il` trust anchor** — adding it strengthens *every* IL impersonation family at once (incl. new `il_toll_kvish6`, `il_tax_authority`). | 04·G2 |
| N2 | **P1** | `social_proof`, `reciprocity`, `sunk_cost`, `isolation`, `love_bombing` | Tactic levers | **5 of the 12 Cialdini/long-con levers are missing** — exactly the romance/pig-butchering levers `conversation.py` exists to catch. `sunk_cost` (deposit-more-to-withdraw) is the documented core of pig-butchering. `sunk_cost`/`isolation` are **arc-level** (primary in `conversation.py`, weak single-message fallback); model `isolation ⊃ secrecy` and `love_bombing ⊃ trust_build` as *supersedes* to avoid double-counting in noisy-OR fusion. | 04·G3 |
| N3 | **P1** | `sms_sender_id_untrust` | URL/struct indicator | Israeli scams spoof the alpha-sender ID so texts **thread with genuine ones** — do **not** down-weight risk just because sender = "דואר ישראל"/"כביש 6". | 04·G6 |
| N4 | **P1** | `pay_to_withdraw` (a.k.a. reverse-flow) | Tactic/struct | The single highest-precision heuristic in the investment/task domain (deposit-to-withdraw / recharge-to-unlock / fee-to-release). Partly embedded in `task_scam`/`pig_butchering` patterns; promote to a first-class high-weight signal (overlaps `sunk_cost`). | 02·notes, 03·D |
| N5 | **P2** | `_BRANDS` extension | Sender heuristic | `_BRANDS` has only `leumi`/`hapoalim`; add Discount, Mizrahi-Tefahot, FIBI, and card issuers Isracard/Max/Cal (banks+credit = 12%, #2 IL). | 04·G5 |
| N6 | **P2** | Hebrew final-form ↔ medial canonicalization + translit table | `normalize.py` | Scammers swap ך/כ, ם/מ, ן/נ to break keyword match while staying legible; niqqud + bidi already handled ✅. Put tables in `normalize.yaml` shared by both runtimes. | 04·G7 |
| N7 | **P2** | `il_tracking_format` | struct indicator | Israel-Post parcel claim **without** a valid 13-char tracking token is more suspicious. | 04·2.2 |
| N8 | **P2** | `bank_transfer_il` | rail sub-tell | Israeli IBAN `IL##` + beneficiary-swap wording strengthens `safe_account`/BEC. | 04·3.1 |
| N9 | **P3** | `non_standard_hebrew` | LLM-tier linguistic flag | "עברית לא תקנית" (machine-translated Hebrew) is a top human tell but brittle to regex → `llm_intent` fluency check. | 04·2.4 |

---

## 3 · Cross-cutting high-precision rules worth encoding

These recur across the whole catalog and are the highest-value engine features. Several are already partially present; the note says where.

1. **Unsolicited-inbound "read me the secret" ≈ fraud, ~100%.** Any *inbound* request to read/relay an **OTP**, enter a **seed/recovery phrase**, sign a **wallet approval**, or install **remote-access** software is fraud essentially every time — legitimate staff never ask. Encode as a near-ceiling danger signal gated on *inbound + solicitation-verb* (the existing `otp` / `credential_harvest` / `remote_access` rails already require a solicitation verb and damp on inbound-OTP *delivery* — extend the same shape to seed-phrase and wallet-approval). *Src 03·A1, 03·D2, 03·B3.*
2. **"Move your money to a safe/secure account" = near-perfect danger trigger.** No bank or agency ever says it; it is the reimbursement-proof end-state most bank/gov/police scams funnel toward. Already the core of `safe_account` (with HE `העבר…לחשבון בטוח/מאובטח` and the phantom-hacker "don't tell the teller" coaching). Keep it a top-weight phrase-cluster. *Src 01 truth #2, 03·B1.*
3. **Reverse-flow / pay-to-withdraw = highest-precision single heuristic in the money-making domain.** *recharge-to-unlock / deposit-to-withdraw / fee-to-release / tax-to-release* ⇒ near-certain danger across pig-butchering, crypto-platform, recovery, forex, 419, lottery, task, inheritance. Promote to a dedicated high-weight `pay_to_withdraw` signal (N4) + the `sunk_cost` tactic (N2). *Src 02·note 2.*
4. **Score the arc, not the message (multi-message chains).** Pig-butchering, phantom-hacker, romance, boiler-room and task scams are sequences. `conversation.py` should accumulate risk across **platform-switch → wealth/mentor talk → platform link → first deposit → pay-to-withdraw** (investment) and the **cross-institution hand-off** "your bank" → "the FBI" within one arc (phantom-hacker). A lone "hi, wrong number" is caution; the *sequence* is danger. *Src 02·note 1, 01·evolution 4.*
5. **Unsolicited recovery offer + any upfront fee = automatic danger.** Cheap, high-precision; targets the highest-intent pool (prior victims). Already `recovery_scam`; keep the rule explicit. *Src 02·note 4.*
6. **Callback number in an unexpected invoice (often no link) = callback/TOAD-phishing tell.** Defeats URL scanners; the "phone number in the body of an invoice you didn't expect" is a first-class feature. Already in `fake_invoice_saas`. *Src 01·D3, 03·B4.*
7. **A pop-up / OS-alert with a phone number is always a scam.** Real OS/AV warnings never tell you to call. Feeds `tech_support`. *Src 01·D1, 03·B5.*
8. **`.il` / `.gov.il` trust anchor (Israel).** Israeli-official brand claim **+ non-`.il` link** = strong scam boost; the single most-cited Israeli tell and currently unencoded (N1). *Src 04·G2.*
9. **Deepfake/AI can no longer be a "safe" signal.** A fluent multilingual chat or a *too-perfect* live video call must **not** lower risk; "too perfect + investment/relationship ask" is corroborating. Detection must lean on behavioral/context signals (rail, secrecy, urgency, absence of out-of-band verify), not voice/face authenticity. *Src 02·note 3, 01·evolution 1.*
10. **SMS/alpha-sender display name is non-authoritative.** Do not down-weight because the sender shows a trusted brand (Israeli scams thread with genuine messages) (N3). *Src 04·G6.*

---

## 4 · Recommended single-source taxonomy schema (`detection-data/`)

Consolidates doc 04 §4 into the concrete field set for the Phase 2 SSOT, implementing `ARCHITECTURE.md` **Pattern 1** (author once as schema-validated YAML in `detection-data/`; a deterministic compiler emits `backend/detection/_generated/taxonomy.py` **and** `frontend/detection/_generated/taxonomy.js`; a "generated matches source" `git diff --exit-code` CI gate kills Python↔JS drift). The schema is a **faithful superset** of today's `fraud_taxonomy.py` (`FAMILIES` / `PAYMENT_RAILS` / `TACTIC_SIGNALS`) so the first compile is behavior-preserving and `tests/eval_harness.py` proves equivalence.

### 4.1 File layout

```
detection-data/
├── taxonomy.yaml        # families (schema below) — the 65 unified families
├── tactics.yaml         # 12+ levers: id, names{en,he}, weight, arc_level, match, evidence{en,he}, supersedes
├── indicators.yaml      # rails + url + linguistic: id, kind, regex|heuristic+params, weight, evidence{en,he}
├── normalize.yaml       # homoglyph / invisible / leet / Hebrew final-form / translit tables (shared by both runtimes)
├── calibration.yaml     # fitted fusion weights + DANGER_T/CAUTION_T (versioned) — thresholds are data, not code
└── schema/{taxonomy,tactics,indicators}.schema.json   # JSON-Schema Draft 2020-12
```

### 4.2 Per-family field set (superset of the current Python dict)

| Field | Type / values | Maps from today | Notes |
|---|---|---|---|
| `id` | `^[a-z0-9_]+$`, unique | `id` | stable slug (verdicts/telemetry/learned weights) |
| `names.en` / `names.he` | string / string | `name` (EN only) | **HE name is new & required** — the bilingual promise |
| `category` | enum (shared `CATEGORIES`) | `category` | enum-constrained |
| `subcategory` | string (optional) | — | finer grouping (e.g. `toll`) |
| `regions[]` | `[global] \| [IL] \| [US,UK]…` | — | **new** — locale scoping; makes the Israel ranking data-driven |
| `era` | `{first_seen:int, active:bool}` | `(year, bool)` tuple | shape only |
| `channels[]` | enum ⊆ `schema.Channel` | `channels` | **reconciliation nit:** current taxonomy uses `dm`/`web`/`physical` which are **not** in `schema.Channel` (`text/email/url/call/social/image`) — the compiler must either extend `Channel` or map `dm→social`, `web→url`, `physical→image`. Decide once in the schema. |
| `risk_tier` | `safe\|caution\|danger` | — | **new, advisory label** for authoring/eval only; the *runtime* decision stays in the orchestrator via versioned `calibration.yaml` (ARCHITECTURE Anti-Pattern 3 — don't bake thresholds into families) |
| `base_weight` | `number 0..1` | `base_weight` | unchanged semantics — the numeric the engine consumes |
| `tactics[]` | id-refs → `tactics.yaml` | `tactics` | referential integrity: dangling ref = failed build |
| `indicators.{rails,url,linguistic}[]` | id-refs → `indicators.yaml` | `payment_rails` | rails move to the registry; add url/linguistic refs |
| `match[]` | `{pattern, flags[], target:[raw,normalized]}` | `patterns[]` | machine regexes; explicit flags/target |
| `examples[]` | `{lang, text, provenance:verbatim\|reconstructed, source}` | — | **new** — human examples for the explain UI + eval-corpus seeding; **not** the regexes |
| `variants[]` | `{id, note, add_match[], examples[]}` | — | **new** — sub-campaigns (see 4.3) |
| `action` | validated action key | `action` | maps to the recommended-action string |
| `evidence.en` / `evidence.he` | string / string | `explain_en`/`explain_he` | rename; this is `Signal.text_en/he` |

### 4.3 Variants & aliases

- **Rule of thumb:** same modus operandi + same `action` + same core tell → **variant** (nested under one family via `add_match` + its own `examples`). Different action/tell/rail → **new family**. This keeps the family count meaningful and lets the engine report `family: il_toll_kvish6 / variant: kvish6_enforcement_pressure`.
- All §2-B "sharpening variants" are encoded here (e.g. `otp_bot` under `otp_social_eng`; `inheritance` under `advance_fee_419`; `arup_video` under `bec_invoice`). The engine counts a variant's patterns toward the parent's hit-count; the top-matching variant id rides along as an optional new `Verdict.fraud_variant` field mirroring `fraud_family`.
- **Aliases** (pure synonyms with no new pattern) live in an `aliases[]` string list on the family for search/telemetry only.

### 4.4 Registries — tactics & indicators (families reference by id, never repeat)

```yaml
# tactics.yaml
- id: sunk_cost
  names: { en: "sunk-cost exploitation", he: "ניצול עלות שקועה" }
  weight: 0.26
  arc_level: true                 # primary in conversation.py; weak single-message fallback
  match: [{ pattern: '(add|deposit|top ?up).{0,20}(to (unlock|withdraw|release))', flags: [i] }]
  supersedes: []                  # e.g. isolation → supersedes:[secrecy] to avoid double-count
  evidence: { en: "...", he: "..." }

# indicators.yaml
- id: il_official_domain
  kind: url                       # rail | url | linguistic
  heuristic: brand_claims_il_body_but_link_not_il    # implemented in url_intel; data carries params
  params: { brands: [israelpost, taxauthority, bituachleumi, kvish6, police], trusted_suffixes: [".gov.il", ".co.il"] }
  weight: 0.35
  evidence: { en: "...", he: "..." }
```

### 4.5 Validation & compile gates

- **Enums** for `category`, `channels`, `risk_tier`, `regions`, indicator `kind`, tactic ids. **Required:** `id`, `names.en`, `names.he`, `category`, `channels`, `base_weight`, `action`, `evidence.en`, `evidence.he`, ≥1 `match`.
- **Referential integrity** (compiler step): every `tactics[]`/`indicators.*[]`/`supersedes`/`action` resolves; `id` unique.
- **Bilingual-completeness gate:** reject any family/tactic/indicator with an `en` but empty `he` (protects the HE promise even though `Signal.text_he` falls back to EN at runtime).
- **Provenance gate:** every `examples[].provenance ∈ {verbatim, reconstructed}`; the eval harness may treat only `verbatim` as a ground-truth capture (see §5).
- **Regex-portability lint (the sharp edge — Python `re` vs JS `RegExp`):** **reject `\b` adjacent to Hebrew** (JS `\b` is ASCII-only → `\bביטוח\b` misbehaves); require explicit `(?<![א-ת])…(?![א-ת])` as the code already does for `ביט`. Translate named-group syntax `(?P<n>)`→`(?<n>)`; allow lookbehind (ES2018+, OK on Capacitor WebView); emit **identical numeric weights** so Python and JS produce identical scores.
- **Determinism:** stable key ordering + sorted families so `git diff --exit-code` is a meaningful stale-artifact gate. **Parity eval:** the same `tests/eval_harness.py` corpus must pass against both the Python and JS engines within a tiny epsilon (ARCHITECTURE Anti-Pattern 1).

---

## 5 · Honesty & verification flags (carry forward — non-negotiable per CLAUDE.md)

1. **All dollar/percentage figures are AI-summarized and MUST be re-pulled from primary sources before any figure is shown to an end user.** Docs 01/02 explicitly flag that several 2025-26 loss figures were reached via AI-summarized search rather than the original PDFs; treat every number as *directional*. Re-pull from the **FBI/IC3 2025 Internet Crime Report**, **FTC 2025 Data Book / Consumer Sentinel**, and the **Israel National Cyber Directorate 119** figures before quoting. This satisfies the FraudSafe honesty constraint ("no fabricated trends/stats/feeds shown to users") — statistics belong in internal planning, not user-facing verdicts, unless re-verified and clearly attributed.
2. **Hebrew example messages are reconstructions unless marked `[verbatim]`.** Doc 03 states plainly: *"all Hebrew example messages are representative reconstructions built from documented Israeli phishing patterns (Israel Post/Police/Bank/Highway 6), not verbatim captures."* Doc 04 marks its Tax-Authority samples `[verbatim]` and its Kvish 6 / Israel Post / bank-vishing samples `[reconstructed]`. In the SSOT, every `examples[]` entry **must** carry `provenance`, and only `verbatim` items may be treated as ground-truth captures by the eval harness. **Never present a reconstruction to a user as captured evidence.**
3. **Kvish 6 = 19.5% is a single-authority (Cyber Directorate/119) figure surfaced via Israeli press (MEDIUM).** It is corroborated across mako/N12, Israel Hayom, ICE and Walla, and is directionally reliable for *prioritization*, but the exact share should be re-confirmed before it appears in any user-facing "most common scam" copy.
4. **Statistics freshness:** doc 01 flags stats "valid until ~2026-08-20" (fast-moving) vs. taxonomy/mechanics "~2027-01" (stable). Deepfake/AI tactics evolve fastest — re-check quarterly. Mechanics, scripts, channels, rails and levers are **HIGH** confidence and safe to build against; only the numbers are soft.

---

## 6 · Source-doc citation map

| Source | Contributes to this catalog |
|---|---|
| `01-IMPERSONATION.md` (28 families) | Clusters A–G, M; new: `phantom_hacker`, `immigration_impersonation`, `customs_drug_interdiction`, `realestate_wire_fraud`, `payment_app_support_impersonation`, `online_retailer_account`; payment-rail & linguistic-tell tables |
| `02-INVESTMENT-ROMANCE.md` (16 families) | Cluster K, L; new: `crypto_investment_platform`, `forex_binary_options`, `stock_pump_dump`, `money_mule_reshipping`; reverse-flow + arc-scoring rules; Israel production-hub context |
| `03-EXTORTION-ATO-AI.md` (28 families/forms) | Clusters H, I, J; new: `financial_sextortion_minor`, `consumer_data_extortion`, `account_recovery_hijack`, `messaging_device_link_ato`, `address_poisoning`, `fake_wallet_support`; channel-forms layer; unsolicited-inbound + seed-phrase + deepfake rules; 2025 IC3 headline stats |
| `04-TACTICS-HEBREW-SCHEMA.md` (tactics/Hebrew/schema) | new: `il_toll_kvish6`, `il_tax_authority`; `il_official_domain` indicator; 5 tactic levers; `_BRANDS`/normalize additions; **the entire §4 schema**; Israel 119-center ranking |
| `fraud_taxonomy.py` (47 families) | The EXISTING baseline every row reconciles against |
| `engine.py`, `normalize.py`, `schema.py` | Signal/Verdict contract, rail/tactic weights, anti-evasion normalization, damper logic — the behavior the SSOT must preserve |
| `ARCHITECTURE.md` | The `detection-data/` SSOT compile pattern (§4) Phase 2 implements |

---

*Master reconciliation for the FraudSafe scam-landscape catalog · Domain 0 · 2026-07-20 · the reference for Phase 2 "Comprehensive Single-Source Fraud Knowledge Engine" (DATA-06).*
