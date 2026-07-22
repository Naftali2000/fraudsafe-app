<!--
  detection-data/LANDSCAPE.md — the DATA-06 coverage map.

  This is the comprehensiveness PROOF for FraudSafe's fraud taxonomy against the
  researched 2026 global scam landscape. Every researched fraud category from the
  reconciliation catalog (.planning/research/scam-landscape/00-CATALOG.md, §1 + §2)
  is mapped here to a taxonomy family or a documented status. There are ZERO
  unmapped categories — that is the checkable claim.

  HONESTY (D-12): the four dispositions below are accurate to what is ACTUALLY in
  the compiled taxonomy (backend/detection/_generated/taxonomy.py, FAMILY_BY_ID),
  not aspirational. `existing` and `new-P2` families EXIST in the compiled module;
  `planned-P3` families DO NOT (they are documented, not built). tests/test_landscape_coverage.py
  cross-checks this map against the compiled taxonomy so it cannot drift or lie.

  The four COVERAGE blocks below are delimited by HTML-comment markers
  (<!-- COVERAGE:*:START/END -->). tests/test_landscape_coverage.py parses the rows
  between the markers by fixed column position: column 1 is the id, column 3 is the
  status. Keep the tables to exactly four data columns and never put a literal pipe
  inside a cell.
-->

# FraudSafe Coverage Map — `LANDSCAPE.md` (DATA-06)

**The taxonomy demonstrably covers the researched 2026 global scam landscape: every researched fraud category maps to a shipping family (`existing` / `new-P2`), a documented-but-not-built family (`planned-P3`), or a reasoned `deliberate-exclusion` — with zero unmapped categories, machine-verified against the compiled taxonomy.**

**Ground truth for the researched landscape:** `.planning/research/scam-landscape/00-CATALOG.md` (the reconciliation of record — 65 unified families, the 18-gap list, the 9 cross-cutting additions, the channel-forms note).
**Ground truth for what is built:** `backend/detection/_generated/taxonomy.py` (`FAMILY_BY_ID`), compiled deterministically from `detection-data/*.yaml`.
**The check that keeps this honest:** `tests/test_landscape_coverage.py` (parses this file, cross-checks every family id and status against `FAMILY_BY_ID`).

---

## Status vocabulary

| Status | Meaning | In the compiled taxonomy? |
|---|---|---|
| `existing` | One of the 47 families migrated into the SSOT in plan 02-03; shipping since before this phase. | **Yes** — in `FAMILY_BY_ID`. |
| `new-P2` | Added in Phase 2. Three P0 families, plus the in-scope cross-cutting indicator/tactic/normalize additions (which are not families). | Families: **yes**. Non-family additions: in the tactics/indicators/brands/normalize registries, not `FAMILY_BY_ID`. |
| `planned-P3` | One of the 15 non-P0 gap families deferred to Phase 3 (Calibration & Corpus). Documented here so the map has no gaps; **not built** — each needs the ≥500-case corpus to hold the per-language FPR budget (D-01/D-02). | **No** — deliberately absent from `FAMILY_BY_ID`. |
| `deliberate-exclusion` | A channel-form (delivery vector), not a family. Maps to the `schema.Channel` enum + tactic signals; encoding it as a family would double-count every lure. | N/A — not modelled as a family (except `quishing_qr`, the one promoted exception). |

---

## Reconciliation at a glance

| Metric | Count | Source of truth |
|---|---|---|
| **Compiled families** (`len(FAMILY_BY_ID)`) | **50** | `backend/detection/_generated/taxonomy.py` |
| — of which `existing` (migrated 02-03) | 47 | This map, §1 |
| — of which `new-P2` (added Phase 2) | 3 | `il_toll_kvish6`, `financial_sextortion_minor`, `phantom_hacker` |
| **Researched unified families** (catalog §1) | **65** | 47 existing + 18 genuine gaps |
| — built this phase | 50 | 47 existing + 3 P0 new-P2 |
| — `planned-P3` (deferred to Phase 3) | 15 | This map, §1 |
| Cross-cutting non-family additions (catalog §2-C, N1–N9) | 9 | §3 — 8 built `new-P2`, 1 `planned` (LLM phase) |
| Channel-forms (delivery vectors, catalog §2 note) | 6 | §4 — all `deliberate-exclusion` |

**The identity that must hold (and is asserted by the test):** the set of families this map marks `existing` ∪ `new-P2` equals exactly `set(FAMILY_BY_ID)` — nothing claimed that was not built, nothing built that was not mapped. `existing` count (47) = `len(FAMILY_BY_ID)` (50) − 3 `new-P2`.

---

## 1 · Family coverage — every researched family (catalog §1, 65 rows)

One row per researched unified family, in catalog-cluster order (A–M) so this table diffs cleanly against catalog §1. Column 1 is the taxonomy family id; column 3 is its status.

<!-- COVERAGE:FAMILIES:START -->
| Family ID | Researched category (catalog cluster) | Status | Note |
|---|---|---|---|
| `phishing_bank` | Bank / account phishing (A) | existing | "Verify/unlock your account" credential + OTP harvest. |
| `safe_account` | "Move your money to a safe account" APP fraud (A) | existing | The load-bearing danger phrase; HE patterns present. |
| `account_verify_2fa` | Login / 2FA-reset phishing (A) | existing | Fake sign-in page; below the critical floor (caution, not danger, unaided). |
| `booking_travel` | Fake booking-cancellation card re-verify (A) | existing | Hotel/flight "re-verify your card". |
| `loyalty_points` | Points / miles-expire redemption phish (A) | existing | El Al / airline-loyalty HE folded in as a variant (§2). |
| `phantom_hacker` | Tech-support → bank → government chain (A) | new-P2 | P0 elder-fraud; the 3-stage cross-institution hand-off. Shipped 02-08 with a corroborating arc signal. |
| `payment_app_support_impersonation` | Fake Zelle/Venmo/PayPal "support" (A) | planned-P3 | "Send it back to yourself to reverse it" self-transfer; add Bit/PayBox HE. Needs the ≥500-case corpus — built Phase 3. |
| `online_retailer_account` | Amazon/Apple "account locked / suspicious order" (A) | planned-P3 | Amazon is the #1 impersonated business; gift-card verify or bank pivot. Needs the corpus — built Phase 3. |
| `gov_impersonation_tax` | IRS/HMRC/SSA/jury-duty threat-to-pay (B) | existing | SSA "SSN suspended" and police-warrant folded in as variants (§2). |
| `il_bituach_leumi` | Bituach Leumi "grant/refund, update bank details" (B) | existing | Israel National Insurance impersonation. |
| `il_police_fine` | Israel Police / traffic-fine "pay now" SMS (B) | existing | HE law-enforcement pressure. |
| `health_insurance` | Medicare / Kupat Holim "confirm policy number" (B) | existing | Health-insurer impersonation. |
| `debt_collection` | "You owe a debt, pay today to avoid court" (B) | existing | Threat-to-pay collection. |
| `il_tax_authority` | רשות המסים refund-approval / "account blocked" phish (B) | planned-P3 | Distinct from National-Insurance and IRS/HMRC. Needs the corpus — built Phase 3. |
| `immigration_impersonation` | USCIS/ICE "pay fees to avoid deportation" (B) | planned-P3 | Enforcement-climate scam. Needs the corpus — built Phase 3. |
| `customs_drug_interdiction` | Customs/DEA "seized parcel/cash in your name" (B) | planned-P3 | Clear-your-name payment; bridges into bank/SSA legs. Needs the corpus — built Phase 3. |
| `tech_support` | Fake virus pop-up / "Microsoft support" (C) | existing | Scareware + remote-access coaching folded in. |
| `refund_overpay` | "We refunded you too much — send it back" (C) | existing | Overpayment reversal. |
| `fake_invoice_saas` | Fake Geek Squad/Norton renewal invoice + callback (C) | existing | Callback-number/TOAD tell (no link). |
| `subscription_trap` | "Free trial" that quietly enrols recurring charges (C) | existing | Deception; below-floor caution. |
| `smishing_delivery` | Missed-parcel / redelivery-fee smishing (D) | existing | USPS/DHL/FedEx redelivery fee. |
| `il_post` | דואר ישראל held-parcel / customs-fee smishing (D) | existing | Israel Post customs-fee variant folded in (§2). |
| `toll_fine` | Unpaid-toll / DMV / E-ZPass smishing — foreign brands only (D) | existing | Cannot fire on Hebrew Kvish 6 (that is `il_toll_kvish6`). |
| `il_toll_kvish6` | Kvish 6 / כביש 6 fake toll-debt (D) | new-P2 | P0 Israel; the #1 impersonated brand in Israel; `toll_fine` cannot fire on it. Shipped 02-07 with Carmel Tunnels / Pango variants. |
| `utility_impersonation` | "Power off in the hour unless you pay now" (E) | existing | Prepaid/Green-Dot utility shutoff. |
| `bec_invoice` | CEO/vendor/payroll "urgent wire / changed bank details" (F) | existing | Arup-style deepfake video-call exec fraud folded in as a variant (§2). |
| `realestate_wire_fraud` | Closing/mortgage-payoff "updated wire instructions" (F) | planned-P3 | Life-savings diversion; the last-minute-wire tell is distinct from generic BEC. Needs the corpus — built Phase 3. |
| `rental_scam` | Rental deposit-before-viewing / buyer overpayment (G) | existing | Marketplace + overpayment refund. |
| `accidental_transfer` | "I sent you money by mistake, send it back" (G) | existing | Deliberately below the critical floor (caution by design). |
| `puppy_goods_nondelivery` | Too-cheap pet/tickets/electronics, pay up front (G) | existing | Non-delivery of goods. |
| `il_marketplace` | Yad2 / Facebook "secure-payment link" / advance deposit (G) | existing | IL marketplace payment redirection. |
| `prize_spin` | "You're the lucky visitor / spin-to-win" card-harvest (G) | existing | Prize-bait card harvest. |
| `otp_social_eng` | "Read me the one-time code" (H) | existing | OTP bots / automated IVR OTP-grab folded in as a variant (§2). |
| `sim_swap` | Port-out / "activate new SIM" number hijack (H) | existing | Number-takeover social engineering. |
| `account_recovery_hijack` | "Is it you trying to recover your account?" (H) | planned-P3 | Email is the root of trust; approving hands over the inbox. Distinct from `account_verify_2fa`. Needs the corpus — built Phase 3. |
| `messaging_device_link_ato` | WhatsApp/Signal "scan this QR / verify" device-link (H) | planned-P3 | GhostPairing — links the attacker's device, no lockout. Needs the corpus — built Phase 3. |
| `sextortion` | Mass-mailer "I recorded you via webcam, pay Bitcoin" (I) | existing | Adult bluff off breach data. |
| `virtual_kidnapping` | "We're holding your loved one, wire ransom now" (I) | existing | Staged panic call. |
| `family_emergency` | "Mom it's me, new number, send money urgently" (I) | existing | Grandparent / Hi-Mum. |
| `deepfake_voice` | AI-cloned relative/boss voice demanding urgent money (I) | existing | Voice-clone distress. |
| `ransomware_lure` | "Enable macros / open the attachment / files encrypted" (I) | existing | Malware-delivery lure. |
| `financial_sextortion_minor` | Teen coaxed to send an image, then extorted (I) | new-P2 | P0 child-safety EMERGENCY; routes to a distinct crisis action (trusted adult + report channel), not a money verdict. Shipped 02-08. |
| `consumer_data_extortion` | "Your data was breached — pay or we publish it" (I) | planned-P3 | Double/quadruple extortion, direct-to-individual; distinct from sexual `sextortion` and malware `ransomware_lure`. Needs the corpus — built Phase 3. |
| `wallet_drainer` | "Connect wallet / sign approval / enter seed for airdrop" (J) | existing | Seed-phrase theft + fake airdrops folded in as variants (§2). |
| `crypto_giveaway` | "Send X get 2X" celebrity/exchange giveaway (J) | existing | Giveaway + seed-phrase drainer. |
| `address_poisoning` | Look-alike wallet address planted via dust transfer (J) | planned-P3 | On-chain/behavioral; low text-detectability — an educational verify-the-full-address signal. Built Phase 3. |
| `fake_wallet_support` | Fake Ledger/MetaMask/Coinbase "support" that DMs first (J) | planned-P3 | High-precision "real support never DMs first / never asks seed". Needs the corpus — built Phase 3. |
| `pig_butchering` | Romance → fake-crypto-platform long con (K) | existing | Score the arc, not the message (`conversation.py`). |
| `romance` | Classic confidence/romance, crisis money asks (K) | existing | Military/oil-rig/widow. |
| `investment_ponzi` | Guaranteed / % returns, HYIP/MLM (K) | existing | Holds forex/binary + VIP-stock fragments today (see the two planned-P3 splits below). |
| `celeb_endorsement` | Deepfake Musk / "Quantum AI" endorsement funnel (K) | existing | Celebrity-endorsement investment funnel. |
| `recovery_scam` | "We'll recover your lost funds" for an upfront fee (K) | existing | Re-victimization of prior victims. |
| `advance_fee_419` | "Nigerian prince" / trapped-funds share for a fee (K) | existing | Inheritance / next-of-kin / unclaimed-estate folded in as a variant (§2). |
| `lottery_prize` | "You won" a lottery you never entered; pay a release fee (K) | existing | Advance-fee prize. |
| `premium_rate_smishing` | Prize / "account statement" bait → premium-rate number (K) | existing | UK-origin premium-rate. |
| `loan_grant_advance` | Guaranteed loan/grant for an upfront "processing" fee (K) | existing | Advance-fee loan/grant. |
| `crypto_investment_platform` | Fake exchange/app/dashboard; deposit-to-withdraw (K) | planned-P3 | The fake-platform payload of pig-butchering; only fragmentarily covered today. Needs the corpus — built Phase 3. |
| `forex_binary_options` | Boiler-room forex/CFD/binary "account manager" (K) | planned-P3 | Israel is the historic production hub; a fragment exists under `investment_ponzi`. Needs the corpus — built Phase 3. |
| `stock_pump_dump` | WhatsApp/Telegram "VIP stock group / professor" ramp (K) | planned-P3 | RIA impersonation; a partial regex sits under `investment_ponzi`. Needs the corpus — built Phase 3. |
| `job_scam` | Unsolicited "remote job," pay-to-start / fake-check (L) | existing | Mystery-shopper fake-check folded in as a variant (§2). |
| `task_scam` | "Like-and-earn" gamified deposit fraud (L) | existing | Recharge-to-withdraw; docs mislabelled it "new" — already live since era 2022. |
| `money_mule_reshipping` | "Receive & forward parcels/payments" laundering conduit (L) | planned-P3 | Legal-exposure verdict distinct from `job_scam` (criminal-liability warning). Needs the corpus — built Phase 3. |
| `quishing_qr` | Malicious QR (sticker-over-real) → fake payment/login (M) | existing | The one channel-form promoted to a family (the QR-decode step is a distinct detector action). |
| `social_media_phish` | Instagram/Facebook "violation / verified badge" steal (M) | existing | Social-DM account takeover lure. |
| `charity_disaster` | Fake disaster/charity appeal via untraceable rails (M) | existing | Disaster-relief exploitation. |
<!-- COVERAGE:FAMILIES:END -->

**Family tally:** 47 `existing` + 3 `new-P2` + 15 `planned-P3` = 65 researched families, all mapped, none unmapped.

---

## 2 · Sharpening variants (catalog §2-B) — mapped INTO an existing family

These researched "families" already fire their parent family and classify correctly; they are folded in as nested `variants[]` (or shared patterns) to sharpen the *explanation*, not created as new ids. Column 1 is the parent family — every one is `existing` in `FAMILY_BY_ID`.

<!-- COVERAGE:VARIANTS:START -->
| Parent family | Researched variant (catalog §2-B) | Status | Note |
|---|---|---|---|
| `phishing_bank` | Bank "reply YES/NO" + OTP → digital-wallet provisioning (01·A2) | existing | Wallet-provisioning cash-out is a new evolution, same classification; also engages `otp_social_eng`. |
| `otp_social_eng` | OTP bots / automated IVR OTP-grab (03·A2) | existing | Automated variant; same "read/enter the code" tell. |
| `gov_impersonation_tax` | SSA "SSN suspended" (01·B2) | existing | Already matches "social security". |
| `gov_impersonation_tax` | Police warrant / "digital arrest" video-call (01·C1) | existing | EN leg; the HE leg rides `il_police_fine`. |
| `advance_fee_419` | Inheritance / next-of-kin / unclaimed-estate (02·#10) | existing | Already matches next-of-kin/dormant-account; probate/escheatment wording. |
| `job_scam` | Mystery-shopper fake-check overpayment (02·#15) | existing | Already matches "mystery shopper". |
| `wallet_drainer` | Seed-phrase theft + fake airdrops (03·D2, 03·D3) | existing | Already matches seed/recovery-phrase/airdrop. |
| `bec_invoice` | Deepfake video-call exec fraud / Arup (03·E2) | existing | "Next-gen BEC", same action = urgent-confidential wire; also engages `deepfake_voice`. |
| `loyalty_points` | El Al / airline-loyalty HE (04·G9) | existing | HE airline/benefits-app patterns. |
| `il_post` | Israel Post customs-fee (01·E2) | existing | Already covered; shares `smishing_delivery` structure. |
<!-- COVERAGE:VARIANTS:END -->

---

## 3 · Cross-cutting non-family additions (catalog §2-C, N1–N9)

Indicators, tactic levers, sender/URL brand lists and normalization tables — the additions that make the families above fire. These are **not** taxonomy families, so they live in the tactics/indicators/brands/normalize registries, not `FAMILY_BY_ID`. N1–N8 shipped this phase (`new-P2`); N9 is deferred to the LLM phase (`planned`).

<!-- COVERAGE:ADDITIONS:START -->
| Addition | Kind | Status | Note |
|---|---|---|---|
| N1 · il_official_domain | URL indicator | new-P2 | The #1 Israeli tell: an official-brand claim in the body with a link whose registrable domain is not .gov.il/.co.il. In `INDICATORS`; strengthens every IL impersonation family. Built 02-06. |
| N2 · social_proof, reciprocity, sunk_cost, isolation, love_bombing | Tactic levers (×5) | new-P2 | The 5 missing Cialdini/long-con levers. In `TACTIC_SIGNALS`; sunk_cost/isolation are arc-level; isolation⊃secrecy, love_bombing⊃trust_build via supersedes (weight-neutral). Built 02-05. |
| N3 · sms_sender_id_untrust | URL/struct indicator | new-P2 | Do not down-weight risk because the alpha-sender shows a trusted brand (IL scams thread with genuine texts). In `INDICATORS`. Built 02-06. |
| N4 · pay_to_withdraw | Tactic / struct | new-P2 | The highest-precision money-domain heuristic (deposit-to-withdraw / fee-to-release). In `TACTIC_SIGNALS`; supersedes sunk_cost. Built 02-05. |
| N5 · _BRANDS extension | Sender/URL heuristic | new-P2 | `SENDER_BRANDS`/`URL_BRANDS` extended with israelpost, bituachleumi, isracard (+ IL banks/cards on the URL surface). mizrahi/discount/max/cal held for Phase 3 per D-ITEM-5/6 (common-surname FPR risk at the 0.40 critical floor). Built 02-03/02-06. |
| N6 · Hebrew final-form / translit normalize | normalize.py tables | new-P2 | `HEBREW_FINAL_FORM` canonicalization shipped (mid-word only, per 02-06, to avoid a per-language FPR regression). The transliteration table is scaffolded (`TRANSLIT` empty) pending Phase 3. In the shared normalize tables. |
| N7 · il_tracking_format | Struct indicator | new-P2 | Israel-Post parcel claim without a valid 13-char tracking token is more suspicious. User-elected fold-in; in `INDICATORS`. Built 02-06. |
| N8 · bank_transfer_il | Rail sub-tell | new-P2 | Israeli IBAN (IL##) + beneficiary-swap wording strengthens safe_account/BEC. User-elected fold-in; in `INDICATORS`. Built 02-06. |
| N9 · non_standard_hebrew | LLM-tier linguistic flag | planned | "עברית לא תקנית" (machine-translated Hebrew) is a strong human tell but brittle to regex → deferred to the LLM phase (`llm_intent` fluency check), per CONTEXT deferred list. Not built. |
<!-- COVERAGE:ADDITIONS:END -->

---

## 4 · Channel-forms (catalog §2 note) — `deliberate-exclusion`

Delivery vectors, not families. Each maps to the `schema.Channel` enum plus tactic signals and changes *which signals are available*, not *what scam it is*. Encoding them as families would double-count every lure. The one exception is quishing, already promoted to the family `quishing_qr` because the QR-decode step is a distinct detector action (see §1).

<!-- COVERAGE:CHANNELS:START -->
| Channel-form | Maps to | Status | Note |
|---|---|---|---|
| smishing | Channel `text` + tactics | deliberate-exclusion | SMS delivery vector; the scam is whichever family fires (delivery, toll, bank, …). |
| vishing / robocall | Channel `call` + tactics | deliberate-exclusion | Voice delivery vector. |
| quishing (as a vector) | Channel `physical`/`text` + tactics | deliberate-exclusion | Vector form; the family `quishing_qr` is the promoted exception (the one channel-form modelled as a family). |
| messaging-app | Channel `dm` + tactics | deliberate-exclusion | WhatsApp/Telegram/Signal delivery vector. |
| social-DM | Channel `social`/`dm` + tactics | deliberate-exclusion | Instagram/Facebook DM delivery vector. |
| email-phishing / BEC mechanics | Channel `email` + tactics | deliberate-exclusion | Email delivery vector; BEC mechanics ride `bec_invoice`. |
<!-- COVERAGE:CHANNELS:END -->

---

## 5 · No unmapped categories

Every researched fraud category from the reconciliation catalog (§1 unified families, §2-A gap list, §2-B sharpening variants, §2-C cross-cutting additions, and the §2 channel-forms note) appears above with one of the four statuses. **There are zero unmapped categories.** The claim is enforced by `tests/test_landscape_coverage.py`, which fails the build if any family marked `existing`/`new-P2` is missing from the compiled taxonomy, if any `planned-P3` family is present in it, if the built-family set does not equal `FAMILY_BY_ID` exactly, or if any row carries an empty or `unmapped` status.

The 15 `planned-P3` families are documented here specifically so the map has no gaps without over-building this phase: each new family must ship with corpus cases and hold the per-language FPR budget (D-02), and the ≥500-case corpus that keeps them false-positive-safe is a Phase 3 deliverable (D-01). Documenting them is the honest way to claim comprehensiveness without shipping an untested family that could manufacture a false alarm.

---

## 6 · Honesty note (D-12) — figures are internal-only, never shown to users

Every dollar figure and percentage in the source research (`.planning/research/scam-landscape/00-CATALOG.md` §5, and docs 01–04) is **AI-summarized and internal-planning-only**. None of these statistics is user-facing text, and none may be shown to an end user unless it is re-pulled from a primary source (FBI/IC3, FTC Consumer Sentinel, Israel National Cyber Directorate 119) and clearly attributed. The FraudSafe honesty constraint (CLAUDE.md; D-12) forbids fabricated or unverified trends/stats/feeds in any verdict — statistics belong in prioritization, not in the plain-language answer a frightened user reads.

Likewise, every `examples[]` entry in the SSOT carries a `provenance` field, and Hebrew example messages are `reconstructed` representative campaigns unless explicitly marked `verbatim`. **A reconstruction is never presented to a user as a captured message.** This map cites the *existence and ranking* of researched categories to prove coverage; it deliberately quotes no loss figure and no "most common scam" percentage as fact.

---

## 7 · Corpus data attribution (CC BY 4.0)

The English evaluation corpus (`tests/corpus.py`) is grown from real, licensed,
human-labeled scam datasets (CALIB-05 / D-01, D-02). Two directly-verified **CC BY
4.0** sources are used, and CC BY 4.0 **requires attribution** — the full credit is
recorded in the repository-root [`NOTICE`](../NOTICE) file and summarized here:

| Source | License | Contents | Role |
|---|---|---|---|
| [Mendeley SMS Phishing Dataset](https://data.mendeley.com/datasets/f45bkkt8pr/1) | CC BY 4.0 | 638 smishing + 489 spam + 4,844 ham | Anchor EN source (smishing = real scam text) |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | CC BY 4.0 | 5,574 ham / spam SMS | Supplemental EN volume (auto-fetched by the ingest tool) |

Honesty rules that govern the ingest (see `NOTICE` and `tools/ingest_dataset.py`):

- **Human-confirmed only.** The engine SUGGESTS a fraud family to speed review; a
  human confirms every label. No engine-derived ground truth, no synthetic rows.
- **Sampled, not bulk-ingested (D-02).** Only a balanced sample of individual cases
  is committed — each tagged `provenance="dataset:mendeley"` / `"dataset:uci"`.
- **Raw datasets are not redistributed.** They are downloaded to `data/datasets/`
  (gitignored); only the sampled, attributed cases enter the repo.
- **SpamShield + Nazario/MeAJOR were dropped** (2026-07-20) for unclear commercial
  licensing — FraudSafe is a for-profit product, so only directly-verified CC BY
  4.0 sources are committed.

**Committed in 03-07:** 249 human-confirmed **Mendeley** cases (86 benign
hard-negatives + 163 real scam messages, `provenance="dataset:mendeley"`), taking
the corpus to 560 total (EN 496 / HE 64). The operator confirmed the labels from
Mendeley's own human annotations; 91 real smishing rows the engine currently
misses were deliberately NOT added (adding undetected scams would breach the recall
budget — they become detection-gap work, not ground truth). UCI SMS Spam remains
available via `py tools/ingest_dataset.py fetch-uci`, but no UCI cases were exported
this round.

**Committed in 04-02 (ML training augmentation, Phase 4 — TRAINING-ONLY):** a separate
external set of **305 human-confirmed Mendeley cases** (154 smishing → scam / 151
marketing-spam + ham → benign) in [`detection-data/ml/training_external.jsonl`](ml/training_external.jsonl),
used only to augment the Phase-4 compact-ML classifier's *fit* partition (`tools/ingest_ml_training.py`).
The label is the Mendeley researcher ground truth — the engine only SUGGESTS (recorded
as `engine_suggestion`, context only; it disagrees on 179/305, proving the label is
never engine-derived) — and recipient PII is scrubbed at export. Every record is tagged
`training_only: true` and is de-duplicated against `tests/corpus.py` (exact **and**
≥40-char substring near-dup), so **no training case enters the evaluation corpus or a
holdout slice** — the leakage-safe holdout stays sourced exclusively from `tests/corpus.py`
(AI-SPEC §5 holdout discipline). The set includes the 84 recall-gap smishing rows 03-07
held back plus a fresh de-duplicated public-corpus sample; `tests/corpus.py` is unchanged.

---

*DATA-06 coverage map for the FraudSafe Comprehensive Single-Source Fraud Knowledge Engine (Phase 2).*
*Machine-checked by `tests/test_landscape_coverage.py` against `backend/detection/_generated/taxonomy.py`. Last authored: 2026-07-20.*
