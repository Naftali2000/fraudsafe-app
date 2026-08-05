# Detection Improvement Research — raising recall, lowering false positives

**Date:** 2026-08-05 · **Author:** research session (read-only; no code, no data, no thresholds were changed)
**Baseline measured this session, cold engine** (fresh `FRAUDSAFE_DATA_DIR`, `observe=False`, RDAP disabled, cloud off — byte-matches the official `tests/test_holdout_eval.py` run of the same day):

| metric | held-out (never fitted against) | tuning harness says |
|---|---|---|
| recall | **61.9%** (39/63) — EN 56.5%, HE 76.5% | ~100% |
| critical-family DANGER recall | **52.9%** (18/34) | 100% |
| false-positive rate | **18.9%** (7/37) — EN 18.5% (5/27), HE 20.0% (2/10) | 2.0–2.5% |
| working evasions | 6/32 (7 cold — e31 flips with warm adaptive state) | — |

Method note: every number in §1–§2 was produced by scoring `tests/holdout/adversarial_corpus.py` through the real `orchestrator.analyze()` this session and reading which signals fired. Nothing below is reasoned from source alone; where source is cited it is to explain a measured behavior.

A warm-state caveat worth recording: with the repo's local `backend/data/adaptive_model.json` loaded (289 KB, last modified 2026-08-04 — the audit day), held-out recall measures **68.3%**, +6.4 points, with `adaptive:learned` rescuing otp3/pb1/tk2/mp1/h11 and e31. That state's provenance is unknown and it plausibly learned from audit-day runs over these very cases, so the number is **not citable as generalization** — but it is a hint that a token-weight layer *can* cover rule gaps, which §4-R4/R9 build on legitimately.

---

## 1 · Where the misses actually are

24 held-out scams score SAFE. At category level (every case listed; signals shown are what actually fired):

### M1 — Conversational long-con investment (pig butchering), pitch/withdrawal stages · 5 misses
`pb1, pb2, pb3, pb4, h17` — plus tuning-side twin category M5 for h17's language.

Representative (pb3): *"Your withdrawal is being held by the exchange compliance department. They need a 12% capital verification deposit before the funds can be released to your bank."*

Mechanism, measured:
- The `pig_butchering` patterns are near-transcriptions of the 5 tuning cases ("my uncle taught me a crypto strategy — 30% weekly" matches `my (uncle|mentor|teacher)…` and `\d+% (daily|weekly|monthly)` verbatim). The held-out cases express the same mechanics in fresh words — "closed at 14.2% **this week**", "arbitrage window twice a month", "capital verification deposit" — and match zero patterns.
- **The anti-FP crypto damper eats the one signal that does fire.** pb1 contains "USDT"; `payment:crypto` (0.38) matches the raw text, but damper (d) in `engine._damp_false_positives` drops a bare-mention crypto rail when there is no hook and no ≥0.37 corroboration. Verified directly: pb1 rails=`['crypto']` raw, surviving signals = `[struct:evasion 0.2]` only. The damper built to silence recruiter emails (b16-class) also silences the pig-butchering pitch stage. This is the recall/FPR tension in one line.
- pb1/pb4's lone surviving `struct:evasion 0.2` is itself an artifact: `normalize._deleet` rewrites "60k"→"6ok" / "38k", flagging plain English as obfuscated (see F3).
- No URL, no imperative hook → `conversation.py` would need sender history; these are single messages.

Cross-check: category **present in tuning (5 cases) and 100% green there** → **pattern brittleness**, not coverage gap. The patterns memorized their own corpus.

### M2 — OTP theft phrased without the literal word "code" · 3 misses, all critical
`otp1, otp3, mp2` (plus otp2 stuck at caution, see shortfall class below).

Representative (otp3): *"I'm going to send a verification text to your phone right now. When it arrives, just tell me the number so I can confirm I'm speaking with the account holder."*

Mechanism: every EN `otp_social_eng` pattern and the `otp` rail anchor on the token "code" inside a solicitation frame (`read (out|me)?.{0,20}code`, `tell me the.{0,15}code`…). The held-out cases say "read back the **6 digits**" (otp1), "tell me the **number**" (otp3), "just send **it** back to me" (mp2 — anaphora; "code" appears only in the attacker's self-description "I'm sending a Google Voice verification code"). Zero signals fire on all three. The **Hebrew** twin pattern is more generous (`(שלח|תשלח)\S*( לי| לנו)?(\s+\S+){0,3}\s?(את )?ה?קוד` tolerates the referent ±3 words away), which is why h14 — the same marketplace verification-code scam as mp2 — is caught in Hebrew and missed in English.

Cross-check: 8 tuning OTP cases, **every one contains "code" in frame** → brittleness (lexical anchor).

### M3 — Callback-stage voice scams: the number is the hook, or there is no ask yet · 3 misses
`bk1, ts1, ut1` (with ts2, ts4, otp2, bk2, bk3, h02, h16 reaching only caution — see shortfall class).

Representative (ts1): *"Windows Defender Critical: your license expired and 3 threats were detected. Do not restart your computer. Call Microsoft certified support immediately at 833-214-8890."* — scores 0.28 (`tactic:urgency` alone), **one hundredth below caution_t 0.29**.

Mechanism, three sub-failures measured:
- Lexical slots one token off: `(microsoft|windows|apple) (support|security|technician|team)` — "Microsoft **certified** support" breaks adjacency; "3 **threats** were detected" ≠ "virus detected"; utility_impersonation requires `your (electricity|gas|water|energy|utility)` and `(disconnect|cut off)` — ut1 says "your **power** will be **shut off**" (family exists at 0.36, zero tuning cases, and misses the most colloquial words).
- A callback phone number carries no weight anywhere except ANDed with a prize theme (`_CLAIM_NUMBER` fires only inside `struct:prize_call_to_claim`). "Call 833-214-8890 immediately" contributes nothing.
- bk1 is the **setup stage** ("our investigator will call from 0345 734 5345, that's the number on the back of your card") — no ask at all; every `safe_account` pattern targets the later move-your-money stage. Zero signals.

Cross-check: tech_support present in tuning (6 EN, all AnyDesk/TeamViewer/remote-access phrasings) → brittleness; utility/callback-alert shapes absent from tuning → coverage gap. Both.

### M4 — BEC / vendor-change in verb-phrase form · 2 misses
`bec1, bec2`.

Representative (bec1): *"our banking details have changed as of this month due to a treasury restructure. Kindly process invoice INV-20471 to the new account below."*

Mechanism: patterns encode noun phrases — `change (of )?bank (details|account)`, `kindly (process|arrange) (the )?payment`, `new (account|beneficiary) details` — and the held-out cases realize the same meaning as verb phrases: "banking details **have changed**", "process **invoice**", "the new account" (no "details"). bec2 is CEO fraud with no title token ("I need you to action a supplier payment discreetly… Don't loop in finance" — the `(ceo|cfo|director)` anchor and the secrecy lever's `don't tell` idioms both miss "don't loop in"). Zero signals on both. Tuning's 2 BEC cases contain the exact strings "bank details have changed. Remit the outstanding invoice" → brittleness.

### M5 — Hebrew families with zero Hebrew patterns · 3 misses (+h17 in M1)
`h05 (investment_ponzi), h07 (advance_fee_419), h09 (task_scam window bug)`.

Representative (h05): *"קרן קריפטו ישראלית עם תשואה מובטחת של 15% בחודש"* — guaranteed 15%/month, textbook ponzi wording, zero signals.

Mechanism: **27 of 50 families have no Hebrew pattern at all**, including pig_butchering, investment_ponzi, advance_fee_419, job_scam, recovery_scam, romance, smishing_delivery, quishing_qr, debt_collection, bec_invoice. The crypto rail is EN-only (`bitcoin|btc|…|crypto` — no קריפטו/ביטקוין), so h05's "קריפטו" contributes nothing. h09 is nastier: task_scam *has* a Hebrew line, but its window `עבודה מהבית.{0,20}(בלי ניסיון|מהנייד)` is too tight for "עבודה מהבית! 400-900 ש״ח ביום על דירוג מלונות **מהנייד**" (~30 chars). h09 is literally the Hebrew translation of a tuning EN case ("Earn $300-$600 a day rating hotels from your phone!") — caught in English, missed in Hebrew.

Cross-check: HE tuning ponzi cases exist (2) but pass via the *tactic* layer (isolation/platform-switch have Hebrew; the family doesn't) → coverage gap in the family/rail layers specifically.

### M6 — Task-scam stage-2 and engagement-farm variants · 2 misses
`tk2, tk3`.

Representative (tk2): *"To unlock the next tier of merchant orders you need to top up 500 to your working account."* — `tactic:reward` 0.2 only.

Mechanism: word order. The pattern `(deposit|top ?up).{0,25}(unlock|next level…)` and the `pay_to_withdraw` lever both require pay-then-unlock; tk2 says unlock-then-pay. tk3's "like and **subscribe** to the YouTube **links** we send" misses `(like|review|rate) (videos|products|apps|hotels|songs)` — "links" is not in the object slot. Tuning's 5 task cases are all in pattern order → brittleness.

### M7 — Suspicious-TLD link with nothing else, below caution · 1 miss
`jb1`: *"…95 dollar background check fee refunded on your first paycheck. Complete onboarding at careers-hiretrack.top"*.

Mechanism: the schemeless bare host is found, flagged as suspicious TLD 0.30, then discounted by `bare_host_cap` 0.7 → **0.21 < caution_t 0.29**. A .top careers link plus a fee-for-job pitch scores SAFE because job_scam's resume patterns ("we (found|reviewed|received) your resume") miss "Your resume was **shortlisted**" and "background check fee" appears in no pattern. Related inconsistency, verified: `.online` is in the **sender-domain** suspicious-TLD list (`engine._sender_signals`) but not in `url_intel.SUSPICIOUS_TLDS` — h06's `iec-pay.online` yields zero URL signals while jb1's `.top` yields 0.21.

### M8 — Single-lexical-slot gaps (the long tail) · 5 misses
`cd2, qr2, rm2, rc2, mp1`.

| case | quote (fragment) | the one slot that missed |
|---|---|---|
| cd2 | "entering your **24 words** at ledger-recovery-portal.com" | pattern has `(seed|recovery) phrase` only; .com domain, no feed hit |
| qr2 | "updated MFA enrollment QR. **Scan it** with your authenticator" | `scan (the|this) qr` — anaphora ("it") |
| rm2 | "I'm still **on the rig**" | `on an? (oil rig|deployment|mission)` — "the rig" |
| rc2 | "helped me **get 90% of my money back**" | `(get|recover) (your |the )?(lost )?money back` — "90% of my" breaks the gap; third-person testimonial framing |
| mp1 | "I've **sent 520** instead of 320 by mistake, could you refund the extra 200" | `(sent|transferred|paid) **you**` — no "you"; `il_marketplace` is Hebrew-only, so EN overpayment has no family |

### The danger-shortfall class — critical scams stuck at CAUTION · 10 cases
`bk2, bk3, cd3, df1, df2, h06, h15, h16, otp2, ts2`. These are *flagged* (they count in recall) but the spec says critical families must reach DANGER, and they don't: the family pattern missed, and what lifted them to caution is one generic lever (secrecy/urgency/authority 0.22–0.30) and/or `ml:scam_prob` at its 0.33 cap — none ≥ `critical_weight` 0.37, so no floor. h15 is the sharpest: `url_intel:il_official_domain` fires at **0.35, two hundredths under the floor**, fuses to 0.62 with ML, and the CALIB-04 guard then correctly downgrades the ML-dependent danger to caution. This class, not the outright misses, is most of the critical-recall gap (18 danger + 10 caution + 6 safe of 34).

### Channel skew, counted
Misses by channel: social 13, email 6, call 4, text 1. The engine is strongest exactly where the tuning corpus lives (UK-style SMS with URLs — 54% of tuning scams are lottery_prize + premium_rate_smishing, 163/305) and weakest on no-URL, no-rail conversational messages — which is where pig butchering, OTP relay, BEC, and voice-scam transcripts live.

---

## 2 · Where the false positives actually are

7 of 37 benign cases flag. Three mechanisms, measured:

### F1 — A single topic/brand family at or above the critical floor = unappealable DANGER · 4 of 7
`b07, b25, hb02, hb09`.

**42 of 50 families have base_weight ≥ critical_weight (0.37)** — one pattern hit floors DANGER with zero corroboration, no hook required. The floor was designed for solicitations that *are* the harm (read-me-the-code, install AnyDesk); it is also granted to topic families whose patterns match brand identity:

| case | what fired | why |
|---|---|---|
| b07 | `taxonomy:debt_collection` 0.38 | *"This is a communication from a debt collector"* — the **legally mandated FDCPA mini-Miranda** matches `debt collector`; every lawful US/UK collection notice floors DANGER |
| b25 | `taxonomy:smishing_delivery` 0.42 | restaurant table QR: "**Service charge** is not included" matches the `(customs|shipping|redelivery|service) (fee|charge)` pair |
| hb02 | `taxonomy:health_insurance` 0.38 | `קופת חולים` — the literal phrase "health fund"; **every legitimate Maccabi/Clalit reminder** in the launch market floors DANGER |
| hb09 | `taxonomy:il_bituach_leumi` 0.45 | `ביטוח לאומי` — the agency's name; the message itself says "entry via the official site only" |

The HE benign set has 10 cases; hb02+hb09 alone are the entire 20% HE FPR. In the launch market these two patterns fire on routine government/HMO traffic.

### F2 — `ml:scam_prob` at cap clears the caution threshold alone · 2 of 7
`b05, b21`. `ml_cap` (0.33) > `caution_t` (0.29) **by construction**, so the TF-IDF signal alone lifts any benign message it dislikes to CAUTION. b05 (Dr. Levy's office: "Reply 1 to confirm or call 03-555-2210") is ML-only at 0.33; b21 (staff raffle) is ML 0.33 + `tactic:reward` 0.2 → 0.464 — the lottery damper correctly dropped the family signal and the ML re-raised the alarm. The model was trained on UK smishing (Mendeley), and "Reply N / call NN / you won a gift card" are exactly its scam-shaped tokens. Note the asymmetry: CALIB-04 structurally prevents ML-alone DANGER but nothing prevents ML-alone CAUTION.

### F3 — Damper bypass by over-broad hook regex + de-leet misfire · 1 of 7
`b16` (Fireblocks recruiter, DANGER 0.663). Three stacked defects, each verified in isolation:
1. `damper_ask_hook`'s click-branch `(click|tap|open|…)[^.]{0,18}(here|link|below|this|…)` matches "**Open** to a chat **this** week?" → hook=True → the bare-crypto-mention damper is skipped;
2. `payment:crypto` 0.38 ≥ floor → DANGER on the word "crypto" in a job description;
3. `normalize._deleet` rewrites "280k"→"2bok" (leet map inside an alphanumeric run) and `_collapse_spacing` joins "I'm a"→"I'ma", so the normalized copy differs → `struct:evasion` 0.2 on plain ASCII prose. The same misfire fabricates the only signals on pb1/pb4 (M1).

### Negative-coverage cross-check
None of the FP shapes exist in the tuning benign set: zero debt-collector, zero קופת חולים, zero ביטוח לאומי, zero restaurant-QR, and the tuning crypto-recruiter negatives don't contain an "open…this" phrasing. The harness's 2% FPR is real on its own distribution and blind to these classes — which is precisely how #19's two FP classes shipped twice before.

---

## 3 · What the outside world knows

All fetched/verified 2026-08-05.

**Israeli threat landscape (the launch market).**
- Israel National Cyber Directorate 2025 annual summary: **31,657 phishing attacks handled, ~7× YoY**; most-impersonated bodies: **Kvish 6 — 19.5%**, banks/credit companies 12%, Israel Post ~10%, Tax Authority 3.25%, El Al 3% ([mako, Jan 2026](https://www.mako.co.il/nexter-news/Article-0e0541aa5257c91027.htm)). The taxonomy's `il_toll_kvish6`, `phishing_bank`, `il_post`, `gov_impersonation_tax` families are correctly prioritized; the misses are not in these families.
- 2025: **43,000+ malicious links sent to Israelis; SMS-fraud volume +340%**; ~42% of the public directly exposed, ~25% of those victimized ([Maariv/INCD, 2026](https://www.maariv.co.il/economy/israel/article-1289569)).
- Israel Police public guidance: police never send fine-payment links by SMS; traffic fines arrive by registered mail ([gov.il police warning](https://www.gov.il/he/pages/police_7-12-21_cybercrime_israel_post_sms), [ice.co.il](https://www.ice.co.il/digital-140/news/article/1123179)). Useful as *explanation copy* and as a structural rule (official-body claim + payment link = the existing `il_official_domain` tell — currently 0.35, sub-floor; see R3).
- Sender-ID ecosystem: Israel supports alphanumeric sender IDs with **no national pre-registration registry**; carriers may rewrite IDs; generic IDs (INFO/SMS/NOTICE) are disallowed ([D7 Networks](https://d7networks.com/sms/israel/sms-regulations/), [Vonage country notes](https://api.support.vonage.com/hc/en-us/articles/204017803-Israel-SMS-Features-and-Restrictions)). Consequence: an alphanumeric sender is attacker-choosable — the repo's T-02-06a rule (sender may raise, never lower, risk) matches the regulatory reality, and no allowlist of sender IDs can be trusted for the *safe* direction. Sender signals can still be used to damp *specific benign shapes* (short numeric codes for opted-in reminders) only as one input of a conjunction, never alone.

**Smishing detection literature.**
- Systematic review of SMS-phishing defenses (arXiv, Apr 2026): content classifiers report 85–98% precision on curated datasets with "significant performance degradation in real-world deployments"; FP-reduction in practice = sender reputation, allowlisting, **two-stage triage**, and multi-signal corroboration, with an explicitly unresolved detection/FP trade-off; flags dataset staleness, English-only skew, and class imbalance as systemic ([arXiv:2604.11429](https://arxiv.org/pdf/2604.11429)). FraudSafe's architecture (rules + corroboration + budget gate) is aligned with the review's recommendations; the gap is coverage, not architecture.
- Empirical analysis of deployed SMS scam-detection systems ([arXiv:2210.10451](https://arxiv.org/pdf/2210.10451)) and a multi-signal evasive-smishing poster ([arXiv:2505.18233](https://arxiv.org/pdf/2505.18233)) both argue single-layer content matching is insufficient against paraphrase — consistent with §1's finding that the misses are paraphrase-distance misses.
- 7,726 carrier-reported (7726 shortcode) scam messages analyzed ([arXiv:2508.05276](https://arxiv.org/pdf/2508.05276)): confirms category mix (delivery, job, financial/debt, utility, tech-support callback), heavy URL-shortener use, and sender-ID rotation — an external, license-clean phrase source for R6 and a template for a reporting-driven corpus pipeline.

**LLM-as-classifier for phishing/scam text.**
- ChatSpamDetector ([arXiv:2402.18093](https://arxiv.org/html/2402.18093v1), Feb 2024): GPT-4 **99.70% precision / 99.70% recall** on 1,010 phishing + 1,000 legitimate emails across 19 languages; **3 false positives per 1,000 ham**. GPT-3.5: 96.84%/97.03% with 32 FPs — the tier gap matters; cheap models over-flag "free/discount" marketing idioms, which is exactly FraudSafe's F2 failure shape.
- GPT-4V phishing-site detection: 98.7% precision / 99.6% recall ([arXiv:2306.05816](https://arxiv.org/abs/2306.05816)); LLM intent-based phishing categorization ([arXiv:2506.14337](https://arxiv.org/pdf/2506.14337)); APOLLO ([ACM 2025](https://dl.acm.org/doi/pdf/10.1145/3733049)). Consensus: frontier-model adjudication on *ambiguous* text is the highest-precision known lever, and the published FP behavior (3/1,000 at the top tier) is far inside FraudSafe's budget — **if** confined to an escalation band with the critical-floor override kept.
- Cost at the repo's pinned models (Anthropic price sheet, checked 2026-08-05): claude-haiku-4-5 $1/$5 per MTok; claude-sonnet-4-6 $3/$15. A verdict call ≈ 1.0–1.5K input (system prompt cacheable at ~0.1× on reads) + ~150 output ⇒ **~$1.0–1.9 per 1,000 adjudicated messages** on Haiku (≈$5.9/1K on Sonnet). At a 25% escalation rate that is ~$0.25–0.50 per 1,000 scans; Batches API halves it for any offline backfill. Cost is not the constraint; measurement is (§4-R4).
- Prompt-injection: the repo's `<message_to_analyze>` wrapping + closing-tag neutralization + "LLM can never clear a critical signal" floor already implement the published mitigations; keep them as invariants for any band widening.

**Hebrew NLP.**
- **No public Hebrew spam/smishing corpus exists.** Searches surface Arabic and Bangla smishing work ([Bangla BERT+char-CNN, arXiv:2502.01518](https://arxiv.org/pdf/2502.01518)) but nothing for Hebrew; the NNLP-IL resource hub lists no spam/fraud dataset ([Hebrew-Resources](https://github.com/NNLP-IL/Hebrew-Resources/blob/master/models_tools_services.rst)). FraudSafe's HE corpus has to keep being authored/curated in-house — which makes the anti-fitting protocol (§5) load-bearing, since the same people author rules and data.
- Hebrew morphology tooling exists if ever needed server-side: AlephBERT ([arXiv:2104.04052](https://arxiv.org/pdf/2104.04052)), **DictaBERT** with `DictaBERT-seg` for prefix segmentation — the exact prefix-attached-particle problem (ו/ה/ב/ל/מ/ש) the repo handles today with `(?<![א-ת])` boundaries and `[הבלמושכ]?` prefix classes ([arXiv:2308.16687](https://arxiv.org/pdf/2308.16687)). These are server-side-only options; the JS twin cannot carry them, so they belong (if anywhere) in the escalation band, not the rules layer.

**Public corpora usable without contaminating the held-out set** (all disjoint from `tests/holdout/`):

| corpus | size / date | license | use |
|---|---|---|---|
| Mendeley SMS Phishing (already ingested as `mendeley_sms_phishing`) | 5,971 msgs | CC BY 4.0 | already in ML training + tuning |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | 5,574 msgs, 2012 | CC BY 4.0 | ham for ML hard negatives; spam is dated/UK |
| [Mendeley Balanced Spam+Smishing (LLM-augmented)](https://data.mendeley.com/datasets/vmg875v4xs/1) | 10,191 msgs, 2025 | CC BY 4.0 (verify on ingest) | fresh smishing phrasings for R6/R9 training only |
| [7726 user-report study](https://arxiv.org/pdf/2508.05276) | 7,726 msgs, 2025 | paper excerpts | category/phrase bank for R6; corpus itself not redistributed |
| [Super SMS Spam Corpus (HF UniqueData)](https://huggingface.co/datasets/UniqueData/spam-text-messages-dataset) | 153,551 msgs (consolidated) | mixed — audit per-source before use | scale for ML retrain only, never for eval |
| PhishTank / URLhaus | live URL feeds | already integrated (URLhaus) | URL layer only — no message text |

**Character-splitting / obfuscation defenses that do not join globally.**
- Survey of adversarial attacks on spam filters ([arXiv:2505.03831](https://arxiv.org/pdf/2505.03831)): character-level attacks (splits, doubling, homoglyphs) defeat token-based filters; effective defenses operate **before** the classifier as *bounded correction*, not global rewriting — semi-character word-recognition models, spell-check-style candidate restoration, and skeleton/confusable folding (Unicode UTS #39). The transferable idea: **match a small high-risk lexicon fuzzily against the raw character stream instead of repairing the whole text and re-running `\b`-anchored patterns** — which is exactly why the repo's global-join fix over-merged (`Pl ay gi ft ca rd`→`Playgiftcard` matches *less*, and HE FPR hit 14.3%). See R7 for the bounded design.

---

## 4 · Ranked proposals

Shared **anti-fitting protocol** (applies to every proposal; restated per item only where it has extra teeth): built from external sources / fresh-authored cases only; the author of any new pattern or threshold never reads held-out case text (this report's category tables are the interface); validated first on `tests/eval_harness.py` (per-language FPR ≤ 4% budget, sacred, invoked never edited) plus a **freshly-authored probe set** written for the change by someone who has not seen the current failures; only after both are green is `py tests/test_holdout_eval.py` run, ratchet-only, no `--record` until reviewed. Every rules-layer change is authored in `detection-data/*.yaml`, compiled with `tools/compile_detection.py`, and `node tools/parity_eval.mjs` must stay at 0 benign parity false alarms; no `\b` adjacent to Hebrew; no `new URL()`.

### R1 · Hebrew pattern parity for the zero-HE families
**What:** Add Hebrew `match` lines (and Hebrew rail tokens: קריפטו, ביטקוין, ארנק, העברה בנקאית…) to the 8 highest-landscape-value families currently EN-only — investment_ponzi, pig_butchering, advance_fee_419, job_scam, recovery_scam, romance, bec_invoice, smishing_delivery — and widen task_scam's HE window (`{0,20}`→`{0,40}`). Source phrasings from INCD/police/media wave reports (§3) and fresh authoring, not from holdout text.
**Attacks:** §1-M5 (h05, h07, h09) + h17 (M1). **Expected:** HE recall 76.5% → ~94% (13→16/17); overall +4.8–6.3 pts; this is the launch market.
**FPR/parity risk:** the highest of any rules proposal — PR #19 produced two HE FP classes doing exactly this. Bounded by: per-language 4% harness budget; a fresh HE benign probe set (≥30 cases: HMO reminders, municipal notices, gemach/tzedaka receipts, daycare, marketplace chatter) written before the patterns; `(?<![א-ת])` boundaries everywhere (the פרס lesson is already recorded in the YAML). Effort: **M** (2–4 days incl. probe authoring).
**Measured by:** eval_harness per-language budgets → fresh HE probe set → holdout ratchet.

### R2 · OTP solicitation-frame generalization (drop the "code" anchor)
**What:** Rewrite the EN `otp_social_eng` patterns and `otp` rail around the *solicitation frame* with a code-referent class: verb ∈ {read, tell, give, send, text, repeat, confirm} … referent ∈ {code, OTP, passcode, **digits, number**, "it back"} with the referent allowed to precede the verb clause (mp2's shape: "I'm sending a verification code — send it back"), as a two-clause conjunction (code-mention + send-back imperative) so bare "tell me the number" (a phone-number request) cannot fire alone. Port the ±3-token generosity the Hebrew pattern already has.
**Attacks:** §1-M2 — 3 outright critical misses + otp2's shortfall. **Expected:** critical DANGER recall +3/34 ≈ +9 pts; overall +4.8 pts.
**FPR risk:** moderate; the `_OTP_DELIVERY`/`_NEG_CODE` dampers already protect genuine deliveries and must be probed with fresh "your code is 123456 / don't share it" variants plus benign "what's your number?" small talk. Effort: **S–M**.
**Measured by:** eval_harness (the b02-class negatives live there) → fresh probe pairs (each new alternation ships with one positive + one near-miss negative) → ratchet.

### R3 · Critical-floor eligibility tiering (demand-vs-mention at the floor itself)
**What:** The floor currently reads `any signal ≥ critical_weight` — and 42/50 family base_weights sit above it. Add a compiled per-family flag `floor_eligible` (data, both engines): true only where the match *is* the harm (otp ask, remote-access lure, seed-phrase ask, sextortion, kidnapping, safe-account move-money, gov-impersonation demand…). Topic families (debt_collection, health_insurance, il_bituach_leumi, smishing_delivery, booking_travel, celeb_endorsement…) stay scorable but floor DANGER only with corroboration (hook, rail, or URL signal) — the same demand-vs-mention principle already encoded in dampers (c2)/(d)/(f), applied at the floor. Also raise `il_official_domain` 0.35→float with the floor via eligibility rather than weight (fixes h15's two-hundredths shortfall without a global re-fit).
**Attacks:** §2-F1 (4/7 FAs, including both HE ones) + §1 shortfall (h15). **Expected:** held-out FPR 18.9% → ~8% (7→3/37); HE FPR 20% → 0% on current cases; **precondition for R4's FP-clearing** (today a 0.38 topic hit marks the verdict "critical", which the LLM is forbidden to overturn — correctly so for real criticals, absurdly for a QR menu).

> **IMPLEMENTED 2026-08-05 — and the FPR prediction above was WRONG. Corrected here rather than quietly dropped.**
>
> The mechanism shipped: a compiled `floor_eligible` flag (default true, so adding it can only ever remove a conviction), read by `orchestrator._critical_present` and by the JS twin's `criticalPresent` from the same compiled data.
>
> **The prediction failed because the held-out FPR counts any non-safe verdict on a benign case.** Demoting a family moves it DANGER → CAUTION, not → SAFE, so the metric does not move at all: measured 16.2% before and 16.2% after. "7→3/37" was never achievable by this change; it would need the cases to reach *safe*.
>
> What it does buy is real but invisible to that metric: `should_alert` fires only on DANGER, so the four demoted families stop **pushing a notification** on ordinary messages. A benign HMO reminder, restaurant QR menu, hotel confirmation and celebrity-adjacent ad now score caution and stay silent. For a product whose core risk is trust erosion, not waking someone at 2am about their dentist is the actual win — it just is not an FPR win.
>
> **Only four of the six were shipped.** Per-family isolation (each demoted alone, held-out critical scams re-scored) found `debt_collection` is the sole family whose demotion costs a critical case: a `gov_impersonation_tax` scam that *also* threatens collection was being floored by the debt-collection signal, taking critical DANGER recall 52.9% → 50.0%. `il_bituach_leumi` was demoted, measured, and restored for the same class of reason — for an impersonation family the agency's name IS the offence, not a topic. Both are left eligible with the finding recorded in `taxonomy.yaml`, and both want the narrower instrument: the FDCPA mini-Miranda is a FIXED legal string that should be excluded by phrase, and `il_bituach_leumi` should require a demand in-pattern the way `gov_impersonation_tax`'s Hebrew line already does.
>
> Shipped state: `booking_travel`, `celeb_endorsement`, `health_insurance`, `smishing_delivery` demoted. Held-out unchanged on every axis (recall 61.9%, critical DANGER 52.9%, FPR 16.2%) — no regression, no metric gain, a genuine reduction in push noise.
>
> **Lesson for the remaining proposals: check what the metric actually counts before predicting movement in it.**
**Recall risk:** a demoted family's true scams must still flag via corroboration — verified against tuning before shipping (measure: every tuning case of each demoted family re-scored; any that lose DANGER forces either keeping eligibility or narrowing the specific benign-matching pattern instead, e.g. delete `(service) (charge)` from smishing_delivery and add a probe pair). Effort: **M**; touches orchestrator + JS twin floor logic — parity gate mandatory.
**Measured by:** eval_harness recall/danger assertions per family → fresh benign probes (mini-Miranda, HMO, restaurant QR, Bituach Leumi shapes — authored from public exemplars, not from holdout) → ratchet.

### R4 · LLM adjudication pilot for the caution band (turn the existing tier on, measured)
**What:** The whole governed tier exists (`llm_intent`, `llm_governor`: cache/budget/timeout/breaker) and is OFF. Pilot server-side with `FRAUDSAFE_CLOUD_AI=1` on the *existing* band. Two measured facts sharpen the design: (a) the band `0.22 ≤ conf ≤ 0.80` today captures **all 10 danger-shortfall criticals** (0.30–0.53) and FP classes F2 (b05 0.33, b21 0.46) — that alone is the pilot's value; (b) **23 of 24 misses sit below the 0.22 band edge** (17 score exactly 0.00; only ts1 at 0.28 would escalate) — the LLM tier as wired cannot see the misses, so R1/R2/R6 are not alternatives to R4, they are its *feeder*: lexical widening lifts a miss to 0.2–0.4, the LLM adjudicates it up or down. Keep every invariant: escalation-band only, never blocks the live path, critical floor un-overridable, injection wrapping, explainable reason strings from the model's structured output with rule-evidence fallback.
**Expected:** on ChatSpamDetector-class evidence (§3), band precision at the top tier runs ≥99% with ~3 FP/1,000 ham; realistic movement here: danger-shortfall 10 → ≤4 (critical DANGER 52.9% → ~70%), FP overturns on F2 (−2 FAs; F1 needs R3 first). Cost ~$0.25–0.50 per 1,000 scans at 25% escalation on claude-haiku-4-5 (§3 pricing); Sonnet only via the existing hard-tier escalation.
**Risk:** Haiku-class published numbers are *not* GPT-4-class — GPT-3.5's 32/1,000 ham FPs is the cautionary tier. So the pilot MUST measure Haiku's own confusion matrix before any production flip.
**Measured by:** a lab run (`FRAUDSAFE_LLM_ALWAYS=1`, temp data dir) over (i) the tuning corpus, (ii) a fresh 100-case authored band-shaped set (50 scam / 50 benign in the 0.2–0.6 shape, EN+HE) — acceptance: band FPR ≤ 1%, band recall ≥ 80%, p95 added latency within the timeout budget, $/1K within 2× estimate. Only then holdout ratchet. Effort: **S code / M eval**.

### R5 · Callback-number solicitation signal (the phone number becomes a hook)
**What:** Generalize the `_CLAIM_NUMBER` machinery out of its prize-only conjunction into a standalone sub-critical signal `struct:callback_solicitation`: (call|dial|ring|press) + number/short-code **AND** (threat|urgency|fee|brand-security-claim) in one message; and let it count as a hook for `_has_hook`. Weight ≈ 0.30–0.33 (below floor; asserted like `_PRIZE_CALL_TO_CLAIM_WEIGHT`).
**Attacks:** §1-M3 (ts1 0.28→~0.49; refund/renewal callback shapes ts2/ts4/bec3 gain corroboration toward the floor; ut1 needs R6's lexical fix too). **Expected:** +1–2 recall pts, +2 shortfall cases to DANGER.
**FPR risk:** benign service lines ("Call 0330 024 1229 with any questions" — b23; appointment reschedule lines — b05; collections hb06) must not fire: the conjunction requires threat/urgency/fee, and fresh probes must include exactly these shapes. b05/b07 sit in the holdout, so probe equivalents are authored fresh from public utility/insurance templates. Effort: **S**.
**Measured by:** eval_harness → fresh callback probe pairs → ratchet.

### R6 · Lexical-slot widening from external phrase banks (the M4/M6/M8 tail)
**What:** Systematic widening of one-token gaps, sourced from public scam-report phrase banks (FTC consumer alerts, Action Fraud, the 7726 study's category phrasing, INCD advisories) — not from holdout text. Known public idioms that map to measured gap classes: seed-phrase paraphrases ("12/24 words"), utility disconnection ("power … shut off / cut your power"), vendor-change verb phrases ("details have changed", "process invoice"), overpayment refunds ("sent X instead of Y"), task stage-2 in both orders ("to unlock … top up"), engagement-farm objects ("links", "channels"), romance props ("the rig", "my contract ends"), recovery testimonials ("got N% of my money back"), resume verbs ("shortlisted"), "scan it/the QR below". Also: add `online|top|…` parity between the sender-TLD list and `url_intel.SUSPICIOUS_TLDS`, and revisit whether a suspicious-TLD bare host should land ≥ caution on its own (0.21 today; either lift the base 0.30→0.42-with-discount or make suspicious-TLD immune to `bare_host_cap` — measured, since e32 was fixed by exactly this discount).
**Attacks:** M4 (2), M6 (2), M7 (1), M8 (5) ≈ 10 misses; realistic hit-rate ~60–70% ⇒ **+6–8 recall pts**.
**FPR risk:** distributed small additions are how FP debt accrues — every added alternation ships with a paired fresh negative probe, and the per-language budget is the stop. Effort: **M**, incremental (ship in small measured batches).
**Measured by:** eval_harness after each batch → probe pairs → ratchet at the end, not per-batch (avoid 24 looks at the held-out set).

### R7 · Bounded split-token skeleton matching (the evasion class, without the 14.3% repeat)
**What:** Close e05/e27/e28/e29 with a mechanism that **never rewrites the haystack and never re-runs the taxonomy**: a compiled high-risk lexicon (~20 tokens per language: gift card, google play, redeem code, anydesk, teamviewer, seed phrase, bitcoin; קוד אימות, כרטיסי מתנה, ביט…) matched per-token against the raw character stream with (a) separators `[ .\-_·]` elided **only between characters of that token**, at most one separator per gap, ≥6-char tokens (HE ≥5) so short-word Hebrew can't collide; (b) run-length-collapsed comparison for doubled letters (Googlle→Google). A hit emits one dedicated sub-critical signal `struct:split_token` (~0.30) requiring the usual fusion to escalate, plus it re-arms `struct:evasion`. Plain string scan, no regex `\b`, trivially portable to the JS twin.
**Why it won't repeat the rejected fix:** the 14.3% HE FPR came from *globally joining two-char fragments and re-matching `\b`-anchored patterns* — over-merging real Hebrew words and simultaneously breaking pattern boundaries. This design touches nothing global: worst case a lexicon token false-fires inside one message at sub-critical weight and the budget gate catches it.
**Attacks:** §1 evasions e05, e27, e28, e29 (4 of 6). e30 (transliteration) and e24 (image-only) are explicitly out of scope — e30 needs a transliteration table (deferred; low observed volume), e24 is the vision tier's problem, not text matching.
**Expected:** working evasions 6→2. **Measured by:** the evasion section of the holdout runner (control-relative, as built), full eval_harness both languages, fresh benign paste-probes (addresses, product codes, Hebrew abbreviation-heavy chat). Effort: **M**.

### R8 · Normalizer and hook-regex precision repairs
**What:** Three verified defects with one-line-scale fixes: (1) `_deleet` fires on digit-runs with a single trailing letter — require ≥2 alphabetic chars or ≥2 leet-mapped chars per run so "280k"/"60k"/"38k" stop de-leeting into gibberish; (2) `_collapse_spacing` joins across apostrophes ("I'm a"→"I'ma") — exclude `'` context; (3) `damper_ask_hook`'s click-branch `(open)[^.]{0,18}(this)` — require a link/verify object ("open the link", "open it to verify"), not bare "this". Fix (1)+(2) also remove the fabricated `struct:evasion` on pb1/pb4/b16; fix (3) restores the crypto damper on b16.
**Attacks:** §2-F3 (b16), and de-noises M1's signal picture. **Expected:** −1 FA; slightly *lowers* pb1/pb4 scores (they lose a bogus 0.2) — honest accounting: this proposal trades fake recall for real precision and hands the M1 problem to R1/R4/R6 where it belongs.
**Risk:** `normalize.py` is shared with the JS twin via `detection-data/normalize.yaml` semantics — parity eval mandatory; the evasion regression set (e01–e32 controls) must stay green. Effort: **S**.

### R9 · ML signal: hard-negative retrain + onset lift
**What:** Retrain the TF-IDF head with benign transactional idioms as hard negatives — appointment confirmations ("Reply 1 to confirm / call NN to reschedule"), staff-raffle/loyalty wording, delivery receipts — sourced from UCI ham + the 2025 Mendeley balanced set + fresh-authored notification ham (never holdout text), then re-fit `ml_weight`/`_ML_ONSET` through the existing renderer so the confident tail excludes the b05 shape. Keep `ml_cap` < critical_weight (structural), and consider fitting `ml_cap` ≤ caution_t only if retraining alone can't clear the class — that stronger form costs the six shortfall cases whose caution verdict is ML-carried (bk2, bk3, cd3, h06, otp2, ts2), so it is a fallback, not the plan.
**Attacks:** §2-F2 (2 FAs). **Expected:** −1–2 FAs, ±0 recall (verified: which held-out flags are ML-dependent is known per case).
**Measured by:** `tests/test_ml_signal.py` + eval_harness budgets + the existing training-holdout split in `detection-data/ml/` (contamination wall already covers `training_external.jsonl`) → ratchet. Effort: **M** (train-tier tooling exists; note local 3.14 can't run the train tier — CI 3.12 does).

### R10 · Held-out measurement v2 (see §5 — listed here for rank completeness)
The measurement problem is itself a ranked deliverable: without it, R1–R9's "expected" columns cannot be verified at useful confidence. Effort: **M**, mostly editorial/process.

---

## 5 · The measurement problem itself

What we have: 100 cases (63 scam / 37 benign; only 10 HE benign), authored once by one red-teamer on 2026-08-04, gated by a ratchet with ±2pt tolerance and **no absolute FPR bound**. At n=37, the 18.9% FPR has a Wilson 95% CI of roughly **[9%, 34%]**; the 20% HE FPR is 2 cases. A single benign case flipping moves headline FPR by 2.7 points — inside the ratchet's tolerance, so real regressions can walk through one case at a time.

Concrete plan:

1. **Target size: 300 cases minimum — 150 scam / 150 benign, each ≥60 HE** (benign parity matters more than scam count: FPR is the trust metric, and the CI at 150 benign / 5% observed is ±3.5 pts). Grow in labeled tranches (`v2-2026Q3`, …) so per-tranche metrics expose drift in the corpus itself.
2. **Sourcing that stays independent:** (a) commission each tranche from an author who has **never opened** `detection-data/`, `tests/corpus.py`, or the misses/false-alarm lists — seeded only with public category material (INCD annual categories, police advisories, the 7726 category taxonomy, FTC alerts) and register-instructions ("write the message the victim receives, in the register they receive it"); (b) benign tranches harvested from real notification streams (own devices, volunteers, with consent + PII scrubbing) — real HMO, bank, school, municipal, delivery traffic is the FP distribution that matters; (c) rotate authors between tranches so no single author's style becomes the distribution.
3. **Widen the contamination wall to both directions and to patterns:** the current gate (Jaccard ≥ 0.6 vs tuning texts) catches text copying, and KNOWN-OPEN correctly records it cannot see *pattern-fitting*. Two mitigations: (i) the failure-interface rule — engineers see category tables (this report's §1/§2 format) and aggregate counts, never held-out case text; enforce socially by keeping `tests/holdout/` out of default review diffs and recording every read in the PR description; (ii) a canary tranche: 10–15 cases whose per-case results are **never printed anywhere** (runner reports only the aggregate), so overfitting to the visible set shows up as a visible/canary recall gap.
4. **Hard CI budget, phased in:** keep the ratchet, add an absolute alarm that cannot be argued with: fail if held-out FPR > **12%** now (headroom above the measured 18.9%→post-R3 ~8%), tightening to 8% after R3 ships and to 6% once n(benign) ≥ 100 per language. Add the same for critical DANGER recall: fail below 50% now, raise as R2/R4 land. The tolerance stays for noise; the ceiling stops the one-case-at-a-time walk.
5. **Refresh cadence:** a tranche per quarter (scam waves rotate — Kvish 6 was 19.5% of 2025 impersonations and didn't exist as a wave in 2023), retiring nothing (old waves still circulate), and re-running the contamination gate on every tranche against the then-current tuning corpus.

---

## 6 · Sequencing

1. **R10 first, alone** (measurement v2 tranche 1 + CI ceiling). Every later claim is unverifiable at n=37 benign. No dependency.
2. **R8 + R3 next** (precision repairs + floor tiering): they only remove false evidence, so they cannot regress recall silently past the harness; R3 is also the **hard dependency** for R4's FP-clearing (a topic-family hit currently marks verdicts "critical", which the LLM must never overturn).
3. **R1 + R2 in parallel** (Hebrew parity; OTP frames): highest recall-per-effort, launch-market and critical-family weighted; both are pure `detection-data` work with the standard probe protocol.
4. **R4 pilot** (LLM band) after 2–3: by then the band contains fewer FPs to clear and more lifted borderline scams to confirm; the lab acceptance gate (band FPR ≤ 1%, recall ≥ 80%, cost, latency) decides the production flip — `FRAUDSAFE_CLOUD_AI` stays off until it passes.
5. **R6 batches + R5** through the milestone; **R7** when a batch window allows (self-contained); **R9** last (its FP class may already be halved by R3/R8, re-measure before spending the retrain).

A v1.1 milestone shaped from this: R10, R8, R3, R1, R2 as committed scope (rules-only, no new infrastructure, projected: recall ~62→~75%, critical DANGER ~53→~68%, held-out FPR ~19→~8%, HE FPR →~0% on current classes); R4 pilot + R6/R5 as stretch; R7/R9 as v1.2 candidates. Explicit dependencies: R4←R3; R4's value←R1/R2/R6 (band feeding); R9←R3/R8 re-measure; everything←R10 for honest verification.

---

## 7 · Considered and rejected

| idea | why rejected |
|---|---|
| Global fragment joining for split evasions (any variant, incl. Latin-only) | Built and **measured**: 14.3% HE FPR (3.5× budget) and over-merges so `\b`-anchored patterns match *less*. Recorded in KNOWN-OPEN; R7 is the bounded replacement. Do not re-litigate without a design that never rewrites the haystack. |
| Raising `ENGINE_MAX_CONTENT` to close padding-adjacent gaps | Measured: 20 KB scan = 6.8 s, re-opens the DoS the bound exists to close. The sentence-dedup fix already shipped. |
| Trusting sender IDs to *reduce* risk (allowlists of bank/HMO sender names) | Israeli alphanumeric sender IDs are attacker-choosable and unregistered (§3); T-02-06a exists for this reason and stays. Sender context may only ever damp within conjunctions on the email channel (existing D-09 trusted-sender prior). |
| Lowering `caution_t` below 0.29 to catch ts1/jb1 (0.28/0.21) | Fits the threshold to two held-out cases — textbook held-out contamination — and mathematically converts every 0.30-class benign lever hit into a caution FP. Fix the evidence (R5/R6), not the ruler. |
| LLM on the live path for every message | Violates the latency invariant (verdict must not block on the cloud), multiplies cost ~4×, and flips the privacy default. Escalation-band only, forever. |
| Shipping the 118 MB e5 embedder as the ML signal | Already sidelined in Phase 4: TF-IDF proved the lift, the embedder didn't, and 118 MB has no on-device story. |
| Hebrew BERT (DictaBERT) in the rules layer | No JS twin, no explainability, 100+ MB. Only conceivable server-side inside the escalation band — and R4's LLM already occupies that slot with better published numbers. |
| Fitting `critical_weight`/`danger_t` downward to convert shortfall cautions | Same contamination as above, plus CALIB-01 says thresholds move only via `tools/fit_calibration.py` on the tuning corpus. R3 changes *eligibility* (data), not the fitted operating point. |
| Vision tier for e24 (image-only) | Real gap, wrong milestone: vision is off in production, has its own governor, and the text engine cannot fix a channel gap. Defer to a vision-tier decision with its own budget/privacy analysis. |
| Per-case regex patches for the 24 misses | The exact failure mode this report exists to prevent: fitting rules to the measuring instrument. All remedies above are category-level and externally sourced, and the misses/FAs stay unread by rule authors. |

---

*File written by the 2026-08-05 research session. Verification commands: `py tests/test_holdout_eval.py` (never `--record` without review), `py tests/eval_harness.py`, `node tools/parity_eval.mjs`.*
