# Phase 3.1 (INSERTED) — App UX & Detection-Context Makeover — Intake

**Captured:** 2026-07-20 · **Depends on:** Phase 3 · **Status:** Intake (not yet discussed/planned)
**Trigger:** Real issues the user hit while beta-testing the Android app. The user wants each bug fixed AND the *whole class* of related issues understood and addressed — not band-aids.

> This is a capture doc. It becomes the seed for `03.1-CONTEXT.md` when we run discuss/plan after Phase 3 executes. Root-cause hypotheses on the Android side are grounded in the architecture (CLAUDE.md) and must be confirmed against `android-app/**/MsgNotificationListener.java` + `Scanner.java` when planning.

---

## The five issues, grouped

### Group A — Notification policy (alert only for real fraud)

**A1 — Over-alerting; need an alert threshold.**
> "spam gets alerted to a lot we should have an alert threshold … its ok to log the spam but it should only alert for highly suspected fraud."

- **Root cause:** the app conflates *detection level* (safe/caution/danger) with *alert action* (interrupt the human). `Scanner.java` raises a heads-up notification on **caution OR danger**; there is no separate "should I push a notification?" gate.
- **Class of related issues:** missing notification-policy layer. Every "too noisy / alerts on spam / cries wolf" complaint is this.
- **Fix direction:** a distinct **alert threshold** — log everything (spam included) quietly; push a user-facing alert only for high-confidence fraud (danger above a confidence floor), never for spam/marketing categories. Consumes Phase 3's calibrated confidence + version stamp. This is the core value prop ("a false alarm erodes trust as badly as a miss").
- **OPEN DECISION (need user):** alert cutoff = **danger-only**, or **danger + a confidence floor** (borderline dangers stay quiet until clearly fraud)? Asked but not yet answered — decide at plan time.

### Group B — Android notification-listener bugs

**B1 — Stuck/repeated alert (Telegram).**
> "I had a lottery notification that was not fraud just spam on telegram and then every message after from telegram had the same alert even tho it was a different telegram message … it could be because I didn't open the telegram channel so every message after the lottery one will flag till I open it."

- **Root cause (hypothesis, confirm in code):** Telegram doesn't post one notification per message — it posts a single **updating/summary** notification that keeps the unread lottery text in its payload until the channel is opened. `MsgNotificationListener` re-runs analysis on every `onNotificationPosted` (updates included), sees the same stale text, and re-alerts.
- **Class of related issues:** notification **dedup + delta extraction + state-clear** — covers "repeats", "won't clear", "summary/grouped notification", "same alert on every message".
- **Fix direction:** (a) key by app + conversation; (b) hash content, skip re-posts with unchanged text; (c) analyze only the *new* line, not the accumulated summary; (d) clear alert state on notification dismissal/read. Highest day-to-day annoyance — likely first to fix.

**B2 — Tapping an alert opens the app front page, not that alert.**
> "when pressing on an alert it takes you to the front of the app but not the alert that you clicked on."

- **Root cause:** the notification `PendingIntent` launches `MainActivity` with no verdict id; the WebView loads the default route.
- **Class:** deep-linking / intent routing — any "notification lands on the wrong screen".
- **Fix direction:** embed verdict id in intent extras → `MainActivity` → WebView → the specific alert view.

### Group C — Detection sees the big picture, not just content

**C1 — LinkedIn "payments analyst" job flagged as a payment request.**
> "i got a linkdin email for a payments analyst job and it flag it as a payment request."

- **IMPORTANT — not reproduced yet.** A *generic* "LinkedIn payments-analyst job" email scores **SAFE (conf 0.200)** against the current engine (measured 2026-07-20). So the real FP had additional triggers (an actual link, a "submit payment" phrase) OR fired on the **Android notification-extraction path** (mangled/truncated text) rather than the clean `/api/analyze` path. **NEED FROM USER:** the actual message text or a screenshot, to reproduce.
- **Root cause (class):** content-keyword matching over-weighting a word ("payment(s)") vs. the big picture (sender = LinkedIn/reputable, channel = email, intent = recruiting not a money demand).
- **Fix direction:** sender reputation / known-legit senders (LinkedIn, real bank domains → strong benign prior); intent disambiguation (asking-for-money vs mentioning-money); corroboration (a payment rail alone must not alert — needs demand + urgency + untrusted sender). Phase-3 corpus already got a regression guard (recruiter/finance hard-negatives).

**C2 — "the detections need to be more than just the content — see the big picture of all factors."**
- **Root cause:** the engine *has* contextual signals (sender, channel, tactics, conversation arc) but under-weights them vs content keywords.
- **Class:** holistic / multi-factor scoring.
- **Fix direction (spans roadmap):** sender-reputation layer + intent + corroboration now; deepened by the Phase 4 ML signal (whole-message) and the Phase 6 LLM tier (holistic adjudication of ambiguous cases). Rests on Phase 3's corpus + calibration.

---

### C3 — Real-data recall gaps (measured 2026-07-20 during Phase 3 corpus ingest)

Running the real Mendeley SMS Phishing set (CC BY 4.0) through the current engine surfaced **~88 real smishing messages the engine misses entirely** (scored no family) — excluded from the corpus because adding undetected scams would breach the recall budget, but a direct measurement of where detection is weak.

- **The dominant miss class: "call this number to claim your prize/cash" UK-style premium-rate + lottery smishing.** Of the ~88 missed, **62 contain "call"**, 23 "claim", 15 "prize", 13 "free", plus winner/voucher/cash themes — e.g. an *"Apple ID expiring — Final Notification"* phish and a *"£350 award"* Vodafone lottery. The engine catches *some* `lottery_prize`/`premium_rate_smishing` but misses many real-world variants (UK short-codes, "call 09xxx", specific brand/voucher phrasings).
- **Why it matters for the makeover:** these are exactly the "see the big picture" gaps — a message whose *structure* (unsolicited prize + urgency + a call-to-action number) is scam-shaped even when the specific tokens don't match a pattern. Improving recall here pairs with the FP work (C1/C2): the goal is the engine reading intent/structure, not just keywords.
- **Regenerating the evidence:** the full 88 are reproducible from the local (gitignored) Mendeley CSV via `py tools/ingest_dataset.py ingest --source mendeley --csv data/datasets/Dataset_5971.csv --sample N` then filtering `confirmed=false` smishing rows — no raw dataset text is committed (repo posture). Once the engine is improved to catch them, they become recall test-cases (corpus growth).

## What this phase needs from the user (at plan time)

1. The **actual LinkedIn email** that false-flagged (text or screenshot) — to reproduce C1 on the real path.
2. The **alert-threshold cutoff** decision (A1): danger-only vs danger + confidence floor.
3. Any other real captured false-alarms / misses from beta — each becomes a corpus case + a regression guard.

## Scope boundary

- IN: notification policy (A1), listener bugs (B1/B2), sender/channel/intent detection-context (C1/C2 first cut).
- Governed by the same FPR budget — every detection change must hold EN & HE FPR ≤ 4% at critical recall ≥ 95%.
- Deep ML/LLM holistic scoring is Phase 4/Phase 6; this phase does the reputation/corroboration/first-cut context + all the client-side UX.
- New requirement IDs (notification-policy, sender-reputation) to be defined when planned.
