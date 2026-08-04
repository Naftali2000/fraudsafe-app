# FraudSafe — Privacy Policy

_Last updated: 2026-07-08_

FraudSafe helps protect you from scams across your messages, emails, links, and
calls. This policy explains what it does and does not do with your information.

## What FraudSafe processes

- **Message and link text you scan** (manually, by sharing to FraudSafe, or via
  live protection) is sent to **your own FraudSafe server** — the server you or
  your family set up and control — where it is analyzed for scam indicators.
- **Caller phone numbers** are checked against your and your family guardian's
  scam blocklist when call screening is enabled.

## Cloud AI analysis (off by default)

FraudSafe's detection runs **on your own server**. For a small number of hard,
ambiguous messages it can optionally consult a cloud AI model (Anthropic's Claude)
for a sharper judgement. This is the **only** path by which a message's text or a
screenshot leaves your server, so it is **off by default** and only happens when
the operator explicitly turns it on (`FRAUDSAFE_CLOUD_AI=1`).

When cloud AI is enabled:
- **What is sent**: only the specific message text (or screenshot) being scanned,
  plus the on-device engine's read (detected tactics/family). No account,
  contact, or device identifiers.
- **Sub-processor**: Anthropic (the Claude API). Anthropic does not train on API
  data and retains it only briefly for abuse monitoring per their terms.
- **When**: only for the ambiguous middle band — clear scams and clear-safe
  messages are decided on-device and never sent.
- The app shows "AI" in the status when cloud analysis is active, and "CORE"
  when everything is on-device.

You can leave cloud AI off entirely; the on-device engine still produces a full
verdict.

## What FraudSafe does NOT do

- It does **not** record phone calls or access call audio. Call protection uses
  the phone number only.
- It does **not** read your stored message history, contacts, photos, or files.
  Live protection sees only new incoming notifications/messages as they arrive.
- It does **not** sell your data, and does **not** send your messages, your
  contacts, or anything identifying you to any third party or advertiser.
  Your messages go only to your own FraudSafe server.
- **One exception, and it is a small one.** When a message contains a link,
  FraudSafe asks a public domain registry how recently that website address was
  created — brand-new addresses are one of the strongest scam signals there is.
  Only the **website address itself** is asked about (for example
  `example.com`), never the message, never the rest of the link, and never
  anything about who received it. The registry sees a question from your
  server, not from your phone, so it cannot tell which person the link was
  sent to. Your server operator can switch this check off entirely by setting
  `FRAUDSAFE_RDAP_DISABLED=1`; scam detection continues without it.

## Storage and security

- Scan results are stored **only on your FraudSafe server**, **encrypted at
  rest** (AES). A short preview (max 140 characters) of a scanned message is
  retained so verdicts remain reviewable; **full message bodies are never
  kept**, and a message found to be safe keeps no text at all.
- **How FraudSafe learns.** When a message is judged a scam with high
  confidence, the server also keeps the details that make that scam
  recognisable next time: pairs of words, the website addresses, crypto wallet
  addresses, @handles and phone numbers that appeared **in the scam message**,
  plus a rough shape of how it was written. When a message is judged clearly
  safe, only individual words are counted, and nothing else. Messages the
  engine is unsure about teach it nothing.

  These details are pooled together across everything the server has ever seen —
  they are not filed against you, and the original messages cannot be
  reconstructed from them. But they are kept, in your own database, encrypted,
  and they are more than the short preview above. They never leave your server.
- All communication with the server uses your device's private access token.
- **Family sharing**: if you join a family, the family guardian sees **threat
  summaries** from members' devices (sender, channel, risk level, short
  preview) — never members' full messages. Joining a family is the consent to
  share these summaries.

## Your control

- Live protection is off until you enable it and grant each Android permission
  yourself. You can revoke any permission or disable protection at any time.
- Removing the app deletes its local settings. Ask your family server operator
  to delete server-side data on request.

## Contact

Questions: naftaliatz@gmail.com

---

## Play Console "Data safety" cheat-sheet (for the developer)

- **Does your app collect or share user data?** Yes (collect), No (share).
- **Data types collected**: "Messages" (SMS/other in-app messages) and
  "Phone number" — purpose: **App functionality / Fraud prevention, security,
  and compliance**.
- **Is data encrypted in transit?** Yes. **At rest?** Yes.
- **Is data shared with third parties?** ⚠ **DECIDE BEFORE YOU FILE — do not
  submit the old flat "No" without reading this.**

  No user data is shared. But when a scanned message contains a link, the
  server asks a public domain registry about that **website address** (see the
  RDAP exception above). Nothing personal and nothing identifying is sent, the
  query comes from the server rather than the phone, and a domain name is not a
  user-data type Play enumerates — so "No" is defensible and is the answer most
  security apps give for reputation lookups.

  It is not automatic, though, because the address did come out of a user's
  message. The two clean ways to be certain:

  1. Set `FRAUDSAFE_RDAP_DISABLED=1` on the server. Then nothing derived from a
     message leaves it, "No" is unarguable, and you lose only the
     newly-registered-domain signal (which is a corroborator — it can never
     raise an alarm on its own).
  2. Keep the check and answer against Play's current data-safety guidance for
     URL/domain reputation lookups, which is where this question actually gets
     settled.

  The old entry here read a flat "No" while the lookup was live and the policy
  text above claimed data went only to your own server. Both were written
  before the RDAP signal shipped and neither was revisited — corrected
  2026-08-04.
- **Can users request deletion?** Yes (via the server operator).
- **Is collection required?** Optional (live protection is user-enabled).
