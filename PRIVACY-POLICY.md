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
- It does **not** sell, share, or send your data to any third party or
  advertiser. Data goes only to your own FraudSafe server.

## Storage and security

- Scan results are stored **only on your FraudSafe server**, **encrypted at
  rest** (AES). Only a short preview (max 140 characters) of a scanned message
  is retained, so verdicts remain reviewable; full message bodies are not kept.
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
- **Is data shared with third parties?** No.
- **Can users request deletion?** Yes (via the server operator).
- **Is collection required?** Optional (live protection is user-enabled).
