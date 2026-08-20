# FraudSafe — Privacy Policy

_Last updated: 2026-08-19_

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
  retained so verdicts remain reviewable; **the scan log never keeps the full
  message body**, and a message found to be safe keeps no text at all. (One
  exception applies only if you opt in — see **Help improve detection** below.)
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
- **Keeping your phone as one device.** On Android, a **one-way hash** of your
  phone's built-in device identifier (Android ID) is sent to your server when the
  app registers, so the **same phone keeps a single record** instead of creating
  a new one every time you reinstall, update, or clear the app's data. Only the
  hash is stored — **never the raw identifier** — it is used solely to recognise
  your own device and prevent duplicates, is never shared with anyone, and the
  web version does not use it. A factory reset starts a fresh device, as expected.
- **Family sharing**: if you join a family, the family guardian sees **threat
  summaries** from members' devices (sender, channel, risk level, short
  preview) — never members' full messages. Joining a family is the consent to
  share these summaries.

## Help improve detection (optional)

You can turn on a setting that helps FraudSafe get better at spotting scams.
**Only when you turn it on** — and only for messages you choose to **report**
or **contribute** — the **full text of that message** is saved to your own
FraudSafe server, encrypted, so a person on your team can review and label it.
It is **never sent anywhere else**. This is separate from normal protection and
is **off by default**. Turning it back off **deletes any saved items still
waiting for review**, and deleting your account removes them all.

## Your control

- Live protection is off until you enable it and grant each Android permission
  yourself. You can revoke any permission or disable protection at any time.
- You can **delete all your data from within the app**, which erases your
  device's records on your server, or **export a copy** of it. Removing the app
  also deletes its local settings; your family server operator can still delete
  server-side data on request.

## Contact

Questions: naftaliatz@gmail.com

---

## Play Console "Data safety" cheat-sheet (for the developer)

- **Does your app collect or share user data?** Yes (collect), No (share).
- **Data types collected**: "Messages" (SMS/MMS, Emails, and other in-app
  messages), "Photos and videos" (screenshots you submit for scanning),
  "Phone number", and a "Device or other ID" (an app-generated access token,
  and on Android a one-way **hash** of the device's Android ID — never the raw
  ID — used only to keep one phone as one device and prevent duplicate
  registrations) — purpose: **App functionality / Fraud prevention, security,
  and compliance**.
- **Is data encrypted in transit?** Yes. **At rest?** Yes.
- **Is data shared with third parties?** **No** — and here is the reasoning, so
  nobody has to re-derive it at review time.

  The one outbound transfer is the RDAP lookup described above: when a scanned
  message contains a link, the server asks a public domain registry about that
  website address. Play's Data safety guidance lists four things that are **not**
  "sharing", and this falls squarely under the fourth — *transferring user data
  that has been fully anonymized so that it can no longer be associated with an
  individual user*:

  - the query leaves from **the server, not the phone**, so every user's lookups
    arrive from one shared IP;
  - it carries a bare domain name — no user id, no device id, no account, no
    session, nothing that could re-identify anyone;
  - a public domain name is not one of Play's enumerated data types, and it is
    **not** "Web browsing history" either — the user never visited the site, they
    were sent a link to it.

  **The architecture is what makes "No" true, so do not change it casually.**
  Moving this lookup on-device would expose each user's own IP to the registry,
  the anonymization exclusion would no longer apply, and this answer would have
  to change. If you ever want the question closed outright, set
  `FRAUDSAFE_RDAP_DISABLED=1` — nothing derived from a message leaves the server
  at all, at the cost of the newly-registered-domain corroborator.

  The privacy policy above still describes the lookup in plain language. That is
  deliberate: disclosing more than the form strictly requires costs nothing and
  is the right posture for an app whose users are the people least able to
  evaluate this for themselves.

  *(History: this entry read a flat "No" while the policy text claimed data went
  only to your own server. Both predated the RDAP signal and neither was
  revisited. Answer re-derived and both corrected 2026-08-04.)*
- **Can users request deletion?** Yes — self-service in-app deletion and export
  (`/api/delete-account`, `/api/export-data`), plus via the server operator.
- **Is collection required?** Optional (live protection is user-enabled).
