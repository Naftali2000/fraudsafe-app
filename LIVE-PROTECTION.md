# FraudSafe — Live protection (Android)

Live protection scans **incoming communications automatically**, the moment they
arrive, and warns before the person can be tricked. It runs in the background
even when the app is closed. Three channels, all built on sanctioned Android APIs:

| Channel | How | What it does |
|---|---|---|
| **Message monitoring** | Notification access (`NotificationListenerService`) | Reads incoming notifications from WhatsApp, Telegram, Messenger, Instagram, Viber, Snapchat, Gmail, Outlook, **and SMS apps** — scans the text live. One permission covers nearly every channel, including text messages. |
| **Call screening** | Call-screening role (`CallScreeningService`) | Checks the caller's number against the user's + family guardian's blocklist *before the phone rings*, and silently rejects known scam numbers. |

> SMS is covered by Message monitoring (SMS apps post notifications we read), so
> FraudSafe does **not** request the restricted `RECEIVE_SMS` permission — this
> keeps it approvable on the Play Store with no loss of coverage.

When a scam is detected, FraudSafe raises a heads-up warning notification
(red for danger, amber for caution) with the plain-language reason and the one
recommended action. Safe messages are silent — no news is good news.

## Turning it on (in the app)

**System tab → Live protection → toggle "Live auto-scan" on**, then grant each
channel (Android requires the user to grant these explicitly, one by one):

1. **Message monitoring** → opens Android's "Notification access" screen → enable FraudSafe.
2. **Text messages** → grants the SMS permission.
3. **Call screening** → sets FraudSafe as a call-screening app.

The app shows a green "On ✓" next to each once granted.

## The privacy guarantees (built in, not optional)

- **Nothing is recorded.** No call audio (Android forbids third-party call
  recording, and it's illegal without consent in many places — call screening
  uses the *number only*). No message history is read — only notifications/SMS
  as they arrive.
- **Scanned on your own server.** Text goes only to the FraudSafe server the
  user connected to, is analyzed in memory, and the server keeps only the same
  encrypted, 140-character-max preview as a manual scan.
- **Safe messages leave no trace beyond the normal encrypted log.**
- **Requires the server to be reachable.** Away from the home server, scanning
  fails *open* (silent) — it never blocks a call or message on an error. This is
  the main reason to move to the always-on hosted server (see DEPLOY.md).

## Hard limits (by design, and legally)

- **No live call transcription.** There is no legal Android API for tapping call
  audio; the substitute is the manual Call scanner (🎙 speak/type) plus number
  screening.
- **No reading other apps' stored data.** The OS sandboxes each app; FraudSafe
  sees the live notification, not WhatsApp's message database.

## Verifying on a device

This native layer can't be tested in a browser — check on the phone:
1. Install the APK, connect to your server, System → Live protection → on + grant all three.
2. Send yourself an SMS with scam wording ("Your parcel is held, pay the fee: bit.ly/x")
   → a FraudSafe warning notification should appear within a second or two.
3. From another phone, send a scam-style WhatsApp/Telegram message → same.
4. Block a number in the app, then call from it → the call should be rejected.
