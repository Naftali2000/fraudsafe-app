# Publishing FraudSafe to the Google Play Store

Goal: get FraudSafe onto Google Play so it installs cleanly with **no malware
warning**. Being on Play (real developer identity + Google's own review +
Play-managed signing) is the only thing that fully removes the Play Protect flag.

## Permission set — already Play-clean ✓

The build has been trimmed to the minimum a security app can justify to Google:

| Permission / access | Why | Play status |
|---|---|---|
| `INTERNET` | Talk to your server | Normal |
| `POST_NOTIFICATIONS` | Show scam warnings | Normal |
| **Notification access** (special) | Read incoming messages (WhatsApp, **SMS**, email, social) to scan them | Allowed for security apps **with a declaration + privacy policy** (both ready) |
| **Call-screening role** | Block known scam numbers before they ring | Allowed; user grants the role |

The restricted **`RECEIVE_SMS` / `READ_SMS` permissions are NOT requested** — the
single biggest rejection trigger. Incoming SMS is still scanned, via Notification
access (SMS apps post notifications we read), so **no feature is lost**. There is
no call recording or audio permission. This is the approvable, all-features
configuration.

When Google's review asks you to declare the sensitive access, use:
- **Notification access**: *"FraudSafe reads incoming message notifications to
  detect scams and warn the user in real time. Content is analyzed on the user's
  own server, only a short encrypted preview is stored, and nothing is sold or
  shared."*
- **Call screening**: *"Checks incoming numbers against the user's scam blocklist
  to block known fraud calls. No call audio is accessed."*

## What's already prepared on your machine

- **Release signing key**: `android-app/fraudsafe-upload.keystore`
  (alias `fraudsafe`, password in `android-app/android/keystore.properties`).
  🔒 **Back both files up somewhere safe.** If you lose them you can never ship
  an update to the same app. They're gitignored so they never leave your PC.
- **Signed release App Bundle** (what you upload):
  `android-app/android/app/build/outputs/bundle/release/app-release.aab`
- Rebuild anytime with: `android-app\build-release.bat`

**Built and verified 2026-08-04** — 3.14 MB, signed
`CN=FraudSafe, OU=Family Shield, O=FraudSafe, C=IL`
(`957854d70f3f4cf6…`), carrying the current UI byte-for-byte and all three
on-device detection artifacts.

---

## ⚠ Read this before you tell the family to install from Play

**Moving to Play costs every phone its registration and scan history, once.**

The APK currently served at `/static/FraudSafe.apk` is signed with the Android
**debug** key (`3c4a478df79a…`). The Play build is signed with your **upload**
key (`957854d70f3f…`). Android refuses to install an app over one signed by a
different certificate — that is the whole point of app signing, and there is no
way around it.

So the first Play install is a **fresh install**, not an update:

- the phone must **uninstall** the sideloaded FraudSafe first;
- it registers as a **new device** and gets a new token;
- its scan history and family membership do not come with it. The old rows stay
  in the database, orphaned, attached to a device id nothing holds any more;
- whoever set up the family will need to re-share the **6-letter join code**.

This is unavoidable and it is a one-time cost, but do it deliberately:

1. Do the Play rollout **before** the family accumulates history worth keeping,
   or accept losing what is there.
2. Tell each person it will look like a brand-new app and they will have to join
   the family again — otherwise a confused relative sees an empty app and
   assumes it is broken, which is exactly the trust damage this product exists
   to avoid.
3. After the switch, `/static/FraudSafe.apk` is no longer the update channel.
   Play is. Keep serving it only until every phone has moved over.

## Step-by-step

### 1. Create a Google Play developer account (~15 min, $25 one-time)
1. Go to https://play.google.com/console → sign up with your Google account.
2. Choose a **Personal** account, pay the one-time **$25** fee, verify identity
   (Google may ask for ID; personal accounts also have a testing requirement —
   see step 6).

### 2. Create the app
1. Play Console → **Create app**.
2. Name **FraudSafe**, default language, **App**, **Free**. Accept the
   declarations.

### 3. Fill the required content (Console walks you through a checklist)
- **Privacy policy**: the app serves its own, so there is nothing to host:

  **`https://fraudsafe.onrender.com/privacy`**

  Paste that. It renders `PRIVACY-POLICY.md` straight from the deployed code, so
  the published policy can never drift from the app that is live — which is
  exactly how it drifted before (it claimed data went only to your own server
  while the RDAP lookup was running).
- **Data safety form**: the app collects message text only to analyse it, it is
  **encrypted in transit and at rest**, processed on the user's own server, and
  **not shared with third parties**. That last answer is **"No"** and it is
  reasoned, not assumed — the RDAP domain lookup falls under Play's
  "fully anonymized" exclusion because it leaves from the server rather than the
  phone. The full derivation is in the cheat-sheet at the bottom of
  `PRIVACY-POLICY.md`; read it before filing, and re-read it if the lookup ever
  moves on-device.
- **App access**: FraudSafe needs a server address + a device account. Give
  Google reviewers your Render URL and note the app self-registers (no login),
  so they can test it.
- **Content rating, target audience, ads (none)**: fill the questionnaires.
- **Permissions declaration**: for **Notification Access** (special app access),
  declare the use: *"Reads incoming message notifications to scan them for scams
  and warn the user; content is analyzed on the user's own server and not
  stored beyond an encrypted 140-char preview; nothing is sold or shared."*

### 4. Upload the app
1. **Release → Testing → Internal testing** (fastest; good for family/friends)
   → **Create release**.
2. Upload `app-release.aab`. Google manages the public signing key ("Play App
   Signing") — accept it.
3. Add release notes, **Save → Review release → Start rollout to Internal
   testing**.

### 5. Add your testers
1. In Internal testing → **Testers** → make an email list with your family &
   friends' Gmail addresses.
2. Copy the **join link**, send it to them. They tap it, become testers, and
   install FraudSafe **from the Play Store with no warning**.

### 6. (Later) Public release
Personal accounts created recently must run **Closed testing with 12+ testers
for 14 days** before applying for production. Internal testing (step 4–5) has no
such requirement and is the right channel for a family rollout now.

## After publishing — updates
Bump `versionCode` in `android-app/android/app/build.gradle`, run
`build-release.bat`, upload the new `.aab` to the same track. Testers get the
update automatically. Detection/backend changes still deploy from the server with
no app update at all.

## Sources
- [Use of SMS or Call Log permission groups — Play Console Help](https://support.google.com/googleplay/android-developer/answer/10208820)
- [Permissions and APIs that Access Sensitive Information — Play Console Help](https://support.google.com/googleplay/android-developer/answer/16558241)
- [Keeping Google Play & Android safe in 2025 — Google Security Blog](https://security.googleblog.com/2026/02/keeping-google-play-android-app-ecosystem-safe-2025.html)
