# Competitor note — Seraph Secure

Researched 2026-08-01 from seraphsecure.com (home, /features-info, /pricing) plus press
coverage. Written down because it existed only in a chat session, and this repo's own rule is
that a claim outside `.planning/` is a claim that will be lost.

## What they are

Desktop anti-scam software for **Windows 10/11 and macOS 10.15+**, co-founded by the
scambaiter Kitboga. Their threat model is *a scammer takes remote control of the victim's PC* —
the tech-support scam. Marketing cites 1-in-4 people victimised and $12.5B lost in the US in 2024.

**They are not really a competitor.** FraudSafe's threat model is *a suspicious message arrives
on the phone*. Different device, different attack, different moment. The overlap is the guardian
concept and URL intelligence.

## Packages

| Tier | Price | Devices | Includes |
|---|---|---|---|
| Basic Protection | Free, no account | 1 | Remove existing threats · block new remote connections · command-abuse detection · allow list |
| Individual | $6/mo, $4/mo annual | 1 | + scam-site blocking · new-website alerts · typo protection · family alerts (text + email) · fake virus popup detection |
| Friends & Family | $21/mo, $14/mo annual | 10 | Same features, 10 devices |

14-day trial. Note the free tier requires **no account** — worth weighing against FraudSafe's
registration + proof-of-work.

## Their detection stack

Remote-access tool blocking · known-scam-site blocklists · fake virus popups · phishing links ·
**command-abuse detection** (scammers running harmless system commands as fake "diagnostics") ·
alerts on domains registered in the last 90 days · typosquat/lookalike protection. Guardian gets
real-time email + SMS. Central dashboard for devices and users.

## What transfers, ranked

**1. The Android analog of remote-access blocking — biggest gap, nothing equivalent exists.**
The mobile version of their flagship: "install AnyDesk/TeamViewer so I can help you", then
screen-share and drain the banking app. FraudSafe is *uniquely* positioned because it already
runs a `CallScreeningService` and a `NotificationListenerService` — unknown caller **+** active
`MediaProjection`/screen-capture **+** banking app foregrounded is that scam in progress,
detectable live. Nobody else holds the call context. This is the item that would make FraudSafe
differentiated rather than catching up.

**2. Guardian email/SMS alerts.** FraudSafe's family alerts are in-app only, so a scare at 11pm
reaches the guardian in the morning. The data model (head, join code, family blocklist, alerts)
already exists; what's missing is a delivery channel.

**3. Domain age under 90 days.** RDAP + feed infrastructure landed in phase 5 — likely already
computed and just not surfaced. A plain-language reason ("this link's address was created six
days ago") fits the explainability constraint exactly.

**4. Typosquat / lookalike.** `url_intel.py` already does homoglyph and typosquat detection;
probably just needs to become a user-facing reason rather than an internal signal.

**Not applicable:** fake virus popup detection and command-abuse detection are desktop-only —
there is no equivalent surface in the Android threat model.

## IP position

What transfers is *functional ideas* — warn on young domains, alert a guardian, detect
remote-access tools. These are industry-standard techniques, not protectable expression. Do not
copy their code, UI, brand, or marketing wording; none is reproduced here.

**Patents were not checked.** That is a separate question from copyright and is not settled by
this note.
