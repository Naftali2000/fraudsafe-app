# FraudSafe — Scam Shield

A **futuristic, space-themed** web app for personal scam protection. It scans **every
way scammers reach people** — calls (with live listening), texts, emails, links,
social-media DMs and screenshots — gives a calm plain-language verdict
(`safe` / `caution` / `danger`) with one clear action, shows a community threat radar,
and **evolves on its own**: every message it reviews teaches the adaptive layer, and
similar scams are clustered into live campaigns automatically. English + Hebrew (full
RTL), accessibility, privacy-by-design.

## Family constellation (guardian mode)

Link the family's devices into one shield. The **family head (guardian)** creates a
family and shares a 6-letter join code:

- Every `danger` verdict on a member's device raises a **live attack alert** for the head.
- The head can **stop the attack** — one tap blocks the sender for the *entire* family;
  any member who is contacted by that attacker again gets an instant blocked-attacker
  verdict.
- Members see the guardian's actions as notices; the whole family sees the shared tally
  of frauds caught.
- Privacy: members' full messages are **never** shared — the guardian sees threat
  summaries only (sender, channel, risk, short preview). Joining is the consent.

## Security

- **Encryption at rest** — every stored record (logs, devices, families, reports, the
  review queue) is encrypted with Fernet/AES; the key comes from `FRAUDSAFE_SECRET` or an
  auto-generated key file. Data lives in Postgres, and the personal and message-derived
  fields are encrypted *inside* the rows, so the database itself never holds a readable
  message, family member name, or blocked sender.
  **In production this is enforced, not just intended:** if the `cryptography` package or
  the secret is missing, the server *refuses to start* rather than quietly falling back to
  plaintext (`FRAUDSAFE_REQUIRE_ENCRYPTION`, on by default in production). A local demo can
  still run in the reduced plaintext mode by setting that flag to `0` — never do that with
  real family data. `/api/health` always reports the truth: `data_at_rest`,
  `encryption_required`, and `store_status`.
- **Corrupt data is loud, never silent** — a stored record that cannot be decrypted raises
  and surfaces as `store_status: "degraded"`. It is never read back as "no data", which
  would let the next write destroy it.
- **Device identity** — each client registers once and gets a secret bearer token; only
  its SHA-256 hash is stored. Every data endpoint requires it; all data is scoped to the
  device (or shared through the family, by consent).
- **Rate limiting** on every endpoint, strict security headers (CSP, frame denial),
  upload size limits.

Open **http://127.0.0.1:8000** after starting it — designed for a phone screen but runs
in any browser. On a phone use the browser's **"Add to Home Screen"** to install it like
a real app (it works offline as a PWA).

## Easiest way to run it (Windows)

**Double-click `start.bat`** in this folder. It checks Python, installs what's needed the
first time, starts the server, and opens the app in your browser automatically. Leave the
black window open while you use it; close it to stop.

(If Python isn't installed yet, get it from https://www.python.org/downloads/ and tick
"Add python.exe to PATH" during setup, then double-click `start.bat` again.)

Manual alternative:

```bash
python -m pip install -r requirements.txt
python -m uvicorn backend.main:app --reload
```

## Turning on real AI (optional)

Copy `.env.example` to `.env` and paste your Anthropic API key into it. That's it — the app
loads it automatically on start. With a key, text analysis is smarter and screenshots get a
real Claude-vision scan. Without one, everything still works on the built-in engine.

## What it shows

- **Home** — a reassuring "You're protected" status, today's stats, a live community
  threat banner, and recent activity.
- **Scan** — check a Message / Email / Link, or upload a **screenshot** (real Claude-vision
  analysis when the AI layer is on). Animated scan → explainable verdict → block / report.
- **Radar** — trending scam campaigns "near you" (anonymized community intelligence).
- **Learn** — a confidence score that grows as you learn, plus 60-second microlessons.
- **Family** — guardian/family view with consent-first, content-private alerts.
- **Panic mode** ("Scam?") — a calm, step-by-step script for when someone is being
  pressured right now.
- **Try it live** (Home) — two showcase demos for presenting to people:
  - **Simulate a scam call** — an incoming "family emergency" call rings, you answer,
    FraudSafe listens, detects an **AI-cloned voice**, and walks you through hanging up and
    alerting a trusted contact. This is the flagship moment.
  - **Simulate a risky transfer** — a **cool-down interstitial** that pauses a ₪4,000
    payment to a new payee linked from a text, explains why, and gives you time to verify.

**Dual-mode AI:** the app calls the real detection backend when it's running; if the
server isn't reachable it falls back to a built-in in-browser engine, so a live demo never
breaks.

This implements Phase 1 + slices of Phases 2–3 from the planning docs (`../01-PRD.md`,
`../04-Phased-Delivery-Plan.md`).

## What's inside

```
fraudsafe-app/
├─ backend/
│  ├─ main.py              FastAPI app: API endpoints + serves the frontend
│  ├─ schema.py            Canonical verdict contract (Pydantic)
│  ├─ store.py             Auditable log, blocklist, reports (JSON-backed)
│  ├─ i18n.py              English + Hebrew strings & action templates
│  └─ detection/
│     ├─ orchestrator.py   Fuses all layers → one explainable verdict
│     ├─ engine.py         Multi-layer scorer: taxonomy, rails, tactics, sender, structure
│     ├─ fraud_taxonomy.py ~44 fraud families spanning 30 years (data, not code)
│     ├─ adaptive.py       Self-evolving layer: learns from every reviewed message,
│     │                    clusters campaigns, tracks novelty & benign vocabulary
│     ├─ url_intel.py      Shorteners, IP hosts, homoglyphs, typosquats, brand impersonation
│     ├─ llm_intent.py     Claude adjudication for the hard cases (optional)
│     └─ vision.py         Claude vision for screenshots / QR / deepfake images (optional)
├─ frontend/
│  ├─ app.html             Space-themed PWA (Scan / Radar / History / System, EN + HE RTL)
│  └─ sw.js                Service worker: installable, offline shell, fresh deploys
└─ tests/
   └─ test_detection.py    Regression corpus — run with:  py tests/test_detection.py
```

## How it evolves on its own

- **Every scanned message** feeds `AdaptiveModel.observe()`: very confident danger
  verdicts reinforce their distinctive indicators (capped below user-confirmed weights)
  and join campaign clusters; very clear safes grow a benign vocabulary that sharpens
  novelty scoring and bleeds weight out of false-alarm indicators.
- **User reports** teach at full strength; **"it was fine"** feedback dampens.
- **Novel threats**: a message matching no known family but using scam pressure +
  scam payment rails is flagged as a possible *new* scam type and clustered so the
  next similar one is caught faster.

## Run it

From the `fraudsafe-app/` folder:

```bash
pip install -r requirements.txt
python -m uvicorn backend.main:app --reload
```

Then open **http://127.0.0.1:8000** in your browser. Click a sample message
("Bank text", "Parcel fee", …) and press **Check it**.

> Tip: if `uvicorn` isn't found as a command, use `python -m uvicorn ...` as shown above.

## LLM-backed detection (optional)

The engine runs fully offline using transparent rules + URL intelligence — **no key
needed**. To enable the LLM intent layer (Claude), set an API key before launching:

```bash
# macOS / Linux
export ANTHROPIC_API_KEY=sk-ant-...
# Windows (PowerShell)
$env:ANTHROPIC_API_KEY="sk-ant-..."

# optional: choose the model (defaults to a fast Haiku model)
export FRAUDSAFE_MODEL=claude-haiku-4-5-20251001
```

When a key is present, verdicts are marked **AI-checked** (`decision_locus:
cloud_escalated`); otherwise they run on local rules (`on_device`). If the LLM call
fails for any reason, the app automatically falls back to the rule engine, so it always
returns a verdict.

## API

All data endpoints require the `X-Device-Id` + `X-Device-Token` headers issued by
`/api/register` (the app does this automatically on first launch).

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/register` | One-time device registration → `{device_id, token}` |
| `POST` | `/api/analyze` | Body `{channel, content, sender?, lang}` → structured verdict. Channels: `text, email, url, call, social` |
| `POST` | `/api/analyze-image` | Screenshot / QR / photo analysis |
| `GET`  | `/api/log` | This device's auditable "why it flagged" log |
| `POST` | `/api/block` | Block a sender/number/link (this device) |
| `POST` | `/api/report` | Report; feeds the adaptive learning layer |
| `POST` | `/api/feedback` | "This was actually fine" — active-learning signal |
| `GET`  | `/api/family` | Role-aware family view (members, tallies, alerts, blocklist) |
| `POST` | `/api/family/create` · `/join` · `/leave` | Family lifecycle (join by 6-letter code) |
| `POST` | `/api/family/block` | **Head only**: stop an attack — block for the whole family |
| `POST` | `/api/family/dismiss` | Head: dismiss an alert |
| `GET`  | `/api/health` | Status, LLM availability, security posture |

## Verdict shape

```json
{
  "risk_level": "danger",
  "confidence": 0.65,
  "tactic": "impersonation:bank",
  "plain_explanation": "This text claims to be from your bank and pushes you to act fast. Real banks don't do that.",
  "recommended_action": "Don't tap any link. Call your bank using the number on your card.",
  "evidence": ["Link ends in .top, often used by scam sites", "Message uses a 24-hour deadline (urgency)"],
  "decision_locus": "on_device"
}
```

## Scope notes

This is the Phase 1 text/email/link path. Call screening, voice-clone detection,
guardian mode, the education layer, and the desktop/browser clients are later phases
(see `../04-Phased-Delivery-Plan.md`). Storage here is a local JSON file for
demonstration; production uses the encrypted stores described in
`../02-Technical-Architecture.md`.
