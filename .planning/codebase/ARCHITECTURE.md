# FraudSafe — Architecture

Date: 2026-07-19

## Overview

FraudSafe is a personal scam-protection product with three deliverables sharing one backend:

1. **Backend** — Python FastAPI server (`backend/`) exposing a JSON API and serving the web UI.
2. **Frontend** — a single-file mobile-styled PWA (`frontend/app.html` + `sw.js` + manifest), served at `/` by the backend.
3. **Android app** — a Capacitor shell (`android-app/`) that packages the *same* `app.html` as `www/index.html`, plus native Java "live protection" services (call screening, notification scanning) that call the backend API directly.

## Pattern

- **Monolithic API + static-client**: no SPA framework, no build step for the web UI. One FastAPI app (`backend/main.py`, entry point `backend.main:app`) is both the API and the static file server.
- **Layered detection pipeline** behind a single orchestrator: routes → `orchestrator.analyze()` → detector layers → fused `Verdict`.
- **Data-driven rules**: scam knowledge lives as data (`fraud_taxonomy.py`, ~35 fraud families) rather than code; the adaptive layer extends it at runtime.
- **Privacy/graceful-degradation gates**: cloud AI (Anthropic) is opt-in (`FRAUDSAFE_CLOUD_AI=1` + `ANTHROPIC_API_KEY`); missing `cryptography` degrades to plaintext storage but the app still runs.

## Layers

### API layer — `backend/main.py` (334 lines)
- FastAPI app, CORS for Capacitor origins (`capacitor://localhost` etc.), security-headers middleware.
- Auth helper `_auth()`: every data endpoint requires `X-Device-Id` + `X-Device-Token` headers plus rate limiting (`security.LIMITER`).
- Route groups:
  - Identity: `/api/register`, `/api/rename`, `/api/refresh`, `/api/health`
  - Analysis: `/api/analyze` (text), `/api/analyze-image` (base64, ~10 MB cap)
  - Per-device data: `/api/log`, `/api/block`, `/api/blocklist`, `/api/report`, `/api/feedback`, `/api/stats`
  - Family ("guardian constellation"): `/api/family`, `/family/create|join|leave|block|dismiss`
  - Public: `/api/coverage`, `/api/community` (demo feed)
  - Static: `/` → `frontend/app.html`, `/sw.js`, `/manifest.webmanifest`, `/static/*`

### Contracts — `backend/schema.py`
Pydantic models (`AnalyzeRequest`, `Verdict`, `Signal`, `LogEntry`, family/block/report requests). The Verdict contract (`safe` / `caution` / `danger` + explanation + one recommended action + signals) is stable across all channels and clients; clients render it, never reinterpret raw scores. Input sanitation (control chars, length caps) happens here.

### Detection — `backend/detection/`
`orchestrator.py` fuses all detectors via a noisy-OR over weighted `Signal`s, with thresholds (`DANGER_T=0.62`, `CAUTION_T=0.30`) and a critical-signal floor (any signal weight ≥ 0.40 → danger). Layers:

| Module | Role |
|---|---|
| `normalize.py` | Anti-evasion de-obfuscation (homoglyphs, zero-width, leetspeak) — matching runs on original AND normalized text |
| `fraud_taxonomy.py` | Data KB of ~35 scam families spanning ~30 years |
| `engine.py` | Multi-layer rule scorer: taxonomy match, payment rails, tactic signals, sender/structural heuristics |
| `url_intel.py` | Offline URL heuristics: shorteners, homoglyph/typosquat, suspicious TLDs, brand impersonation |
| `adaptive.py` | Self-updating layer (`MODEL` singleton): learns indicator weights from reports/feedback, clusters campaigns, novelty scoring; persisted to `data/adaptive_model.json` |
| `conversation.py` | Per-sender multi-message arc tracking (`TRACKER` singleton, in-process TTL state) — catches long-con escalation (pig butchering) |
| `llm_intent.py` | Claude adjudication for hard/ambiguous cases only; model tiering (fast vs strong); gated by cloud-AI opt-in |
| `vision.py` | Claude vision for screenshots/QR/deepfake images; neutral fallback without an API key |

### Persistence — `backend/store.py` + `backend/security.py`
- JSON-file store (`backend/data/*.json`), all files Fernet-encrypted at rest via `security.py`; key from `FRAUDSAFE_SECRET` or auto-generated `.fraudsafe.key`. Single process-wide `threading.RLock`.
- Data dir overridable via `FRAUDSAFE_DATA_DIR` (Render mounts `/var/data`).
- Device identity: bearer tokens issued at registration, only SHA-256 hashes stored; token refresh rotation.
- `security.py` also holds rate limiters (general / register / family-join) and security headers.
- Family model: one head (guardian), join code, family-wide blocklist, alerts raised by member `danger` verdicts, guardian "stop the attack" blocks for the whole family.

### i18n — `backend/i18n.py`
English + Hebrew strings and action templates; verdicts are localized server-side (`lang` on requests).

## Data flow

### Text analysis (primary path)
```
Client (app.html or Android Scanner.java)
  → POST /api/analyze  (X-Device-Id/Token)
  → _auth: rate limit + device verify
  → store.blocked_match?  → instant blocked_verdict
  → orchestrator.analyze:
       normalize → engine (taxonomy/rails/tactics/url_intel) → adaptive → conversation
       → maybe llm_intent (ambiguous/novel/high-stakes, cloud opt-in only)
       → fuse signals → Verdict (level, explanation, action, signals, family)
  → store.add_log (encrypted, device-scoped; danger → family alert)
  → JSON verdict to client
```

### Learning loop
`/api/report` and `/api/feedback` feed `adaptive.MODEL.ingest_report / ingest_feedback` — reported scams strengthen indicators and join campaign clusters; "actually fine" feedback dampens false-positive patterns.

### Android live protection
- Web UI (in Capacitor WebView) calls `FraudSafeShield.configure({apiBase, deviceId, token})` — the native bridge (`FraudSafeShield.java`) hands credentials to background services via `Prefs.java`.
- `MsgNotificationListener.java` — NotificationListenerService reads notifications from an allow-list of messaging apps (WhatsApp, Telegram, Messenger, Instagram, …) and feeds text to `Scanner.java`.
- `Scanner.java` — shared core: POSTs to the user's own server (`/api/analyze` via `HttpURLConnection`), raises a heads-up warning notification on caution/danger, and emits a `liveVerdict` event to the WebView when the app is open.
- `CallScreener.java` — CallScreeningService checks incoming numbers against the server blocklist (`Scanner.isBlockedNumber`) before ring; fails open on error/timeout (4 s).
- The frontend stores the API base in `localStorage("fs_api")`; on the web it's same-origin (empty), on Android it's the user's server URL.

## Entry points

| Entry | How |
|---|---|
| `backend.main:app` | `uvicorn backend.main:app` — Procfile, `render.yaml`, `start.bat` / `start.command` |
| `frontend/app.html` | Served at `/`; PWA install via `manifest.webmanifest` + `sw.js` |
| Android `MainActivity.java` | Capacitor activity loading `www/index.html`; native services registered via manifest |
| `tests/eval_harness.py` | Offline deterministic detection eval (FP budget, per-family danger recall, red-team score) |
| `.env` | Loaded by a minimal loader at the top of `main.py` |

## Key abstractions

- **Verdict / Signal** (`schema.py`) — the universal, explainable output contract.
- **Orchestrator fusion** — noisy-OR confidence + critical-signal floor; single place mapping scores → risk levels.
- **Module singletons** — `adaptive.MODEL`, `conversation.TRACKER` (in-process state).
- **Store as swap point** — JSON-file backend documented as replaceable by a relational store without touching the API layer.
- **Single-source frontend** — `android-app/copy-www.js` copies `frontend/app.html` → `www/index.html`; the web and Android UI are literally the same file.

## Deployment

- Render (`render.yaml`): uvicorn web service, persistent disk at `/var/data`, generated `FRAUDSAFE_SECRET`, cloud AI off by default.
- Docker (`Dockerfile`) and Heroku-style `Procfile` also present.
- Android APK: `android-app/package.json` scripts (`npm run apk`) → copy-www → cap sync → gradle assemble; signing keystore in repo.
