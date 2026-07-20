# Technology Stack

Date: 2026-07-19

## Languages & Runtime

- **Python 3.12** — backend (Render pins `PYTHON_VERSION=3.12.4` in `render.yaml`; Docker uses `python:3.12-slim` in `Dockerfile`).
- **JavaScript/HTML/CSS** — frontend is a single-file PWA (`frontend/app.html`) with service worker (`frontend/sw.js`) and web manifest (`frontend/manifest.webmanifest`). No frontend build step, no npm at repo root.
- **Node.js (tooling only)** — used in `android-app/` for Capacitor CLI scripts; Java/Gradle underneath for the Android build.

## Backend Framework & Dependencies

Pinned in `requirements.txt` (exact versions for reproducible builds):

| Package | Version | Role |
|---|---|---|
| `fastapi` | 0.138.1 | HTTP API framework (`backend/main.py`) |
| `uvicorn[standard]` | 0.49.0 | ASGI server |
| `pydantic` | 2.13.4 | Request/response schemas (`backend/schema.py`) |
| `anthropic` | 0.112.0 | Optional cloud AI tier (text + vision) |
| `cryptography` | 49.0.0 | Fernet encryption of data at rest (`backend/security.py`) |

## Backend Structure

- `backend/main.py` — FastAPI app, all `/api/*` routes, CORS, security-header middleware, static file serving of the frontend.
- `backend/schema.py` — Pydantic models (Verdict, Signal, AnalyzeRequest, LogEntry).
- `backend/store.py` — JSON-file persistence (devices, families, audit log, blocklist, reports), encrypted at rest.
- `backend/security.py` — Fernet cipher management, token hashing/rotation, security headers, rate limiting.
- `backend/i18n.py` — localization (English + Hebrew strings visible in frontend).
- `backend/detection/` — layered detection engine:
  - `engine.py`, `fraud_taxonomy.py` — rule/heuristic engine and scam taxonomy (offline).
  - `orchestrator.py` — tiers on-device engine → optional LLM tier.
  - `llm_intent.py` — Anthropic text tier; `vision.py` — Anthropic vision tier.
  - `url_intel.py`, `normalize.py`, `adaptive.py`, `conversation.py` — URL heuristics, text normalization, learned adaptive model, conversation tracking. All offline (no outbound network calls except the Anthropic SDK).

## Android App

- `android-app/` — **Capacitor 8.4.1** wrapper (`@capacitor/android`, `@capacitor/cli`, `@capacitor/core` in `android-app/package.json`).
- `android-app/capacitor.config.json` — appId `com.fraudsafe.app`, `webDir: www`, cleartext http scheme allowed.
- Build via npm scripts: `copy-www.js` copies the PWA, `npx cap sync android`, Gradle `assembleDebug`. Prebuilt APKs live in `frontend/*.apk`.

## Configuration (env vars)

Documented in `.env.example` and `render.yaml`:

- `ANTHROPIC_API_KEY` — optional; enables cloud AI tiers.
- `FRAUDSAFE_CLOUD_AI` — `1` to opt in to sending message text/images to Anthropic (default off for privacy).
- `FRAUDSAFE_SECRET` — string used to derive the Fernet encryption key; falls back to a generated key file.
- `FRAUDSAFE_DATA_DIR` — data directory (Render mounts persistent disk at `/var/data`).
- `FRAUDSAFE_MODEL` (default `claude-haiku-4-5-20251001`), `FRAUDSAFE_MODEL_HARD` (default `claude-sonnet-4-6`), `FRAUDSAFE_VISION_MODEL` — model selection.
- `PORT` — server port (Docker default 8000).

## Deployment & CI

- **Render** — `render.yaml`: python web service, `uvicorn backend.main:app`, health check `/api/health`, 1 GB persistent disk at `/var/data`, generated `FRAUDSAFE_SECRET`.
- **Docker** — `Dockerfile` (python:3.12-slim); `.dockerignore` present.
- **Heroku-style** — `Procfile` with the same uvicorn command.
- **Local launchers** — `start.bat` (Windows), `start.command` (macOS).
- **GitHub Actions** — `.github/workflows/ci.yml`: Python 3.12, five independently-named blocking jobs (`detection-tests`, `eval-harness`, `verdict-quality`, `dependency-audit`, plus the SSOT `drift-gate`). The four detection/audit checks are configured as **required status checks** on `master` (branch protection enabled 2026-07-20; see `docs/branch-protection.md`), so a failing gate blocks merge. `dependency-audit` runs `tests/audit_deps.py` — fail-closed (D-06): non-zero exit on HIGH/CRITICAL CVEs and on UNKNOWN severity.

## Tests

- `tests/` — plain-Python test scripts (no pytest dependency in requirements): detection/security tests, an evaluation harness enforcing precision/recall/false-positive budgets, and a verdict-text quality gate.
