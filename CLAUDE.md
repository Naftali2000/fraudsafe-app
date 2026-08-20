<!-- GSD:project-start source:PROJECT.md -->

## Project

**FraudSafe**

FraudSafe is a consumer-grade, AI-powered fraud-protection guardian for phones. It analyzes the texts, links, calls, and media reaching a person's device, detects scams in real time, and returns a calm, plain-language verdict — a risk level, one short reason, and one clear next action — designed above all for vulnerable users (seniors especially). It ships today as a FastAPI backend + single-file bilingual (EN/HE) PWA, wrapped with Capacitor into an Android app with live-protection services.

**Core Value:** A frightened person facing a convincing scam gets an instant, correct, plain-language verdict that says "this is a scam, here's what to do" — and it is right often enough that they trust it. A false alarm erodes that trust as badly as a miss, so accuracy under a defended false-positive budget is the one thing that cannot fail.

### Constraints

- **Tech stack**: Python 3.12 + FastAPI backend, single-file vanilla-JS PWA frontend, Capacitor 8 Android shell — keep the single-`app.html` reuse pattern and the `store.py` interface stable across the Postgres swap.
- **Accuracy**: A defended false-positive budget is enforced by CI (`tests/eval_harness.py`); a change that improves recall but blows the FPR budget does not ship. Never regress the false-positive tests.
- **Explainability**: Every verdict stays explainable — plain-language evidence, one calm action, no raw scores shown to end users. Enforced by `tests/test_verdict_quality.py`.
- **Honesty**: No fabricated data shown to users (trends, stats, campaign feeds must be real or clearly labeled as examples).
- **Privacy**: Privacy promises in the docs and the code must always match; raw message content stays on-device unless explicitly reported.
- **Platform policy**: Respect Google Play rules; no fragile hacks that risk app-store removal. (Apple/iOS is OUT OF SCOPE as of 2026-07-26 — no Mac available; Android + the PWA are the shipping surfaces.)
- **Latency**: A verdict that arrives after the user tapped the link is worthless — prioritize speed on the live path; the engine must never block on the cloud API.

<!-- GSD:project-end -->

<!-- GSD:stack-start source:codebase/STACK.md -->

## Technology Stack

## Languages & Runtime

- **Python 3.12** — backend (Render pins `PYTHON_VERSION=3.12.4` in `render.yaml`; CI runs 3.12, local dev is 3.14).
- **JavaScript/HTML/CSS** — frontend is a single-file PWA (`frontend/app.html`) with service worker (`frontend/sw.js`) and web manifest (`frontend/manifest.webmanifest`). No frontend build step, no npm at repo root.
- **Node.js (tooling only)** — used in `android-app/` for Capacitor CLI scripts; Java/Gradle underneath for the Android build.

## Backend Framework & Dependencies

| Package | Version | Role |
|---|---|---|
| `fastapi` | 0.138.1 | HTTP API framework (`backend/main.py`) |
| `uvicorn[standard]` | 0.49.0 | ASGI server |
| `pydantic` | 2.13.4 | Request/response schemas (`backend/schema.py`) |
| `anthropic` | 0.112.0 | Optional cloud AI tier (text + vision) |
| `cryptography` | 50.0.0 | Fernet encryption of data at rest (`backend/security.py`) |

## Backend Structure

- `backend/main.py` — FastAPI app, all `/api/*` routes, CORS, security-header middleware, static file serving of the frontend.
- `backend/schema.py` — Pydantic models (Verdict, Signal, AnalyzeRequest, LogEntry).
- `backend/store.py` — JSON-file persistence (devices, families, audit log, blocklist, reports), encrypted at rest.
- `backend/security.py` — Fernet cipher management, token hashing/rotation, security headers, rate limiting.
- `backend/i18n.py` — localization (English + Hebrew strings visible in frontend).
- `backend/detection/` — layered detection engine:

## Android App

- `android-app/` — **Capacitor 8.4.1** wrapper (`@capacitor/android`, `@capacitor/cli`, `@capacitor/core` in `android-app/package.json`).
- `android-app/capacitor.config.json` — appId `com.fraudsafe.app`, `webDir: www`, cleartext http scheme allowed.
- Build via npm scripts: `copy-www.js` copies the PWA, `npx cap sync android`, Gradle `assembleDebug`. Prebuilt APKs live in `frontend/*.apk`.

## Configuration (env vars)

- `ANTHROPIC_API_KEY` — optional; enables cloud AI tiers.
- `FRAUDSAFE_CLOUD_AI` — `1` to opt in to sending message text/images to Anthropic (default off for privacy).
- `FRAUDSAFE_SECRET` — string used to derive the Fernet encryption key; falls back to a generated key file.
- `FRAUDSAFE_DATA_DIR` — data directory (`/var/data` on Render). NOTE: the free tier has NO persistent disk; durable data lives in Postgres and `FRAUDSAFE_SECRET` comes from the env, not a disk key file.
- `FRAUDSAFE_MODEL` (default `claude-haiku-4-5-20251001`), `FRAUDSAFE_MODEL_HARD` (default `claude-sonnet-4-6`), `FRAUDSAFE_VISION_MODEL` — model selection.
- `PORT` — server port (Render injects it; `Procfile`/local default 8000).

## Deployment & CI

- **Render** — `render.yaml`: python web service, `uvicorn backend.main:app`, health check `/api/health`, **no persistent disk** (free tier; durable data lives in Postgres), generated `FRAUDSAFE_SECRET`.
- **Docker** — REMOVED 2026-08-04. `render.yaml` deploys with `runtime: python`, and neither CI nor `Procfile` ever referenced Docker; the only service built from the `Dockerfile` was the hand-built `fraudsafe-app` instance, now suspended.
- **Heroku-style** — `Procfile` with the same uvicorn command.
- **Local launchers** — `start.bat` (Windows), `start.command` (macOS).
- **GitHub Actions** — `.github/workflows/ci.yml`: Python 3.12, five independently-named blocking jobs (`detection-tests`, `eval-harness`, `verdict-quality`, `dependency-audit`, `detection-data-drift`). **All five** are configured as required status checks on `master` (see `docs/branch-protection.md`), so a failing gate blocks merge. `dependency-audit` runs `tests/audit_deps.py` — fail-closed (D-06): non-zero exit on HIGH/CRITICAL CVEs and on UNKNOWN severity.
- **A gate is wired into a CI job in the same commit, or it is not a gate.** Required checks protect the job, not its contents: in 2026-07-26's audit, sixteen suites and the Python↔JS parity gate ran in no job while every required check was green. `tools/check_ci_coverage.py` runs in CI and fails the build if any `tests/test_*.py` is named by no job; a gate that is a *tool* rather than a suite still has to be wired by hand.

## Tests

- `tests/` — plain-Python test scripts (no pytest dependency in requirements): detection/security tests, an evaluation harness enforcing precision/recall/false-positive budgets, and a verdict-text quality gate.

<!-- GSD:stack-end -->

<!-- GSD:conventions-start source:CONVENTIONS.md -->

## Conventions

## Languages & Layout

- **Backend:** Python 3.12+ (CI) / 3.14 locally. FastAPI + Pydantic v2, no ORM. Lives in `backend/` with detection logic in `backend/detection/`.
- **Frontend:** A single self-contained vanilla-JS/CSS file, `frontend/app.html` (~2,100 lines) — no framework, no build step, PWA (`frontend/sw.js`, `frontend/manifest.webmanifest`), wrapped by Capacitor for Android (`android-app/`).
- **Tests:** `tests/` — plain-Python test files runnable standalone or via pytest.
- Dependencies pinned exactly in `requirements.txt` (fastapi, uvicorn, pydantic, anthropic, cryptography) with a comment explaining why (reproducible, auditable builds).

## Module Style (Python)

- Every module opens with a rich, product-oriented docstring explaining *why* the module exists, its security/privacy model, and how to run it (see `backend/main.py`, `backend/store.py`, `backend/security.py`). Docstrings frequently reference planning docs ("Technical Architecture doc section 3.3", "UPGRADE-PROMPT Phase 1").
- `from __future__ import annotations` at the top of every module.
- Modern typing: `str | None`, `list[str]`, `Literal[...]` aliases (`Channel`, `RiskLevel`, `Lang` in `backend/schema.py`), `Optional[...]` used interchangeably in Pydantic models.
- Section banners divide files: `# ---- identity ---------------------------------` (dashes padded to ~78 cols).
- Relative imports within the package: `from ..schema import Signal`, `from . import store, security`.
- Precompiled module-level regexes, compiled once at import (`engine.py`: `_FAMILIES`, `_RAILS`, `_TACTICS`).
- Tunable constants are module-level UPPER_CASE with justification comments (`DANGER_T = 0.62`, `CRITICAL_WEIGHT = 0.40`, `MAX_CONTENT = 20_000`). Underscore digit separators used for large numbers.

## Naming

- `snake_case` functions/variables; `PascalCase` Pydantic models (`AnalyzeRequest`, `Verdict`, `Signal`); UPPER_CASE constants and module singletons (`MODEL`, `TRACKER`, `LIMITER`, `CONVO`, `FAMILIES`).
- Private helpers prefixed `_` (`_auth`, `_clean`, `_fuse_confidence`, `_read`, `_write`, `_raw_call`). Tests deliberately reach into these for mocking (a sanctioned pattern — see `llm_intent._raw_call`, isolated *specifically* so fusion logic is unit-testable).
- Detector/signal IDs are colon-namespaced strings: `"payment:p2p_app"`, `"sender:brand_mismatch"`, `"tactic:platform_switch"`, `"conversation:*"`. Adaptive-model weight keys use single-letter prefixes: `t:` (token), `u:` (URL).
- Fraud families are snake_case ids (`pig_butchering`, `otp_social_eng`, `advance_fee_419`).

## API & Data Contracts

- All request/response shapes are Pydantic models in `backend/schema.py` — the "canonical data contract". Clients render the `Verdict`; they never reinterpret raw scores.
- Input sanitization happens in `field_validator(..., mode="before")` on the schema: control chars stripped, length capped. **Truncate rather than reject** so a long paste still gets scanned.
- Every free-text field has an explicit `max_length`.
- Endpoints are `POST /api/<verb>` (`/api/register`, `/api/refresh`, `/api/analyze` etc.) defined as plain `def` (sync) handlers in `backend/main.py`.
- Auth is a shared `_auth(request, x_device_id, x_device_token)` helper applied per-endpoint (header token, rate limit, then `store.verify_device`). No cookies.
- Bilingual by design: user-facing strings live in `backend/i18n.py` dicts keyed `"en"`/`"he"`; `Signal` carries `text_en` + `text_he` pairs inline. Adding a language = extending dicts, no engine changes.

## Error Handling

- **HTTP layer:** `raise HTTPException(status_code=..., detail="...")` with short, human sentences ("Too many requests — slow down."). 401 for bad credentials, 429 for rate limit.
- **Domain layer:** raises standard exceptions for authorization violations (`PermissionError` when a family member tries a head-only action — asserted in tests).
- **Graceful degradation over hard failure:** missing `cryptography` package → app runs with plaintext files and reports `"reduced"` in `/api/health`; no LLM key/SDK/network → `llm_intent` returns `{"used": False}` and the offline engine stands alone. Optional imports wrapped in `try/except ImportError` with `# pragma: no cover`.
- Best-effort operations swallow exceptions narrowly with a comment (e.g. `_restrict()` key-file chmod in `security.py`).
- Sentinel returns (`None` / empty list) rather than exceptions for "not found / not valid" (`store.verify_device`, `tracker.assess`).

## Security & Privacy Conventions (load-bearing)

- Privacy gate: cloud LLM analysis is **off by default**, requires `FRAUDSAFE_CLOUD_AI=1` even when an API key exists (`orchestrator.cloud_ai_enabled`). Enforced by test.
- All data files encrypted at rest (Fernet); tokens stored only as SHA-256 hashes; tokens expire and rotate.
- Untrusted content sent to the LLM is wrapped in `<message_to_analyze>` tags with closing-tag forgery neutralized (prompt-injection defense, tested).
- Data dir is overridable via `FRAUDSAFE_DATA_DIR` env var — this is the seam tests use for isolation.
- File writes to the store go through `_read`/`_write` helpers under a module `threading.RLock`.
- Minimal hand-rolled `.env` loader in `main.py` (no python-dotenv dependency); never overrides existing env vars.

## Frontend Style

- Dense, compact JS: `const`-heavy, arrow functions, single-letter locals in hot loops, semicolon-terminated, multiple statements per line. Not prettier-formatted — treat `app.html` as its own idiom and match it.
- State in `localStorage` (`fs_lang`, device credentials); i18n via a `T` dict + `t(k)` lookup with EN fallback; RTL flip via `document.documentElement.dir`.
- CSS custom properties in `:root` for the whole palette; respects `prefers-reduced-motion`.
- API access through small helpers (`api(path, opts)`, `apiUrl`, `ensureDevice`) — never raw fetch scattered around.

## Comment Voice

<!-- GSD:conventions-end -->

<!-- GSD:architecture-start source:ARCHITECTURE.md -->

## Architecture

## Overview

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

### Contracts — `backend/schema.py`

### Detection — `backend/detection/`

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
- Data dir overridable via `FRAUDSAFE_DATA_DIR` (`/var/data` on Render; the free tier has no persistent disk).
- Device identity: bearer tokens issued at registration, only SHA-256 hashes stored; token refresh rotation.
- `security.py` also holds rate limiters (general / register / family-join) and security headers.
- Family model: one head (guardian), join code, family-wide blocklist, alerts raised by member `danger` verdicts, guardian "stop the attack" blocks for the whole family.

### i18n — `backend/i18n.py`

## Data flow

### Text analysis (primary path)

```

```

### Learning loop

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

- Render (`render.yaml`): uvicorn web service, no persistent disk (free tier; durable data in Postgres), generated `FRAUDSAFE_SECRET`, cloud AI off by default.
- Heroku-style `Procfile` also present. (The `Dockerfile` was removed 2026-08-04 — unused by CI, `render.yaml` and `Procfile` alike.)
- Android APK: `android-app/package.json` scripts (`npm run apk`) → copy-www → cap sync → gradle assemble; signing keystore in repo.

<!-- GSD:architecture-end -->

<!-- GSD:skills-start source:skills/ -->

## Project Skills

| Skill | Description | Path |
|-------|-------------|------|
| fraudsafe-dev | > Develop, test, build, and deploy the FraudSafe scam-detection app (FastAPI backend + PWA + Capacitor Android). Use for: running the server, running the detection tests / eval harness, improving the fraud engine, building the Android APK/AAB, Play Store prep, and Render deployment. Contains the exact commands, environment paths, and known gotchas for this repo so a fresh session needs no re-discovery. | `.claude/skills/fraudsafe-dev/SKILL.md` |
<!-- GSD:skills-end -->

<!-- GSD:workflow-start source:GSD defaults -->

## GSD Workflow Enforcement

Before using Edit, Write, or other file-changing tools, start work through a GSD command so planning artifacts and execution context stay in sync.

Use these entry points:

- `/gsd:quick` for small fixes, doc updates, and ad-hoc tasks
- `/gsd:debug` for investigation and bug fixing
- `/gsd:execute-phase` for planned phase work

Do not make direct repo edits outside a GSD workflow unless the user explicitly asks to bypass it.
<!-- GSD:workflow-end -->

<!-- GSD:profile-start -->

## Developer Profile

> Profile not yet configured. Run `/gsd:profile-user` to generate your developer profile.
> This section is managed by `generate-claude-profile` -- do not edit manually.
<!-- GSD:profile-end -->

## graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships.

Rules:
- For codebase questions, first run `graphify query "<question>"` when graphify-out/graph.json exists. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).
