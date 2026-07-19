# FraudSafe — Directory Structure

Date: 2026-07-19

Root: `C:\Users\nafta\OneDrive\Documents\Claud projects\Fruad finder\fraudsafe-app`

## Layout

```
fraudsafe-app/
├── backend/                    # FastAPI server — API + detection + storage
│   ├── main.py                 # App entry (backend.main:app); all routes; .env loader
│   ├── schema.py               # Pydantic contracts: AnalyzeRequest, Verdict, Signal, ...
│   ├── store.py                # Encrypted JSON persistence; devices, families, logs
│   ├── security.py             # Fernet at-rest encryption, token hashing, rate limiters, headers
│   ├── i18n.py                 # EN + HE strings and action templates
│   ├── data/                   # Runtime data (encrypted JSON; FRAUDSAFE_DATA_DIR overrides)
│   │   ├── devices.json, families.json, audit_log.json,
│   │   ├── blocklist.json, reports.json, adaptive_model.json
│   └── detection/              # Detection pipeline
│       ├── orchestrator.py     # Signal fusion → Verdict; cloud-AI gate; thresholds
│       ├── engine.py           # Rule scorer + fraud-family classifier
│       ├── fraud_taxonomy.py   # Data KB: ~35 scam families (largest module, 797 lines)
│       ├── adaptive.py         # Learning layer (MODEL singleton, campaigns, novelty)
│       ├── conversation.py     # Long-con arc tracker (TRACKER singleton)
│       ├── normalize.py        # Anti-evasion de-obfuscation
│       ├── url_intel.py        # Offline URL/domain heuristics
│       ├── llm_intent.py       # Claude adjudication (hard cases only)
│       └── vision.py           # Claude vision for images (fallback without key)
├── frontend/                   # Single-file PWA — no build step
│   ├── app.html                # Entire UI (1213 lines: HTML+CSS+JS); source of truth for Android too
│   ├── sw.js                   # Service worker (offline PWA)
│   ├── manifest.webmanifest    # PWA manifest
│   ├── icon-*.png, icon.svg    # App icons
│   └── FraudSafe*.apk          # Built APK artifacts (distributed via web page)
├── android-app/                # Capacitor Android shell
│   ├── capacitor.config.json   # appId com.fraudsafe.app; webDir www
│   ├── package.json            # scripts: copy-www / sync / open / apk
│   ├── copy-www.js             # Copies frontend/app.html → www/index.html + icons
│   ├── www/                    # Generated web bundle (do not edit — regenerate)
│   ├── fraudsafe-upload.keystore
│   ├── build-apk.bat, build-release.bat
│   └── android/                # Native Gradle project
│       └── app/src/main/java/com/fraudsafe/app/
│           ├── MainActivity.java          # Capacitor activity
│           ├── FraudSafeShield.java       # Capacitor plugin: web ↔ native bridge
│           ├── Scanner.java               # Shared scan core → POST /api/analyze
│           ├── MsgNotificationListener.java  # Notification-based message monitor
│           ├── CallScreener.java          # CallScreeningService (blocklist check)
│           └── Prefs.java                 # Shared prefs for server/token config
├── tests/                      # Offline, deterministic (CI-safe)
│   ├── corpus.py               # Labeled corpus
│   ├── eval_harness.py         # FP/recall budgets + red-team score (run: py tests/eval_harness.py)
│   ├── red_team.py             # Evasions + multi-turn arcs
│   ├── test_detection.py, test_verdict_quality.py
├── .claude/skills/fraudsafe-dev/SKILL.md   # Project dev skill
├── .planning/codebase/         # These docs
├── requirements.txt            # Pinned: fastapi, uvicorn, pydantic, anthropic, cryptography
├── Dockerfile, Procfile, render.yaml       # Deploy configs (Render is primary)
├── start.bat / start.command / _open.bat   # One-click local run (Windows / mac)
└── *.md                        # README, DEPLOY, BUILD-ANDROID, PUBLISH-PLAY-STORE,
                                # LIVE-PROTECTION, VERIFY-APK, PRIVACY-POLICY, UPGRADE-PROMPT
```

## Key locations

- Add/modify an API endpoint: `backend/main.py` (+ request model in `backend/schema.py`).
- Add a scam family or locale patterns: `backend/detection/fraud_taxonomy.py` (data-only edit).
- Tune risk thresholds/fusion: `backend/detection/orchestrator.py`.
- UI changes: `frontend/app.html` only — then `cd android-app && npm run sync` to propagate to Android.
- New monitored Android app: allow-list map in `MsgNotificationListener.java`.
- Translations: `backend/i18n.py`.
- Detection regression bar: `tests/eval_harness.py` budgets.

## Naming conventions

- Python: snake_case modules/functions, module-level singletons in CAPS (`MODEL`, `TRACKER`, `LIMITER`); Pydantic models in PascalCase with `Request` suffix for inputs.
- API routes: flat `/api/<noun>` (POST for actions, GET for reads); family sub-actions as `/api/family/<verb>`.
- Env vars: `FRAUDSAFE_*` prefix (`FRAUDSAFE_SECRET`, `FRAUDSAFE_DATA_DIR`, `FRAUDSAFE_CLOUD_AI`) plus `ANTHROPIC_API_KEY`.
- Auth headers: `X-Device-Id`, `X-Device-Token`.
- Java: standard Android conventions under package `com.fraudsafe.app`.
- Data files: one JSON file per concern in `backend/data/`, encrypted at rest.
- Generated dirs (never hand-edit): `android-app/www/`, `__pycache__/`, Gradle `build/`.
