# Coding Conventions

**Analysis date:** 2026-07-19

## Languages & Layout

- **Backend:** Python 3.12+ (CI) / 3.14 locally. FastAPI + Pydantic v2, no ORM. Lives in `backend/` with detection logic in `backend/detection/`.
- **Frontend:** A single self-contained vanilla-JS/CSS file, `frontend/app.html` (~1,200 lines) — no framework, no build step, PWA (`frontend/sw.js`, `frontend/manifest.webmanifest`), wrapped by Capacitor for Android (`android-app/`).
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

Comments explain *product rationale and threat model*, not mechanics: "a false alarm erodes a senior's trust as much as a miss", "short brands ('ups', 'irs') appear inside too many ordinary words… so they are excluded here". Follow this voice — every non-obvious constant or exclusion gets a why-comment.
