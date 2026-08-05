# Phase 6: LLM Tier Hardening - Pattern Map

**Mapped:** 2026-07-22
**Files analyzed:** 8 (3 new, 5 modified)
**Analogs found:** 8 / 8 (every file has a live in-repo analog; the *library* machinery inside `llm_governor` — redis-py + purgatory — is new, structure copied from `rdap_intel`/`ml_signal`)

This map is read-only. It points each new/edited file at the closest LIVE analog and the exact excerpt to copy. The load-bearing invariant across every file is **never-block / graceful-degrade** (CLAUDE.md "Latency", D-08) and **honesty gate** (D-07) — the analogs below were chosen because they already encode those disciplines.

---

## File Classification

| New/Modified File | Role | Data Flow | Closest Analog | Match Quality |
|-------------------|------|-----------|----------------|---------------|
| `backend/redis_client.py` **(NEW)** | provider / client-factory | connection-lifecycle (fail-fast, pooled singleton) | `backend/detection/llm_intent.py` `_client()` + `backend/security.py` `_get_fernet()` | role-match (singleton client factory) |
| `backend/detection/llm_governor.py` **(NEW)** | service (governance wrapper) | request-response + cache + budget-gate + circuit-break + metrics | `backend/detection/rdap_intel.py` (off-path cached optional tier) + `ml_signal.py` (guarded import, bounded constants) | exact (off-path optional cloud tier) |
| `tests/test_llm_governance.py` **(NEW)** | test | request-response (unit, mock-seam) | `tests/test_rdap_intel.py` + `tests/test_detection.py::test_prompt_injection_wrapping` | exact |
| `backend/detection/llm_intent.py` **(EDIT)** | service (LLM adjudication) | request-response | self (`_client`/`_raw_call`/`adjudicate` already the seam) | exact (self) |
| `backend/detection/orchestrator.py` **(EDIT)** | service (orchestrator) | request-response | self (escalation call-site + `cloud_ai_enabled` gate) | exact (self) |
| `backend/main.py` **(EDIT)** | controller / route | request-response | self `/api/coverage` (rate-limited public GET) + `_auth` device-id source | exact (self) |
| `render.yaml` **(EDIT)** | config (deploy blueprint) | declarative | self (existing `type: web` service + `envVars`) | exact (self / extend) |
| `requirements.txt` **(EDIT)** | config (dependency manifest) | declarative | self (`onnxruntime` / `whodap` pinned-with-justification blocks) | exact (self / extend) |

---

## Pattern Assignments

### `backend/redis_client.py` (NEW — provider / client-factory)

**Primary analog:** `backend/detection/llm_intent.py` `_client()` (build-once-cache, return `None` when unconfigured). **Secondary:** `backend/security.py` `_get_fernet()` (env-var → cached singleton) and `ml_signal.py` `_session()` (lazy singleton). RESEARCH Pattern 1 is the concrete target shape; these analogs supply the *repo idiom* it must wear.

**Singleton-return-None-when-unconfigured pattern** — copy the shape of `llm_intent._client()` (`backend/detection/llm_intent.py:87-103`):
```python
_client_cache = None
def _client():
    """Build the Anthropic client once and reuse it across requests."""
    global _client_cache
    if _client_cache is not None:
        return _client_cache
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return None                       # <-- unconfigured => None, caller degrades
    try:
        import anthropic
        _client_cache = anthropic.Anthropic(api_key=key)
    except Exception:
        return None
    return _client_cache
```
> `get_redis()` mirrors this exactly: module-global cache, `os.environ.get("REDIS_URL")` → `None` when unset (D-01 fail-closed), guarded `from redis import Redis`. RESEARCH Pattern 1 adds the critical `socket_connect_timeout=0.3, socket_timeout=0.3, retry=Retry(NoBackoff(), retries=0)` args (Pitfall 1 — redis-py 8.0 defaults to 10 retries / 5s; those defaults would hang the verdict path). Note the RESEARCH `_tried` flag so a missing URL is memoized (don't re-probe every call).

**Env-var lazy singleton with lock** — `security._get_fernet()` (`backend/security.py:54-81`) is the fuller idiom if a lock is wanted (module singleton built under `threading.Lock`, env var first):
```python
_fernet = None
_fernet_lock = threading.Lock()
def _get_fernet():
    global _fernet, _key_source
    if _fernet is not None or not _HAVE_CRYPTO:
        return _fernet
    with _fernet_lock:
        if _fernet is not None:
            return _fernet
        env = os.environ.get("FRAUDSAFE_SECRET", "").strip()
        ...
```
> `get_redis()` can be simpler (no lock needed — a double-build is harmless), but this is the sanctioned "env-var → cached singleton" template.

**Module docstring voice** — every module opens with a *why/security/how-to-run* docstring (CLAUDE.md Module Style; see `rdap_intel.py:1-38`, `security.py:1-15`). `redis_client.py` must document: fail-fast on outage (D-01/D-08), `None` when `REDIS_URL` unset, and that it is SHARED for Phase 9 reuse (RESEARCH Recommended Structure / STATE cross-phase note).

---

### `backend/detection/llm_governor.py` (NEW — service, off-path optional cloud tier)

**Primary analog:** `backend/detection/rdap_intel.py` — the phase's canonical "guarded, off-critical-path, cached, mock-seam optional tier." **Secondary:** `ml_signal.py` (guarded import + import-time bound assert + module-constant table with justification) and `llm_intent.py` (the `_raw_call` seam it wraps). RESEARCH Patterns 2-5 are the concrete algorithms; the analogs below are the repo idiom.

**Guarded optional runtime import** — copy `rdap_intel.py:50-58` (identical to `ml_signal.py:55-65`, `security.py:27-32`):
```python
# ---- guarded optional runtime import (D-02 — degrade, never crash the verdict path) ----
try:
    import whodap
    from whodap.errors import WhodapError
except ImportError:  # pragma: no cover - exercised only where whodap is absent; degrades to no signal
    whodap = None
    WhodapError = None
```
> `llm_governor` wraps `from purgatory import SyncCircuitBreakerFactory` (+ `OpenedState`) in this exact `try/except ImportError … = None` sentinel so a missing breaker lib degrades to a direct (un-broken) call rather than crashing import. redis-py is reached only through `redis_client.get_redis()`, which owns its own guard.

**Isolated network/scheduler seams (the mock-seam idiom)** — `rdap_intel._lookup` (`backend/detection/rdap_intel.py:116-135`) and `_spawn` (`:159-163`) are the sanctioned "mock THIS in tests" seams; `llm_intent._raw_call` (`llm_intent.py:106-112`) is the one the governor actually wraps:
```python
def _lookup(host: str) -> datetime | None:
    """ISOLATED, hard-timed RDAP lookup — the single seam tests monkeypatch so no real network..."""
    ...
def _spawn(host: str) -> None:
    """ISOLATED scheduler seam (mock THIS in tests): ... the sanctioned `_raw_call` mock-seam idiom."""
    threading.Thread(target=warm, args=(host,), daemon=True).start()
```
> `llm_governor` exposes a `_redis()` seam (returns `redis_client.get_redis()`) so tests inject `FakeRedis` (RESEARCH "FakeRedis test double"), and calls `llm_intent._raw_call` through the breaker so the existing `_raw_call` mock still works. RESEARCH Pattern 4 / Pitfall 3: wrap `_raw_call` (the only layer that *raises*), NOT `adjudicate` (which swallows exceptions → breaker never counts).

**In-process TTL cache + module state** — `rdap_intel.py:79-81` shows the "never per-request network, in-process dict" state shape (the governor's cache/budget/metrics live in Redis instead, but the *breaker singleton* is in-process, mirroring this):
```python
_CACHE: dict[str, tuple[datetime | None, float]] = {}
_INFLIGHT: set[str] = set()
```
> Governor keeps `_BREAKER = SyncCircuitBreakerFactory(default_threshold=5, default_ttl=30)` as a module singleton (RESEARCH Pattern 4) — same "built once at import, reused across requests" discipline as `adaptive.MODEL` / `_client_cache` / `_SESS`.

**Total try/except → safe fallback (never-block)** — `rdap_intel.cached_signal` (`:187-210`) and `warm` (`:140-157`) are TOTAL: any failure returns `[]`/`None`, never raises into the hot path:
```python
def cached_signal(host: str) -> list[Signal]:
    try:
        ...
        return [Signal(...)]
    except Exception:
        return []                        # TOTAL — the hot path can never be broken by this layer
```
> Every governor exit — Redis `None`, GET error, over-budget, `device_id is None`, breaker `OpenedState`, `APITimeoutError` — returns `{"used": False}` (the `adjudicate` contract) so `orchestrator` falls to offline. RESEARCH Pattern 3 fail-closed + D-01.

**Import-time bound assert + module-constant table with justification** — `ml_signal.py:86-93` is the template for `PROMPT_VERSION`, `_CACHE_TTL`, `CAP`, and the `_PRICE` cost table (CLAUDE.md: "Tunable constants are module-level UPPER_CASE with justification comments"):
```python
_ML_CAP = CALIBRATION["ml_cap"]
_ML_WEIGHT = CALIBRATION["ml_weight"]
assert _ML_CAP < CALIBRATION["critical_weight"], \
    "ml:scam_prob must stay below the critical floor (CALIB-04: no model-alone DANGER)"
_MODEL_PATH = Path(__file__).resolve().parent / "_models" / "ml_signal_tfidf.onnx"  # package-relative, NOT CWD
```
> Governor's `PROMPT_VERSION = hashlib.sha256(llm_intent.SYSTEM.encode()).hexdigest()[:12]` (D-06, RESEARCH Pattern 2) and `_PRICE = {...}` (RESEARCH Pattern 5) sit in this block with the same UPPER_CASE + rationale-comment style.

**Env-gate read at CALL time (not import)** — `rdap_intel.maybe_warm` (`:170-184`) reads its disable flag at call time; `ml_signal.scam_prob` (`:121`) reads `FRAUDSAFE_ML_DISABLED` at call time:
```python
def maybe_warm(host: str) -> None:
    if os.environ.get("FRAUDSAFE_RDAP_DISABLED") == "1":
        return                               # read at CALL time (tests flip it per-case)
```
> `CAP = int(os.environ.get("FRAUDSAFE_LLM_DAILY_CAP", "50"))` (D-02) — RESEARCH reads it at module import in Pattern 3, but the repo idiom for a *test-flippable* gate is call-time; the planner should prefer call-time read for `FRAUDSAFE_LLM_DAILY_CAP` so `test_llm_governance` can vary the cap without re-import.

**Cache key normalizer** — `normalize.for_matching()` (`backend/detection/normalize.py:97-108`) is the exact D-03 "obfuscation variants collapse to one key" function to call:
```python
def for_matching(text: str) -> str:
    """De-obfuscated copy for regex matching (safe to search alongside the original)."""
    t = strip_invisibles(text); t = dehomoglyph(t); t = canonicalize_hebrew_final_forms(t)
    t = _collapse_spacing(t); t = _deleet(t)
    return t
```
> `_cache_key()` calls `normalize.for_matching(text)` then salts with `FRAUDSAFE_SECRET` before `sha256` (RESEARCH Pattern 2 + Shared Pattern "Salted sha256" below).

---

### `tests/test_llm_governance.py` (NEW — test, mock-seam)

**Primary analog:** `tests/test_rdap_intel.py` (whole-file idiom). **Secondary:** `tests/test_detection.py::test_prompt_injection_wrapping` (the exact `llm_intent._raw_call` monkeypatch this file reuses).

**Isolation bootstrap** — `test_rdap_intel.py:30-40` (VALIDATION requires: tempdir data dir + pop the cloud key so importing orchestrator is offline-deterministic):
```python
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-rdap-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
```
> New file uses `prefix="fraudsafe-llm-gov-"`; also set `FRAUDSAFE_CLOUD_AI` per-case and inject `FakeRedis` via the `redis_client.get_redis` / `llm_governor._redis` seam.

**Module-state reset between tests** — `test_rdap_intel.py:51-54`:
```python
def _reset() -> None:
    rdap_intel._CACHE.clear()
    rdap_intel._INFLIGHT.clear()
```
> New file resets the injected `FakeRedis` + the breaker singleton (`_BREAKER`) between cases so breaker-open state can't leak across tests.

**Monkeypatch an isolated seam, save-orig / restore-in-finally** — `test_rdap_intel.py:65-77` (module-attr swap) and the LLM-specific form in `test_detection.py:883-899`:
```python
# test_detection.py:886-899 — the _raw_call mock this file reuses verbatim
captured = {}
def fake_call(client, model, prompt):
    captured["prompt"] = prompt
    return '{"is_scam": true, "scam_likelihood": 0.9, "verdict_family": "other"}'
orig_client, orig_raw = li._client, li._raw_call
li._client = lambda: object()
li._raw_call = fake_call
try:
    li.adjudicate(...)
finally:
    li._client, li._raw_call = orig_client, orig_raw
```
> For the breaker-open / timeout cases (RESEARCH VALIDATION `breaker_opens_and_shortcircuits`, `timeout_falls_offline`), `_raw_call` is patched to raise `APITimeoutError`; assert `_raw_call` stops being invoked once the circuit opens.

**FakeRedis double (no new test dep)** — RESEARCH "FakeRedis test double" supplies the ~10-line in-memory class; inject it through the `_redis()` seam exactly as `test_rdap_intel` swaps `_lookup`. The repo deliberately has **no pytest/test deps** in `requirements.txt` (CLAUDE.md Tests) → do NOT add `fakeredis`.

**Standalone `__main__` runner** — `test_rdap_intel.py:193-205` (each test file runs bare via `py tests/<file>.py`):
```python
if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    for name, fn in tests: ...
    sys.exit(1 if failed else 0)
```

---

### `backend/detection/llm_intent.py` (EDIT — service, self-analog)

**Analog:** itself — the seams already exist; the edits are minimal and additive (RESEARCH "EDIT (minimal)"). Keep the `_raw_call` mock seam intact (`test_prompt_injection_wrapping` depends on it).

**`_client()` — add the hard-timeout / no-retry args** (`backend/detection/llm_intent.py:90-103`, edit line 100):
```python
    _client_cache = anthropic.Anthropic(api_key=key)   # BEFORE
    _client_cache = anthropic.Anthropic(api_key=key, timeout=3.0, max_retries=0)  # AFTER (D-05)
```
> RESEARCH Pitfall 2 / Pattern 4: SDK default is 10-min timeout + 2 retries — both must be overridden or the 3s budget (D-05) is blown.

**`_raw_call()` — return usage too** (`llm_intent.py:106-112`), for the cost metric (LLM-04):
```python
def _raw_call(client, model, user_prompt):        # keep signature mockable
    msg = client.messages.create(model=model, max_tokens=500, system=SYSTEM, messages=[...])
    text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text").strip()
    return text, msg.usage.input_tokens, msg.usage.output_tokens   # RESEARCH Pattern 5
```
> Minimal change; `adjudicate` and the governor unpack the tuple. Existing `test_prompt_injection_wrapping` returns a bare string — the planner must update that mock (or have `adjudicate` tolerate both) so the test stays green.

**`adjudicate()` try/except → `{"used": False}`** (`llm_intent.py:135-168`) is the contract every governance fallback returns; the breaker-wrapped call plugs in at line 159 (`raw = _raw_call(...)` → `raw = llm_governor._call_breakered(...)`). RESEARCH Pattern 4 "breaker at `_raw_call`, cache/budget/metrics at `adjudicate`."

**Source for `PROMPT_VERSION`:** `SYSTEM` (`llm_intent.py:47-84`) and `MODEL`/`MODEL_HARD` (`:28-29`) — the governor hashes `SYSTEM` (D-06) and prices per `_pick_model` (`:127-132`).

---

### `backend/detection/orchestrator.py` (EDIT — orchestrator, self-analog)

**Analog:** itself — one call-site swap + a new optional param. RESEARCH "Code Examples / the one call-site change" is the exact diff.

**Escalation call-site** (`backend/detection/orchestrator.py:121-127`) — swap the direct `adjudicate` for the governor:
```python
    adj = {"used": False}
    if cloud_ai_enabled() and _should_escalate(engine_conf, result):
        adj = llm_intent.adjudicate(text, req.channel, result, req.lang)   # BEFORE
        # AFTER: adj = llm_governor.governed_adjudicate(text, req.channel, result, req.lang, device_id)
    used_llm = bool(adj.get("used"))
    if used_llm:
        signals += llm_intent.to_signals(adj, req.lang)
```
> Everything below (fusion, critical floor, `to_signals`) is UNCHANGED. The `metrics:analyzed` best-effort INCR goes just inside `cloud_ai_enabled()` (RESEARCH Code Examples; wrap in try/except, never block).

**Signature** (`orchestrator.py:99`): `def analyze(req, observe=True)` → `def analyze(req, observe=True, device_id=None)`. Follows the existing keyword-with-default convention (`observe=True`). Pitfall 6: `device_id=None` on the eval-harness / review-suggestion paths → governor fails closed (skips the LLM), keeping `eval_harness` byte-identical.

**Privacy gate** (`orchestrator.py:35-42`) — `cloud_ai_enabled()` stays the outer guard; the governor never touches Redis unless this is true (RESEARCH Anti-Pattern "no Redis round-trip on the offline path").

**The LLM-can't-clear-a-critical fusion** (`orchestrator.py:129-146`) — UNCHANGED, and it doubles as the cache-poisoning bound (RESEARCH Security: a poisoned "safe" cache entry still floors to danger on a critical signal). Do not touch.

---

### `backend/main.py` (EDIT — controller / route, self-analog)

**Analog:** itself — `/api/coverage` is the rate-limited public GET template; `_auth` shows where `device_id` comes from.

**`/api/coverage` — the rate-limited GET template** (`backend/main.py:422-437`) for the new `GET /api/metrics`:
```python
@app.get("/api/coverage")
def coverage(request: Request):
    ip = request.client.host if request.client else "anon"
    if not security.LIMITER.allow("coverage:" + ip):
        raise HTTPException(status_code=429, detail="Too many requests — slow down.")
    ...
    return {"engine": engine.coverage(), "learning": ADAPTIVE.stats(), ...}
```
> `/api/metrics` copies this exactly (`LIMITER.allow("metrics:" + ip)`), then adds the admin-token gate (Shared Pattern below) and the honest `available:false` fallback (RESEARCH Pattern 6). Note the other rate-limited public GETs (`/api/feed-bundle` `:447-455`) use the same `"prefix:" + ip` key idiom.

**Device-id source for `/api/analyze`** (`main.py:171-179`) — `dev["id"]` (from `_auth`) is the `device_id` to thread into `analyze()`:
```python
@app.post("/api/analyze")
def analyze(req, request, x_device_id=Header(None), x_device_token=Header(None)):
    dev = _auth(request, x_device_id, x_device_token)     # dev["id"] is the server-issued device id
    ...
    verdict = orchestrator.blocked_verdict(req, hit) if hit else orchestrator.analyze(req)
    # AFTER: ... else orchestrator.analyze(req, device_id=dev["id"])
```
> Pitfall 6: the review-suggestion `analyze()` calls (`/api/report` `:244`, `/api/feedback` `:266`, `/api/contribute` `:294`) pass NO device_id → governor fails closed → those background paths never burn a user's budget (RESEARCH Open Question 3 recommendation).

**`_auth` / rate-limit shape** (`main.py:85-94`) — the admin gate for `/api/metrics` is looser than `_auth` (no device token; a single `FRAUDSAFE_METRICS_TOKEN` header, constant-time compared — see Shared Pattern). Follow the `HTTPException(status_code=..., detail="short human sentence.")` convention (CLAUDE.md Error Handling).

**Honesty in a JSON response** (`main.py:143-167`, `health()`): `age_hours = round(...) if built_at else None` — honest "unknown" rather than a fabricated 0. `/api/metrics` mirrors this: `{"available": False, "reason": "metrics store unavailable"}` when Redis is down, never a fake 0 (D-07 honesty gate, RESEARCH Anti-Pattern "Fabricating metrics").

---

### `render.yaml` (EDIT — config, self-analog / extend)

**Analog:** the existing `type: web` block (`render.yaml:2-27`) — same `envVars` idioms (`generateValue`, `sync: false`, `value`).
```yaml
services:
  - type: web
    name: fraudsafe
    ...
    envVars:
      - key: FRAUDSAFE_SECRET
        generateValue: true   # <-- template for FRAUDSAFE_METRICS_TOKEN
      - key: ANTHROPIC_API_KEY
        sync: false           # <-- secret set in dashboard
      - key: FRAUDSAFE_CLOUD_AI
        value: "0"            # <-- template for FRAUDSAFE_LLM_DAILY_CAP: "50"
```
> Add a sibling `- name: fraudsafe-kv / type: keyvalue` service and a `REDIS_URL` env var `fromService.property: connectionString` (RESEARCH "render.yaml wiring"). `generateValue: true` is the exact idiom for the optional `FRAUDSAFE_METRICS_TOKEN`; `value: "50"` for `FRAUDSAFE_LLM_DAILY_CAP`. Confirm the free-KV `plan` name + `ipAllowList: []` required key at plan time (RESEARCH Tertiary sources).

---

### `requirements.txt` (EDIT — config, self-analog / extend)

**Analog:** the `onnxruntime` (`requirements.txt:17-28`) and `whodap` (`:30-43`) pinned-with-justification blocks — the exact format for `redis==8.0.1` + `purgatory==3.0.1`.
```
# RDAP domain-age signal (Phase 5, URL-04). whodap is a thin, pure-Python wrapper ...
# ... This is the ONLY new runtime dep this phase adds; its one runtime requirement,
# httpx>=0.28.1, is ALREADY satisfied transitively via anthropic==0.112.0 ...
# HUMAN-VERIFIED behind the Plan 05-06 package-legitimacy checkpoint (Task 1, blocking,
# never auto-approvable): slopcheck ... -> [OK]; pip-audit -> no known vulnerabilities;
# wheel is pure-Python ... Covered by the fail-closed pip-audit gate (tests/audit_deps.py, GATE-04).
whodap==0.1.16
```
> Copy this comment structure for BOTH new deps: *why the dep / what it governs / legitimacy provenance / "new runtime deps this phase adds"*. RESEARCH "requirements.txt pinning note" + Package Legitimacy Audit: both `redis` and `purgatory` are `[ASSUMED]` pending the blocking `checkpoint:human-verify` (slopcheck + pip-audit) BEFORE the pin lands — mirror the whodap Plan 05-06 checkpoint exactly. The `tests/audit_deps.py` gate is fail-closed on HIGH/CRITICAL/UNKNOWN.

---

## Shared Patterns

### Graceful-degradation / never-block (the sacred invariant, D-08)
**Sources:** `orchestrator.cloud_ai_enabled` (`orchestrator.py:35-42`), `rdap_intel.cached_signal` total try/except (`rdap_intel.py:187-210`), `ml_signal.scam_prob` fail-to-None (`ml_signal.py:113-135`), CLAUDE.md Error Handling ("Graceful degradation over hard failure").
**Apply to:** `redis_client` (outage → `None`), `llm_governor` (every failure → `{"used": False}`), `llm_intent` (already), `orchestrator` (offline path unchanged).
```python
# ml_signal.py:134-135 — the canonical fail-safe tail
    except Exception:
        return None                     # D-04: NEVER block; fall to rules
```

### Guarded optional runtime import
**Source:** `security.py:27-32` (cryptography), replicated verbatim in `ml_signal.py:55-65`, `rdap_intel.py:50-58`.
**Apply to:** `llm_governor` (`import purgatory` → `SyncCircuitBreakerFactory` / `OpenedState`); `redis_client` (`from redis import Redis`, via its own guard).
```python
try:
    from cryptography.fernet import Fernet, InvalidToken
    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    Fernet = InvalidToken = None
    _HAVE_CRYPTO = False
```

### Isolated mock seam (unit-testable without network/threads)
**Source:** `llm_intent._raw_call` (`llm_intent.py:106-112`), `rdap_intel._lookup`/`_spawn` (`:116-135`, `:159-163`); test-side swap in `test_rdap_intel.py:65-77` and `test_detection.py:886-899`. CLAUDE.md Naming: "Tests deliberately reach into these for mocking (a sanctioned pattern)."
**Apply to:** `llm_governor._redis()` seam + wrapping `llm_intent._raw_call`; `test_llm_governance` mocks both.

### Env-var config with justification comments
**Source:** `security.py:64-69` (`FRAUDSAFE_SECRET`), `ml_signal.py:121` (`FRAUDSAFE_ML_DISABLED` at call time), the specialized `RateLimiter` constants with multi-line rationale (`security.py:171-197`); CLAUDE.md Module Style ("Tunable constants are module-level UPPER_CASE with justification comments").
**Apply to:** `llm_governor` (`FRAUDSAFE_LLM_DAILY_CAP`, `_CACHE_TTL`, `PROMPT_VERSION`, `_PRICE`), `redis_client` (`REDIS_URL`), `main.py` (`FRAUDSAFE_METRICS_TOKEN`).

### Rate-limited endpoint + constant-time admin-token compare
**Source:** `main.py:422-437` (`security.LIMITER.allow("coverage:"+ip)` + 429), `security.token_matches` (`security.py:143-144`, `hmac.compare_digest`).
**Apply to:** `GET /api/metrics` — `LIMITER.allow("metrics:"+ip)` then `hmac.compare_digest(x_metrics_token or "", admin)`; 404 when `FRAUDSAFE_METRICS_TOKEN` unset (fail-closed, hides existence — RESEARCH Pattern 6).
```python
# security.py:143-144 — reuse this constant-time idiom for the metrics token
def token_matches(token: str, token_hash: str) -> bool:
    return hmac.compare_digest(hash_token(token), token_hash or "")
```

### Salted sha256 hashing (no raw content stored)
**Source:** `security.py:68` (`hashlib.sha256(env.encode())` key derivation), `hash_token` (`security.py:139-140`). LEARN-05 salted-hash discipline.
**Apply to:** `llm_governor._cache_key` — `sha256(FRAUDSAFE_SECRET \x00 norm \x00 model \x00 PROMPT_VERSION)` (RESEARCH Pattern 2) so a Redis dump can't confirm "message X was seen"; `PROMPT_VERSION = sha256(SYSTEM)[:12]` (D-06).

### Lazy module singleton (built once, reused)
**Source:** `llm_intent._client` (`:87-103`), `ml_signal._session` (`:99-110`), `security._get_fernet` (`:54-81`), `adaptive.MODEL` / `conversation.TRACKER` (orchestrator imports). CLAUDE.md Key Abstractions ("Module singletons").
**Apply to:** `redis_client.get_redis` (`_redis`/`_tried` globals), `llm_governor._BREAKER`.

### Honesty gate — real data or an honest "unavailable" (never fabricate)
**Source:** `main.py:143-167` (`age_hours … if built_at else None`; `feeds:"unconfigured"`), `/api/community` `"demo": True` label (`:489`). CLAUDE.md Honesty constraint.
**Apply to:** `/api/metrics` (`available:false` when Redis down, never a fake 0); the structured per-call log line is the honest source of truth (D-07).

### Pinned-with-justification dependency + blocking legitimacy checkpoint
**Source:** `requirements.txt:17-43` (onnxruntime/whodap blocks); `tests/audit_deps.py` fail-closed gate (GATE-04, blocks on HIGH/CRITICAL/UNKNOWN).
**Apply to:** `redis==8.0.1`, `purgatory==3.0.1` — both `[ASSUMED]`, gated behind a `checkpoint:human-verify` (slopcheck + pip-audit) before the pin (RESEARCH Package Legitimacy Audit; Plan 05-06 precedent).

---

## No Direct Analog (library machinery is genuinely new — use RESEARCH patterns)

The *structure* of every file has a live analog (above). What has **no in-repo precedent** is the specific third-party library usage — the planner should take these from RESEARCH, not from an analog:

| Concern | Why no analog | Use instead |
|---------|---------------|-------------|
| redis-py client construction (fail-fast timeouts/retries) | First Redis in the repo | RESEARCH Pattern 1 + Pitfall 1 (`socket_timeout=0.3`, `retry=Retry(NoBackoff(), retries=0)`) |
| `purgatory` circuit breaker wrap | First circuit breaker in the repo | RESEARCH Pattern 4 (`SyncCircuitBreakerFactory(default_threshold=5, default_ttl=30)`, `OpenedState`) |
| Anthropic `usage`-based cost pricing | No cost-metering exists today | RESEARCH Pattern 5 (`_PRICE` table, `_cost_usd` returns `None` for unknown model) |
| Render `type: keyvalue` service block | No managed data service in `render.yaml` today | RESEARCH "render.yaml wiring" (confirm `plan`/`ipAllowList` at plan time) |

> The surrounding *idiom* (guarded import, singleton, fail-safe, mock seam, justification comments) still comes from the analogs — only the library call itself is new.

---

## Metadata

**Analog search scope:** `backend/`, `backend/detection/`, `tests/`, repo root (`render.yaml`, `requirements.txt`).
**Files read (analogs):** `backend/detection/llm_intent.py`, `rdap_intel.py`, `ml_signal.py`, `orchestrator.py`, `normalize.py`; `backend/main.py`, `backend/security.py`; `render.yaml`, `requirements.txt`; `tests/test_rdap_intel.py`, `tests/test_detection.py` (grep), `tests/audit_deps.py` (head). Plus `06-CONTEXT.md`, `06-RESEARCH.md`, `CLAUDE.md`.
**Pattern extraction date:** 2026-07-22
