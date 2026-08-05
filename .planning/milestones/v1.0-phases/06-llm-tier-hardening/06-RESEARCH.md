# Phase 6: LLM Tier Hardening - Research

**Researched:** 2026-07-22
**Domain:** Redis-backed request cache + per-device budget, hard-timeout + async/sync circuit breaker, cost/escalation metrics — governing an opt-in cloud LLM tier under a never-block invariant
**Confidence:** HIGH (package APIs introspected from installed wheels; pricing/SDK/Render facts cited from official docs; integration read from live code). Package *legitimacy* is MEDIUM pending the slopcheck checkpoint.

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions
- **D-01:** Use **Render's managed Key Value** (Redis-compatible) as the request-cache + budget store (`REDIS_URL` env, wired in `render.yaml`; the small free tier fits a request cache). **When Redis is unreachable, FAIL-CLOSED on budget** — treat the device as over-budget → **skip the LLM and return the offline rules/ML verdict**. This never blocks the verdict (the offline engine is instant) and is cost-safe (a Redis outage can't cause uncapped LLM spend); the cache is simply unavailable during the outage. (User chose cost-safety over LLM coverage during outages.)
- **D-02:** The per-device daily budget is a **COUNT of LLM adjudication calls**, default **~50**, **env-configurable** (e.g. `FRAUDSAFE_LLM_DAILY_CAP`). Over the cap → the engine **degrades gracefully to the rules/ML verdict** (the message is still fully screened, just without the AI second opinion).
- **D-03:** Redis request cache keyed on **`(normalized_text, model, prompt_version)`** with a **24h TTL** and **normalized-exact matching** — rely on the existing `normalize.py` de-obfuscation (homoglyphs / zero-width / leetspeak already collapse to the same key). **No fuzzy / trigram / embedding matching.**
- **D-04:** **Cache hits are FREE — they do NOT count against the budget.** An over-budget device still receives cached verdicts. **Order of operations: cache → (on miss) budget check → (if under) LLM call.** Only a real API invocation decrements the daily budget.
- **D-05:** Every LLM call has a **~3s hard timeout**; on timeout, fall to the offline verdict. The call is wrapped in an **async circuit breaker** — an open circuit (or a timeout) goes **straight to the offline engine and never blocks**. Exact breaker thresholds (failure count/rate to open, cooldown, half-open probe) are **Claude's discretion / research**.
- **D-06:** **`prompt_version` is an auto-derived hash of the `SYSTEM` prompt** (e.g. a short sha256 prefix), NOT a hand-bumped constant — any edit to the prompt auto-invalidates the cache.
- **D-07:** Emit **structured log lines per LLM call** **plus a rate-limited admin `/api/metrics`** JSON endpoint exposing **cumulative cost + escalation-rate**, mirroring the existing `/api/coverage` rate-limited endpoint. **Real data only** (honesty gate). Escalation-rate spike alerting is deferred.
- **D-08:** The LLM tier stays **opt-in** (`FRAUDSAFE_CLOUD_AI=1` + `ANTHROPIC_API_KEY`) and the live verdict **must never block** — cache miss, over-budget, Redis-down, timeout, or open circuit all fall to the offline rules/ML engine, never a hang. This governing invariant overrides any cost/coverage tradeoff.

### Claude's Discretion
- Circuit-breaker thresholds + half-open probe policy; the Redis client lib + serialization + connection pooling; budget-counter key namespacing + daily rollover (TTL/date-keyed).
- The exact `/api/metrics` schema + the escalation-rate window; token-cost estimation for the cost metric (budget is call-count, so the cost figure is informational).
- Precisely where the cache/budget/timeout wrapper integrates in `orchestrator.py`'s escalation path.

### Deferred Ideas (OUT OF SCOPE)
- **Fuzzy / embedding near-match caching** — chose normalized-exact (D-03).
- **Dollar-cost budgeting** — chose call-count (D-02).
- **Escalation-rate spike alerting / warning threshold** — just emit the metric (D-07).
- **Family-shared budget** — roadmap locks per-device budgeting.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| **LLM-01** | Identical/near-identical adjudications served from a Redis request cache keyed on `(normalized_text, model, prompt_version)` | `redis` 8.0.1 `SETEX`/`GET`; key = salted `sha256(normalize.for_matching(text) \| model \| prompt_version)`; `prompt_version = sha256(llm_intent.SYSTEM)[:12]` (D-06). Global cache (no device_id in key) so a hit serves any device (D-04). See Patterns 1–2. |
| **LLM-02** | A per-device daily budget gates LLM invocation; over budget → degrade to rules/ML | Date-keyed Redis counter `llm:budget:{device_id}:{UTCdate}`; `GET`-check → call → `INCR` + `EXPIRE ~48h`; **fail-closed** on any Redis error (D-01); `FRAUDSAFE_LLM_DAILY_CAP` default 50 (D-02). See Pattern 3. |
| **LLM-03** | Hard timeout + async circuit breaker (**`purgatory`**); open circuit/timeout → offline, never blocks | Anthropic SDK `timeout=3.0` **+ `max_retries=0`** (SDK default is 2 retries — MUST disable) is the per-call hard timeout AND the breaker's failure signal; **`purgatory.SyncCircuitBreakerFactory`** wraps `_raw_call`; `OpenedState` → `adjudicate`'s existing `except` → offline. **`purgatory` names an async lib but ships a *sync* factory — use the sync one; the handlers are sync `def`.** See Pattern 4. |
| **LLM-04** | Cost + escalation-rate metrics emitted | Real token `usage` from the Anthropic response × per-model price (Haiku 4.5 $1/$5, Sonnet 4.6 $3/$15 per MTok); escalation-rate = `metrics:escalated / metrics:analyzed` Redis counters; structured log per call + rate-limited `/api/metrics` (mirrors `/api/coverage`). See Pattern 5. |
</phase_requirements>

## Summary

Phase 6 wraps the existing, already-isolated `llm_intent.adjudicate` seam in a **governance layer** — cache → budget → timed/circuit-broken call → metrics — invoked from `orchestrator.analyze`'s escalation branch. The heavy lifting is architectural, not algorithmic: every hard part is a small, well-known pattern, and the two new runtime dependencies (`redis`, `purgatory`) are both **pure-Python with zero required transitive dependencies**, both **0 advisories on OSV**, so the new pip-audit surface is minimal. The existing `_raw_call` / `_client` mock-seam idiom (already exercised by `test_prompt_injection_wrapping`) and the `rdap_intel.py` off-path-cached-signal precedent give this phase a proven shape to copy.

**Two non-obvious "runaway latency" traps dominate the never-block invariant (D-08), and both are silent library defaults.** (1) The **Anthropic SDK retries twice by default** and its default timeout is 10 minutes — a naive call can block far past 3s. You MUST construct the client with `timeout≈3.0` **and `max_retries=0`**. (2) **redis-py 8.0 defaults to 10 retries with backoff and a 5s socket timeout** — an unreachable Redis would hang the verdict path for many seconds before failing. You MUST construct the client with a short `socket_connect_timeout`/`socket_timeout` (~0.3s) and `retry=Retry(NoBackoff(), retries=0)`, so a Redis outage fails fast into the D-01 fail-closed path (~0.3s added, then offline). These two facts are the load-bearing findings for the sacred latency invariant.

**Primary recommendation:** Add a new `backend/detection/llm_governor.py` that wraps `adjudicate`, plus a shared `backend/redis_client.py` exposing a fail-fast `get_redis()` (so Phase 9 reuses it for the rate-limiter/cache — see the STATE cross-phase blocker). Pin `redis==8.0.1` and `purgatory==3.0.1` behind a blocking package-legitimacy checkpoint (the Phase-5 `whodap` precedent). Wrap `_raw_call` with `purgatory.SyncCircuitBreakerFactory` + an SDK-timeout/`max_retries=0` client. Key the global cache on a **secret-salted** `sha256(normalized_text | model | prompt_version)`. Gate the budget on a date-keyed `INCR` counter that fails **closed**. Emit real per-model cost from `usage` and two escalation counters; expose them at a rate-limited, admin-token-gated `GET /api/metrics`. Test with a hand-rolled in-memory Redis double injected through a `_redis()` seam (no new test dependency, matching the `_raw_call`/`_lookup` idiom) — `eval_harness.py` stays byte-identical because the LLM tier is opt-in-off in the harness.

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Request-cache read/write (LLM-01) | Backend verdict path (`llm_governor`) | Redis (Render Key Value) | Global, hash-keyed, 24h TTL; served before any budget/cost logic (D-04) |
| Per-device budget gate (LLM-02) | Backend verdict path (`llm_governor`) | Redis | Atomic `INCR` counter; **fail-closed** on Redis error (D-01) |
| Hard timeout on the API call (LLM-03) | Anthropic SDK client (`llm_intent._client`) | — | `timeout` + `max_retries=0` at the SDK is the per-call wall-bound AND the breaker's failure signal |
| Circuit breaking (LLM-03) | In-process `purgatory` breaker around `_raw_call` | (Redis backend in Phase 9 multi-instance) | In-memory keeps the breaker independent of Redis health; single instance today (`plan: starter`) |
| Cost computation (LLM-04) | Backend (`llm_governor`) from response `usage` | — | Real tokens × per-model price; informational (budget is call-count) |
| Escalation-rate counters (LLM-04) | Backend (`orchestrator` + `llm_governor`) | Redis | `analyzed` counter in `analyze()`, `escalated` in the governor |
| Metrics exposure (LLM-04) | Backend API (`main.py` `/api/metrics`) | — | Rate-limited like `/api/coverage`; admin-token gated (spend is sensitive) |
| Redis connection lifecycle | Shared `backend/redis_client.py` | — | Fail-fast, pooled, reused by Phase 9 (STATE cross-phase note) |
| Escalation decision (unchanged) | `orchestrator._should_escalate` | — | Out of scope: the *when-to-escalate* policy is unchanged; this phase governs the *how* |
| Verdict fusion (unchanged) | `orchestrator.analyze` | — | The LLM-can't-clear-a-critical invariant also bounds cache-poisoning (see Security) |

## Standard Stack

### Core
| Library | Version | Purpose | Why Standard |
|---------|---------|---------|--------------|
| `redis` (redis-py) | 8.0.1 | Request cache, per-device budget counter, escalation/cost counters (LLM-01/02/04) | THE official Redis/Valkey Python client (github.com/redis/redis-py); pure-Python, **zero required deps** (hiredis/jwt/otel are all extras); RESP3 default; `from_url` + connection pool built in [VERIFIED: introspected redis 8.0.1] [ASSUMED — package legitimacy: slopcheck not run; see audit] |
| `purgatory` | 3.0.1 | Circuit breaker around the Anthropic call (LLM-03) | The library **named in LLM-03**; MIT; pure-Python, only optional dep is `redis` (for the shared-state backend, not needed now); ships **both** `SyncCircuitBreakerFactory` and `AsyncCircuitBreakerFactory` [VERIFIED: introspected purgatory 3.0.1] [ASSUMED — package legitimacy: slopcheck not run; see audit] |
| `anthropic` | 0.112.0 (**already pinned**) | The LLM call; construct client with `timeout=3.0, max_retries=0` | Already in the tree; the timeout+no-retry config is the D-05 hard-timeout mechanism [CITED: platform.claude.com/docs — default is 10-min timeout, 2 retries] |

### Supporting (stdlib — no install)
| Module | Purpose | When to Use |
|--------|---------|-------------|
| `hashlib` | Cache key `sha256(...)`; `prompt_version = sha256(SYSTEM)[:12]` (D-06) | Key derivation + prompt-version auto-hash |
| `hmac` | Constant-time compare for the `/api/metrics` admin token (reuse `security.token_matches` idiom) | Metrics endpoint auth |
| `json` | Serialize/deserialize the cached adjudication dict | Cache value round-trip |
| `datetime` / `time` | UTC date for the budget key; TTLs; per-call latency for logs | Budget rollover, metrics |
| `logging` | Structured per-call metric log lines (D-07) — the honest source of truth | Every LLM call |
| `os` | `FRAUDSAFE_LLM_DAILY_CAP`, `REDIS_URL`, `FRAUDSAFE_METRICS_TOKEN` | Env config (mirrors existing discipline) |
| `concurrent.futures` | *Optional* strict wall-clock timeout wrap (see Pattern 4 alternative) | Only if SDK read-timeout isn't a tight-enough ceiling |

### Alternatives Considered
| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| `redis` (sync) | `redis.asyncio` | Handlers are sync `def` (FastAPI runs them in a threadpool). The **sync** client is correct; async would force `async def` handlers or `anyio.from_thread` gymnastics. |
| `purgatory` (sync factory) | `pybreaker` (redis-py's `circuit-breaker` extra pulls it), hand-rolled 30-line breaker | LLM-03 **names `purgatory`** → honor it. `purgatory` needs `SyncCircuitBreakerFactory` (not the async one) for sync handlers. Hand-rolled is the fallback **only if** the legitimacy checkpoint fails (breaker logic is ~30 lines; see Pattern 4 note). |
| Hand-rolled in-memory Redis double for tests | `fakeredis` | `fakeredis` is a new test dependency; the repo deliberately has **no pytest/test deps in requirements**. A ~25-line `FakeRedis` in the test file matches the `_raw_call`/`_lookup`/`_spawn` mock-seam idiom exactly. |
| SDK `timeout` + `max_retries=0` | `ThreadPoolExecutor.submit(...).result(timeout=3)` | SDK timeout is simpler, propagates as a real exception the breaker counts, and leaks no thread. The executor wrap gives a *stricter* wall-clock ceiling but complicates breaker accounting — reserve it for belt-and-suspenders (see Pattern 4). |
| Date-keyed counter + TTL for daily rollover | APScheduler / a reset cron | A key containing the UTC date (`:{YYYYMMDD}`) rolls over at midnight for free and self-evicts via a ~48h TTL — **no scheduler** (mirrors the "no APScheduler" Phase-5 finding). |
| `purgatory` in-memory backend | `SyncRedisUnitOfWork` (shared breaker state) | In-memory keeps the breaker working even when Redis is down (the breaker guards the *Anthropic* API, not Redis). Redis-backed breaker state is a **Phase 9** multi-instance concern. |

**Installation:**
```bash
py -m pip install redis==8.0.1 purgatory==3.0.1   # both pure-Python, zero required transitive deps
```

**Version verification (performed this session):**
- `redis` 8.0.1 — `pip index versions redis` → 8.0.1 latest; `requires_python >=3.10`; `requires_dist` = all extras (no required deps); OSV query → **0 advisories**. Installs on local 3.14 and CI/Render 3.12 (pure-Python). [VERIFIED: PyPI + OSV.dev]
- `purgatory` 3.0.1 — `pip index versions purgatory` → 3.0.1 latest; `requires_python >=3.9`; `requires_dist` = `redis<6,>=5.2.0; extra=="redis"` (optional only); MIT; OSV query → **0 advisories**. [VERIFIED: PyPI + OSV.dev]
- `anthropic` 0.112.0 already pinned; no change to the pin (only the client construction changes).

## Package Legitimacy Audit

> Two NEW runtime deps land on the `/api/analyze` path → both MUST clear the fail-closed `tests/audit_deps.py` pip-audit gate (GATE-04) before the pin, exactly like Phase-5 `whodap` (Plan 05-06, Task-1 blocking human checkpoint, never auto-approved). **slopcheck could not run this session** (local default is the `py`→3.14 launcher; slopcheck lives in the 3.12 pip, same limitation as Phase 5). Per protocol, both packages are tagged `[ASSUMED]` and the planner MUST insert a `checkpoint:human-verify` before the install.

| Package | Registry | Age | Downloads | Source Repo | slopcheck | Disposition |
|---------|----------|-----|-----------|-------------|-----------|-------------|
| `redis` | PyPI | ~15 yrs (0.6→8.0.1) | very high (the canonical Redis client, tens of M/mo) | github.com/redis/redis-py (official Redis Inc.) | not run | **Approved pending checkpoint** — effectively a rubber-stamp; it is THE official client, OSV-clean, pure-Python |
| `purgatory` | PyPI | ~4 yrs (1.0.0→3.0.1) | niche (low) | github.com/mardiros/purgatory (MIT, author Guillaume Gauvrit) | not run | **Approved pending checkpoint** — niche + named in the requirement; genuinely warrants the slopcheck run |

**Packages removed due to slopcheck [SLOP] verdict:** none.
**Packages flagged suspicious [SUS]:** none — but slopcheck did not run, so both carry the `[ASSUMED]` gate.

**Verification the checkpoint must perform before pinning (mirror Plan 05-06):**
```bash
py -m pip install slopcheck && py -m slopcheck check redis purgatory   # or: pipx run slopcheck
py -m pip_audit -r requirements.txt                                    # fail-closed on HIGH/CRITICAL/UNKNOWN (GATE-04)
```
Neither package has a `postinstall`/build script (both pure-Python wheels). `redis`'s only *optional* native piece (`hiredis`) is **not** installed (it's an extra we don't request). `purgatory`'s only optional dep (`redis`) is one we're already pinning. So the net new audit surface is `redis` + `purgatory` themselves — both **0 OSV advisories** as of 2026-07-22. Unlike the Phase-4 train-tier, both are pure-Python and install cleanly on the local 3.14 box, so `audit_deps.py` should run for-real locally here (not just in CI).

**requirements.txt pinning note:** add both to the runtime tier with a justification comment mirroring the `whodap`/`onnxruntime` blocks (why the dep, what it governs, legitimacy provenance, "ONLY new runtime deps this phase adds").

## Architecture Patterns

### System Architecture Diagram

```
 /api/analyze (main.py, sync def)  ──dev["id"]──►  orchestrator.analyze(req, observe, device_id)
      │
      ▼
  engine.analyze → signals → engine_conf                       (offline, unchanged, instant)
      │
      ▼   cloud_ai_enabled() AND _should_escalate()?  ──no──►  offline verdict (unchanged path)
      │ yes
      ▼
 ┌──────────── llm_governor.governed_adjudicate(text, channel, result, lang, device_id) ─────────────┐
 │  model = llm_intent._pick_model(result)                       # cheap, deterministic, no network    │
 │  key   = "llm:adj:v1:" + sha256( SECRET_SALT | norm(text) | model | PROMPT_VERSION )                 │
 │  r = redis_client.get_redis()                                 # fail-fast client, or None            │
 │                                                                                                      │
 │  ① CACHE (D-04, free):  hit = r.get(key)                                                             │
 │        hit ──► return json.loads(hit)          # served to ANY device, no budget, no cost            │
 │        r is None / GET error ──► treat as miss (cache unavailable), continue                         │
 │                                                                                                      │
 │  ② BUDGET (D-01/D-02):  n = r.get("llm:budget:{device_id}:{UTCdate}")                                │
 │        r is None / GET error / device_id is None ──► FAIL-CLOSED  ──► offline  (never block)         │
 │        int(n or 0) >= CAP ──► offline  (degrade to rules/ML)                                         │
 │                                                                                                      │
 │  ③ CALL (D-05):  adj = llm_intent.adjudicate(...)                                                    │
 │        └─ _raw_call is wrapped:  with breaker.get_breaker("llm-adjudicate"):                         │
 │                _raw_call(client, model, prompt)   # client: timeout=3.0, max_retries=0              │
 │           OpenedState (circuit open) OR APITimeoutError OR APIError                                  │
 │                     └─► adjudicate's existing `except Exception` ─► {"used": False} ─► offline       │
 │                                                                                                      │
 │  ④ RECORD (only on a real used=True call):                                                           │
 │        r.setex(key, 86400, json.dumps(adj))                    # 24h cache (D-03)                    │
 │        newv = r.incr("llm:budget:{device_id}:{UTCdate}"); if newv==1: r.expire(key2, 172800)         │
 │                                                                                                      │
 │  ⑤ METRICS (D-07):                                                                                   │
 │        cost = tokens(adj.usage) × PRICE[model]                                                       │
 │        log.info(structured {model, in_tok, out_tok, cost_usd, cache:"miss", device, ms, breaker})   │
 │        r.incrbyfloat("metrics:cost_usd", cost); r.incr("metrics:escalated")   # best-effort          │
 │        return adj                                                                                    │
 └──────────────────────────────────────────────────────────────────────────────────────────────────────┘
      │
      ▼   fuse adj into signals (orchestrator UNCHANGED: may raise/clear confidence,
          but CANNOT clear a critical-signal danger — the floor wins; this also bounds cache-poisoning)
   Verdict

 (orchestrator.analyze also does, when cloud_ai_enabled():  r.incr("metrics:analyzed")  — the
  escalation-rate denominator; best-effort, never blocks)
```

### Recommended Project Structure
```
backend/
├── redis_client.py         # NEW: get_redis() — fail-fast pooled client from REDIS_URL; None if unset/unreachable.
│                           #      SHARED so Phase 9 (BACKEND-04) reuses it for the rate-limiter/cache (STATE note).
├── detection/
│   ├── llm_governor.py      # NEW: governed_adjudicate() — cache→budget→(breaker-wrapped adjudicate)→metrics.
│   │                        #      Owns the breaker singleton, PROMPT_VERSION, cost table, _redis() seam.
│   └── llm_intent.py        # EDIT (minimal): _client() gains timeout=3.0/max_retries=0; _raw_call returns
│                            #      usage; adjudicate calls the breaker-wrapped _raw_call. Keeps the mock seam.
├── main.py                  # EDIT: /api/analyze threads device_id into analyze(); NEW GET /api/metrics.
│   └── orchestrator.py      # EDIT (small): analyze(req, observe=True, device_id=None); swap the direct
│                            #      adjudicate() call for llm_governor.governed_adjudicate(); metrics:analyzed incr.
render.yaml                  # EDIT: add a `type: keyvalue` service + REDIS_URL via fromService connectionString.
requirements.txt             # EDIT: pin redis==8.0.1, purgatory==3.0.1 (behind the legitimacy checkpoint).
tests/
├── test_llm_governance.py   # NEW: cache/budget/breaker/metrics behaviors with a FakeRedis + _raw_call mock.
```

### Pattern 1: Fail-fast shared Redis client (never-block on outage)
**What:** One pooled client built from `REDIS_URL`, with a **short** connect/read timeout and **zero retries**, so an unreachable Redis raises within ~0.3s → the caller fails closed. Built once and cached (the `_client()`/`LIMITER` module-singleton idiom).
**When to use:** Every Redis access in the governor.
**Example:**
```python
# backend/redis_client.py
from __future__ import annotations
import os
from redis import Redis
from redis.retry import Retry
from redis.backoff import NoBackoff

_redis: Redis | None = None
_tried = False

def get_redis() -> Redis | None:
    """Fail-fast Redis (Render Key Value). None when REDIS_URL is unset — callers then
    fail closed (D-01). Built once; short timeouts + NO retries so a Redis outage adds
    ~0.3s to the verdict path at most, never a multi-second hang (never-block, D-08)."""
    global _redis, _tried
    if _redis is not None or _tried:
        return _redis
    _tried = True
    url = os.environ.get("REDIS_URL")
    if not url:
        return None                       # local dev / no KV provisioned → fail closed (skip LLM)
    _redis = Redis.from_url(
        url,
        socket_connect_timeout=0.3,        # CRITICAL: default is 5s
        socket_timeout=0.3,                # CRITICAL: bound every op
        retry=Retry(NoBackoff(), retries=0),  # CRITICAL: redis-py 8.0 default is 10 retries w/ backoff
        health_check_interval=0,
        max_connections=16,                # bound the pool; free KV ≈100 conns, one instance
        decode_responses=True,             # str in/out for JSON
    )
    return _redis
```
[VERIFIED: introspected redis 8.0.1 — `socket_timeout`/`socket_connect_timeout` default 5; the default `retry` object has `_retries == 10`; `Retry(backoff, retries)` + `NoBackoff` are the disable path; `from_url` builds a pooled client]

### Pattern 2: The global request cache (LLM-01/D-03/D-06)
**What:** A global (not per-device) cache keyed on a **secret-salted** hash of `(normalized_text, model, prompt_version)`; value is the adjudication JSON; 24h TTL. Only successful (`used=True`) adjudications are cached — a transient failure must never poison the cache.
**Example:**
```python
# backend/detection/llm_governor.py
import hashlib, json
from . import llm_intent, normalize
from .. import redis_client, security  # reuse the server secret for the salt

PROMPT_VERSION = hashlib.sha256(llm_intent.SYSTEM.encode()).hexdigest()[:12]  # D-06: auto-invalidates
_CACHE_TTL = 24 * 3600                                                        # D-03

def _cache_key(text: str, model: str) -> str:
    norm = normalize.for_matching(text)             # D-03: obfuscation variants collapse here
    salt = os.environ.get("FRAUDSAFE_SECRET", "")   # LEARN-05 discipline: server-salted hash, not raw text
    h = hashlib.sha256(f"{salt}\x00{norm}\x00{model}\x00{PROMPT_VERSION}".encode()).hexdigest()
    return f"llm:adj:v1:{h}"

# on the way in (after model is picked):
raw = r.get(key)
if raw:
    adj = json.loads(raw); adj["cache"] = "hit"; return adj    # FREE — no budget, no cost (D-04)
# ... on a used=True miss:
r.setex(key, _CACHE_TTL, json.dumps(adj))          # cache ONLY real successful adjudications
```
[VERIFIED: `normalize.for_matching` exists and already folds homoglyph/zero-width/leetspeak/Hebrew-final-form — repo read]

### Pattern 3: Per-device daily budget, fail-closed (LLM-02/D-01/D-04)
**What:** A date-keyed `INCR` counter checked *before* the call (so cache hits are free) and incremented *only* on a real invocation. Any Redis error is treated as over-budget (fail closed).
**Example:**
```python
CAP = int(os.environ.get("FRAUDSAFE_LLM_DAILY_CAP", "50"))   # D-02

def _budget_key(device_id: str) -> str:
    from datetime import datetime, timezone
    return f"llm:budget:{device_id}:{datetime.now(timezone.utc):%Y%m%d}"  # UTC date rolls at midnight

# gate (after a cache miss):
if r is None or device_id is None:
    return {"used": False}                    # FAIL CLOSED (D-01): no store / no billing identity → offline
try:
    used_today = int(r.get(_budget_key(device_id)) or 0)
except Exception:
    return {"used": False}                    # FAIL CLOSED: Redis error → offline, cost-safe
if used_today >= CAP:
    return {"used": False}                    # over budget → rules/ML (D-02)
# ... make the call; then on used=True:
n = r.incr(_budget_key(device_id))
if n == 1:
    r.expire(_budget_key(device_id), 172800)  # ~48h TTL so the key self-evicts after the day
```
**Concurrency note:** the GET-check-then-INCR-after-call has a benign race — N simultaneous requests at `CAP-1` can all pass and slightly overshoot. For a ~50/day **cost guardrail** (not a security limit) this is acceptable; document it. (A strict alternative — `INCR` first to reserve, `DECR` on skip — is more code and would violate "only real calls decrement" on the reject path.)

### Pattern 4: Hard timeout + sync circuit breaker (LLM-03/D-05)
**What:** The Anthropic client is built with a 3s timeout and **no retries**, so `_raw_call` raises at ~3s. A `purgatory.SyncCircuitBreakerFactory` breaker wraps `_raw_call`; a slow/erroring call is counted, and after the threshold the circuit opens for a cooldown, short-circuiting straight to offline. `adjudicate`'s existing `try/except Exception` catches both the timeout and `OpenedState`.
**Example:**
```python
# backend/detection/llm_intent.py  (edits)
def _client():
    ...
    _client_cache = anthropic.Anthropic(api_key=key, timeout=3.0, max_retries=0)  # D-05 + kill retries
    return _client_cache

# backend/detection/llm_governor.py  (breaker owns the wrap; _raw_call stays the pure mock seam)
from purgatory import SyncCircuitBreakerFactory
from purgatory.domain.model import OpenedState
_BREAKER = SyncCircuitBreakerFactory(default_threshold=5, default_ttl=30)  # 5 fails → open 30s → half-open probe

def _call_breakered(client, model, prompt):
    with _BREAKER.get_breaker("llm-adjudicate"):   # raises OpenedState when open (BaseException subclass)
        return llm_intent._raw_call(client, model, prompt)
# adjudicate() calls _call_breakered instead of _raw_call directly; its existing except → {"used": False}
```
[VERIFIED: introspected purgatory 3.0.1 — `SyncCircuitBreakerFactory(default_threshold=5, default_ttl=30, exclude=None, uow=None)`; `get_breaker(circuit, threshold=None, ttl=None, exclude=None)`; `OpenedState` is a `BaseException` subclass; default backend is `SyncInMemoryUnitOfWork`; monitoring events `CircuitBreakerFailed/Recovered`]

**Recommended thresholds (Claude's discretion, D-05):** `threshold=5` failures, `ttl=30`s cooldown. Rationale: the LLM tier is a *bonus* second opinion, so bias toward opening fast (a handful of timeouts in a row means the API is unhealthy — stop paying the 3s tax on every worried user) and probing back within 30s. These are cheap module constants; tune later.

**`exclude` note:** the breaker wraps ONLY `_raw_call`, whose exceptions are all genuine API/timeout failures, so no `exclude` list is needed. Do NOT wrap the whole `adjudicate` — it swallows exceptions and returns `{"used": False}`, so the breaker would never see a failure to count. (This is the key integration subtlety: **breaker at `_raw_call`, cache/budget/metrics at `adjudicate`.**)

**Thread-safety caveat:** the in-memory sync backend's counter may race under concurrent FastAPI worker threads. A breaker is statistical — a couple of miscounts near the threshold are harmless (it still opens at ~5). If strict counting is ever wanted, guard `_call_breakered` with a `threading.Lock` or use `SyncRedisUnitOfWork` (Phase 9). Flagged, not blocking.

**Strict wall-clock alternative:** the SDK `timeout=3.0` is an httpx connect/read bound (worst case ≈ connect + read). For a *true* ≤3s ceiling, wrap `_call_breakered` in `ThreadPoolExecutor.submit(...).result(timeout=3.0)` and treat `concurrent.futures.TimeoutError` as offline. Downside: the orphaned call finishes in the background (harmless; could opportunistically populate the cache) and the breaker doesn't see that particular timeout. Recommend the SDK-timeout approach as primary; reserve the executor wrap only if real-world tails exceed budget.

### Pattern 5: Real cost + escalation metrics (LLM-04/D-07)
**What:** Capture the real `usage` from the Anthropic response, price it per model, log a structured line (the honest source of truth), and keep cumulative Redis counters for the endpoint. No fabricated data — if Redis is down, the endpoint reports "unavailable," never zero.
**Example:**
```python
# per-token USD, from official pricing 2026-07 [CITED: platform.claude.com/docs pricing]
_PRICE = {  # (input_per_tok, output_per_tok)
    "claude-haiku-4-5-20251001": (1.0/1e6, 5.0/1e6),
    "claude-sonnet-4-6":         (3.0/1e6, 15.0/1e6),
}
def _cost_usd(model: str, in_tok: int, out_tok: int) -> float | None:
    p = _PRICE.get(model)
    return None if p is None else round(in_tok * p[0] + out_tok * p[1], 6)  # None = honest "unknown model"

# _raw_call must return usage too (minimal edit):
#   msg = client.messages.create(...); return text, msg.usage.input_tokens, msg.usage.output_tokens
log.info("llm_adjudicate", extra={"model": model, "in_tok": i, "out_tok": o,
         "cost_usd": _cost_usd(model, i, o), "cache": "miss", "device": device_id, "ms": elapsed_ms})
try:
    r.incrbyfloat("metrics:cost_usd", cost or 0.0); r.incr("metrics:escalated")  # best-effort, never block
except Exception: pass
```
**Escalation-rate:** `escalated / analyzed`, where `analyzed` is INCR'd best-effort in `orchestrator.analyze()` when `cloud_ai_enabled()` (denominator = all cloud-eligible traffic; when cloud is off the rate is trivially 0 and no counter is touched). Count a **cache hit** as an escalation too (it's a message the LLM tier served) but with **zero cost** — cost and escalation are separate counters. This split is Claude's discretion (D-07 "escalation-rate window"); document the chosen denominator.

### Pattern 6: The `/api/metrics` endpoint (D-07, mirrors `/api/coverage`)
```python
@app.get("/api/metrics")
def metrics(request: Request, x_metrics_token: str | None = Header(None)):
    ip = request.client.host if request.client else "anon"
    if not security.LIMITER.allow("metrics:" + ip):
        raise HTTPException(429, "Too many requests — slow down.")
    admin = os.environ.get("FRAUDSAFE_METRICS_TOKEN")           # fail-closed: unset → not exposed
    if not admin or not hmac.compare_digest(x_metrics_token or "", admin):
        raise HTTPException(404, "Not found.")                  # 404 hides existence from the public
    r = redis_client.get_redis()
    if r is None:
        return {"available": False, "reason": "metrics store unavailable"}  # honest, never fabricate 0
    try:
        analyzed = int(r.get("metrics:analyzed") or 0)
        escalated = int(r.get("metrics:escalated") or 0)
        cost = float(r.get("metrics:cost_usd") or 0.0)
    except Exception:
        return {"available": False, "reason": "metrics store unavailable"}
    return {"available": True, "analyzed": analyzed, "escalated": escalated,
            "escalation_rate": round(escalated / analyzed, 4) if analyzed else 0.0,
            "cost_usd_cumulative": round(cost, 4)}
```

### render.yaml wiring (D-01)
```yaml
services:
  - name: fraudsafe-kv
    type: keyvalue                 # deprecated alias: redis
    plan: free                     # D-01 "small free tier"; NOTE free = 25MB, NO persistence (data lost on restart)
    maxmemoryPolicy: allkeys-lru   # cache-oriented; budget/metrics keys carry TTLs (see eviction note)
    ipAllowList: []                # REQUIRED key; empty = internal-only (same-region), no public exposure
  - type: web
    name: fraudsafe
    # ... existing config ...
    envVars:
      - key: REDIS_URL
        fromService:
          name: fraudsafe-kv
          property: connectionString   # injects redis://red-xxxx:6379 (internal URL)
      # optional: FRAUDSAFE_METRICS_TOKEN (generateValue: true) to gate /api/metrics
      # optional: FRAUDSAFE_LLM_DAILY_CAP (value: "50") to tune the budget without a redeploy
```
[CITED: render.com/docs/blueprint-spec — `type: keyvalue`, `ipAllowList` required, `fromService.property: connectionString`; render.com/docs/key-value — free = 25MB, no persistence, internal/external `redis://`/`rediss://` URLs]

### Anti-Patterns to Avoid
- **Blocking on Redis.** Any Redis op without a short timeout + `retries=0` can hang the verdict path for seconds. Always go through `get_redis()` (Pattern 1). A Redis outage must fail *closed* and *fast*.
- **Wrapping `adjudicate` (not `_raw_call`) with the breaker.** `adjudicate` swallows exceptions → the breaker never counts a failure. Breaker goes at `_raw_call`; cache/budget/metrics at `adjudicate`.
- **Leaving the Anthropic client on defaults.** `max_retries` defaults to 2 and timeout to 10 min — a naive call blows the 3s budget on a slow API. Set `timeout=3.0, max_retries=0`.
- **Caching failures.** Never `setex` a `{"used": False}` result — a single timeout would serve "no verdict" for 24h. Cache only `used=True`.
- **Counting cache hits against the budget.** D-04: cache hits are free; the budget check happens only on a miss.
- **Storing raw message text in Redis.** Store only the *hash* key + the adjudication verdict (no raw content), and **salt the key with the server secret** (LEARN-05 discipline) so a Redis dump can't confirm "was message X seen."
- **Fabricating metrics when Redis is down.** Report `available: false`, never a fake 0 (honesty gate).
- **A per-message Redis write on the offline path.** Only touch Redis when `cloud_ai_enabled()` — never add a Redis round-trip to a purely-offline verdict.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Redis protocol / connection pool / retries | A socket client | `redis` (redis-py) | RESP3, pooling, timeouts, atomic `INCR`/`SETEX`/TTL are all solved and audited |
| Circuit breaker state machine | A bespoke open/half-open/closed counter | `purgatory` `SyncCircuitBreakerFactory` | Named in LLM-03; correct half-open probe + cooldown + monitoring events, MIT, zero required deps |
| Per-call hard timeout | A signal-based alarm / manual socket timeout | Anthropic SDK `timeout=` + `max_retries=0` | The SDK already threads httpx timeouts; just configure it (and kill the default retries) |
| Cache-key hashing | A custom digest | `hashlib.sha256` over salted canonical fields | Standard, collision-safe; reuse `FRAUDSAFE_SECRET` as salt (LEARN-05) |
| Daily budget rollover | A cron / scheduler / midnight reset job | Date-in-key + TTL | The UTC date in the key rolls at midnight for free; TTL self-evicts — no scheduler (Phase-5 precedent) |
| Text normalization for the key | A new normalizer | `normalize.for_matching()` | Already folds homoglyph/zero-width/leet/Hebrew-final — the exact D-03 "collapses to the same key" behavior |
| A Redis test double | `fakeredis` (new dep) | ~25-line in-memory `FakeRedis` injected via a `_redis()` seam | No new test dep; matches the `_raw_call`/`_lookup`/`_spawn` mock idiom |

**Key insight:** Every hard part is either already in the tree (`normalize.for_matching`, `security` secret + constant-time compare, the `_raw_call` mock seam, `LIMITER`, `/api/coverage`) or a one-configuration-line library. The only genuinely new machinery is the two small libraries this phase pins — and both exist precisely because Redis clients and circuit breakers are the kind of thing you must not hand-roll.

## Common Pitfalls

### Pitfall 1: redis-py 8.0's 10-retry default hangs the verdict path
**What goes wrong:** An unreachable Redis makes the budget/cache `GET` retry up to 10 times with backoff (default `socket_timeout=5s`), blocking the live verdict for many seconds — a direct never-block (D-08) violation.
**Why it happens:** redis-py 8.0 changed defaults: `retry` now has `retries=10`, `socket_timeout=5`. These are invisible unless you introspect.
**How to avoid:** Build the client with `socket_connect_timeout=0.3, socket_timeout=0.3, retry=Retry(NoBackoff(), retries=0)` (Pattern 1). A Redis outage then fails within ~0.3s → D-01 fail-closed → offline.
**Warning signs:** A `redis.Redis(...)`/`from_url(...)` call with no explicit `retry`/timeout args; a verdict that visibly stalls when Redis is stopped.

### Pitfall 2: The Anthropic SDK's default 2 retries blow the 3s budget
**What goes wrong:** A slow/failing API call is silently retried twice with exponential backoff before surfacing — 3s becomes 10s+.
**Why it happens:** SDK defaults: `max_retries=2`, `timeout≈10min`.
**How to avoid:** `anthropic.Anthropic(api_key=..., timeout=3.0, max_retries=0)`. The single attempt raises `APITimeoutError` at ~3s, which the breaker counts and `adjudicate` catches → offline.
**Warning signs:** LLM latency spikes far above 3s; the breaker never opens despite a dead API.

### Pitfall 3: Wrapping the wrong function with the breaker
**What goes wrong:** The breaker never opens, because `adjudicate` catches every exception and returns `{"used": False}` — the breaker sees only "success."
**Why it happens:** Intuitively you wrap the public function; but `_raw_call` is the only layer that *raises*.
**How to avoid:** Breaker wraps `_raw_call` (via `_call_breakered`); cache/budget/metrics wrap `adjudicate`. This also preserves the `_raw_call` test mock seam.
**Warning signs:** A timeout test where the circuit stays closed forever.

### Pitfall 4: Caching a transient failure poisons the cache for 24h
**What goes wrong:** A timeout returns `{"used": False}`; if cached, every identical message gets "no verdict" for a day.
**How to avoid:** Only `setex` when `adj.get("used")` is true. A miss that fails stays a miss (next request retries, subject to budget/breaker).
**Warning signs:** A message that "went quiet" on the LLM tier after one blip.

### Pitfall 5: Budget counter evicted / reset undercounts spend
**What goes wrong:** Free Key Value (25MB, `allkeys-lru`, no persistence) can evict a budget counter under memory pressure, or lose all counters on a restart — a device could exceed its daily cap (fail-*open* on the budget).
**Why it happens:** Free tier is in-memory + LRU; the cache dominates memory and shares the keyspace with counters.
**How to avoid:** Accept it — the overshoot is bounded (~a cap's worth of extra calls per eviction/restart) and this is a *cost guardrail*, not a hard limit; the daily TTL/date-key self-heals. Document the bound. If ever unacceptable, move counters to a persistent store (Phase 8 Postgres) or a paid KV plan with `noeviction`. **This is a deliberate accepted tradeoff, not a bug.**
**Warning signs:** A device slightly over 50/day after a KV restart.

### Pitfall 6: `device_id` never reaches the governor
**What goes wrong:** `orchestrator.analyze(req)` has no `device_id` (the `AnalyzeRequest` schema doesn't carry one), so the per-device budget can't key on it.
**Why it happens:** The device identity lives in `main.py`'s `_auth` (`dev["id"]`), not in the request body.
**How to avoid:** Thread `device_id` as a new optional param: `analyze(req, observe=True, device_id=None)`, passed from `/api/analyze`'s handler. When `device_id is None` (eval harness; the internal report/feedback/contribute suggestion calls) → **fail closed / skip the LLM** (no billing identity → no paid call), which also keeps those paths offline and `eval_harness` byte-identical. Decision point: whether the review-suggestion `analyze()` calls should ever bill a device (recommend: no — pass `device_id=None`).
**Warning signs:** A `KeyError`/`None` device in a budget key; the eval harness suddenly hitting the network.

### Pitfall 7: Non-UTC or non-atomic daily rollover
**What goes wrong:** Using local time or `time()` day-math makes the rollover ambiguous across restarts/timezones; a read-modify-write budget update races.
**How to avoid:** Put the **UTC** date in the key (`%Y%m%d` on `datetime.now(timezone.utc)`) and use atomic `INCR` (never GET+SET). TTL ~48h.
**Warning signs:** Budgets resetting at odd local hours; two requests both "the last one."

## Code Examples

### The minimal `orchestrator.analyze` integration (the one call-site change)
```python
# backend/detection/orchestrator.py — inside analyze(req, observe=True, device_id=None)
adj = {"used": False}
if cloud_ai_enabled():
    try:
        from .. import redis_client
        redis_client.get_redis() and redis_client.get_redis().incr("metrics:analyzed")  # best-effort denominator
    except Exception:
        pass
    if _should_escalate(engine_conf, result):
        from . import llm_governor
        adj = llm_governor.governed_adjudicate(text, req.channel, result, req.lang, device_id)
used_llm = bool(adj.get("used"))
# ... unchanged fusion below (may raise/clear confidence, never clears a critical signal) ...
```
[VERIFIED: repo read — `analyze` currently calls `llm_intent.adjudicate(text, req.channel, result, req.lang)` at the escalation branch; the fusion afterward is unchanged and already enforces "LLM can't clear a critical"]

### FakeRedis test double (no new dependency)
```python
# tests/test_llm_governance.py
class FakeRedis:
    def __init__(self): self.kv = {}; self.expires = {}
    def get(self, k): return self.kv.get(k)
    def setex(self, k, ttl, v): self.kv[k] = v; self.expires[k] = ttl
    def incr(self, k): self.kv[k] = str(int(self.kv.get(k, 0)) + 1); return int(self.kv[k])
    def incrbyfloat(self, k, f): self.kv[k] = str(float(self.kv.get(k, 0)) + f); return float(self.kv[k])
    def expire(self, k, ttl): self.expires[k] = ttl; return True
    def ping(self): return True
# inject via the seam: monkeypatch redis_client.get_redis to return FakeRedis(); mock llm_intent._raw_call.
```

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| redis-py `socket_timeout=None`, no retries | 8.0: `socket_timeout=5`, **10 retries w/ backoff**, RESP3 default | redis-py 8.0 (2025) | Must override timeouts + retries for a never-block path (Pitfall 1) |
| Render "Redis" service | **Render Key Value** (Valkey 8 on new instances), `type: keyvalue` | 2025 rename | Same `redis://` URL; `redis`-py works unchanged; blueprint key is `keyvalue` |
| Anthropic SDK ad-hoc timeouts | Per-request/client `timeout` + `max_retries` (httpx-backed) | anthropic ≥0.2x | Configure both; defaults (10min/2 retries) are wrong for a live path |
| Hand-rolled breakers | `purgatory` sync+async, in-memory or Redis backend, typed | purgatory 2.x→3.x | Zero-dep sync breaker fits FraudSafe's sync handlers |
| Claude 3.5 Haiku / Sonnet 3.5 pricing | Haiku 4.5 $1/$5, Sonnet 4.6 $3/$15 per MTok | 2025–26 | The cost table for LLM-04 (the two models FraudSafe defaults to) |

**Deprecated/outdated:**
- The `type: redis` blueprint key — still works as a deprecated alias; use `type: keyvalue`.
- Relying on the Anthropic SDK's default timeout/retries on a latency-critical path.

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | `redis` 8.0.1 and `purgatory` 3.0.1 are legitimate + audit-clean (slopcheck did NOT run) | Package Audit | Supply-chain risk → **gated behind the blocking checkpoint + pip-audit before pinning** (both are OSV-clean today; `redis` is the official client) |
| A2 | Haiku 4.5 = $1/$5, Sonnet 4.6 = $3/$15 per MTok, and these stay current | Pattern 5 / Pricing | Cost figure drifts; it is **informational only** (budget is call-count, D-02), so a stale price mis-reports cost but never mis-gates. Fallback returns `None` for unknown models (honest) |
| A3 | The SDK `timeout=3.0` httpx read-bound is a tight-enough per-call ceiling | Pattern 4 | Real-world tails exceed 3s → switch to the `ThreadPoolExecutor.result(timeout)` strict wrap |
| A4 | Render free Key Value (25MB, no persistence, `allkeys-lru`) is adequate for the cache + counters | render.yaml / Pitfall 5 | Memory pressure evicts counters (bounded fail-open) or a restart resets them — accepted tradeoff; upgrade to a paid plan if unacceptable |
| A5 | The `metrics:analyzed`/`escalated` counters + cache-hit-counts-as-escalation define the intended escalation-rate | Pattern 5 | If the user wants a different denominator/window, the counter placement changes (D-07 discretion) |
| A6 | `/api/metrics` should be admin-token gated (not fully public like `/api/coverage`) | Pattern 6 | If the user wants it public, drop the token gate; if they want device-auth, reuse `_auth` — a discuss/plan decision |
| A7 | `device_id=None` paths (eval, review-suggestion analyze) should skip the LLM (no billing identity) | Pitfall 6 | If review-suggestions should bill a device, thread `dev["id"]` into those call-sites too |
| A8 | The in-memory sync breaker's minor thread races are acceptable | Pattern 4 | If strict counting is required, add a lock or use `SyncRedisUnitOfWork` (Phase 9) |

## Open Questions (RESOLVED)

*All four resolved by the plans (2026-07-22): Q1 → 06-05 admin-token gate (`FRAUDSAFE_METRICS_TOKEN`, constant-time compare, 404 when unset); Q2 → 06-04 denominator = cloud-eligible analyses, cache hits count as escalations at zero cost; Q3 → 06-05 `device_id=None` for review-suggestion calls (not billed); Q4 → 06-03 `allkeys-lru`.*

1. **`/api/metrics` auth model.**
   - Known: D-07 says "rate-limited admin `/api/metrics`" but also "mirroring the `/api/coverage` rate-limited *public* endpoint." `/api/coverage` has no auth.
   - Unclear: admin-token vs public. Cost/escalation reveals spend + traffic economics.
   - Recommendation: rate-limit like coverage **plus** an `FRAUDSAFE_METRICS_TOKEN` header gate (constant-time compare; 404 when unset). Confirm at plan time. (Discretion: D-07 schema.)

2. **Escalation-rate denominator + whether cache hits count as escalations.**
   - Known: "fraction of messages that hit the LLM."
   - Recommendation: denominator = all cloud-eligible analyses (`metrics:analyzed` when `cloud_ai_enabled()`); numerator counts cache hits too (they were served by the LLM tier) but at zero cost. Document the choice. (Discretion: D-07 window.)

3. **Should the review-suggestion `analyze()` calls (report/feedback/contribute) ever use the LLM/budget?**
   - Recommendation: no — pass `device_id=None` so background suggestions never burn a user's daily budget or cost; keeps behavior cost-safe. Confirm this is acceptable (it's a slight behavior change if cloud AI is on).

4. **Maxmemory policy on the free KV.**
   - `allkeys-lru` (Render's cache default) can evict budget counters (fail-open); `noeviction` blocks writes when full (fail-closed on cache writes). Recommendation: `allkeys-lru` (the cache dominates and counters self-heal via TTL); revisit if overshoot matters.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| `redis` (redis-py) | Cache, budget, metrics (LLM-01/02/04) | ✗ (install) | 8.0.1 (PyPI) | Behind the legitimacy checkpoint; pure-Python, installs on 3.12 + 3.14 |
| `purgatory` | Circuit breaker (LLM-03) | ✗ (install) | 3.0.1 (PyPI) | Behind the checkpoint; hand-rolled ~30-line breaker if it fails slopcheck |
| `anthropic` | The LLM call | ✓ | 0.112.0 | Already pinned; only client construction changes |
| Render Key Value (`REDIS_URL`) | Cache/budget/metrics store | ✗ (Render service) | Valkey 8 | **Fail-closed by design (D-01)**: no `REDIS_URL` → `get_redis()` returns None → skip LLM → offline. Local dev runs without it (cloud AI is off by default anyway). |
| `ANTHROPIC_API_KEY` + `FRAUDSAFE_CLOUD_AI=1` | The LLM tier at all | ✗ (opt-in) | — | Existing opt-in; absent → offline (unchanged) |
| `FRAUDSAFE_METRICS_TOKEN` | `/api/metrics` admin gate | ✗ (optional secret) | — | Unset → endpoint 404s (fail-closed, not exposed) |

**Missing dependencies with no fallback:** none — every missing piece degrades to "offline verdict" or "no metrics," never a broken/blocked verdict path.
**Missing dependencies with fallback:** all of them (the never-block invariant is satisfied by design).

**Local-dev note:** to exercise the LLM tier locally you need `ANTHROPIC_API_KEY` + `FRAUDSAFE_CLOUD_AI=1` **and** a reachable `REDIS_URL` (a local Redis/Valkey or a Render external URL); without Redis the tier fails closed (offline). This is the intended safety posture, not a gap.

## Validation Architecture

> `nyquist_validation: true` — this section drives VALIDATION.md.

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Plain-Python test scripts (no pytest dep in `requirements.txt`); runnable standalone or via pytest |
| Config file | none — scripts self-bootstrap `FRAUDSAFE_DATA_DIR` to a tempdir + pop `ANTHROPIC_API_KEY` (see `eval_harness.py` / `test_rdap_intel.py`) |
| Quick run command | `py tests/test_llm_governance.py` |
| Full suite command | `py tests/eval_harness.py && py tests/test_detection.py && py tests/test_verdict_quality.py && py tools/compile_detection.py && py tools/fit_calibration.py --check` |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| LLM-01 | A second identical (and an obfuscated-variant, via `normalize.for_matching`) message hits the cache — `_raw_call` invoked once, second returns cached, `cache:"hit"`, **budget untouched** (D-04) | unit | `py tests/test_llm_governance.py::cache_hit_is_free` | ❌ Wave 0 |
| LLM-01 | Cache key changes when the `SYSTEM` prompt changes (D-06) — bump `SYSTEM`, assert a miss | unit | `...::prompt_version_invalidates` | ❌ Wave 0 |
| LLM-01 | A `{"used": False}` failure is NOT cached | unit | `...::failures_not_cached` | ❌ Wave 0 |
| LLM-02 | The (N+1)th real call for a device is blocked → `{"used": False}`; a cached hit still served over budget (D-04) | unit | `...::budget_caps_calls` | ❌ Wave 0 |
| LLM-02 | Over-budget device → verdict still returned via offline engine (never a hang) | unit | `...::over_budget_degrades` | ❌ Wave 0 |
| LLM-03 | `_raw_call` raising repeatedly opens the breaker; while open, no `_raw_call` and instant offline | unit | `...::breaker_opens_and_shortcircuits` | ❌ Wave 0 |
| LLM-03 | A timeout (`_raw_call` raises `APITimeoutError`) → offline, no raise out of `analyze` | unit | `...::timeout_falls_offline` | ❌ Wave 0 |
| LLM-01/02 (D-01) | Redis unreachable (`get_redis()` → None / raising fake) → **fail closed**: skip LLM, offline verdict returned | unit | `...::redis_down_fails_closed` | ❌ Wave 0 |
| LLM-04 | Cost = real `usage` × per-model price; unknown model → `None` (honest) | unit | `...::cost_from_usage` | ❌ Wave 0 |
| LLM-04 | `metrics:analyzed`/`escalated` move; `/api/metrics` returns them; Redis-down → `available:false` (never fabricated 0) | unit | `...::metrics_endpoint_honest` | ❌ Wave 0 |
| all | **`eval_harness` byte-identical** with the governor present (LLM opt-in-off + no `REDIS_URL` → tier inert) | integration | `py tests/eval_harness.py` | ✅ (must stay green) |
| all | `test_detection` (incl. `test_cloud_ai_off_by_default`, `test_prompt_injection_wrapping`) still green | integration | `py tests/test_detection.py` | ✅ (extend) |

### Sampling Rate
- **Per task commit:** `py tests/test_llm_governance.py` + `py tests/test_detection.py`
- **Per wave merge:** full suite (eval_harness + detection + verdict_quality + compile + fit --check)
- **Phase gate:** full suite green before `/gsd:verify-work`; **`eval_harness` FPR/recall budgets are never a knob** and must stay byte-identical (the governor is additive + opt-in-off in the harness).

### Wave 0 Gaps
- [ ] `tests/test_llm_governance.py` — cache-free-hit, prompt-version-invalidation, failures-not-cached, budget-cap, over-budget-degrade, breaker-open, timeout-offline, redis-down-fail-closed, cost-from-usage, metrics-endpoint-honest (with a `FakeRedis` + `_raw_call` mock)
- [ ] `backend/redis_client.py` — fail-fast `get_redis()` seam (shared, Phase-9-reusable)
- [ ] `backend/detection/llm_governor.py` — `governed_adjudicate()` + `PROMPT_VERSION` + cost table + breaker singleton
- [ ] `backend/detection/llm_intent.py` — `_client()` timeout/`max_retries=0`; `_raw_call` returns `usage`; `adjudicate` uses the breakered call
- [ ] `backend/detection/orchestrator.py` — `analyze(..., device_id=None)`; swap to `governed_adjudicate`; `metrics:analyzed` incr
- [ ] `backend/main.py` — thread `device_id` into `analyze`; `GET /api/metrics`
- [ ] `render.yaml` — `type: keyvalue` service + `REDIS_URL` fromService; optional `FRAUDSAFE_METRICS_TOKEN`, `FRAUDSAFE_LLM_DAILY_CAP`
- [ ] `requirements.txt` — `redis==8.0.1`, `purgatory==3.0.1` **behind the package-legitimacy checkpoint**

*(No new test framework or fixtures beyond the FakeRedis double; the existing eval/detection infra is reused.)*

## Security Domain

> `security_enforcement: true`, `security_asvs_level: 1`, `security_block_on: high`.

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V1 Architecture | yes | Governance layer is a trust boundary: fail-closed on budget (D-01), never-block (D-08); breaker/timeout are availability controls |
| V2/V4 Access Control | yes | `/api/metrics` gated by a constant-time-compared admin token (`hmac.compare_digest`, the `security.token_matches` idiom); 404 when unconfigured. `device_id` in budget keys is the **server-issued** id (not user free-text) |
| V5 Input Validation | yes | Cache/budget keys are hashes/server-ids, not raw untrusted text; `int(... or 0)` guards on counters; JSON cache values parsed defensively |
| V6 Cryptography | yes | `hashlib.sha256`; **salt the cache key with `FRAUDSAFE_SECRET`** (LEARN-05 salted-hash discipline) so a Redis dump can't confirm known message texts. No hand-rolled crypto |
| V7 Errors/Logging | yes | Structured metric logs carry model/tokens/cost/device — **no raw message text**; PII stays off the log line (mirrors the review-queue scrub discipline) |
| V9 Communications | yes | Render Key Value **internal** URL (same-region private network) via `connectionString`; if ever external, use `rediss://` + auth + `ipAllowList`. Anthropic call is HTTPS via the SDK |
| V12 Files/Resources | yes | No new file writes; Redis TTLs bound growth; `max_connections` bounds the pool |
| V14 Config | yes | `REDIS_URL`, `FRAUDSAFE_METRICS_TOKEN`, `FRAUDSAFE_LLM_DAILY_CAP`, `ANTHROPIC_API_KEY` via env/Render secrets, never committed (mirrors `FRAUDSAFE_SECRET`) |

### Known Threat Patterns for this stack

| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Poisoned cache entry serves a false "safe" for a scam | Tampering | Cache stores only adjudications the LLM actually produced; **the orchestrator invariant "LLM can't clear a critical signal" also bounds a poisoned cache** (a critical scam still floors to danger); salted key + private Redis prevent targeted injection |
| Redis outage → uncapped LLM spend or a hung verdict | DoS | Fail-**closed** on budget (D-01) + fail-**fast** client (0.3s, no retries) → offline within ~0.3s |
| Runaway LLM cost from a flood of unique messages | DoS/cost | Per-device daily cap (D-02) + the cache (repeat traffic is free) + the breaker (a sick API stops being paid) |
| Redis dump reveals which messages were adjudicated | Info disclosure | Keys are server-secret-salted sha256 (no raw text stored); values are generic verdict reasons already shown to the user |
| `/api/metrics` leaks spend/traffic to the public | Info disclosure | Admin-token gate (constant-time), rate-limited, 404 when unconfigured |
| Breaker/counter races under concurrent workers | Tampering (state) | Atomic Redis `INCR`; the in-memory breaker is statistical (benign near-threshold races); lock or Redis-backend if strict |
| A slow Anthropic API ties up worker threads | DoS | `timeout=3.0` + `max_retries=0` bounds each call; the breaker stops calling a dead API |

## Sources

### Primary (HIGH confidence)
- **Installed-wheel introspection** — `redis` 8.0.1 (`Redis.__init__` defaults: `socket_timeout=5`, `socket_connect_timeout=5`, default `retry._retries==10`; `Retry`/`NoBackoff`; `from_url`) and `purgatory` 3.0.1 (`SyncCircuitBreakerFactory(default_threshold=5, default_ttl=30, exclude, uow)`, `get_breaker(circuit, threshold, ttl, exclude)`, `OpenedState` is a `BaseException`, `Sync*UnitOfWork` backends, `CircuitBreaker*` events)
- **PyPI JSON metadata** — `redis` 8.0.1 (`requires_python >=3.10`, all deps are extras); `purgatory` 3.0.1 (`requires_python >=3.9`, only optional `redis` extra, MIT, github.com/mardiros/purgatory)
- **OSV.dev** (`api.osv.dev/v1/query`) — `redis` 8.0.1 → 0 advisories; `purgatory` 3.0.1 → 0 advisories
- `platform.claude.com/docs/en/docs/about-claude/pricing` — Haiku 4.5 $1/$5, Sonnet 4.6 $3/$15 per MTok; response `usage` shape
- `platform.claude.com` / DeepWiki `anthropic-sdk-python` — default timeout 10 min, **2 retries by default**; `timeout`/`max_retries` configurable at client or per-request
- `render.com/docs/blueprint-spec` — `type: keyvalue`, `ipAllowList` required, `maxmemoryPolicy`, `persistenceMode`, `fromService.property: connectionString`
- `render.com/docs/key-value` — Redis-compatible (Valkey 8), internal/external `redis://`/`rediss://` URLs, free tier no persistence
- **Repo read** — `llm_intent.py` (`_raw_call`/`_client`/`_pick_model`/`MODEL`/`MODEL_HARD`/`SYSTEM`/`adjudicate`), `orchestrator.py` (escalation branch + `cloud_ai_enabled` + the LLM-can't-clear-a-critical fusion), `normalize.py` (`for_matching`), `main.py` (`/api/coverage`, `_auth`, `LIMITER`), `security.py` (`RateLimiter`, `token_matches`, env-secret pattern), `render.yaml`, `requirements.txt`, `tests/audit_deps.py`, `tests/eval_harness.py` (isolation bootstrap), `tests/test_detection.py` (the `_raw_call` mock idiom), `tests/test_rdap_intel.py` + `rdap_intel.py` (the off-path/mock-seam precedent), `05-RESEARCH.md` (research + package-legitimacy format)

### Secondary (MEDIUM confidence)
- WebSearch — redis-py 8.0 defaults (10 retries, 5s timeout, RESP3, pool 100); Render free Key Value = 25MB, no persistence, ~100 connections (Valkey formula)

### Tertiary (LOW confidence — confirm at plan/build time)
- Exact Render free Key Value connection ceiling (bound `max_connections` conservatively at ~16)
- Whether the free KV plan name is `free` vs a starter tier in the current blueprint schema (confirm against the live Render dashboard/blueprint validation)
- slopcheck verdicts for `redis`/`purgatory` (could not run this session → checkpoint)

## Metadata

**Confidence breakdown:**
- Standard stack (APIs, versions, defaults): HIGH — introspected from installed wheels + official docs
- Architecture/integration: HIGH — read from live code; the `_raw_call`/`_client` seam + `rdap_intel` off-path precedent map directly onto this phase
- Pitfalls (redis retries, SDK retries, breaker placement): HIGH — the two retry defaults are introspected facts
- Pricing: HIGH on values (official page), but they can change (informational metric only)
- Package legitimacy: MEDIUM — metadata + OSV verified, but slopcheck did not run → `[ASSUMED]` + blocking checkpoint

**Research date:** 2026-07-22
**Valid until:** 2026-08-21 for the stack (stable libs); **re-confirm model pricing and the Render Key Value blueprint schema at plan time** (both can change without notice; pricing is informational, so low risk).

## RESEARCH COMPLETE
