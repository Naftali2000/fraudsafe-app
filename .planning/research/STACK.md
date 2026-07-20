# Stack Research

**Domain:** Consumer anti-scam / fraud-detection product — brownfield upgrade (FastAPI + PWA + Capacitor)
**Researched:** 2026-07-19
**Confidence:** HIGH on backend + feeds; MEDIUM on the on-device ML export path (choices are stable, exact model pick needs a corpus-driven bake-off)

Scope is the four upgrade dimensions only. The existing Python 3.12 / FastAPI / vanilla-JS PWA / Capacitor 8 / Anthropic tier is treated as fixed. Every recommendation preserves the `store.py` repository interface and the single-`app.html` reuse pattern.

---

## Dimension 1 — On-device ML text classifier (EN + HE)

### Recommended approach: embedding model + calibrated logistic head (NOT a distilled end-to-end transformer)

Fuse an ML signal into the existing rules engine as one more explainable signal. The winning architecture for a compact bilingual classifier under a defended false-positive budget is **frozen multilingual sentence-embedding → calibrated logistic head**, not a fine-tuned distilled transformer.

Why the two-stage design wins here:
- The logistic head trains on ≤500 labeled cases without overfitting; a distilled transformer needs thousands of examples to beat it.
- Calibration is first-class — a `LogisticRegression` yields well-behaved probabilities you can Platt/isotonic-calibrate against the eval harness, which is exactly what the "fit fusion weights and DANGER_T/CAUTION_T thresholds" requirement needs. A softmax head from a distilled transformer is poorly calibrated by default.
- Retraining the head is seconds on CPU, so the human-in-the-loop learning loop can re-fit on every corpus release without a GPU.
- The embedding model is frozen and shared, so it can also power server-side campaign clustering (same vectors).

### Core technologies

| Technology | Version | Purpose | Why Recommended |
|------------|---------|---------|-----------------|
| `sentence-transformers` | >= 3.3 (5.x fine) | Server-side embedding at train + inference time | Standard for producing pooled sentence vectors; one-line ONNX/OpenVINO backend export |
| **`paraphrase-multilingual-MiniLM-L12-v2`** | pinned snapshot | The embedding model (118M params, 384-dim, 50+ langs incl. Hebrew) | Best size/quality tradeoff with confirmed Hebrew coverage; INT8 ONNX export ~120 MB, ~470 KB per vector at runtime. Small enough to ship server-side and (quantized) in a Capacitor asset bundle |
| `scikit-learn` | >= 1.6 | Logistic head + calibration | `LogisticRegression` + `CalibratedClassifierCV` (isotonic/Platt) gives calibrated probabilities and versioned, inspectable weights |
| `onnxruntime` | >= 1.20 | Server-side offline inference of the embedding model | CPU EP is fast for MiniLM; no torch runtime dependency in prod image |
| `skl2onnx` | >= 1.17 | Export the logistic head to ONNX | Lets the whole pipeline (embed → head) run through one runtime on both server and device; alternatively persist head as raw numpy weights (12 KB) and do the matmul by hand |

### On-device (PWA / Capacitor) inference path

| Technology | Version | Purpose | When to Use |
|------------|---------|---------|-------------|
| `@huggingface/transformers` (Transformers.js **v3**) | ^3.x | Run the ONNX embedding model in-browser/WebView | Use v3, NOT `@xenova/transformers` (v2, no WebGPU). Handles tokenizer + model + pooling in JS |
| `onnxruntime-web` | ^1.20 (pulled in by Transformers.js) | WASM execution provider inside the WebView | Import `onnxruntime-web/wasm` only (conditional import) to cut bundle; WebGPU is unavailable/inconsistent in Android WebView, so target WASM/CPU |

Runtime budget (verified against 2025–26 browser-inference benchmarks): quantized MiniLM embedding is ~8–12 ms per short message on WASM/CPU on modern hardware; mid-range Android WebView will be higher (tens of ms) but well inside the live-path budget since the rules engine already gates most traffic. Ship the quantized (`int8`) ONNX to keep the Capacitor asset under ~30–40 MB and load it lazily.

### What NOT to use (Dimension 1)

| Avoid | Why | Use Instead |
|-------|-----|-------------|
| BGE-M3 as the on-device model | ~2.3 GB / 560M params, 8192-token context — designed for retrieval, absurd for mobile scam classification | paraphrase-multilingual-MiniLM-L12-v2 (118M) |
| Fine-tuning / distilling an end-to-end transformer now | Needs thousands of labels; corpus is ≤500; kills calibration story | Frozen embeddings + logistic head; revisit distillation only past a few thousand labels |
| LaBSE | 471M params, heavier than MiniLM with no accuracy win at this task | MiniLM-L12-v2 |
| `@xenova/transformers` (Transformers.js v2) | Deprecated line, no WebGPU, stale ORT | `@huggingface/transformers` v3 |
| TensorFlow.js | Larger runtime, worse ONNX story, ecosystem moved to ORT-web | onnxruntime-web |

**Alternatives considered:** `intfloat/multilingual-e5-small` (also 118M, strong multilingual, needs "query:"/"passage:" prefixes) is a valid A/B candidate — run both through the eval harness and pick by FPR-at-fixed-recall on the EN+HE holdout. Confidence MEDIUM because the final model choice must be corpus-driven, not asserted.

---

## Dimension 2 — Real URL threat-intel feeds + RDAP domain age

### Feed selection and licensing (this is the high-risk area — verified July 2026)

| Feed | Status / cadence | License reality | Verdict |
|------|------------------|-----------------|---------|
| **URLhaus (abuse.ch)** | Hourly + daily dumps at `datalake.abuse.ch/urlhaus/` | **Auth-Key mandatory since 2025-06-30** (free signup at auth.abuse.ch via GitHub/Google). CC0 data, non-commercial-friendly | **USE** — primary malware-URL feed. Register an Auth-Key now |
| **OpenPhish Community** | `openphish.com/feed.txt`, refreshed every 6 h | Free for **non-commercial** use; commercial requires paid tier. Attribution expected | **USE** — primary phishing-URL feed. Confirm your distribution model stays inside the community license, or budget for the commercial feed |
| **Google Safe Browsing** | Real-time; **v5** is current | Free with API key; Google usage/attribution/UX terms apply; Update API keeps only hash-prefixes locally (privacy-friendly) | **USE as the third source** via v5 Update API (`hashLists.batchGet`). Store local hash-prefix DB; only escalate to a hashes lookup on a prefix hit |
| **PhishTank** | Registration **closed since 2020, still closed 2026**; feed being "rethought"; free download/API but new API keys effectively unobtainable | Restrictive license, uncertain future | **AVOID as a dependency** — you can consume the anonymous feed opportunistically but do not build a required integration on it. Treat as bonus, not one of your "≥2" |

Pick your required ≥2 as **URLhaus + OpenPhish**, add **Safe Browsing v5** as the third. That satisfies the requirement with feeds that are actually obtainable and maintained in 2026.

### Core technologies

| Technology | Version | Purpose | Why Recommended |
|------------|---------|---------|-----------------|
| `httpx` | >= 0.28 | Async feed fetches + Safe Browsing v5 calls | Already the transitive HTTP client; async fits the FastAPI stack; timeouts + connection pooling |
| `whodap` | >= 0.1.13 | **RDAP** domain-age lookup (registration event date) | Pure RDAP (WHOIS's modern replacement), async-capable, parses `events[].eventAction == "registration"`. No scraping, structured JSON |
| `apscheduler` | >= 3.10 (or a cron/systemd timer) | Daily signed feed-bundle refresh job | Simple in-process scheduler for the "signed daily feed bundles" requirement without a Celery dependency |
| `cryptography` | 45.x (already present) | Sign the daily feed bundle (Ed25519) + verify on device | Reuse the existing dep; Ed25519 detached signature over the bundle for the offline-first signed-update requirement |

### On-disk cache / bundle format

- **Hot lookup structure:** normalize URL → host, then check against a set of **SHA-256 host/URL hashes** loaded into memory (and mirrored to Postgres/Redis). Do NOT store raw feed URLs long-term; hashing keeps the on-disk artifact privacy-clean and compact.
- **Feed bundle:** a single gzipped JSON/newline artifact = `{version, generated_at, source_freshness{}, hashes[]}` plus a detached Ed25519 signature file. Client verifies signature before swap-in. This directly serves "signed daily feed bundles + graceful offline fallback" and "data freshness labeling."
- **False-positive containment:** feed hits are a signal into the engine, never an automatic DANGER verdict, to protect the FPR budget (OpenPhish/URLhaus carry occasional stale/benign entries).

### What NOT to use (Dimension 2)

| Avoid | Why | Use Instead |
|-------|-----|-------------|
| `python-whois` / legacy WHOIS scraping | WHOIS is being deprecated for gTLDs; brittle text parsing, rate-limited, inconsistent | `whodap` (RDAP, structured) |
| Building a required PhishTank integration | Registration closed, feed future uncertain | URLhaus + OpenPhish + Safe Browsing v5 |
| Safe Browsing **v4** | Deprecated; shuts down **2027-03-31** | Safe Browsing **v5** (`hashLists.batchGet`) |
| Storing raw feed URLs in the shipped bundle | Privacy + size; contradicts the privacy doc | SHA-256 hashed indicators only |
| Live per-request feed fetches on the verdict path | Blows latency budget; feeds rate-limit | Local hashed cache refreshed by the daily job |

Confidence HIGH — feed statuses and the abuse.ch Auth-Key / Safe Browsing v5 timeline were verified against current sources this month.

---

## Dimension 3 — Postgres migration (SQLAlchemy + Alembic) + Redis

### Core technologies

| Technology | Version | Purpose | Why Recommended |
|------------|---------|---------|-----------------|
| **PostgreSQL** | 16 or 17 | Primary datastore replacing encrypted JSON files | Render-managed Postgres available; 16/17 are the current supported majors |
| `SQLAlchemy` | **2.0.x** (>= 2.0.36) | ORM + Core behind the `store.py` interface | 2.0 async API is stable and standard; `Mapped[...]` typing; keep repository pattern so `store.py` signatures don't change |
| `asyncpg` | >= 0.30 | Async Postgres driver | Fastest driver; use `postgresql+asyncpg://` DSN. **Critical:** the sync `postgresql://` driver silently blocks the event loop under load |
| `alembic` | >= 1.14 | Schema migrations | Standard; requires the async `env.py` tweak for `create_async_engine` |
| `redis` (redis-py) | >= 5.2 (6.x fine) | Rate limiting + LLM response cache | `redis.asyncio` is the built-in async client — no separate `aioredis` needed anymore |

### Patterns

- **Keep `store.py` as the repository seam.** Swap its JSON internals for an async SQLAlchemy implementation exposing the same methods (`get_device`, `add_report`, …). Callers in `main.py` are untouched. This is the whole point of the constraint — do not leak `AsyncSession` into route handlers; inject a session/repo via FastAPI `Depends`.
- **Fernet stays.** Encrypt sensitive columns (tokens already hashed; encrypt at-rest PII) with the existing `cryptography` Fernet before insert — Postgres migration does not remove the at-rest encryption promise.
- **Redis rate limiting:** implement a token-bucket/fixed-window in a Lua script (atomic) or use `limits` (>= 3.13) with its async Redis backend. Prefer `limits` over `fastapi-limiter` (latter is thinner and less maintained).
- **Redis LLM cache:** key on a hash of `(normalized_text, model, prompt_version)`; store the JSON verdict with a TTL. This is the shared piece feeding Dimension 4.
- **Connection pool:** `create_async_engine(dsn, pool_size=20, max_overflow=10, pool_pre_ping=True, pool_recycle=3600)`. `pool_pre_ping` avoids stale-connection errors on Render.

### What NOT to use (Dimension 3)

| Avoid | Why | Use Instead |
|-------|-----|-------------|
| `psycopg2` for the async app | Sync driver; blocks the event loop under async FastAPI | `asyncpg` (or `psycopg` 3 async if you want one driver for sync+async tooling) |
| `databases` (encode/databases) | Effectively unmaintained; superseded by SQLAlchemy 2.0 async | SQLAlchemy 2.0 async + asyncpg |
| `aioredis` | Merged into redis-py years ago; archived | `redis.asyncio` from `redis` >= 5 |
| SQLModel (for this migration) | Adds a Pydantic-coupling layer over SQLAlchemy you don't need; you already have Pydantic schemas separate from storage | Plain SQLAlchemy 2.0 ORM behind `store.py` |
| Alembic autogenerate without review | Async + custom types produce imperfect diffs | Autogenerate then hand-review every migration |

Confidence HIGH — this is a well-trodden 2026 stack.

---

## Dimension 4 — LLM operational hardening (Anthropic Python SDK)

The `anthropic` 0.112.0 SDK already ships the primitives; the work is composition, not new heavy dependencies.

### Core technologies

| Technology | Version | Purpose | Why Recommended |
|------------|---------|---------|-----------------|
| `anthropic` | 0.112.0 (already pinned) | LLM tier client | Built-in `max_retries` (exponential backoff on 429/5xx) and per-request `timeout=` — use them; don't hand-roll retries |
| `redis` | >= 5.2 (shared with Dim 3) | **Request cache** + **per-device daily budget counter** | Cache identical adjudications; atomic `INCR` + `EXPIRE` (UTC-midnight TTL) enforces per-device budget without race conditions |
| **`purgatory`** | >= 3.0 | **Async circuit breaker** around the Anthropic call | Native asyncio, decorator/context-manager, in-memory or Redis state, event hooks for metrics. The engine trips open and falls back to the on-device verdict instead of blocking |

### Patterns (order matters)

1. **Cache first** — check Redis for `(text_hash, model, prompt_version)`; return on hit (also protects budget).
2. **Budget gate** — atomic `INCR device:{id}:{yyyymmdd}`; if over the daily cap, skip the LLM and return the on-device verdict labeled as such.
3. **Circuit breaker wraps the call** — breaker OUTSIDE, SDK retries INSIDE. On open circuit or timeout, fall straight to the offline engine (never block the live path — hard product constraint).
4. **Timeout** — set an aggressive per-request `timeout` on the SDK client (e.g. a few seconds) so a slow API can't stall a frightened user's verdict.
5. **Structured logging** — request IDs + circuit state transitions (purgatory hooks) feed the metrics/observability requirement.

### What NOT to use (Dimension 4)

| Avoid | Why | Use Instead |
|-------|-----|-------------|
| `pybreaker` | Its async support is Tornado-only (`__pybreaker_call_async`), not native asyncio | `purgatory` (asyncio-native) |
| Hand-rolled retry loops around the SDK | Duplicates and fights the SDK's built-in `max_retries`/backoff | SDK `max_retries` + `timeout`, breaker on top |
| `tenacity` retries stacked on SDK retries | Double-retry storms hammer a failing API — breaker's whole job is to stop that | Single retry layer (SDK) + circuit breaker |
| In-process dict for budget/breaker state | Breaks the moment the API tier autoscales to >1 stateless instance | Redis-backed counters + breaker state |

Confidence HIGH.

---

## Installation

```bash
# Dimension 1 — ML (server-side train + export)
pip install "sentence-transformers>=3.3" "scikit-learn>=1.6" "onnxruntime>=1.20" "skl2onnx>=1.17"
# On-device (android-app / PWA build):
npm install @huggingface/transformers            # v3; pulls onnxruntime-web

# Dimension 2 — feeds + RDAP
pip install "httpx>=0.28" "whodap>=0.1.13" "apscheduler>=3.10"
# (cryptography 45.x already present — used for Ed25519 bundle signing)

# Dimension 3 — Postgres + Redis
pip install "sqlalchemy[asyncio]>=2.0.36" "asyncpg>=0.30" "alembic>=1.14" "redis>=5.2" "limits>=3.13"

# Dimension 4 — LLM hardening
pip install "purgatory>=3.0"                       # anthropic 0.112.0 already pinned; redis shared with Dim 3
```

## Version Compatibility

| Package A | Compatible With | Notes |
|-----------|-----------------|-------|
| SQLAlchemy 2.0.x | asyncpg 0.30, alembic 1.14+ | Use `postgresql+asyncpg://`; async `env.py` for Alembic |
| redis-py 5.2+ | Python 3.12 | `redis.asyncio` namespace; no `aioredis` |
| sentence-transformers 3.3+ | onnxruntime 1.20, torch (train-time only) | Keep torch out of the prod image — export to ONNX, serve with onnxruntime alone |
| @huggingface/transformers v3 | onnxruntime-web 1.20 | Target WASM EP in Android WebView (WebGPU unreliable there) |
| anthropic 0.112.0 | httpx 0.28, purgatory 3.0 | SDK uses httpx internally; breaker is external |

## Stack Patterns by Variant

**If OpenPhish community license doesn't cover your distribution model:**
- Drop OpenPhish, keep URLhaus + Safe Browsing v5, and add a second abuse.ch feed (e.g. ThreatFox) under the same Auth-Key.
- Because the ≥2-feed requirement must rest on feeds you're licensed to ship.

**If Capacitor bundle size becomes a blocker:**
- Move embedding inference server-side only (onnxruntime on the API tier) and keep the JS rules engine as the pure-offline fallback.
- Because the calibrated-head signal is a nice-to-have offline; the rules engine already guarantees "never silent."

**If corpus grows past ~3–5k labeled cases:**
- Revisit fine-tuning `multilingual-e5-small` end-to-end and re-benchmark against the frozen-embedding head.
- Because distillation only pays off with enough labels to beat the logistic baseline on the FPR budget.

## Sources

- OpenPhish phishing feeds — https://openphish.com/phishing_feeds.html (free community feed, 6 h cadence; non-commercial) — HIGH
- PhishTank Developer Info / Wikipedia — registration closed since 2020, still closed 2026 — HIGH
- abuse.ch "Community First" + URLhaus API — https://urlhaus.abuse.ch/api/ , https://abuse.ch/blog/community-first/ (Auth-Key mandatory 2025-06-30) — HIGH
- Google Safe Browsing Migration From V4 / v5 reference — https://developers.google.com/safe-browsing/reference/Migration.From.V4 (v4 ends 2027-03-31) — HIGH
- whodap (RDAP) — https://github.com/pogzyb/whodap (registration event date; v0.1.13, July 2025) — HIGH
- sentence-transformers models: paraphrase-multilingual-MiniLM-L12-v2 ONNX (Qdrant/onnx-models) — Hugging Face — HIGH
- Transformers.js vs ONNX Runtime Web (2026), onnxruntime-web docs, browser-inference benchmarks — MEDIUM (latency figures hardware-dependent)
- SQLAlchemy 2.0 async + asyncpg + Alembic best-practice writeups (2026) — HIGH
- purgatory vs pybreaker — https://github.com/mardiros/purgatory , https://pypi.org/project/pybreaker/ (pybreaker async = Tornado-only) — HIGH
- Anthropic Python SDK built-in `max_retries`/`timeout` (training + SDK docs) — MEDIUM

---
*Stack research for: consumer anti-scam / fraud-detection brownfield upgrade*
*Researched: 2026-07-19*
