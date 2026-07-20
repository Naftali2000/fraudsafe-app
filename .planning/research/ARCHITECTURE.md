# Architecture Research

**Domain:** Consumer anti-scam / fraud-detection product — evolving a FastAPI monolith + single-file PWA toward a mass-deployable, multi-user, offline-first architecture
**Researched:** 2026-07-19
**Confidence:** HIGH (recommendations build on the existing mapped codebase + verified current tooling for on-device inference and signed distribution)

## Standard Architecture

This milestone is not a greenfield architecture; it is a **targeted evolution of an already-working layered pipeline**. The existing shape is sound (routes → `orchestrator.analyze()` → detector layers → fused `Verdict`). The four upgrade components change *where data lives*, *how the engine is packaged*, and *how the score→level mapping is derived* — not the core contract. The `Verdict`/`Signal` contract and the `store.py` interface are the two invariants everything else pivots around.

### System Overview (target state)

```
┌──────────────────────────────────────────────────────────────────────┐
│                         BUILD-TIME (CI)                               │
├──────────────────────────────────────────────────────────────────────┤
│  detection-data/*.yaml  ──►  compiler  ──►  taxonomy.py (gen)         │
│   (SSOT: taxonomy,             │            taxonomy.js (gen)         │
│    rails, patterns)            │            feed-snapshot.json        │
│  calibration.yaml ────────────►│            + minisign signature      │
│   (fitted weights/thresholds)  └──►  version stamp (ruleset+model)    │
└───────────────────────────────┬──────────────────────────────────────┘
                                 │ signed, version-pinned artifacts
             ┌───────────────────┴────────────────────┐
             ▼                                          ▼
┌─────────────────────────────┐          ┌──────────────────────────────┐
│   CLOUD TIER (sharpen only)  │          │   DEVICE TIER (authoritative) │
├─────────────────────────────┤          ├──────────────────────────────┤
│ Stateless FastAPI (N pods)   │          │ PWA app.html + sw.js          │
│  ┌────────┐  ┌────────────┐  │          │  ┌────────────────────────┐  │
│  │ engine │  │ llm_intent │  │          │  │ on-device engine (JS)  │  │
│  │ (rules)│  │ vision     │  │          │  │  rules + compact ML    │  │
│  └───┬────┘  └─────┬──────┘  │          │  │  + signed feed cache   │  │
│      │ version-stamped        │          │  │  = FULL verdict, no net│  │
│      ▼ every verdict          │          │  └───────────┬────────────┘  │
│  ┌────────┐  ┌────────────┐  │◄─────────┤  background signed sync      │
│  │Postgres│  │   Redis    │  │ optional │  (feeds/rulesets, pinned)    │
│  │(store) │  │(cache/rate)│  │ sharpen  │                              │
│  └────────┘  └────────────┘  │          │  Capacitor Android reuses    │
│  feeds/static ─► CDN          │          │  the same app.html           │
└─────────────────────────────┘          └──────────────────────────────┘
```

### Component Responsibilities

| Component | Responsibility | Typical Implementation |
|-----------|----------------|------------------------|
| **Detection-data SSOT** | One authoritative dataset for taxonomy/rails/patterns; compiled to Python + JS at build time | YAML/JSON in `detection-data/`, schema-validated, compiled by a build script |
| **Data compiler** | Deterministic build step: SSOT → `taxonomy.py` (gen) + `taxonomy.js` (gen) + feed snapshot + version stamp | Python CLI in CI; emits generated files marked "do not edit" |
| **Calibration/fusion config** | Fitted fusion weights + `DANGER_T`/`CAUTION_T` thresholds as versioned config, replacing hand-tuned noisy-OR | Logistic/Platt or isotonic fit against eval corpus; `calibration.yaml` loaded by orchestrator |
| **On-device engine (JS)** | Full explainable verdict with zero network: normalized rules + compact ML score + cached signed feed snapshot | Ported/compiled engine in `app.html` bundle; ONNX Runtime Web / WASM for the ML head |
| **Signed feed/ruleset sync** | Background, version-pinned, signature-verified update of feeds + rulesets to devices | minisign/Ed25519-signed bundles from CDN; verify-before-swap on device |
| **Stateless API tier** | Autoscaling verdict/data service; no in-process state; version stamp on every verdict | FastAPI pods behind LB; Postgres (durable), Redis (cache/rate/LLM), CDN (feeds/static) |
| **Postgres store** | Multi-user durable persistence behind the *unchanged* `store.py` interface | SQLAlchemy + Alembic; swaps the JSON-file backend |
| **Redis** | Rate limiting + LLM response cache + shared ephemeral state (conversation arcs) | Replaces in-process `LIMITER` and `TRACKER`/`MODEL` singletons |
| **Cloud LLM/vision tier** | Opt-in *sharpening* only — never on the offline critical path | `llm_intent.py` / `vision.py` behind circuit breaker + budget |

## Recommended Project Structure

```
fraudsafe-app/
├── detection-data/              # NEW — single source of truth (hand-edited)
│   ├── taxonomy.yaml            # ~35 fraud families, EN/HE patterns
│   ├── rails.yaml               # payment-rail / tactic regexes
│   ├── url_patterns.yaml        # shorteners, TLDs, brand impersonation
│   ├── calibration.yaml         # fitted weights + thresholds (versioned)
│   └── schema/                  # JSON Schema validating the SSOT
├── tools/
│   ├── compile_detection.py     # SSOT → taxonomy.py(gen) + taxonomy.js(gen)
│   ├── fit_calibration.py       # corpus → calibration.yaml (logistic/isotonic)
│   ├── build_feed_snapshot.py   # feeds → snapshot.json + minisign signature
│   └── stamp_version.py         # emits ruleset_version + model_version
├── backend/
│   ├── detection/
│   │   ├── _generated/          # taxonomy.py (gen) — do not hand-edit
│   │   ├── orchestrator.py      # loads calibration.yaml; stamps versions
│   │   ├── engine.py            # unchanged rule scorer, reads generated data
│   │   ├── ml_score.py          # NEW — compact classifier signal (ONNX)
│   │   ├── conversation.py      # arc state → Redis-backed (was singleton)
│   │   └── adaptive.py          # MODEL state → Redis/Postgres-backed
│   ├── store.py                 # SAME interface, Postgres backend
│   ├── db/                      # NEW — SQLAlchemy models + Alembic migrations
│   └── main.py                  # stateless; Redis limiter; /healthz /readyz
├── frontend/
│   ├── app.html                 # + on-device engine (compiled JS + ONNX-web)
│   ├── detection/_generated/    # taxonomy.js (gen) — do not hand-edit
│   └── sw.js                    # caches signed feed snapshot for offline
└── android-app/                 # unchanged reuse of app.html via copy-www.js
```

### Structure Rationale

- **`detection-data/`:** Physically separating hand-edited SSOT from `_generated/` outputs is what kills the Python↔JS drift. Editing a `.yaml` and regenerating is the only sanctioned path; generated files are CI-checked to match source (a stale-artifact test fails the build).
- **`tools/`:** All build-time transforms (compile, fit, snapshot, stamp) live together and are runnable in CI. They are the seam between authoring and runtime.
- **`_generated/` in both backend and frontend:** Keeps the runtime import paths identical to today so `engine.py` and `app.html` change minimally — they just point at generated data.
- **`backend/db/`:** Isolates SQLAlchemy/Alembic so the `store.py` public interface is untouched, honoring the constraint that the Postgres swap must not ripple into the API layer.

## Architectural Patterns

### Pattern 1: Single Source of Truth compiled to multiple targets

**What:** Author detection knowledge once as schema-validated YAML; a deterministic compiler emits language-specific artifacts (Python + JS) plus a signed feed snapshot.
**When to use:** Any time the same domain data must run in two runtimes (server + on-device) and drift is a correctness risk — exactly this product's situation.
**Trade-offs:** Adds a build step and a schema to maintain; in exchange, drift becomes structurally impossible and a "compiled artifact matches source" test can gate CI. The compiler must be deterministic (stable ordering) so generated diffs are meaningful.

**Example:**
```python
# tools/compile_detection.py (sketch)
data = load_and_validate("detection-data/taxonomy.yaml", schema)
emit_python(data, "backend/detection/_generated/taxonomy.py")
emit_js(data,     "frontend/detection/_generated/taxonomy.js")
# CI: regenerate, then `git diff --exit-code` — stale artifact = red build
```

### Pattern 2: Offline-first, cloud-sharpens (authoritative edge)

**What:** The device produces a complete, explainable verdict from local rules + compact ML + cached signed feed snapshot. The cloud tier is only consulted to *sharpen* ambiguous/high-stakes cases and never gates the live verdict.
**When to use:** Latency-critical, privacy-sensitive, must-not-go-silent products. A verdict after the user tapped the link is worthless, and raw content must stay on-device by default.
**Trade-offs:** Two engine implementations must stay behaviorally equivalent — mitigated by Pattern 1 (shared data) and a shared eval corpus run against *both* targets. On-device ML adds bundle size (a 100–300M embedding-class model is heavy; prefer a distilled/quantized compact classifier head over a full embedding model, or a small logistic head over hashed n-gram features for the first cut).

**Example:**
```
verdict = local_engine(text)            # rules + ML + cached feeds → FULL verdict
if verdict.ambiguous and cloud_opt_in and online:
    verdict = sharpen(verdict, cloud)   # best-effort, timeout+circuit-breaker
render(verdict)                          # never blocked on network
```

### Pattern 3: Signed, version-pinned artifact distribution

**What:** Feeds and rulesets ship as Ed25519-signed bundles (minisign) with a trusted-comment carrying `ruleset_version`/`feed_version`. Devices verify signature and version before atomically swapping the cached snapshot.
**When to use:** Pushing security-critical data to untrusted edges where a poisoned feed would cause dangerous misclassification.
**Trade-offs:** Requires private-key custody in CI and a public key pinned in the client. Gains: tamper-evidence, rollback (pin previous version), and reproducibility. Pre-hashed signing keeps verification cheap enough for mobile.

### Pattern 4: Version-stamped verdicts for traceability

**What:** Every verdict — cloud or on-device — carries `ruleset_version` and `model_version`. Stored with the log entry.
**When to use:** Any calibrated/ML system where you must explain and reproduce a past decision ("why did we say danger last Tuesday?").
**Trade-offs:** Tiny payload cost; large operational payoff — lets you correlate FPR regressions to a specific rollout and roll back precisely.

## Data Flow

### Request Flow (target)

```
[Message reaches device]
        ↓
[On-device engine]  ── rules + ML + cached signed feeds ──►  FULL Verdict (stamped)
        ↓ (only if ambiguous + opt-in + online)
[Cloud API /analyze] → _auth (Redis rate limit) → orchestrator (calibration.yaml)
        ↓                                              → llm_intent (circuit-broken)
[Sharpened Verdict] ──► store.add_log (Postgres, version-stamped)
        ↓
[Client renders Verdict — same contract, never reinterpreted]
```

### State Management (singletons → shared stores)

```
Today (single-process):   MODEL / TRACKER / LIMITER  = in-memory singletons
Target (stateless pods):   conversation arcs → Redis (TTL keys)
                           rate limits       → Redis
                           adaptive model    → Postgres (durable) + Redis (hot)
                           feeds/static      → CDN
```
This is the crux of stateless autoscaling: the three in-process singletons (`adaptive.MODEL`, `conversation.TRACKER`, `security.LIMITER`) are the only things preventing horizontal scale, and each maps cleanly to Redis/Postgres.

### Key Data Flows

1. **Authoring → runtime:** edit `detection-data/*.yaml` → CI compiles → generated Python/JS + signed feed snapshot + version stamp → deployed to pods + published to CDN → devices sync.
2. **Calibration:** labeled corpus → `fit_calibration.py` → `calibration.yaml` (weights + thresholds, versioned) → orchestrator loads at boot → thresholds are now data, not code.
3. **Offline verdict:** device engine reads generated JS data + cached signed feed snapshot → verdict with no network.
4. **Sharpening:** ambiguous device verdict optionally escalates to cloud; result stamped and logged; raw content leaves device only on explicit report.

## Scaling Considerations

| Scale | Architecture Adjustments |
|-------|--------------------------|
| 0–1k users | Single Postgres + single Redis + 1–2 FastAPI pods is plenty; CDN optional. On-device engine already absorbs most load (verdicts happen locally). |
| 1k–100k users | Autoscale stateless pods; Postgres read replica for community/campaign aggregates; Redis for LLM cache to cap API spend; feeds strictly on CDN. |
| 100k+ users | Partition adaptive/campaign clustering into an async worker (queue), not the request path; consider per-region CDN feed edges; batch LLM sharpening. |

### Scaling Priorities

1. **First bottleneck — in-process singletons.** Cannot run >1 pod safely until `MODEL`/`TRACKER`/`LIMITER` move to Redis/Postgres. Fix this in the API-tier component *before* attempting autoscale.
2. **Second bottleneck — LLM tier cost/latency.** Redis-cache adjudications, per-device daily budget, circuit breaker so a slow API never blocks a verdict.
3. **Third bottleneck — feed distribution.** Serving feeds/rulesets from app pods burns bandwidth and couples releases; move to signed bundles on CDN early.

## Anti-Patterns

### Anti-Pattern 1: Two hand-maintained engines

**What people do:** Port the Python engine to JS by hand for offline, then maintain both.
**Why it's wrong:** Guarantees drift — the exact problem this milestone exists to kill. Divergent verdicts across web/Android/cloud destroy the trust the product depends on.
**Do this instead:** Compile shared data from one SSOT (Pattern 1) and run the *same eval corpus against both targets* in CI. Keep engine *logic* thin and data-driven so only data differs by runtime.

### Anti-Pattern 2: Cloud on the critical path

**What people do:** Call the LLM/cloud synchronously to produce the verdict.
**Why it's wrong:** A verdict that arrives after the tap is worthless; the network is exactly what fails during some scams. Also leaks raw content by default.
**Do this instead:** Device is authoritative; cloud only sharpens, always behind timeout + circuit breaker + opt-in.

### Anti-Pattern 3: Baking thresholds into code

**What people do:** Keep tuning `DANGER_T`/`CAUTION_T` and fusion weights as constants in `orchestrator.py`.
**Why it's wrong:** Non-reproducible, unversioned, can silently blow the FPR budget; you can't correlate a regression to a change.
**Do this instead:** Fit weights/thresholds against the corpus, store as versioned `calibration.yaml`, stamp the version into every verdict.

### Anti-Pattern 4: Unsigned or unversioned feed updates

**What people do:** Pull the latest feed JSON over HTTPS and trust it.
**Why it's wrong:** TLS authenticates the transport, not the artifact; a compromised origin or stale cache can poison detection with no audit trail or rollback.
**Do this instead:** Ed25519-signed, version-pinned bundles verified on-device before an atomic swap; keep the previous version for rollback.

### Anti-Pattern 5: Big-bang rewrite of the store

**What people do:** Rewrite `store.py` and its callers together for Postgres.
**Why it's wrong:** Ripples into the API layer and risks the stable contract.
**Do this instead:** Keep the `store.py` interface byte-for-byte; swap only the backend (JSON→SQLAlchemy) behind it, gated by the eval + verdict-quality CI.

## Integration Points

### External Services

| Service | Integration Pattern | Notes |
|---------|---------------------|-------|
| URL feeds (OpenPhish/URLhaus/PhishTank/Safe Browsing) | Fetched in CI → compiled into signed snapshot → CDN → device cache | On-disk cache + graceful offline fallback; never block a verdict on a live feed lookup |
| Anthropic Claude (LLM/vision) | Opt-in sharpen tier, Redis-cached, circuit-broken | Off the offline path; per-device daily budget |
| CDN | Serves signed feed/ruleset bundles + static assets | Version-pinned URLs enable rollback and cache immutability |
| Postgres / Redis | Durable store behind `store.py` / shared ephemeral state | Replace JSON-file store + in-process singletons |

### Internal Boundaries

| Boundary | Communication | Notes |
|----------|---------------|-------|
| SSOT ↔ engines | Build-time compilation (no runtime coupling) | Generated artifacts; drift caught by CI diff |
| Orchestrator ↔ calibration | Load versioned `calibration.yaml` at boot | Thresholds/weights are data, stamped into verdicts |
| Device engine ↔ cloud | Optional async escalation | Device authoritative; contract-identical `Verdict` |
| API ↔ store | Unchanged `store.py` interface | Postgres swap invisible above this line |
| API ↔ shared state | Redis/Postgres | Removes single-process constraint |

## Suggested Build Order (dependencies)

The four components form a dependency chain — **build data before logic before packaging**:

1. **Single Source of Truth (detection-data + compiler)** — *foundation, unblocks everything.* Extract taxonomy/rails/patterns to YAML; build the compiler emitting Python + JS + version stamp. No behavior change (generated Python must match today's `fraud_taxonomy.py`), so it's low-risk and the eval harness proves equivalence. Everything downstream consumes its outputs.
2. **Calibration/fusion config** — *depends on SSOT + existing corpus.* Fit weights and `DANGER_T`/`CAUTION_T` against the harness; emit versioned `calibration.yaml`; orchestrator reads it. Produces the version stamp that the API tier and offline engine will both carry. (The compact-ML signal can land here or be split out; it plugs in as one more calibrated `Signal`.)
3. **Stateless autoscaling API tier** — *depends on version stamping from #2; independent of #4.* Swap JSON→Postgres behind `store.py`; move `LIMITER`/`TRACKER`/`MODEL` to Redis/Postgres; stamp `ruleset_version`/`model_version` on every verdict; move feeds/static to CDN; add health/ready probes. This is the multi-user/scale unlock and the publisher of signed bundles.
4. **Offline-first detection + signed sync** — *depends on all three.* Needs the SSOT-compiled JS engine (#1), the calibrated config (#2) to reproduce cloud thresholds locally, and the CDN + signed-bundle publishing pipeline (#3) to deliver version-pinned updates. Implement on-device rules+ML verdict, cache the signed feed snapshot, and background-sync verified bundles. Validate by running the shared eval corpus against the JS engine to prove device/cloud parity.

Rationale: #1 is pure foundation (data). #2 turns tuning into versioned data and defines the traceability stamp. #3 is the scale/infra unlock and stands up the distribution channel. #4 is last because it consumes the compiled data, the calibrated config, and the signed-bundle CDN pipeline from the prior three. #3 and #4 could partially overlap once #1/#2 land, but #4's signed sync depends on #3's CDN publishing.

## Sources

- Existing codebase maps: `.planning/codebase/ARCHITECTURE.md`, `STRUCTURE.md`; project brief `.planning/PROJECT.md` (HIGH — authoritative for current state)
- [EmbeddingGemma 300M ONNX (Hugging Face)](https://huggingface.co/onnx-community/embeddinggemma-300m-ONNX) and [ONNX Runtime Mobile/Web](https://onnxruntime.ai/inference) — on-device compact multilingual inference (MEDIUM — verified current tooling; a distilled/quantized compact head is recommended over a full 300M embedding model for bundle size)
- [minisign (Ed25519 signing)](https://github.com/jedisct1/minisign) and [Minisign docs](https://jedisct1.github.io/minisign/) — signed, version-pinned bundle distribution with trusted-comment metadata and pre-hashed low-memory verification (HIGH)
- Calibration technique (Platt/logistic + isotonic regression for threshold fitting) — established ML practice (HIGH, training-data grounded)

---
*Architecture research for: consumer anti-scam / fraud-detection (FraudSafe) offline-first evolution*
*Researched: 2026-07-19*
