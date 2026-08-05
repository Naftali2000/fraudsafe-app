# Phase 7: Learning Loop & Community Feed - Research

**Researched:** 2026-07-23
**Domain:** Poisoning-resistant crowdsourced learning + k-anonymous privacy-preserving aggregation, on a FastAPI + JSON-file-store + single-file-PWA stack
**Confidence:** HIGH (almost every finding is grounded in this repo's actual code, read in-session with file:line references; external claims are cited)

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions

**Promotion & Rollback (LEARN-02)**
- **D-01:** The "candidate ruleset" is a **versioned file** (a data delta of corroborated indicators/patterns), not a live-mutating store. Promotion is a **human-run CLI** that extends the existing `tools/review_queue.py`, and it **must pass the full `tests/eval_harness.py`** before it can ship — a failing eval blocks promotion.
- **D-02:** Promotion is **versioned**; **rollback = revert to the prior version**. Detection changes are auditable, versioned releases (aligns with the SSOT drift-gate and the sacred eval gate).
- **D-03:** **No report or corroborated indicator auto-ships.** Promotion is always an explicit human action (carries forward the locked LEARN-01 / D-13 / D-14 no-auto-update boundary).

**Corroboration Threshold (LEARN-03 / LEARN-05)**
- **D-04:** **k = 5 distinct reporters** (deliberately strong anti-poisoning). "Distinct" = distinct **server-issued `device_id`**. No detection weight moves, and no trend surfaces, below 5 distinct devices. The user accepted that early-beta data will often honestly read "not enough data yet."
- **D-05:** **Dedup by `(device_id, indicator)`** — repeated reports of the same indicator from one device count once. Coordinated bursts are **rate-limited per device** (exact window is research/planning's call — reuse `security.LIMITER`).
- **D-06:** Self-observation (`adaptive.observe`) stays **capped below** report-confirmed weights and never substitutes for corroboration (existing adaptive discipline is preserved).

**Community Feed Content (LEARN-04)**
- **D-07:** The fabricated `/api/community` feed (`backend/main.py:533`) is **DELETED** and replaced with real **scam family/tactic TRENDS** — counts aggregated from corroborated reports, each labeled with **data freshness ("as of &lt;time&gt;")**.
- **D-08:** Anything below **k = 5** distinct reporters shows **"not enough data yet"** — never a fabricated number (PROJECT.md honesty constraint is load-bearing here).

**Indicator Set & Hashing (LEARN-05)**
- **D-09:** Aggregation covers **all four indicator types**: URL hosts, wallet addresses, phone numbers, and template/structure hashes.
- **D-10:** Every indicator is a **server-secret-salted sha256** (the `security.secret_salt()` / `FRAUDSAFE_SECRET` pattern from Phase 6) — **never raw message text**. A test enforces "no raw text is ever stored."
- **D-11:** A trend/indicator surfaces only after **≥ k = 5 distinct reporters** (k-anonymity).

### Claude's Discretion
- The exact **candidate-ruleset file format** and how the engine consumes a promoted version (does it extend the SSOT `fraud_taxonomy` data, or a separate loaded candidate file?) — research/planning.
- The exact **burst rate-limit window** and where dedup/corroboration state lives (`adaptive_model.json`, the encrypted store, or Phase-6's fail-closed `redis_client.get_redis()`) — research to recommend, honoring the never-block / fail-closed discipline.
- Feed aggregation windowing (rolling 7d? 30d?) and how "as of" freshness is computed.

### Deferred Ideas (OUT OF SCOPE)
- **Hashed indicator "watch-list" feed** — showing specific corroborated indicators (URL hosts / wallets / phones) to users, redacted/hashed. Deferred in favor of family/tactic trends (lower privacy/abuse surface). A possible future enhancement, not this phase.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| **LEARN-02** | Confirmed reports update a candidate ruleset; promotion to production is an explicit, versioned, human-approved release with rollback, and must pass the full eval harness before shipping. | Extend `tools/review_queue.py` with `promote`/`rollback` subcommands that materialize a versioned delta into the drift-gated SSOT (`detection-data/*.yaml`), recompile, and **shell out to / import `tests/eval_harness.py:run()` — refusing on non-zero exit**. Versioning + rollback ride on the existing content-hash `RULESET_VERSION` + git. See §Architecture Pattern 3. |
| **LEARN-03** | All indicator types (incl. specific URLs/phones/handles) require corroboration from multiple distinct reporters before any detection weight moves; coordinated bursts are rate-limited and deduplicated by device and indicator. | Re-key `adaptive.MODEL.pending` from message-hash to **salted device pseudonym**, threshold 2→5, and extend the gate to the `u:/w:/h:/p:` fast-path (currently promoted on a single report — the poisoning gap `security.py:210-218` explicitly hands to Phase 7). Thread `device_id` into `ingest_report`. Reuse `INGEST_LIMITER` for burst. See §Architecture Pattern 2 + §Pitfalls 1-3. |
| **LEARN-04** | The fabricated `/api/community` demo feed is deleted and replaced with real aggregates, each labeled with data freshness (or "not enough data yet" — never a fabricated number). | Delete `main.py:533-550`; replace with an aggregate-only, rate-limited endpoint mirroring `/api/coverage` (`main.py:438`) + `/api/metrics` honest-or-nothing (`main.py:457`). Emit family/tactic distinct-reporter counts with `as_of` freshness; below k=5 → `not_enough_data`. See §Architecture Pattern 4. |
| **LEARN-05** | Community aggregation uses only server-secret-salted indicator hashes (URL hosts, wallets, phones, template hashes) — never raw text — enforced by a test; a trend surfaces only after ≥k distinct reporters. | Reuse the **already-shipped** `review_capture.salted()` / `_salt()` (`review_capture.py:126-137`); reconcile its salt basis with `security.secret_salt()` (D-10). Add the 4th type — a **template/structure hash** derived from `normalize.for_matching()`. New test asserts the served/stored aggregate carries zero raw substrings. See §Architecture Pattern 4 + §Pitfall 6. |

*LEARN-01 is COMPLETE (Phase 3): the encrypted, consent-gated review queue (`review_capture.py` ingress + `tools/review_queue.py` export) and the "no report auto-updates the model" boundary already ship. Phase 7 builds on it; it does not re-plan it.*
</phase_requirements>

## Summary

Phase 7 does **not** start from scratch — Phase 3 (LEARN-01) and Phases 3.1/6 laid an unusually complete substrate, and two prior phases left explicit written hand-offs to Phase 7 inside the code. The work is to (a) **tighten** the existing adaptive corroboration gate from "2 distinct message-hashes, specific indicators bypass entirely" to "**5 distinct devices, all indicator types gated**", (b) **extend** the existing offline operator CLI with an **eval-gated, versioned promote/rollback**, and (c) **replace** the fabricated `/api/community` feed with an honest, salted, k-anonymous family/tactic trend aggregate. The salted-hash primitives, the encrypted review-queue records with `reporter_pseudonym` + `indicator_hashes` + `cluster_id` reserved "for Phase 7 burst-dedup", the aggregate-only readout pattern, the fail-closed honest-or-nothing endpoint pattern, and the drift-gated versioned SSOT all already exist.

The single most important architectural insight is that this phase spans **two separate data planes that must not be confused**: (1) the **detection plane** — raw corroborated indicators feed the engine (adaptive weights + the human-gated SSOT candidate ruleset), and (2) the **feed plane** — salted-hash indicators + distinct-reporter counts feed the k-anonymous community trends and **never** contain raw text. The encrypted review queue already stores both (`content` scrubbed-raw for human review → candidate; `indicator_hashes` salted for aggregation), so the substrate supports the split. The k=5 distinct-device threshold governs **both** planes' "when may something move/surface" question (D-04), which argues for one shared distinct-device counting primitive.

The eval harness (`tests/eval_harness.py`) is the sacred gate and must stay byte-identical; the promotion CLI **invokes** it (exit code 0/1) and refuses to ship on any FPR/recall regression — it never edits it. Because the adaptive layer is live in production but runs on a *pristine* model inside the harness (so it is **not** eval-gated), the k=5 threshold plus the existing weight caps ARE that layer's entire safety budget — which is exactly why k=5 was chosen deliberately strong.

**Primary recommendation:** Keep the durable corroboration/aggregation ledger in the **encrypted `adaptive_model.json`** (extend `pending`, re-keyed to salted device pseudonyms; add a salted per-family reporter tally) — **not** Redis (fail-closed/ephemeral, wrong for multi-day accumulation) and **not** the consent-gated review queue alone (a biased subset). Make the LEARN-02 candidate ruleset a **versioned delta that compiles into the existing drift-gated SSOT** (`detection-data/indicators.yaml`) rather than a second runtime-loaded file, so `RULESET_VERSION` rolls automatically, rollback = revert-to-prior-version, offline/JS parity (Phase 10) is preserved, and no un-gated second detection-data source is introduced.

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| k=5 distinct-device corroboration gate | Detection engine (`backend/detection/adaptive.py`) | API wiring (`/api/report`) | Weight-moves live in the adaptive layer; the API only threads `dev["id"]` in. |
| Bounded adaptive weight move (post-corroboration) | Detection engine (`adaptive.py`) | — | Runtime "short-term memory"; capped at `MAX_WEIGHT`, benign-guarded, one signal among many. |
| Versioned promotion + rollback | **Offline operator CLI** (`tools/review_queue.py`) | SSOT data (`detection-data/`) + CI eval gate | Writing shipped ground truth is privileged → local CLI, no HTTP surface (same rationale as export, `review_queue.py:9-13`). |
| Eval-gate enforcement on promotion | `tests/eval_harness.py` (invoked, unchanged) | Promotion CLI | Sacred FPR budget; CLI shells out and refuses on non-zero exit. |
| k-anonymous community aggregation | API (`/api/community`) | Detection ledger (`adaptive.py`) | The endpoint reads the salted ledger and emits aggregate-only counts. |
| Salted-hash indicator fingerprints | Crypto (`security.secret_salt` / `review_capture.salted`) | Detection | Never hand-roll hashing; reuse the shipped salted primitive. |
| Freshness labeling + "not enough data yet" | API response shape | Frontend (`frontend/app.html:754 engineSection`) | Honest-unknown is a server decision; the PWA already suppresses `demo` feeds. |
| Template/structure hashing (D-09 4th type) | Detection (`normalize.for_matching` → skeleton → salted) | — | Reuse the anti-evasion normalizer to build a campaign-stable skeleton. |

## Standard Stack

**This phase introduces ZERO new third-party packages.** Every capability is built from the Python standard library (`hashlib`, `json`, `argparse`, `time`, `set`) and existing in-repo modules. This is a deliberate fit with the repo's "no ORM, no DB, pinned minimal deps" posture (CLAUDE.md / STACK.md) and keeps the live verdict path free of new imports.

### Core (all existing, reuse verbatim)
| Module / Symbol | Location | Purpose in Phase 7 | Confidence |
|---------|----------|---------|--------------|
| `AdaptiveModel.ingest_report` / `.pending` / `.observe` / `._indicators` / `._save`/`._load` | `backend/detection/adaptive.py:156 / 92 / 203 / 66 / 135 / 109` | The corroboration substrate + encrypted durable ledger (LEARN-03). | HIGH — read in full |
| `review_capture.salted()` / `_salt()` | `backend/detection/review_capture.py:133 / 126` | Salted one-way indicator fingerprint (LEARN-05) — **already shipped and in use**. | HIGH |
| `review_capture` record schema (`reporter_pseudonym`, `indicator_hashes`, `cluster_id`, `capture_ts`) | `backend/detection/review_capture.py:176-194` | Phase-7-ready aggregation fields (comments say so explicitly). | HIGH |
| `security.secret_salt()` | `backend/security.py:91` | The canonical salt basis D-10 names (env→file→generate fallback). | HIGH |
| `security.LIMITER` / `INGEST_LIMITER` / `REGISTER_LIMITER` | `backend/security.py:191 / 218 / 199` | Burst rate-limit (D-05) + Sybil throttle on device minting. | HIGH |
| `tools/review_queue.py` (`main`, `confirm`, `_valid_families`, `_load_queue`) | `tools/review_queue.py:253 / 143 / 76 / 93` | Extend with `promote`/`rollback` (LEARN-02). | HIGH |
| `tools/compile_detection.py` | `tools/compile_detection.py` | Recompile SSOT after a candidate delta → `RULESET_VERSION` rolls (`:1288`). | HIGH |
| `tests/eval_harness.py:run()` | `tests/eval_harness.py:91,306` | The promotion gate; returns 0 (PASS) / 1 (FAIL). **Do not modify.** | HIGH |
| `normalize.for_matching()` | `backend/detection/normalize.py:97` | Build the campaign-stable template/structure skeleton (D-09 4th type). | HIGH |
| `store.read_review_queue` / `enqueue_review` / `set_user_action` / `_read`/`_write` | `backend/store.py:477 / 461 / 381 / 48 / 65` | Encrypted-at-rest, RLock-guarded persistence + ownership gate. | HIGH |

### Supporting (optional / already present)
| Module | Location | When to Use |
|--------|----------|-------------|
| `redis_client.get_redis()` | `backend/redis_client.py:52` | ONLY if a short-TTL burst counter is wanted **in addition to** the durable ledger. Fail-closed → None locally/in-eval; never the home of durable corroboration state. |

### Alternatives Considered
| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| Ledger in `adaptive_model.json` | Redis counters (`get_redis`) | Redis is fail-closed + ephemeral (Phase-6 cache/metrics semantics); corroboration accumulates over days/weeks, so Redis would silently lose state on any outage. Reject as the durable home; acceptable only as a redundant burst signal. |
| Candidate delta compiled into SSOT | Separate runtime-loaded `candidate.json` the engine reads additively | A second detection-data source that the **drift gate does not cover** reintroduces the exact Python/JS drift + offline-parity risk the SSOT exists to kill (Phase 10 OFFLINE-02). Reject; compile into SSOT. |
| Feed reads the shared adaptive ledger | Feed reads only the review queue | The review queue is **consent-gated** (`has_training_consent`, `main.py:250`), a biased subset; `ingest_report` fires for **every owned report** (`main.py:242`), so the adaptive ledger is the complete population. |

**Installation:** none — no `pip install` step this phase. (If the planner adds a burst counter via Redis, `redis` is **already pinned** from Phase 6; verify with `py -c "import redis"`.)

## Package Legitimacy Audit

**No external packages are installed by this phase.** All code is Python-stdlib + in-repo modules. The Package Legitimacy Gate is therefore **not applicable** (nothing to slopcheck). The one optional touch-point, `redis`, was vetted and pinned in Phase 6 and is not newly introduced here.

| Package | Registry | Disposition |
|---------|----------|-------------|
| *(none)* | — | Phase installs nothing. |

## Architecture Patterns

### System Architecture Diagram

```
                         ┌─────────────────────── DETECTION PLANE (raw, engine-internal, encrypted) ───────────────────────┐
  POST /api/report  ─┐   │                                                                                                  │
  (X-Device-Id/Token)│   │   ingest_report(content, family, device_id)  [adaptive.py]                                       │
        │            │   │        │                                                                                          │
    _auth ──► dev["id"]  │        ├─ _indicators(text) → {u:host, w:wallet, p:phone, h:handle, t:tok, b:bigram, s:template}  │
        │            │   │        │                                                                                          │
  ownership gate ────┼──►│        ▼                                                                                          │
  set_user_action     │  │   pending[indicator] ← add salted(dev:device_id)   (DEDUP by (device,indicator) = a set)          │
  (owns?)             │  │        │                                                                                          │
  INGEST_LIMITER ─────┘  │        ▼  distinct-device count                                                                   │
  (per-device burst)     │   ┌─ < 5 ─► hold (no weight move)                                                                 │
                         │   └─ ≥ 5 ─► promote to adaptive.weights (BOUNDED ≤ MAX_WEIGHT)  ── live, but NOT eval-gated ──►   │
                         │                    │                                            (k=5 + caps ARE the safety budget)│
                         └────────────────────┼─────────────────────────────────────────────────────────────────────────────┘
                                              │  (same distinct-device primitive)
                         ┌────────────────────┼──────────────── FEED PLANE (salted, served, aggregate-only) ────────────────┐
                         │        salted aggregate ledger:  agg[salted_indicator] = {reporters:{salted dev}, family, ts}     │
  GET /api/community ───►│        read-only, rate-limited (per-IP), NO auth                                                  │
  (lang)                 │            │                                                                                        │
                         │            ▼  per family/tactic: n_distinct = |reporters|                                          │
                         │        ┌─ < 5 ─► {status:"not_enough_data"}       (D-08 honest-unknown, never a number)           │
                         │        └─ ≥ 5 ─► {family, count:n_distinct, as_of:last_seen}   (D-07 freshness)                    │
                         └─────────────────────────────────────────────────────────────────────────────────────────────────┘

  ┌───────────────── PROMOTION PIPELINE (LEARN-02, offline, human + eval gated) ─────────────────┐
  │  operator ─► py tools/review_queue.py list / confirm N ...   (existing)                       │
  │           ─► py tools/review_queue.py promote  (NEW)                                          │
  │                 1. gather confirmed / k≥5-corroborated indicators (raw, from queue)           │
  │                 2. write versioned delta ─► detection-data/indicators.yaml (or taxonomy.yaml) │
  │                 3. py tools/compile_detection.py   → _generated/* + RULESET_VERSION rolls     │
  │                 4. py tests/eval_harness.py   ── exit 0? ── ship  ── exit 1? ── REVERT + abort │
  │           ─► py tools/review_queue.py rollback  (NEW) = git revert to prior RULESET_VERSION   │
  └──────────────────────────────────────────────────────────────────────────────────────────────┘
```

Trace the primary use case: a report enters → is ownership-gated → its indicators accrue **distinct salted device pseudonyms** → at the 5th distinct device the adaptive weight moves (bounded) AND the family becomes feed-eligible → the unauthenticated feed reads the salted aggregate and emits either a k≥5 count-with-freshness or "not enough data yet". Separately, a human periodically promotes corroborated indicators into the drift-gated SSOT through an eval-gated CLI.

### Component Responsibilities

| File | Change | Exact seam (function : line) |
|------|--------|------------------------------|
| `backend/detection/adaptive.py` | Re-key `pending` to salted device pseudonyms; threshold 2→5; gate `u:/w:/h:/p:` too; add `device_id` param; add salted per-family aggregate ledger; add `s:` template indicator | `ingest_report:156-187` (esp. the fast-path `171-174` and generic `176-181`); `pending:92`; `_indicators:66-85`; `_save/_load:135/109`; `active_campaigns:307` (readout pattern to mirror) |
| `backend/main.py` | Thread `device_id` into ingest; DELETE fabricated feed; add real aggregate endpoint | `/api/report:227` — line **244** `ADAPTIVE.ingest_report(req.content, req.fraud_family)` → add `device_id=dev["id"]`; `/api/community:533-550` DELETE+REPLACE; mirror `/api/coverage:438` + `/api/metrics:457` |
| `backend/detection/review_capture.py` | Reconcile `_salt()` with `security.secret_salt()`; reuse `salted()` for feed | `_salt:126-130`, `salted:133-137` |
| `tools/review_queue.py` | Add `promote` + `rollback` subcommands | `main:253-304` (add subparsers beside list/confirm/export); reuse `confirm:143`, `_valid_families:76`, `_load_queue:93` |
| `detection-data/indicators.yaml` | Candidate-delta target (appended, versioned) | `version:15`; indicator list `17+` |
| `frontend/app.html` | Consume the new feed shape (real counts + `as_of` + "not enough data yet") | `engineSection:754`, `/api/community` call `:755`, render `:757-762`; i18n keys `radarTitle/radarSub/demoTag:317-318` |
| `tests/` | New: corroboration-counting, promotion eval-refusal, no-raw-text feed, k-threshold surfacing | model on `tests/test_review_export.py` (temp-DATA_DIR + in-memory `queue=` param, dual-entry plain-assert) |

### Pattern 1: Two data planes — never confuse raw (detection) with salted (feed)
**What:** The engine needs **raw** indicators to match new messages (regexes, hosts, wallets); the community feed must expose **only salted** hashes + counts (D-10, test-enforced). These are different stores with different lifecycles.
**When to use:** Always, in this phase. The detection weights (`adaptive.weights`, raw, encrypted, never served) and the community aggregate (salted, served, aggregate-only) are distinct.
**Example:** `active_campaigns()` already models the "served side must be aggregate-only" rule:
```python
# Source: backend/detection/adaptive.py:307-316 (VERIFIED, read in-session)
def active_campaigns(self, limit: int = 5) -> list[dict]:
    # AGGREGATE-ONLY (F3): the raw 120-char message `sample` is deliberately NOT
    # returned. ... Only non-content aggregates — id, family id, count, age — leave here.
    ...
    return [{"id": c["id"], "family": c.get("family"), "count": c["count"],
             "age_hours": round((time.time() - c["first_seen"]) / 3600, 1)} ...]
```
The new `/api/community` follows the same discipline, but additionally the aggregate **store** (not just the readout) holds only salted hashes so the "no raw text stored" test passes.

### Pattern 2: Distinct-device corroboration (the LEARN-03 core change)
**What:** Change corroboration from "distinct message hashes ≥ 2" to "**distinct salted device pseudonyms ≥ 5**", deduped by `(device_id, indicator)`, applied to **all** indicator types.
**When to use:** In `ingest_report`, replacing the current logic.
**Current code (the gap):**
```python
# Source: backend/detection/adaptive.py:167-181 (VERIFIED)
rhash = _h.sha256((text or "").strip().lower().encode()).hexdigest()[:12]   # <-- MESSAGE hash, not device
for ind in inds:
    if ind.startswith(("u:", "w:", "h:", "p:")):     # <-- specific → promoted on ONE report (poisoning gap)
        self.weights[ind] = min(MAX_WEIGHT, self.weights.get(ind, 0.0) + LEARN_RATE)
        self.pending.pop(ind, None)
        continue
    seen = self.pending.get(ind, [])                 # generic → require corroboration
    if rhash not in seen:
        seen.append(rhash)
    self.pending[ind] = seen[-5:]
    if len(set(seen)) >= 2:                          # <-- threshold 2, and TWO messages from ONE device pass
        self.weights[ind] = min(MAX_WEIGHT, self.weights.get(ind, 0.0) + LEARN_RATE)
        self.pending.pop(ind, None)
```
**Target shape (design, MEDIUM confidence — grounded in the existing structure):**
```python
# device pseudonym = the SAME salted identity the review queue already uses
pseudo = review_capture.salted("dev:" + (device_id or ""))   # review_capture.py:189 pattern
K = 5
for ind in inds:                                    # ALL types gated now (D-04) — no fast-path bypass
    seen = set(self.pending.get(ind, []))
    seen.add(pseudo)                                 # DEDUP: a set — one device counts once (D-05)
    self.pending[ind] = list(seen)[-64:]            # bound
    if len(seen) >= K:                               # 5 DISTINCT DEVICES
        self.weights[ind] = min(MAX_WEIGHT, self.weights.get(ind, 0.0) + LEARN_RATE)
        self.pending.pop(ind, None)
```
**Note:** `pending` currently stores lists of 12-hex message hashes; migrating to salted device pseudonyms changes the stored value semantics. A pre-existing `adaptive_model.json` will carry old message-hash pendings — harmless (they simply never reach 5 distinct devices and age out), but call it out in the plan (see §Runtime State Inventory).

### Pattern 3: Versioned promotion that compiles into the drift-gated SSOT (LEARN-02)
**What:** `promote` writes corroborated indicators as a versioned delta into `detection-data/indicators.yaml` (or `taxonomy.yaml` patterns), recompiles, then runs the eval harness and refuses on regression. Versioning + rollback ride the existing content-hash `RULESET_VERSION` and git.
**Why compile-into-SSOT (not a separate loaded file):** `RULESET_VERSION = "rs_" + sha256(parity.json)[:12]` rolls automatically on any detection-data change (`tools/compile_detection.py:1288`), the CI drift gate already enforces "generated == source" (`.github/workflows/ci.yml:91-125`), and Phase-10 offline/JS parity keeps working. A separate runtime-loaded candidate file would be an **un-drift-gated second source** — the exact failure `detection-data/` exists to prevent.
**The eval gate is a hard, existing contract:**
```python
# Source: tests/eval_harness.py:91,306 (VERIFIED) — run() returns 0 on PASS, 1 on FAIL
#   budgets: MAX_FPR 0.04, MIN_RECALL_DANGER 0.95, per-critical-family 0.95, red-team 0.90
#   invoked in CI as a REQUIRED status check: `python tests/eval_harness.py` (ci.yml:52)
# The promote CLI MUST refuse to ship when this is non-zero — never edits the harness.
rc = subprocess.run([sys.executable, "tests/eval_harness.py"], cwd=_ROOT).returncode
if rc != 0:
    _revert_candidate_delta(...)          # rollback the yaml + recompiled artifacts
    raise SystemExit("promotion REFUSED: eval harness failed — FPR/recall would regress")
```
**Rollback (D-02):** `rollback` reverts detection-data to the prior committed `RULESET_VERSION` (git revert of the promote commit) and recompiles. Because every promotion is one atomic, version-stamped commit, "revert to prior version" is literally a git operation over a versioned artifact.

### Pattern 4: k-anonymous, honest, freshness-labeled feed (LEARN-04/05)
**What:** Replace `/api/community` with an aggregate-only, per-IP-rate-limited (no auth) endpoint that, per family/tactic, counts **distinct salted reporters** and emits `{family, count, as_of}` at ≥5 or `{status:"not_enough_data"}` below.
**Reference patterns to mirror:**
```python
# Source: backend/main.py:438-453 (VERIFIED) — aggregate-only + per-IP rate limit
@app.get("/api/coverage")
def coverage(request: Request):
    ip = request.client.host if request.client else "anon"
    if not security.LIMITER.allow("coverage:" + ip): raise HTTPException(429, ...)
    ...

# Source: backend/main.py:483-498 (VERIFIED) — HONEST-OR-NOTHING (never a fabricated 0)
r = redis_client.get_redis()
if r is None:
    return {"available": False, "reason": "metrics store unavailable"}   # not a fake number
```
**Freshness (D-07 discretion):** compute `as_of` from the ledger's per-family `last_seen` (a monotonic `time.time()` already used in `campaigns`), rendered as a coarse "as of N hours/days ago" so it leaks no exact reporter timing. Recommend a **rolling 30-day** aggregation window (long enough that k=5 is reachable in early beta, short enough to read as "trending now"); make the window a module constant with a justification comment (repo convention, CLAUDE.md).

### Pattern 5: Template/structure hash — the D-09 4th indicator type
**What:** The existing `_indicators()` emits `u:/w:/h:/p:/t:/b:` but **no** template/structure hash. Add an `s:` type: a salted hash of a campaign-stable *skeleton*.
**How (design, MEDIUM confidence):** run `normalize.for_matching(text)` (de-obfuscate), replace variable spans (URLs, phones, wallets, handles, long digit runs) with fixed placeholders, lowercase + collapse whitespace, then `salted("s:" + skeleton)`. This fingerprints the *template* so it still matches when the scammer swaps the specific URL/number — the campaign-reuse signal, without storing the message.
```python
# Design sketch — grounded in normalize.for_matching (normalize.py:97) + _indicators (adaptive.py:66)
skel = normalize.for_matching(text).lower()
for rx in (_URL_RE, _CRYPTO_RE, _HANDLE_RE, _PHONE_RE):
    skel = rx.sub("§", skel)                 # collapse specifics to a placeholder
skel = re.sub(r"\d+", "#", skel); skel = re.sub(r"\s+", " ", skel).strip()
template_hash = "s:" + hashlib.sha256(skel.encode()).hexdigest()[:16]
```

### Anti-Patterns to Avoid
- **Routing `observe()` through the k=5 gate.** `observe()` is per-message *self*-learning from the engine's own high-confidence verdicts (`adaptive.py:203`), not user reports. It must stay device-agnostic and capped at `OBSERVE_MAX 0.35 < MAX_WEIGHT 0.6` (D-06). Do not "corroborate" it.
- **Counting reports instead of devices.** `campaigns[].count` counts reports (`adaptive.py:260`). The feed must count **distinct salted devices**, or a single spammer inflates a trend.
- **Serving raw indicators in the feed.** The deferred "hashed watch-list" is explicitly out of scope; the feed is family/tactic trends only. Even hashed indicators are not surfaced this phase.
- **Editing `tests/eval_harness.py`** to make a promotion pass. It is sacred/byte-identical; the CLI invokes it and obeys its verdict.
- **Putting the promote/rollback behind an HTTP route.** Writing shipped ground truth is privileged and belongs in the offline CLI (same reasoning as export, `review_queue.py:9-13`). No `/api` surface.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Salted one-way indicator hash | A new sha256 wrapper | `review_capture.salted()` (`:133`) + `security.secret_salt()` (`:91`) | Already shipped, already used to write `reporter_pseudonym`/`indicator_hashes`; a second impl risks a different salt basis → incomparable hashes. |
| Per-device burst throttle | A new counter | `security.INGEST_LIMITER` (12/300s, `:218`) + `LIMITER` (`:191`) | The ingest path already applies it (`main.py:242`); the comment at `security.py:210-218` scopes exactly this to Phase 7. |
| Distinct-reporter tracking | A bespoke store | `adaptive.pending` re-keyed + encrypted `_save` (`:135`) | Already "indicator → distinct report identities awaiting corroboration"; encrypted at rest for free. |
| Content-hash ruleset versioning | A manual version bump | `RULESET_VERSION` via `compile_detection.py:1288` | Rolls automatically on any detection-data change; can't be forgotten. |
| Ruleset drift detection | A custom diff | The CI drift gate (`ci.yml:91-125`) | Already recompiles + `git diff --exit-code` on `_generated/`. |
| Corpus/label poisoning defense | A trust score | The existing human-confirm gate (`review_queue.py confirm`) | A malicious tester can flood the queue but never reach ground truth without a per-case human confirm (`review_capture.py:11-15`). |
| PII scrubbing before persist | A new scrubber | `review_capture.scrub_recipient_pii` (`:107`) | Keeps scam artifacts, removes recipient PII, runs at capture AND export boundaries. |
| Ownership authorization on a report | A new check | `store.set_user_action(...) → bool` (`:381`) | Returns True only for a device-owned verdict; already the F5 gate on `ingest_report` (`main.py:240`). |

**Key insight:** Nearly every primitive this phase needs was pre-built and pre-commented "for Phase 7". The risk here is *re-implementing* rather than *wiring* — the plan should be biased toward extending named seams, not new modules.

## Runtime State Inventory

> Phase 7 changes the semantics of persisted fields and version stamps, so a state audit applies even though this is a feature (not rename) phase.

| Category | Items Found | Action Required |
|----------|-------------|------------------|
| Stored data (schema/semantics change) | `data/adaptive_model.json` → `pending` currently maps `indicator → [12-hex message hashes]` (`adaptive.py:92,178`). Phase 7 re-keys it to salted device pseudonyms. | **Code edit + tolerate legacy:** old pendings are harmless (never reach 5 distinct devices, age out via the `[-N:]` bound / `_save` trim at `:144`). No destructive migration needed; document it. |
| Stored data (salt-basis change) | `data/review_queue.json` records already hold `reporter_pseudonym` + `indicator_hashes` salted via `review_capture._salt()` (env-var-only basis, `:126-130`). If Phase 7 switches the basis to `security.secret_salt()` (D-10, materializes the key file), **existing salted values become incomparable** to new ones. | **Decision required (Open Q2):** on a box where `FRAUDSAFE_SECRET` is set (Render, per `render.yaml`), the two bases are already identical → no-op. Only a key-file-only box differs. Low risk in early beta (k=5 rarely met yet); make it a conscious, documented choice. |
| Live service config | None — no external service holds Phase-7 state. Feed/corroboration are in-process + the JSON store. | None. |
| OS-registered state | None — no scheduled tasks/daemons own learning state (the feed daemon is Phase-5 threat feeds, unrelated). | None. |
| Secrets/env vars | `FRAUDSAFE_SECRET` (salt + Fernet key) already exists; `REDIS_URL` optional (Phase 6). No new secret. | None (feed/corroboration reuse the existing secret via `secret_salt`). |
| Build artifacts | A promotion edits `detection-data/*.yaml` → **must recompile** `backend/detection/_generated/*` + `frontend/detection/_generated/taxonomy.js` or the drift gate reddens. | The `promote` CLI runs `compile_detection.py` as step 3 (Pattern 3); commit both source + generated. |

**Verified nothing-found:** Live-service config, OS-registered state, and new secrets — confirmed absent by reading `main.py` (no external writes for learning), `render.yaml` refs in STACK.md, and `security.py` (no new key).

## Common Pitfalls

### Pitfall 1: Two crafted messages from one device satisfying the current gate
**What goes wrong:** Today's corroboration keys on message text hash (`rhash`, `adaptive.py:169`) with threshold 2 — one attacker device sending **two different** crafted messages promotes a generic indicator. The CONTEXT names this directly.
**Why it happens:** "Distinct" is defined per-message, not per-device.
**How to avoid:** Key on salted `device_id` and use a **set** (dedup by device) with threshold 5 (Pattern 2). One device, however many messages, contributes exactly one distinct pseudonym.
**Warning signs:** A weight moving after a single device's activity; a test that sends N messages from one device and sees a promotion.

### Pitfall 2: Specific indicators (u:/w:/h:/p:) still bypassing corroboration
**What goes wrong:** The fast-path at `adaptive.py:171-174` promotes a URL/wallet/handle/phone on a **single** report — a targeted single-indicator poisoning vector (e.g., pushing a real bank's domain toward `MAX_WEIGHT` to cause false DANGERs). `security.py:210-218` explicitly flags this as "tracked for Phase 7."
**Why it happens:** Phase-3 design promoted "high-signal specific" indicators immediately for recall; that trade-off is exactly what D-04 revokes.
**How to avoid:** Remove the `if ind.startswith(("u:","w:","h:","p:"))` early-promote branch; route ALL types through the k=5 gate.
**Warning signs:** A single `/api/report` moving a `u:`/`w:`/`p:` weight; grep `startswith(("u:", "w:"` still present after the change.

### Pitfall 3: The adaptive layer is live but NOT eval-gated
**What goes wrong:** `eval_harness.py` resets the adaptive model to a pristine, empty state (`_reset_adaptive`, `:62-74`; fresh `AdaptiveModel()` on a temp `FRAUDSAFE_DATA_DIR`, `:23`). So a live adaptive weight move is **never** checked against the FPR budget. If corroboration is too loose, production FPR can drift with a green CI.
**Why it happens:** The harness deliberately isolates rules+ML determinism; adaptive learning is out of its frame.
**How to avoid:** Treat k=5 + the existing caps (`MAX_WEIGHT 0.6`, `adaptive:learned` output capped 0.55 at `:294`, `_too_common` benign guard `:270`, `observe` cap 0.35) as the adaptive layer's **entire** safety budget. Do not weaken any of them. This is the affirmative reason k=5 is strong.
**Warning signs:** Anyone proposing to lower k "because eval is green" — eval doesn't see it.

### Pitfall 4: Promotion that passes local eval but reddens the drift gate
**What goes wrong:** `promote` edits `indicators.yaml` and runs eval, but forgets to recompile — CI's drift gate (`ci.yml:112-125`) fails on stale `_generated/`.
**How to avoid:** The CLI's ordered steps are write-delta → **recompile** → eval → (pass) leave committed / (fail) revert. Recompile is not optional.
**Warning signs:** `git diff` shows `detection-data/*.yaml` changed but `_generated/*` unchanged.

### Pitfall 5: Sybil via cheap device minting
**What goes wrong:** k=5 distinct devices is only as strong as "distinct device" is expensive. If an attacker can mint 5 devices trivially, corroboration is defeated ([CITED: dl.acm.org/doi/10.1145/3132847.3133039 — Sybil workers report to defeat crowdsourced truth]).
**Why it happens:** Registration is the Sybil surface.
**How to avoid:** `REGISTER_LIMITER` already caps device minting at **5 per 10 min per IP** (`security.py:199`, comment cites F5 adaptive-poisoning). Document that this limiter is now **load-bearing for LEARN-03** (5 devices/IP/10min vs. a k=5 threshold is a deliberately tight coupling). Note the residual risk: a distributed botnet across many IPs can still mint devices — a known limitation of IP-based Sybil defense; the human+eval promotion gate (LEARN-02) is the backstop that a poisoned adaptive weight still cannot auto-ship to the SSOT.
**Warning signs:** A burst of registrations from one IP preceding a corroboration.

### Pitfall 6: A raw substring leaking into the "salted-only" aggregate
**What goes wrong:** LEARN-05 requires a test proving the served/stored aggregate has **no raw text**. An easy regression: including `campaigns[].sample` (raw 120 chars) or a family display name derived from message content.
**How to avoid:** The aggregate store holds only salted hashes + counts + timestamps + SSOT family ids (already public, from `FAMILY_BY_ID`). Mirror `active_campaigns()` which already strips `sample` (`:307`). The test asserts every string value in the feed/aggregate is either a salted hex, an SSOT id/name, or a number.
**Warning signs:** Any `content`/`text`/`sample` field in the aggregate; a feed value that echoes report input.

### Pitfall 7: `feed_half_life_days` / `feed_*` calibration keys are Phase-5 URL feeds, not this feed
**What goes wrong:** `CALIBRATION` contains `feed_half_life_days`, `feed_weight`, etc. (`_generated/calibration.py:26-29`). These belong to **Phase-5 threat-intel URL feeds**, not the community feed. Reusing them for community aggregation windowing would couple unrelated systems.
**How to avoid:** Use a fresh, clearly-named module constant (e.g., `COMMUNITY_WINDOW_DAYS = 30`) for the community feed window.

## Code Examples

### Threading device identity into ingest (the one-line wiring the whole gate depends on)
```python
# Source: backend/main.py:240-244 (VERIFIED) — CURRENT
owns = bool(req.verdict_id) and store.set_user_action(req.verdict_id, "reported", dev["id"])
campaign = None
if owns and req.content and security.INGEST_LIMITER.allow("ingest:" + dev["id"]):
    from .detection.adaptive import MODEL as ADAPTIVE
    campaign = ADAPTIVE.ingest_report(req.content, req.fraud_family)     # <-- add device_id=dev["id"]
```

### Honest-unknown feed response (mirror the metrics pattern)
```python
# Design — mirrors backend/main.py:483-498 honest-or-nothing + :438 aggregate/rate-limit
@app.get("/api/community")
def community(request: Request, lang: str = "en"):
    ip = request.client.host if request.client else "anon"
    if not security.LIMITER.allow("community:" + ip):
        raise HTTPException(429, "Too many requests — slow down.")
    from .detection.adaptive import MODEL as ADAPTIVE
    trends = ADAPTIVE.community_trends(k=5, window_days=COMMUNITY_WINDOW_DAYS)   # NEW, aggregate-only
    if not trends:
        return {"trends": [], "status": "not_enough_data"}      # D-08: never a fabricated number
    return {"trends": trends, "status": "ok"}                   # each: {family, family_name, count, as_of}
```

### The existing salted primitive to reuse (do not re-implement)
```python
# Source: backend/detection/review_capture.py:126-137 (VERIFIED) — already shipped & in use
def _salt() -> bytes:
    return hashlib.sha256(("kanon:" + os.environ.get("FRAUDSAFE_SECRET", "")).encode()).digest()
def salted(indicator: str) -> str:
    return hashlib.sha256(_salt() + indicator.encode()).hexdigest()[:16]
# D-10 refinement: swap os.environ.get("FRAUDSAFE_SECRET","") → security.secret_salt() so a
# key-file-only box (no env var) is still salted (see security.py:91 rationale). See Open Q2.
```

### Test scaffold for the new gates (mirror the shipped export test)
```python
# Source pattern: tests/test_review_export.py:31-47 (VERIFIED) — DATA_DIR-isolated, in-memory queue,
# dual-entry plain-assert, never touches real files. Use the SAME shape for:
#   • test_corroboration.py  — 4 distinct devices → no move; the 5th → move; 5 msgs one device → no move
#   • test_promote_gate.py   — a delta that regresses FPR → promote() refuses (eval_harness rc==1)
#   • test_community_kanon.py — <5 reporters → "not_enough_data"; ≥5 → count+as_of; assert NO raw text
```

## State of the Art

| Old Approach (in-repo, pre-Phase-7) | Current Approach (Phase-7 target) | Why it changed |
|--------------------------------------|-----------------------------------|----------------|
| Corroboration = 2 distinct **message hashes**; specific indicators promoted on 1 report | 5 distinct **device_ids**, all indicator types gated, deduped per device | Message-hash corroboration is defeatable by one device sending 2 messages; single-report specific-indicator promotion is a targeted poisoning vector (`security.py:210-218`). |
| Fabricated `/api/community` demo feed (`demo:true`, hard-coded "+38% today") | Real salted, k≥5, freshness-labeled family/tactic trends or "not enough data yet" | PROJECT.md honesty constraint: no fabricated data shown to users. |
| Adaptive weights move from reports, ungated by reporter count | k-anonymous corroboration gate before any move | k=5 is a recognized k-anonymity minimum ([CITED] preferred k 5–25; k=5 → indistinguishable from ≥4 others; aggregation servers filter distinct-key counts below a k threshold — Google Privacy Sandbox, ScienceDirect). |

**Established-practice grounding (external):**
- **k-anonymity threshold:** k=5 is a standard, adequate minimum for published aggregate statistics; "preferred values between 5 and 25", and aggregation servers commonly "filter out occurrences below a k threshold" by counting distinct keys ([CITED: developers.google.com/privacy-sandbox — k-anonymity; sciencedirect.com/topics/computer-science/k-anonymity]). D-04/D-11's k=5 is on solid ground.
- **Sybil / data-poisoning in crowdsourced reporting:** the canonical attack is an adversary creating many Sybil identities to strategically report false answers; defenses throttle/deduplicate identities and require multiple distinct reporters ([CITED: dl.acm.org/doi/10.1145/3132847.3133039; arxiv.org/abs/1508.00837 — Sybil devices in crowdsourced services]). The repo's `REGISTER_LIMITER` + distinct-device corroboration + human/eval promotion gate is a recognized composition; IP-based device-minting limits are a known-imperfect but standard first line.

**Deprecated/outdated:**
- The `campaigns[].sample` raw fragment is already removed from the served readout (`adaptive.py:307`); the frontend still references `c.sample` at `app.html:766` (renders undefined) — a pre-existing cosmetic mismatch the LEARN-04 frontend update can clean up.

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | Extending `adaptive.pending` (re-keyed to salted device pseudonyms) is the right home for the durable corroboration ledger, over Redis or the review queue. | Standard Stack / Pattern 2 | If wrong, the ledger might lose state (Redis) or see a biased subset (queue). Grounded in code comments naming `pending` the corroboration substrate; MEDIUM. |
| A2 | The candidate ruleset should compile INTO `detection-data/indicators.yaml` rather than be a separate runtime-loaded file. | Pattern 3 | A separate file avoids touching the SSOT but loses drift-gate coverage + JS parity. CONTEXT lists this as discretion; recommend compile-in. MEDIUM. |
| A3 | The template/structure hash (D-09 4th type) is best derived from `normalize.for_matching()` + specifics-masking. | Pattern 5 | If the skeleton is too coarse it over-groups; too fine it never reaches k=5. Needs a quick empirical check on real captures. MEDIUM. |
| A4 | A rolling 30-day window is a reasonable feed aggregation window for early beta. | Pattern 4 | Too short → nothing surfaces; too long → stale "trends". Pure discretion (D-07 note); LOW — user/planner should confirm. |
| A5 | Reconciling `review_capture._salt()` to `security.secret_salt()` is desirable and low-risk in early beta. | Runtime State Inventory / Open Q2 | On a key-file-only box it invalidates existing salted values. On Render (`FRAUDSAFE_SECRET` set) it's a no-op. MEDIUM. |
| A6 | `INGEST_LIMITER` (12/300s) + `REGISTER_LIMITER` (5/10min/IP) are a sufficient burst/Sybil throttle for D-05. | Pitfall 5 | A distributed botnet still defeats IP limits; the human+eval promotion gate is the backstop. Documented limitation, not a blocker. MEDIUM. |

## Open Questions (RESOLVED)

1. **Does the k=5 adaptive weight-move belong in `adaptive.weights` (live, ungated by eval) or should it ONLY mark eligibility for human promotion?**
   - What we know: D-04 says "no detection **weight** moves below 5 devices" — implying a weight CAN move at 5. The adaptive layer is live but not eval-gated (Pitfall 3).
   - What's unclear: whether the user intends the k=5 corroboration to *auto-move the bounded adaptive weight* (short-term memory) with the SSOT promotion as the separate human gate — OR to gate even the adaptive move behind human review.
   - Recommendation: Keep the bounded adaptive move automatic at k=5 (it's already capped/benign-guarded and is the existing "short-term memory"), and treat the SSOT candidate ruleset as the human+eval-gated "long-term memory". This matches D-03 ("no report auto-**ships**" — ships = SSOT) + D-06. Confirm with the user in discuss-phase if ambiguous.
   - **RESOLVED:** the bounded adaptive weight auto-moves at k=5 (short-term memory); the SSOT candidate ruleset stays human+eval-gated (long-term memory) - aligns D-03 (no auto-**ship**) + D-06. Planned: 07-01 (adaptive move) + 07-02 (SSOT promotion gate).

2. **Salt basis: keep `review_capture._salt()` (env-only) or switch to `security.secret_salt()` (env→file→generate)?** (see A5)
   - Recommendation: switch to `secret_salt()` for correctness (D-10 names it), accept that on a key-file-only dev box old salted values won't match new ones (harmless pre-k=5). On Render it's identical. Make it an explicit, tested decision.
   - **RESOLVED:** swap `review_capture._salt()` basis to `security.secret_salt()` (D-10); document the legacy-value caveat on key-file-only boxes (harmless pre-k=5). Planned: 07-01 Task 2.

3. **Feed unit: family only, or family + tactic?** D-07/D-09 say "family/tactic trends". Families have ids + `class` (fraud/spam) in the SSOT (`_generated/taxonomy.py`); tactics are a separate SSOT list.
   - Recommendation: family-level trends first (the report already carries `fraud_family`), tactic-level as a fast-follow if data density allows. Suppress `class: spam` families from the "threat" feed (mirror the `should_alert` spam mute, `orchestrator.py:203-214`).
   - **RESOLVED (supersedes the fast-follow):** ship BOTH family AND tactic trends THIS phase (D-07 is locked and explicitly chose family+tactic) - identical salted, k=5-gated, aggregate-only mechanism; spam-class families stay suppressed. Planned: 07-03 Tasks 1-3.

4. **Should the community aggregate count EVERY owned report, or only training-consented ones?**
   - What we know: `ingest_report` fires for every owned report (`main.py:242`); the review-queue capture is consent-gated (`main.py:250`).
   - Recommendation: count every owned report in the salted aggregate (the aggregate is non-content + salted, so it isn't the "donate my message" consent surface — reporting a scam is itself consent to an anonymous trend). Keep raw-content capture consent-gated as today. Flag for user confirmation since it touches the privacy model.
   - **RESOLVED:** count EVERY owned report in the salted aggregate (non-content + salted, so reporting a scam is itself consent to an anonymous trend); raw-content capture stays consent-gated as today. Planned: 07-03.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| Python (`py` launcher) | everything | ✓ | 3.14 local / 3.12 CI | — |
| `hashlib`, `json`, `argparse`, `re`, `time` (stdlib) | corroboration, promote CLI, feed | ✓ | stdlib | — |
| `cryptography` (Fernet) | encrypted ledger at rest | ✓ | 49.0.0 (pinned) | reduced_plaintext mode (existing) |
| `tools/compile_detection.py` (PyYAML + jsonschema) | promote → recompile SSOT | ✓ | present | — |
| `tests/eval_harness.py` | promotion gate | ✓ | present, runs offline/deterministic | — |
| `redis` (OPTIONAL) | only if adding a redundant burst counter | ✓ (pinned Phase 6) | — | fail-closed None (default) |

**Missing dependencies with no fallback:** none — this phase adds no external dependency.
**Missing dependencies with fallback:** none.

## Validation Architecture

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Plain-Python test scripts (no pytest dependency), dual-entry `run()` + `def test_*`, runnable standalone or via pytest |
| Config file | none — tests self-isolate via `FRAUDSAFE_DATA_DIR = tempfile.mkdtemp(...)` set **before** importing `backend.store` |
| Quick run command | `py tests/test_detection.py` (95 cases) + the new targeted tests |
| Full suite command | `py tests/eval_harness.py && py tests/test_detection.py && py tests/test_verdict_quality.py` |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| LEARN-03 | 4 distinct devices → no weight move; the 5th distinct device → move | unit | `py tests/test_corroboration.py` | ❌ Wave 0 |
| LEARN-03 | 5 reports from ONE device → no move (dedup by device) | unit | `py tests/test_corroboration.py` | ❌ Wave 0 |
| LEARN-03 | `u:/w:/h:/p:` no longer promote on a single report | unit | `py tests/test_corroboration.py` | ❌ Wave 0 |
| LEARN-02 | a candidate delta that regresses FPR → `promote()` refuses (harness rc≠0), reverts | integration | `py tests/test_promote_gate.py` | ❌ Wave 0 |
| LEARN-02 | `rollback` restores the prior `RULESET_VERSION` | integration | `py tests/test_promote_gate.py` | ❌ Wave 0 |
| LEARN-05 | the served/stored aggregate contains NO raw text (only salted hex / SSOT ids / numbers) | unit | `py tests/test_community_kanon.py` | ❌ Wave 0 |
| LEARN-04/05 | <5 reporters → `not_enough_data`; ≥5 → `{family, count, as_of}` | unit | `py tests/test_community_kanon.py` | ❌ Wave 0 |
| LEARN-02 | eval harness stays byte-identical (sacred) | guard | `git diff --exit-code tests/eval_harness.py` | ✓ (git) |
| all | FPR ≤4%/lang + critical recall ≥95% never regress | gate | `py tests/eval_harness.py` | ✓ |

### Sampling Rate
- **Per task commit:** `py tests/test_detection.py` + the phase's new targeted test.
- **Per wave merge:** full suite (`eval_harness` + `test_detection` + `test_verdict_quality` + the new tests).
- **Phase gate:** full suite green + `git diff --exit-code tests/eval_harness.py` (byte-identity) before `/gsd:verify-work`.

### Wave 0 Gaps
- [ ] `tests/test_corroboration.py` — covers LEARN-03 (distinct-device counting, dedup, all-types gating). Model on `tests/test_review_export.py` isolation + in-memory pattern.
- [ ] `tests/test_promote_gate.py` — covers LEARN-02 (eval-refusal on regression, rollback). Needs a temp SSOT copy + a deliberately FPR-regressing delta fixture.
- [ ] `tests/test_community_kanon.py` — covers LEARN-04/05 (k-threshold surfacing, no-raw-text, freshness).
- [ ] No framework install needed — plain-Python tests, stdlib only.

## Security Domain

> `security_enforcement: true`, `security_asvs_level: 1`, `security_block_on: high`. This phase IS a security boundary ("the learning loop becomes a poisoning-resistant security boundary" — ROADMAP), so the threat model is central and the planner will need a `<threat_model>`.

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control (in this repo) |
|---------------|---------|-----------------|
| V2 Authentication | yes | Device bearer token (`_auth`, `main.py:86`); the feed is intentionally unauthenticated + aggregate-only (like `/api/coverage`). |
| V3 Session Management | no | No sessions/cookies; header-token, stateless. |
| V4 Access Control | yes | Ownership gate `store.set_user_action(...)→bool` (`:381`) on report ingest; promote/rollback is offline-CLI-only (no HTTP authz surface). |
| V5 Input Validation | yes | Pydantic `max_length` on `ReportRequest.content/target/fraud_family` (`schema.py:137-142`); indicators are derived, not echoed. |
| V6 Cryptography | yes | Salted sha256 via `security.secret_salt()` (never hand-rolled); Fernet-at-rest for the ledger (`adaptive._save`). |
| V7 Error Handling & Logging | yes | Honest-or-nothing feed (never a fabricated number, `main.py:483` pattern); best-effort swallow on non-critical paths. |
| V11 Business Logic | yes | k=5 anti-automation corroboration; per-device dedup; human+eval promotion gate. |
| V13 API | yes | Per-IP rate limit on the public feed (`LIMITER`); aggregate-only responses. |

### Known Threat Patterns for {crowdsourced learning + public aggregate feed}

| Pattern | STRIDE | Standard Mitigation (in this phase) |
|---------|--------|---------------------|
| Model poisoning — craft/repeat reports to move a weight | Tampering | k=5 distinct-device corroboration on ALL indicator types; per-device dedup; `MAX_WEIGHT`/`adaptive:learned` caps; adaptive move is bounded + benign-guarded. |
| Sybil / coordinated burst — mint devices to fake distinct reporters | Spoofing | `REGISTER_LIMITER` 5/IP/10min (`security.py:199`) + `INGEST_LIMITER` 12/300s; human+eval SSOT promotion backstop; residual botnet risk documented (Pitfall 5). |
| Targeted false-positive — promote a real bank domain/phone to cause DANGERs | Tampering | Ownership gate (must own the verdict) + k=5 + specific-indicator gating (closes `adaptive.py:171` fast-path). |
| Aggregate/cache poisoning — inflate a trend with one spammer | Tampering | Count **distinct salted devices**, not reports; k≥5 surfacing threshold. |
| Privacy — a store dump reveals who reported what / message content | Information Disclosure | Salted one-way indicator hashes + salted reporter pseudonyms (never raw, D-10, test-enforced); Fernet-at-rest; feed is aggregate-only ≥k. |
| Promotion integrity — ship a detection change that blows the FPR budget | Tampering / DoS-of-trust | Eval harness is a hard gate the CLI obeys (rc≠0 → refuse + revert); versioned, auditable, git-reversible releases (D-01/D-02). |
| De-anonymization via small buckets | Information Disclosure | k=5 minimum ([CITED] k-anonymity), coarse `as_of` freshness (no exact per-reporter timing). |
| Auto-ship of unreviewed data | Elevation of Privilege | D-03 no-auto-ship; every promotion is an explicit human action through the offline CLI. |

## Sources

### Primary (HIGH confidence — read in-session, this repo)
- `backend/detection/adaptive.py` — `AdaptiveModel`, `pending`, `ingest_report` (corroboration gap at :171/:179), `observe` caps, `_indicators`, encrypted persistence, `active_campaigns` aggregate-only readout.
- `backend/detection/review_capture.py` — shipped `salted()`/`_salt()`, Phase-7-ready record fields (`reporter_pseudonym`, `indicator_hashes`, `cluster_id`, `capture_ts`), `scrub_recipient_pii`, `suggest_readonly`.
- `backend/main.py` — `/api/report:227` (ingest wiring :244), `/api/community:533-550` (delete target), `/api/coverage:438` + `/api/metrics:457` (patterns to mirror), `_auth:86`.
- `backend/security.py` — `secret_salt:91`, `LIMITER/REGISTER_LIMITER/INGEST_LIMITER:191/199/218` (Phase-7 handoff comment :210-218), Fernet.
- `tools/review_queue.py` — the offline operator CLI to extend (`confirm/export/_valid_families/main`).
- `tests/eval_harness.py` — `run()` 0/1 contract, budgets, `_reset_adaptive` (adaptive not eval-gated).
- `backend/detection/orchestrator.py` — `RULESET_VERSION`/`MODEL_VERSION` stamping, `should_alert` spam mute, `analyze(observe=)`.
- `backend/detection/_generated/calibration.py` + `tools/compile_detection.py` — `RULESET_VERSION="rs_"+sha256(parity)[:12]` (:1288), version rolls on recompile.
- `backend/detection/normalize.py` — `for_matching()` (template/structure skeleton source).
- `backend/store.py` — `read_review_queue/enqueue_review/set_user_action/purge_pending_for/has_training_consent`, `REVIEW_QUEUE_MAX`, encrypted `_read/_write`.
- `.github/workflows/ci.yml` — required `eval-harness` check (:52); drift gate (:91-125).
- `detection-data/README.md` + `indicators.yaml` — SSOT contract + candidate-delta target.
- `frontend/app.html` — `engineSection:754` feed consumer + i18n keys.
- `.planning/{REQUIREMENTS,ROADMAP,STATE}.md` + `07-CONTEXT.md` — requirement scope, success criteria, locked decisions.

### Secondary (MEDIUM confidence — cited external, cross-checked)
- Google Privacy Sandbox — k-anonymity (`developers.google.com/privacy-sandbox/.../k-anonymity`); ScienceDirect "K-Anonymity" topic overview; DualityTech k-anonymity explainer — k=5 as a standard adequate minimum; aggregation servers filter distinct-key counts below a k threshold.
- ACM CIKM 2017 "Sybil Defense in Crowdsourcing Platforms" (`dl.acm.org/doi/10.1145/3132847.3133039`); ACM SIGKDD 2020 "Truth Discovery against Strategic Sybil Attack" (`dl.acm.org/doi/10.1145/3394486.3403052`); "Defending against Sybil Devices in Crowdsourced Mapping" (`arxiv.org/abs/1508.00837`) — data-poisoning via Sybil identities + distinct-reporter/throttle defenses.

### Tertiary (LOW confidence — none load-bearing)
- Design sketches (template-hash derivation, ledger struct) are MEDIUM design recommendations grounded in existing repo patterns, flagged in the Assumptions Log; not asserted as verified fact.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH — every reused symbol was read in-session with file:line; zero new packages.
- Architecture: HIGH for the seams/wiring (code-verified); MEDIUM for the two design recommendations (ledger home A1, candidate-into-SSOT A2) which are grounded in code comments + repo patterns but not yet implemented.
- Pitfalls: HIGH — each is traced to a specific line (`adaptive.py:171/179`, `eval_harness.py:62`, `security.py:210`) or a cited external attack pattern.
- Security/threat model: HIGH — the repo already documents most mitigations; k=5 and Sybil framing are externally cited.

**Research date:** 2026-07-23
**Valid until:** ~2026-08-22 (30 days — stable; no fast-moving external dependency. The only volatility is the repo itself; re-verify line numbers if `adaptive.py`/`main.py`/`review_capture.py` change before planning.)
