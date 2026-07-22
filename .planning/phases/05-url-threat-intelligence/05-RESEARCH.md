# Phase 5: URL Threat Intelligence - Research

**Researched:** 2026-07-22
**Domain:** Threat-intelligence feed ingestion, Ed25519-signed bundles, RDAP domain-age, never-block cached signal fusion
**Confidence:** HIGH (licensing + APIs cited from official sources; integration read from live code)

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions
- **D-01:** **Bundle URLhaus + OpenPhish** (community) into the Ed25519-signed local cache. **Integrate Google Safe Browsing v5 as a SEPARATE cached, timed, off-critical-path LIVE-QUERY signal — NOT redistributed in the bundle** — because SB's terms restrict redistributing its data. Satisfies URL-01 (all three integrated) without breaking URL-05 (only the *bundled* feeds need a redistribution license).
- **D-02:** SB v5 needs a Google API key → treat it like the cloud-AI tier: **opt-in**; when the key is absent / over quota / timed out, the engine **degrades gracefully** (no SB signal) and never blocks the verdict.
- **D-03:** The **FastAPI server (Render)** runs the background refresh job: fetch feeds → normalize to a hashed cache → **Ed25519-sign a versioned bundle** → serve it **same-origin**. The consumer **verifies the signature before swap-in**.
- **D-04:** Signing **private key in a Render secret** (mirrors `FRAUDSAFE_SECRET`); **public key pinned** in the verifier. Use **`cryptography`'s Ed25519** primitives (already a runtime dep) — **no new crypto dependency**.
- **D-05:** A feed hit is **ONE weighted, NON-critical signal** with **weight < `critical_weight`** — a feed hit ALONE can never yield DANGER (URL-03). Exact weight is **fitted** like the other calibration values.
- **D-06:** **Exponential freshness decay** — full weight fresh, **half-life ~1–2 weeks**, dropped after **max age (~30–90 days)**. Params fitted in planning against the FPR budget (calibration.yaml SSOT discipline).
- **D-07:** A hit on a **shortener / CDN / shared-hosting** domain is **capped lower**; a **high-trust-domain allowlist** suppresses feed hits entirely (URL-03).
- **D-08:** **Phase-3 licensing discipline applies** (03-07 dropped SpamShield + Nazario for unclear commercial terms): **bundle only feeds whose license clearly permits cache + redistribute**; a **documented per-feed license summary is REQUIRED** (URL-05) or the feed is dropped/deferred. URLhaus (CC0) clears it; OpenPhish community + SB v5 exact terms are a **research must-confirm**.

### Claude's Discretion
- Exact decay params + feed-hit weight values (fitted in planning like calibration).
- Bundle format + versioning scheme; the refresh cadence.
- RDAP (`whodap`) details — timeout, cache TTL, age threshold, weight (URL-04) — technical, off the critical path with graceful fallback.

### Deferred Ideas (OUT OF SCOPE)
- None. (The full offline on-device parity engine that *consumes* these signed bundles is Phase 10.)
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| **URL-01** | Integrate ≥2 obtainable live URL feeds (URLhaus + OpenPhish) plus Google Safe Browsing v5, refreshed by a background job into a local hashed cache | Feed APIs + formats confirmed. **⚠ Licensing gate re-shapes this: OpenPhish community terms forbid commercial use + redistribution; Google Safe Browsing is non-commercial-only.** See Licensing Analysis — the compliant obtainable set is **URLhaus (bundled) + Google Web Risk Update API (cached live-query, the commercial-safe replacement for SB v5)**. OpenPhish must be dropped/deferred unless a commercial license is obtained. |
| **URL-02** | Ed25519-signed versioned bundles verified before swap-in; verdict path reads local cache, never blocks on a live fetch | Ed25519 sign/verify via `cryptography` confirmed; atomic-swap + in-memory frozenset lookup pattern documented (never-block). Web Risk Update API keeps a **local** hash-prefix DB → local O(1) lookup, no network on hot path. |
| **URL-03** | Feed hit = one weighted signal with freshness decay + high-trust allowlist; a hit alone on a shortener/CDN/shared host never DANGERs | Enforced structurally: `feed_weight < critical_weight` (asserted at import, mirrors `struct:prize_call_to_claim` 0.33 < 0.37); shared-host cap + allowlist applied before the Signal is emitted. |
| **URL-04** | RDAP domain-age via `whodap`, cached, off the critical path, with timeout + graceful fallback | `whodap` 0.1.16 verified on PyPI + API inspected. **Critical finding: `.il` has NO RDAP server in the IANA bootstrap** — fallback is the *common* case for the Israeli audience, not an edge case. |
| **URL-05** | Each integrated feed has a documented license summary confirming caching/redistribution/attribution terms | Licensing Analysis section provides the per-feed summaries; the planner writes these into `NOTICE` + a `detection-data/LANDSCAPE.md`-style block (the 03-07 precedent). |
</phase_requirements>

## Summary

This phase adds a live URL threat-intelligence layer beside the existing offline `url_intel.py`: real feeds contribute a **weighted, freshness-decayed, sub-critical** signal read from a **signed local cache** that never blocks the verdict, plus an **RDAP domain-age** signal off the critical path. The technical building blocks are low-risk and mostly already in the tree: **Ed25519 signing** uses the existing `cryptography` dep exactly as CONTEXT locked; **`whodap`** is the only genuinely new pip dependency (16 KB, MIT) and its transitive `httpx` is **already present** via `anthropic`; the cache, hashing, refresh job, and atomic swap are **stdlib-only** (hashlib, threading, os.replace) with no new scheduler.

**The load-bearing finding is licensing, and it is worse than the handoff assumed — exactly the D-08 must-confirm.** FraudSafe is an explicitly for-profit product (the `NOTICE` file says so twice; it is the same reason Phase 3 dropped SpamShield + Nazario). Against that fact: (1) **OpenPhish's community Terms of Use prohibit both commercial use AND redistribution** — it fails the D-08 gate on two counts and must be dropped or deferred pending a written commercial license; (2) **Google Safe Browsing is "for non-commercial use only"** — its commercial-safe equivalent is **Google Web Risk**, whose **Update API is free with unlimited use** and maintains a **local hash-prefix database** that fits the never-block contract better than SB's live lookup; (3) **URLhaus data is CC0** (redistributable — clears the gate) but now requires a **free Auth-Key** and carries a commercial-subscription caveat for for-profit fetch volume. These are D-08's own "drop the feed or document the license" discipline firing on the exact feeds the user flagged as must-confirm — surfacing them is the research deliverable, and reconciling the locked product names (OpenPhish, SB v5) against them is a discuss-phase decision.

**Primary recommendation:** Bundle **URLhaus only** (CC0) as the Ed25519-signed redistributable cache; integrate **Google Web Risk Update API** (free, commercial-OK, local hash-prefix DB) as the opt-in cached live-query signal in place of Safe Browsing v5; **drop/defer OpenPhish** unless a commercial+redistribution license is secured; add `whodap` RDAP domain-age off-path with a `WhodapError`-catching graceful fallback that treats `.il` (no RDAP) as the normal no-signal case.

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Feed fetch + normalize + hash | Backend background job (Render) | — | D-03: never on the verdict path; needs the Auth-Key/API-key secrets |
| Ed25519 sign the bundle | Backend background job | — | Private key lives in a Render secret (D-04); signing is a server-only trust operation |
| Serve the signed bundle | Backend (same-origin static) | CDN (Phase 10) | D-03 same-origin; on-device sync is Phase 10 (OFFLINE-03) |
| Verify signature + swap-in | Backend verdict host (now) | On-device engine (Phase 10) | D-03: verify-before-swap; public key pinned in the verifier |
| Web Risk local hash-prefix DB maintenance | Backend background job | — | `threatLists.computeDiff` is a periodic diff, not a hot-path call |
| Feed-cache lookup (URLhaus + Web Risk local DB) | Backend verdict path | — | O(1) in-memory set / prefix match — **no network, never blocks** (URL-02) |
| RDAP domain-age lookup | Backend, **off** critical path | — | Network call → cached + timed + graceful fallback (URL-04); must never block |
| Feed-hit signal fusion | Backend orchestrator/engine | — | One sub-critical `Signal` fused by the existing noisy-OR |
| Freshness-decay + host-cap + allowlist | Backend `feed_intel` module | — | Computed before the Signal is emitted, so the weight is already bounded |

## Standard Stack

### Core
| Library | Version | Purpose | Why Standard |
|---------|---------|---------|--------------|
| `cryptography` | 49.0.0 (**already pinned**) | Ed25519 sign (server) + verify (client) | D-04: no new crypto dep; `cryptography.hazmat.primitives.asymmetric.ed25519` is the canonical Python Ed25519 [VERIFIED: cryptography.io] |
| `whodap` | 0.1.16 | RDAP domain-age lookup (URL-04) | CONTEXT-named; MIT; thin wrapper over the IANA RDAP bootstrap; sync + async APIs [ASSUMED — slopcheck unavailable this session; see audit] |
| `httpx` | 0.28.1 (**already present via `anthropic`**) | HTTP client for feed fetch + Web Risk REST + whodap's transport | Already in the tree (`anthropic` requires `httpx<1,>=0.25.0`); `whodap` requires `httpx>=0.28.1` — satisfied, no new HTTP stack [VERIFIED: pip metadata] |

### Supporting (stdlib — no install)
| Module | Purpose | When to Use |
|--------|---------|-------------|
| `hashlib` | SHA-256 of canonicalized URLs/hosts; 4-byte hash prefixes | Building + querying the hashed cache |
| `urllib.parse` | URL canonicalization (reuse `url_intel._host` / `_registrable`) | Normalize before hashing; keep parity with the offline layer |
| `threading` + `time` | Daemon refresh loop; reuse the `store.py` `RLock` idiom | Background refresh job (D-03) — **no APScheduler/celery** |
| `os.replace` | Atomic bundle swap (write temp → replace) | URL-02 crash-safe swap-in |
| `math` | `exp()` exponential decay | D-06 freshness decay |
| `json` / `base64` | Bundle manifest + detached-signature encoding | Versioned bundle format |

### Alternatives Considered
| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| Google **Web Risk** REST via `httpx` | `google-cloud-webrisk` SDK | SDK drags in `grpcio` + `protobuf` + `google-api-core` — a heavy transitive tree on a pip-audited runtime. **Use the REST endpoints with a plain API key via `httpx`** (already present). |
| `whodap` | Hand-rolled RDAP over `httpx` | Hand-rolling the IANA bootstrap (which RDAP server serves which TLD), response traversal, and error taxonomy is exactly the Don't-Hand-Roll trap. Keep `whodap` (also CONTEXT-locked). |
| Daemon-thread refresh | FastAPI `startup` + asyncio task | Handlers are sync `def`; a daemon thread matches the existing `threading.RLock` store idiom and avoids mixing an event loop into a sync codebase. Either works; thread is the smaller change. |
| Detached-signature JSON bundle | `python-jose` / JWS / sigstore | New dependency for a problem `cryptography` + a canonical-bytes discipline already solve (mirrors the calibration/parity SSOT). Don't add one. |

**Installation:**
```bash
py -m pip install whodap==0.1.16      # the ONLY new runtime dep; httpx already satisfied via anthropic
```

**Version verification:** `whodap` 0.1.16 confirmed on PyPI (`pip index versions whodap` → 0.1.16 latest; MIT; `Requires-Python >=3.10,<4`; `Requires-Dist: httpx>=0.28.1`). `httpx` 0.28.1 already installed (transitive of `anthropic==0.112.0`). `cryptography` 49.0.0 already pinned. No version drift.

## Package Legitimacy Audit

> slopcheck could not run in this session (installed into the 3.12 pip; local default is the `py`→3.14 launcher, where the module is absent). **Per protocol, every package below is tagged `[ASSUMED]` and the planner MUST gate the `whodap` install behind a `checkpoint:human-verify` task** that runs slopcheck + the repo's fail-closed `pip-audit` gate (GATE-04) before the pin lands in `requirements.txt`.

| Package | Registry | Age | Downloads | Source Repo | slopcheck | Disposition |
|---------|----------|-----|-----------|-------------|-----------|-------------|
| `whodap` | PyPI | est. ~4 yrs (0.1.0→0.1.16) | moderate (niche RDAP util) | github.com/pogzyb/whodap (MIT, in wheel METADATA) | not run | **Approved pending checkpoint** — verify slopcheck + pip-audit clean before pinning |
| `httpx` | PyPI | mature | very high | github.com/encode/httpx | not run | Already present (anthropic dep) — no new install |
| `cryptography` | PyPI | mature | very high | github.com/pyca/cryptography | n/a | Already pinned 49.0.0 |

**Packages removed due to slopcheck [SLOP] verdict:** none.
**Packages flagged suspicious [SUS]:** none — but slopcheck did not run, so `whodap` carries the `[ASSUMED]` gate.

**Verification the checkpoint must perform before pinning `whodap`:**
```bash
py -m pip install slopcheck && py -m slopcheck check whodap    # or: pipx run slopcheck
py -m pip_audit -r requirements.txt                            # fail-closed on HIGH/CRITICAL/UNKNOWN (GATE-04)
```
`whodap` has no `postinstall`/build scripts (pure-Python wheel), and its only runtime dep (`httpx`) is already in the audited tree, so the new audit surface is `whodap` itself.

## Licensing Analysis (URL-05 hard gate — highest-risk finding)

> This is the D-08 must-confirm. FraudSafe is a **for-profit product** — stated explicitly in `NOTICE` ("FraudSafe is a for-profit product") and the reason Phase 3 dropped SpamShield + Nazario. Every feed below is judged against *that* fact.

| Feed | Data license | Commercial use | Redistribution (bundle) | D-08 verdict |
|------|--------------|----------------|-------------------------|--------------|
| **URLhaus** | **CC0** (public domain) [VERIFIED: cross-checked search + historical FAQ] | Fetch access "**may require a paid subscription**" for commercial/for-profit volume; needs a **free Auth-Key** [CITED: urlhaus.abuse.ch/api/] | **Permitted** — CC0 data is redistributable; clients get FraudSafe's bundle, never hit abuse.ch | ✅ **BUNDLE** (with an Auth-Key secret + a fair-use/commercial-tier confirmation) |
| **OpenPhish community** | No open license; governed by Terms of Use | **Prohibited**: "not to use any part of the Services for any commercial purposes without the prior written consent of OpenPhish" [CITED: openphish.com/terms] | **Prohibited**: "not to license, sell, rent, lease, transfer, assign, distribute, display, disclose, create derivative works or otherwise make all or any portion of the information … available to any third party" [CITED: openphish.com/terms] | ❌ **DROP / DEFER** — fails on commercial AND redistribution; same class as SpamShield/Nazario |
| **Google Safe Browsing v5** | Google data; not redistributable | **"The Safe Browsing API is for non-commercial use only"** [CITED: developers.google.com/safe-browsing/reference] | Prohibited (Google data) | ❌ **Non-compliant for a for-profit product** → replace with Web Risk |
| **Google Web Risk (Update API)** | Google data; not redistributable | **Commercial-OK**; `threatLists.computeDiff` (Update API) is **free, unlimited** [CITED: cloud.google.com/web-risk pricing] | Prohibited (Google data → do NOT bundle; cached local hash-prefix DB only) | ✅ **INTEGRATE as the cached live-query signal** (the D-01 "integrate SB but don't bundle" role, via the commercial-safe provider) |

**What this means for the locked decisions (a discuss-phase reconciliation, not a research override):**

1. **OpenPhish (D-01, URL-01):** Under its current Terms, a for-profit product may neither use nor redistribute the community feed. D-08 explicitly says such a feed is "dropped/deferred." **Recommend: bundle URLhaus only.** URL-01's "≥2 obtainable live feeds" is still met by **URLhaus + Web Risk** (two independent providers). Options if OpenPhish coverage is wanted: (a) obtain written commercial+redistribution consent from OpenPhish (a business action); (b) substitute another openly-licensed phishing source; (c) accept URLhaus + Web Risk as the two feeds. PhishTank is already out-of-scope (registration closed since 2020) per REQUIREMENTS.

2. **Safe Browsing v5 (D-01, D-02):** SB's non-commercial restriction makes it non-compliant for this product. **Web Risk is the drop-in commercial equivalent** and its Update API is *free and unlimited*, keeps a **local** hash-prefix database (better for URL-02 never-block than SB's live lookup), and reuses D-02's opt-in-key + graceful-degrade model unchanged (Web Risk needs a GCP API key exactly like SB needed one, exactly like the cloud-AI tier needs `ANTHROPIC_API_KEY`). The only change is the provider name and endpoint host.

3. **URLhaus (D-08):** The CC0 *data* is redistributable, but the current abuse.ch API page no longer prominently states CC0 and adds an Auth-Key mandate plus a commercial-subscription caveat. For URL-05, capture the CC0 statement from an authoritative source and **confirm whether FraudSafe's server-side fetch volume qualifies for the free Auth-Key fair-use tier or needs abuse.ch's commercial subscription** (an ops/business confirmation, not a redistribution blocker).

## Architecture Patterns

### System Architecture Diagram

```
  ┌─────────────────────── BACKGROUND (Render server, off the verdict path) ──────────────────────┐
  │                                                                                                │
  │  refresh loop (daemon thread, every N h)                                                       │
  │    │                                                                                           │
  │    ├─► fetch URLhaus feed  ──(Auth-Key secret)──► normalize+canonicalize ─► sha256 set         │
  │    │                                                     │                                      │
  │    ├─► Web Risk computeDiff ─(API-key secret)──► local hash-prefix DB (newVersionToken saved)  │
  │    │                                                     │                                      │
  │    ▼                                                     ▼                                      │
  │  build versioned bundle {manifest, url_hashes}  ─► Ed25519 sign (PRIVATE key secret)           │
  │    │                                                                                           │
  │    ▼   os.replace(tmp → bundle.json + bundle.sig)   [ATOMIC]                                    │
  └────┼───────────────────────────────────────────────────────────────────────────────────────────┘
       │
       ▼  (on refresh / startup)
  verify Ed25519 sig against PINNED public key ──✗──► keep last-good bundle + staleness note
       │ ✓
       ▼
  load into in-memory FROZENSET singleton  (FEEDS.cache)   ◄── swap is a single reference assign
       ▲
       │  O(1) membership — NO file read, NO network
  ┌────┴──────────────────── VERDICT PATH (/api/analyze) ─────────────────────────────────────────┐
  │  engine.analyze(text)                                                                          │
  │    ├─ url_intel.analyze_text_urls(text)   (offline heuristics, unchanged)                      │
  │    ├─ feed_intel.signal(text)  ─► for each URL: canonicalize → hash → FEEDS.cache lookup       │
  │    │        hit? → decay(age)·host_cap·allowlist → Signal(weight < critical_weight)            │
  │    │        Web Risk: local prefix match → sub-critical Signal (hashes.search OFF hot path)    │
  │    └─ (RDAP domain-age is NOT here — see off-path box)                                          │
  │  orchestrator: noisy-OR fuse → feed hit alone ⇒ ≤ CAUTION (never DANGER); + rule ⇒ DANGER      │
  └───────────────────────────────────────────────────────────────────────────────────────────────┘

  ┌──────────── OFF-CRITICAL-PATH (RDAP, cached + timed) ─────────────┐
  │  whodap.aio_lookup_domain(host, timeout) → events[].eventDate     │
  │    cache result (TTL); hard httpx timeout; except WhodapError → [] │
  │    .il / .io / .de have NO RDAP → NotFoundError → no signal (norm) │
  └───────────────────────────────────────────────────────────────────┘
```

### Recommended Project Structure
```
backend/detection/
├── feed_intel.py        # NEW: FEEDS singleton (verified cache) + signal(text)->[Signal]; decay/cap/allowlist
├── rdap_intel.py        # NEW: whodap domain-age, cached+timed, graceful fallback (or fold into feed_intel)
backend/
├── feeds/               # NEW module for the refresh job (fetch/normalize/sign/serve), imported by main startup
tools/
├── feed_keys.py         # NEW: Ed25519 keygen helper (emit private→secret, public→pin) — dev/ops only
detection-data/
├── calibration.yaml     # EXTEND: feed_weight, feed_half_life_days, feed_max_age_days, feed_sharedhost_cap (fitted)
├── schema/calibration.schema.json  # EXTEND: new fitted keys (additionalProperties:false forces declaration)
├── indicators.yaml      # EXTEND: shared_hosts list + high_trust_allowlist (DATA, reaches JS engine too)
NOTICE                   # EXTEND: per-feed license summaries (URL-05)
```

### Pattern 1: Feed-hit is a sub-critical, decayed, capped Signal
**What:** One `Signal` whose weight is already bounded below `critical_weight` before it is emitted, so URL-03 holds by construction (not by a downstream check).
**When to use:** Every feed cache hit.
**Example:**
```python
# backend/detection/feed_intel.py  (weight-bounds mirror struct:prize_call_to_claim in engine.py:298)
from ._generated.calibration import CALIBRATION
_FEED_WEIGHT = CALIBRATION["feed_weight"]                 # fitted, e.g. 0.30
assert _FEED_WEIGHT < CALIBRATION["critical_weight"], \
    "feed hit must stay below the critical floor (URL-03: never DANGER alone)"

def _decay(age_days: float) -> float:
    hl, mx = CALIBRATION["feed_half_life_days"], CALIBRATION["feed_max_age_days"]
    if age_days >= mx:
        return 0.0
    return 0.5 ** (age_days / hl)                          # exponential half-life (D-06)

def _effective_weight(age_days: float, host: str) -> float:
    w = _FEED_WEIGHT * _decay(age_days)
    if _is_shared_host(host):                              # D-07: shortener/CDN/shared host
        w *= CALIBRATION["feed_sharedhost_cap"]            # fitted extra discount, e.g. 0.5
    return w
```

### Pattern 2: Ed25519 detached-signature versioned bundle + verify-before-swap
**What:** A canonical-bytes JSON bundle + a detached Ed25519 signature; the consumer verifies against a pinned public key before the atomic swap. Mirrors the calibration/parity SSOT canonical-serialization discipline.
**When to use:** Building (server) and loading (client) the bundle.
**Example:**
```python
# SERVER (background job) — sign
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import base64, json, os
sk = Ed25519PrivateKey.from_private_bytes(base64.b64decode(os.environ["FEED_SIGNING_KEY"]))  # Render secret
canon = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()                  # canonical bytes
sig = sk.sign(canon)                                                                          # 64-byte detached sig
# atomic write: tmp → os.replace
os.replace(tmp_json, BUNDLE); os.replace(tmp_sig, BUNDLE_SIG)

# CLIENT (verdict host now; on-device engine in Phase 10) — verify BEFORE swap
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
PUB = Ed25519PublicKey.from_public_bytes(base64.b64decode(_PINNED_PUBKEY_B64))   # pinned constant (D-04)
try:
    PUB.verify(sig, canon)
    if new_bundle["version"] <= FEEDS.version:            # OFFLINE-03 precedent: refuse downgrade
        return                                            # keep current; ignore replay/rollback
    FEEDS.swap(new_bundle)                                # single reference assign = atomic swap-in
except InvalidSignature:
    pass                                                  # keep last-good bundle; never swap an unverified one
```
[VERIFIED: cryptography.io — `sign()` / `verify()` raise `InvalidSignature`; `from_private_bytes`/`from_public_bytes` are the raw-32-byte loaders]

### Pattern 3: Never-block refresh (daemon thread + in-memory singleton)
**What:** A daemon thread refreshes on a cadence and swaps a module singleton; the verdict path only ever reads the singleton. No request ever triggers a fetch.
**When to use:** The D-03 refresh job.
**Example:**
```python
# backend/feeds/__init__.py
class _Feeds:
    def __init__(self): self.cache = frozenset(); self.version = 0; self.built_at = 0.0
    def swap(self, bundle):                                # called only after signature verify
        self.cache = frozenset(bundle["url_hashes"]); self.version = bundle["version"]; self.built_at = bundle["built_at"]
FEEDS = _Feeds()

def _refresh_loop():
    while True:
        try: _build_verify_swap()                         # fetch→sign(server)→verify→FEEDS.swap
        except Exception: pass                             # never crash the loop
        time.sleep(REFRESH_SECONDS)

# main.py startup: threading.Thread(target=_refresh_loop, daemon=True).start()
```

### Pattern 4: RDAP domain-age off-path with graceful fallback (URL-04)
**What:** A cached, hard-timed `whodap` lookup that returns `[]` on any failure — including the *normal* `.il` no-RDAP case.
**Example:**
```python
import whodap
from whodap.errors import WhodapError
async def _domain_age_signal(host: str) -> list[Signal]:
    if host in _rdap_cache:                                # TTL cache — off the hot path anyway
        created = _rdap_cache[host]
    else:
        try:
            r = await whodap.aio_lookup_domain(*_split(host), httpx_client=httpx.AsyncClient(timeout=RDAP_TIMEOUT))
            created = _first_registration_event(r)         # r.events[].eventDate (eventAction == "registration")
        except WhodapError:                                # NotFoundError (no RDAP for .il/.io/.de), RateLimitError, BadStatusCode…
            created = None
        _rdap_cache[host] = created
    if created and _age_days(created) <= CALIBRATION["rdap_young_days"]:
        return [Signal(detector="rdap:young_domain", weight=CALIBRATION["rdap_weight"], text_en=..., text_he=...)]
    return []
```
[VERIFIED: whodap 0.1.16 — top-level `aio_lookup_domain`/`lookup_domain`; `whodap.errors.WhodapError` is the base of `NotFoundError`, `RateLimitError`, `BadStatusCode`, `MalformedQueryError`, `RDAPConformanceException`; response traversal via `SimpleNamespace` (`r.events[i].eventDate`)]

### Anti-Patterns to Avoid
- **Fetching a feed on the `/api/analyze` path.** Blows the latency budget and is explicitly out-of-scope (REQUIREMENTS "Live per-request feed/LLM fetch on the verdict path"). The path reads the in-memory singleton only.
- **Swapping the cache before verifying the signature.** Defeats URL-02. Verify → downgrade-check → then swap.
- **Bundling Google/OpenPhish data.** Their terms forbid redistribution; only URLhaus (CC0) may be bundled.
- **Hard-coding the feed weight / decay constants in code.** Violates the calibration.yaml SSOT + drift-gate discipline (D-06). They live under `fitted:` in `calibration.yaml`.
- **Letting a feed hit floor DANGER on its own.** URL-03. The weight stays `< critical_weight`, asserted at import (the `struct:prize_call_to_claim` precedent).
- **Using `google-cloud-webrisk` on the runtime path.** Pulls grpc/protobuf into a pip-audited tree; use the REST endpoints via the already-present `httpx`.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Ed25519 sign/verify | Custom curve/EdDSA code | `cryptography` Ed25519 (present) | Constant-time, audited, `InvalidSignature` semantics; D-04 mandates it |
| RDAP bootstrap + parsing | Manual IANA-bootstrap + JSON traversal | `whodap` | Which-RDAP-server-for-which-TLD, response shape, and error taxonomy are real complexity |
| URL canonicalization | New normalizer | Reuse `url_intel._host` / `_registrable` / `token_pattern` | Parity with the offline layer + the ccSLD/PSL handling already solved (`_CCSLD`) |
| Web Risk hash-prefix protocol | Reimplement diff/cache | Web Risk **Update API** (`threatLists.computeDiff` + `hashes.search`) | Google maintains the diff/expiry semantics; free + unlimited |
| Bundle integrity format | Custom TLV/binary + MAC | Canonical JSON + detached Ed25519 sig | The calibration/parity SSOT already proves canonical-bytes+hash discipline; no new format lib |
| Background scheduling | APScheduler/celery/redis | `threading` daemon + `time.sleep` | Single uvicorn process; matches the existing `store.py` RLock idiom; zero new deps |

**Key insight:** Every hard part here is either already in the tree (`cryptography`, `httpx`, the `url_intel` canonicalizer, the calibration SSOT + drift gate) or a one-line stdlib pattern. The single new dependency (`whodap`) exists precisely because RDAP bootstrap is the kind of thing you must not hand-roll.

## Common Pitfalls

### Pitfall 1: Assuming OpenPhish/SB are usable because the handoff named them
**What goes wrong:** Planning tasks around bundling OpenPhish and querying Safe Browsing, then discovering at ship time that both violate their terms for a for-profit product.
**Why it happens:** The handoff pre-dated the license check; the terms are on separate pages, not the feed/API front page.
**How to avoid:** Treat the Licensing Analysis as a gate *before* writing feed tasks. Bundle URLhaus only; use Web Risk for the Google signal; get an explicit user decision on OpenPhish.
**Warning signs:** A plan task that writes OpenPhish URLs into the redistributed bundle, or calls `safebrowsing.googleapis.com` from a for-profit product.

### Pitfall 2: RDAP "graceful fallback" tested only on gTLDs
**What goes wrong:** Domain-age works in tests (all `.com`/`.xyz`) but silently returns nothing for the entire Israeli user base — and if not wrapped, *raises* on `.il`.
**Why it happens:** **`.il`, `.io`, and `.de` have no RDAP server in the IANA bootstrap** (verified against `data.iana.org/rdap/dns.json`, 589 service groups). whodap raises `NotFoundError` for them.
**How to avoid:** Catch `whodap.errors.WhodapError` (the base) → `[]`. Add a `.il` case to the test suite asserting no-signal + no-raise. Note that the phishing-relevant suspicious TLDs (`xyz`, `top`, `click`, `link`, `live`, `info`) **do** have RDAP — so the young-domain signal still fires where it matters most.
**Warning signs:** An unhandled exception on a Hebrew case; a domain-age test set with no ccTLD.

### Pitfall 3: The verdict path reads the bundle file (or re-verifies) per request
**What goes wrong:** Latency regression + disk I/O on the hot path; or a torn read during a refresh write.
**Why it happens:** Reading `bundle.json` in `feed_intel.signal()` instead of the pre-loaded singleton.
**How to avoid:** Verify + parse once at swap-in into a `frozenset`; the request path does `hash in FEEDS.cache`. Swap = one reference assign (atomic in CPython).
**Warning signs:** `open(BUNDLE)` or `PUB.verify(...)` inside `signal()`.

### Pitfall 4: Feed-weight fitted against a corpus that has no feed hits
**What goes wrong:** Trying to "fit" `feed_weight` on `tests/corpus.py`, which is static message text with no live-cache membership — the fit is vacuous.
**Why it happens:** The corpus can't exercise a live cache; feed hits depend on runtime URL membership.
**How to avoid:** Follow the **`danger_t`/`alert_floor` precedent** (03-08): the value is **non-identifiable from the corpus**, so it is set by the *design bound* (`< critical_weight`) and the feed's own freshness half-life, then **verified** to hold the FPR budget on synthetic feed-hit cases + the real benign-URL corpus. Record it in `calibration.yaml` with `method: "principled bound (< critical_weight), budget-verified; non-identifiable from static corpus"`. Drift-gate it like the others.
**Warning signs:** A fit script claiming to optimize `feed_weight` against `all_cases()` with 0 feed hits present.

### Pitfall 5: URLhaus refresh silently dies when the Auth-Key is absent/rate-limited
**What goes wrong:** The bundle never updates; users get stale or empty threat coverage with no signal.
**Why it happens:** abuse.ch now mandates a per-request Auth-Key; a missing/expired key or a fair-use throttle 4xxs the fetch.
**How to avoid:** Mirror the cloud-AI opt-in: if `URLHAUS_AUTH_KEY` is absent → skip the URLhaus refresh, keep the last-good signed bundle, surface a staleness age. Treat 429s with backoff. The signature/verify path is unaffected (it re-serves the last-good bundle).
**Warning signs:** Refresh code that assumes an anonymous download URL still works.

### Pitfall 6: Web Risk prefix collision treated as a confirmed hit on the hot path
**What goes wrong:** Either a false DANGER from an unconfirmed 4-byte prefix collision, or a blocking `hashes.search` network call on the verdict path.
**Why it happens:** The Update API's local DB stores 4-byte *prefixes*; a match needs a `hashes.search` confirmation for the full hash.
**How to avoid:** A local prefix match emits the **sub-critical** feed signal immediately (never DANGER alone, so a rare false collision costs at most a corroboration-needing CAUTION); do the `hashes.search` confirmation **off the hot path** (background upgrade) or skip it. Never call `hashes.search` synchronously in `signal()`.
**Warning signs:** `httpx.post(".../hashes:search")` inside the verdict path.

## Code Examples

### URL → canonical hash for the cache (reuse the offline canonicalizer)
```python
import hashlib
from .url_intel import _host, _registrable          # parity with the offline layer + ccSLD handling
def _url_hashes(url: str) -> tuple[str, str]:
    host = _host(url)                                 # lowercased, validated host or ""
    reg  = _registrable(host.split(".")) if host else ""
    full = hashlib.sha256(_canonical(url).encode()).hexdigest()      # exact-URL hash (URLhaus lists URLs)
    reghash = hashlib.sha256(reg.encode()).hexdigest() if reg else "" # registrable-domain hash (campaign catch)
    return full, reghash
```

### Web Risk local hash-prefix check (REST via httpx; no SDK)
```python
# BACKGROUND: maintain the local DB
# GET https://webrisk.googleapis.com/v1/threatLists:computeDiff
#     ?threatType=SOCIAL_ENGINEERING&versionToken=<saved>&constraints.maxDiffEntries=1048576&key=<API_KEY>
# → apply DIFF/RESET to the local prefix set; persist responseType + newVersionToken + recommendedNextDiff
# VERDICT PATH: local only
prefix = hashlib.sha256(_canonical(url).encode()).digest()[:4]
if prefix in WEBRISK.prefixes:                        # O(1), no network
    signals.append(Signal(detector="feed:webrisk", weight=_effective_weight(0.0, host), text_en=..., text_he=...))
    # hashes.search confirmation happens OFF the hot path (background), never here
```
[CITED: cloud.google.com/web-risk/docs/update-api — `computeDiff` returns DIFF/RESET + `newVersionToken` + `recommendedNextDiff`; threat types MALWARE / SOCIAL_ENGINEERING / UNWANTED_SOFTWARE; local check then `hashes.search` on collision; Update API free/unlimited]

### Extracting the RDAP registration date
```python
def _first_registration_event(resp) -> "datetime | None":
    for ev in getattr(resp, "events", []) or []:
        if getattr(ev, "eventAction", "") == "registration":
            return _parse(ev.eventDate)               # e.g. "2008-08-18 13:19:55"
    return None
```

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| Safe Browsing **v4** Update/Lookup ("allow-by-default") | Safe Browsing **v5** "check-by-default" + Global Cache; `hashes.search`/`hashLists` | v5 GA (2024–25) | v5 is the current SB; but SB (any version) is **non-commercial-only** — for-profit → Web Risk |
| SB API for everyone | **Web Risk** = the commercial tier of the same tech; Update API free+unlimited | Web Risk GA | The compliant Google signal for a for-profit product |
| abuse.ch feeds anonymous | **Auth-Key mandatory** (free registration at `auth.abuse.ch`); commercial-subscription caveat | post-Spamhaus acquisition (~2024) | The URLhaus refresh needs a key secret; confirm the commercial fair-use boundary |
| WHOIS domain-age | **RDAP** (structured JSON, `whodap`) | RDAP is the modern replacement | Cleaner parsing — but **ccTLD coverage is incomplete** (no `.il`/`.io`/`.de`) |

**Deprecated/outdated:**
- **Google Safe Browsing for a commercial product** — replaced by Web Risk. Do not integrate SB.
- **Anonymous URLhaus downloads** — replaced by Auth-Key-gated endpoints (`urlhaus-api.abuse.ch/v2/files/exports/<AUTH-KEY>/...`, `datalake.abuse.ch/urlhaus/{hourly,daily}/`).

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | URLhaus data is CC0 and therefore redistributable in the bundle | Licensing | If CC0 was revoked post-acquisition, the *only* bundle-eligible feed is lost → capture the exact current license page for URL-05 before relying on it |
| A2 | Web Risk is the right commercial-safe substitute for SB v5, and its Update API stays free/unlimited | Licensing/Stack | Pricing/tier change would alter the opt-in cost model; free tier confirmed today |
| A3 | Server-side URLhaus fetch qualifies for the free Auth-Key fair-use tier (vs needing abuse.ch's commercial subscription) | Licensing | A commercial subscription requirement is an ops cost + a business decision |
| A4 | `whodap` 0.1.16 is legitimate + audit-clean (slopcheck could not run) | Package Audit | A supply-chain issue → gated behind the checkpoint + pip-audit before pinning |
| A5 | Feed CSV columns (URLhaus: `id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter`) match the current export | Code Examples | A format change breaks the parser; verify against a live sample at build time |
| A6 | Reconciling OpenPhish-drop and SB→Web-Risk against the locked D-01 product names is acceptable to the user | Licensing | These modify products named in a locked decision — **requires discuss-phase confirmation** |
| A7 | The feed weight/decay are non-identifiable from the static corpus and set by principled bound + budget-verification (the danger_t/alert_floor precedent) | Pitfall 4 / Validation | If a labeled feed-hit corpus is expected instead, the fitting task changes |

**These assumptions are why the plan needs a licensing/decision checkpoint before feed-integration tasks.**

## Open Questions

> **All four resolved 2026-07-22** — Q1/Q2 by the CONTEXT feed revision (commit `f79b8a6`), Q3 as an
> ops follow-up, Q4 at plan time. Retained with their resolutions for provenance.

1. **OpenPhish: drop, defer, or license?** **(RESOLVED — DROPPED)**
   - Known: community Terms forbid commercial use + redistribution (quoted).
   - Unclear: whether the user will pursue a written OpenPhish commercial license, substitute another feed, or accept URLhaus + Web Risk as the two feeds.
   - Recommendation: **default to drop/defer**; URL-01 is still satisfied by URLhaus + Web Risk. Surface in discuss-phase.
   - **Resolution:** the CONTEXT revision (D-01/D-08) **DROPPED OpenPhish** on for-profit licensing grounds; URL-01 is met by URLhaus (bundled) + Web Risk (live-query). Recorded in `NOTICE` (05-03).

2. **Safe Browsing v5 → Web Risk swap approved?** **(RESOLVED — SWAPPED to Web Risk)**
   - Known: SB is non-commercial-only; Web Risk Update API is free + commercial-OK + local-DB (better never-block).
   - Recommendation: **swap to Web Risk**, keep D-02's opt-in-key + graceful-degrade shape unchanged.
   - **Resolution:** the CONTEXT revision (D-01) **swapped Safe Browsing → Google Web Risk**; D-02's opt-in-key + graceful-degrade shape is unchanged. Recorded in `NOTICE` (05-03).

3. **URLhaus commercial fair-use boundary.** **(RESOLVED — ops follow-up, not a blocker)**
   - Known: CC0 data + free Auth-Key, but "commercial/for-profit needs *may require* a paid subscription."
   - Recommendation: confirm the server-side fetch volume against abuse.ch fair-use before launch; the *redistribution* right (CC0) is unaffected either way.
   - **Resolution:** the free-tier fetch-volume confirmation is an **ops/business follow-up**, tracked as the `URLHAUS_AUTH_KEY` user-setup in 05-03/05-05; the CC0 **redistribution** right (the bundle-eligibility gate) is unaffected either way, so this does not block the phase.

4. **Feed-hit lookup granularity: exact-URL vs registrable-host.** **(RESOLVED — exact-URL-only this phase)**
   - URLhaus lists specific URLs; matching only the exact URL misses the campaign, matching the whole host over-flags shared hosts.
   - Recommendation: hash both; the **host-level** hit gets the shared-host cap / allowlist treatment (D-07), the **exact-URL** hit gets full (still sub-critical) weight.
   - **Resolution:** this phase hashes the **exact canonical URL only** (URLhaus lists exact URLs, so exact-match is the correct primary behavior). Registrable-host cache hashing (the "hash both" campaign-catch) is a **deliberate deferred simplification** — the host/registrable values are still computed, but used **only** for the D-07 shared-host cap + high-trust allowlist, not as a second cache key. Documented in 05-04's `feed_intel` docstring; a future phase may add the registrable-host hash if campaign-level catching is wanted.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| `cryptography` (Ed25519) | Bundle sign/verify (URL-02) | ✓ | 49.0.0 | — (hard dep; already fails-closed at startup per BACKEND-06 pattern) |
| `httpx` | Feed fetch, Web Risk REST, whodap transport | ✓ | 0.28.1 | — (present via `anthropic`) |
| `whodap` | RDAP domain-age (URL-04) | ✗ (install) | 0.1.16 (PyPI) | Skip domain-age signal if absent — engine still runs |
| URLhaus Auth-Key | URLhaus refresh | ✗ (ops secret) | — | Serve last-good signed bundle + staleness note (opt-in, like cloud-AI) |
| Web Risk API key + GCP project | Web Risk signal | ✗ (ops secret) | — | No Web Risk signal; degrade gracefully (D-02) |
| Ed25519 signing key | Signing the bundle | ✗ (Render secret) | — | No refresh/sign → ship an initial bundle + staleness note |
| RDAP servers for `.il`/`.io`/`.de` | Domain-age on those TLDs | ✗ (no RDAP exists) | — | **Normal case** — no signal, no raise (catch `WhodapError`) |

**Missing dependencies with no fallback:** none block execution — every external dependency degrades to "no extra signal," never to a broken verdict path.
**Missing dependencies with fallback:** all feed/RDAP dependencies are opt-in and degrade gracefully (the established cloud-AI pattern).

## Validation Architecture

> `nyquist_validation: true` — this section drives VALIDATION.md.

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Plain-Python test scripts (no pytest dep in `requirements.txt`); runnable standalone or via pytest |
| Config file | none — scripts self-bootstrap `FRAUDSAFE_DATA_DIR` to a tempdir + pop `ANTHROPIC_API_KEY` (see `eval_harness.py`) |
| Quick run command | `py tests/test_detection.py` |
| Full suite command | `py tests/eval_harness.py && py tests/test_detection.py && py tests/test_verdict_quality.py && py tools/compile_detection.py && py tools/fit_calibration.py --check` |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| URL-02 | Ed25519 sign→verify round-trips; a tampered bundle fails verify; a lower/equal version is refused (downgrade) | unit | `py tests/test_feed_bundle.py` | ❌ Wave 0 |
| URL-02 | Verdict path reads the in-memory cache only — no file read / no network (measured: monkeypatch open/httpx to raise) | unit | `py tests/test_feed_intel.py::never_block` | ❌ Wave 0 |
| URL-03 | A lone fresh feed hit → ≤ CAUTION (never DANGER); import-time assert `feed_weight < critical_weight` | unit | `py tests/test_feed_intel.py::sub_critical` | ❌ Wave 0 |
| URL-03 | A feed hit on a shortener/CDN/shared host is capped; an allowlisted host is suppressed (SAFE) | unit | `py tests/test_feed_intel.py::sharedhost_and_allowlist` | ❌ Wave 0 |
| URL-03 | A feed hit + a corroborating rule signal → DANGER (intended escalation still works) | unit | `py tests/test_feed_intel.py::corroborated_escalates` | ❌ Wave 0 |
| URL-06/D-06 | Decay: weight halves at the half-life, zero past max-age | unit | `py tests/test_feed_intel.py::decay` | ❌ Wave 0 |
| URL-04 | RDAP young-domain fires on a `.xyz`/`.top` gTLD; **`.il` returns no signal and does not raise**; a timeout returns `[]` | unit | `py tests/test_rdap_intel.py` | ❌ Wave 0 |
| URL-05 | `NOTICE` contains a license summary block for every integrated feed (machine-check, mirrors `test_landscape_coverage.py`) | unit | `py tests/test_feed_licenses.py` | ❌ Wave 0 |
| all | FPR ≤ 4% EN & HE, critical recall ≥ 95% still hold with the feed layer live (additive, gated) | integration | `py tests/eval_harness.py` | ✅ (extend) |
| D-06 | New `calibration.yaml` feed keys are schema-valid + drift-gated (byte-identical `--check`) | integration | `py tools/fit_calibration.py --check` | ✅ (extend) |

### Sampling Rate
- **Per task commit:** `py tests/test_detection.py` + the new `test_feed_intel.py` / `test_feed_bundle.py`
- **Per wave merge:** full suite (eval_harness + detection + verdict_quality + compile + fit --check)
- **Phase gate:** full suite green before `/gsd:verify-work`; the FPR budget is never a knob (governing invariant)

### Wave 0 Gaps
- [ ] `tests/test_feed_intel.py` — sub-critical weight, decay, shared-host cap, allowlist, never-block, corroboration (URL-02/03)
- [ ] `tests/test_feed_bundle.py` — Ed25519 sign/verify, tamper detection, downgrade refusal (URL-02)
- [ ] `tests/test_rdap_intel.py` — gTLD hit, `.il` no-signal-no-raise, timeout fallback (URL-04)
- [ ] `tests/test_feed_licenses.py` — `NOTICE` has a summary per integrated feed (URL-05)
- [ ] `detection-data/calibration.yaml` + `schema/calibration.schema.json` — add `feed_weight`, `feed_half_life_days`, `feed_max_age_days`, `feed_sharedhost_cap`, `rdap_weight`, `rdap_young_days` under `fitted:` (drift-gated)
- [ ] `detection-data/indicators.yaml` — `shared_hosts` + `high_trust_allowlist` lists (DATA → reaches the JS engine)
- [ ] `whodap==0.1.16` in `requirements.txt` — **behind the package-legitimacy checkpoint**

*(Existing eval_harness/drift-gate infra is reused; the gaps above are the net-new test surface.)*

## Security Domain

> `security_enforcement: true`, `security_asvs_level: 1`, `security_block_on: high`.

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V1 Architecture | yes | Signed-bundle trust boundary; verify-before-swap; feed layer degrades, never blocks |
| V5 Input Validation | yes | Feed URLs and RDAP responses are untrusted input — canonicalize + length-bound before hashing/parsing; reuse `url_intel._host` validation (rejects non-host junk) |
| V6 Cryptography | yes | **Ed25519 via `cryptography` only** (never hand-rolled, D-04); private key from a Render secret, public key pinned; detached signature over canonical bytes |
| V9 Communications | yes | HTTPS-only feed/API fetches (httpx verifies TLS by default); no cleartext feed fetch |
| V12 Files/Resources | yes | Atomic `os.replace` swap; refuse-on-verify-fail keeps the last-good bundle; downgrade/rollback refusal (version monotonicity) |
| V14 Config | yes | Secrets (`FEED_SIGNING_KEY`, `URLHAUS_AUTH_KEY`, Web Risk key) via env, mirroring `FRAUDSAFE_SECRET`/`ANTHROPIC_API_KEY`; never committed |

### Known Threat Patterns for this stack

| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Malicious/MITM'd bundle swapped in | Tampering | Ed25519 verify against a **pinned** public key before swap (Pattern 2) |
| Rollback to an old (thinner) bundle to hide a fresh threat URL | Tampering | Version-monotonic downgrade refusal (`new.version > FEEDS.version`); OFFLINE-03 precedent |
| Signing-key leak | Info disclosure / Spoofing | Private key in a Render secret only; never on the data disk or in the bundle; rotate = re-pin public key + bundle version bump |
| SSRF / abuse via RDAP or feed fetch | Info disclosure | Only fetch fixed, allow-listed hosts (abuse.ch, webrisk.googleapis.com, IANA RDAP servers); never fetch a user-supplied URL server-side |
| Feed poisoning (a benign domain injected into a feed) | Tampering | Sub-critical weight + high-trust allowlist + shared-host cap mean a single poisoned entry can never DANGER a message alone (URL-03) |
| DoS via a giant/looping feed download | DoS | Bound the download size + entry count (Web Risk `maxDatabaseEntries`); refresh off-path with a backoff; a failed refresh keeps last-good |
| Untrusted RDAP JSON crashing the parser | DoS/Tampering | `whodap` typed traversal + `except WhodapError` → `[]`; hard httpx timeout |

## Sources

### Primary (HIGH confidence)
- `cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/` — Ed25519 sign/verify, raw/PEM serialization, `InvalidSignature`
- `cloud.google.com/web-risk/docs/update-api` + `cloud.google.com/web-risk/pricing` — Update API `computeDiff`/`hashes.search`, threat types, local-DB model, free/unlimited Update API, Lookup free ≤100k/mo
- `developers.google.com/safe-browsing/reference` — Safe Browsing v5 methods; **"for non-commercial use only"**; Web Risk for commercial
- `openphish.com/terms` (+ `/phishing_feeds.html`) — community feed = `raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt`, plaintext, 12 h refresh; **no commercial use, no redistribution**
- `urlhaus.abuse.ch/api/` — Auth-Key mandatory; v2 export pattern `.../v2/files/exports/<AUTH-KEY>/...`; datalake hourly/daily; commercial "may require a paid subscription"
- `data.iana.org/rdap/dns.json` (fetched + parsed, 589 service groups) — **`.il`/`.io`/`.de` absent; `xyz`/`top`/`click`/`link`/`live`/`info`/`com`/`net`/`org`/`uk` present**
- PyPI + wheel METADATA — `whodap` 0.1.16 (MIT, `httpx>=0.28.1`, py≥3.10); `httpx` 0.28.1 present via `anthropic==0.112.0`; installed-module inspection of `whodap.errors`
- Repo code read: `orchestrator.py`, `engine.py`, `url_intel.py`, `security.py`, `store.py`, `main.py`, `schema.py`, `calibration.yaml`, `calibration.schema.json`, `_generated/calibration.py`, `fit_calibration.py`, `eval_harness.py`, `NOTICE`, `render.yaml`, `CLAUDE.md`

### Secondary (MEDIUM confidence)
- WebSearch cross-verification: URLhaus CC0 (multiple results agree; the current API page de-emphasizes it — capture an authoritative statement for URL-05); Web Risk free-tier pricing

### Tertiary (LOW confidence — verify at build time)
- Exact current URLhaus CSV column order (A5) — confirm against a live sample
- Whether the free Auth-Key fair-use tier covers FraudSafe's server-side fetch volume (A3) — ops/business confirmation

## Metadata

**Confidence breakdown:**
- Licensing (the gate): HIGH — OpenPhish + SB restrictions quoted from official terms; URLhaus CC0 cross-verified (capture the exact page for URL-05)
- Standard stack + integration: HIGH — read from live code; Ed25519/whodap/Web Risk APIs from official docs + installed-module inspection
- RDAP `.il` gap: HIGH — parsed the IANA bootstrap directly
- Feed weight/decay fitting: HIGH on the *approach* (danger_t/alert_floor precedent); the exact values are Claude's-discretion, fitted in planning
- Package legitimacy: MEDIUM — `whodap` metadata/API verified, but slopcheck did not run → `[ASSUMED]` + checkpoint

**Research date:** 2026-07-22
**Valid until:** 2026-08-21 for the stack (stable); **licensing terms and feed endpoints can change without notice — re-confirm the OpenPhish/SB/URLhaus terms and the URLhaus export URL at plan time** (7-day freshness for the licensing gate)
