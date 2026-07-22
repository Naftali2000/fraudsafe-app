# Phase 5: URL Threat Intelligence - Context

**Gathered:** 2026-07-22
**Status:** Ready for planning

<domain>
## Phase Boundary

Add a **live URL threat-intelligence layer** on top of the existing offline `url_intel.py`: real
signed threat feeds (URLhaus, OpenPhish, Google Safe Browsing v5) contribute **weighted,
freshness-decayed** signals read from a **local signed cache** that **never blocks** the live verdict,
plus an **RDAP domain-age** signal off the critical path. Requirements URL-01…05 are locked (ROADMAP).

In scope: feed ingestion + normalization into a hashed cache; Ed25519-signed versioned bundles;
weighted/decayed feed-hit signal with a shared-host cap + high-trust allowlist; RDAP (`whodap`)
domain-age; per-feed license documentation. **Out of scope:** the full offline on-device parity engine
(Phase 10 consumes these signed bundles); new fraud families; any change to the FPR budget.
</domain>

<decisions>
## Implementation Decisions

### Feed rollout & integration
- **D-01:** **Bundle URLhaus + OpenPhish** (community) into the Ed25519-signed local cache. **Integrate
  Google Safe Browsing v5 as a SEPARATE cached, timed, off-critical-path LIVE-QUERY signal — NOT
  redistributed in the bundle** — because SB's terms restrict redistributing its data. This satisfies
  URL-01 (all three integrated) without breaking URL-05 (only the *bundled* feeds need a
  redistribution license).
- **D-02:** SB v5 needs a Google API key → treat it like the cloud-AI tier: **opt-in**, and when the
  key is absent / over quota / timed out, the engine **degrades gracefully** (no SB signal) and never
  blocks the verdict.

### Signed-bundle model
- **D-03:** The **FastAPI server (Render)** runs the background refresh job: fetch feeds → normalize to
  a hashed cache → **Ed25519-sign a versioned bundle** → serve it **same-origin**. The consumer (the
  server verdict path now; the on-device engine in Phase 10) **verifies the signature before swap-in**
  (integrity of the on-disk bundle + forward-compat with Phase 10).
- **D-04:** Signing **private key in a Render secret** (mirrors `FRAUDSAFE_SECRET`); **public key
  pinned** in the verifier. Use **`cryptography`'s Ed25519** primitives (already a runtime dep) — **no
  new crypto dependency**.

### Freshness & weight
- **D-05:** A feed hit is **ONE weighted, NON-critical signal** with **weight < `critical_weight`** —
  a feed hit ALONE can never yield DANGER (URL-03). The exact weight is **fitted** like the other
  calibration values (stays below the critical floor, holds the per-language FPR budget).
- **D-06:** **Exponential freshness decay** — full weight when fresh, **half-life ~1–2 weeks**, dropped
  after a **max age (~30–90 days)**. Exact params fitted in planning against the FPR budget (not
  hand-tuned constants — follow the calibration.yaml SSOT discipline).
- **D-07:** A hit on a **shortener / CDN / shared-hosting** domain (a shared-host list extending
  `url_intel`'s `SHORTENERS`) is **capped lower** so it can never DANGER alone; a **high-trust-domain
  allowlist** suppresses feed hits entirely (URL-03).

### Licensing discipline (hard gate)
- **D-08:** The **Phase-3 licensing discipline applies** (03-07 dropped SpamShield + Nazario for unclear
  commercial terms): **bundle only feeds whose license clearly permits cache + redistribute** for the
  on-device use case; a **documented per-feed license summary is REQUIRED** (URL-05) or the feed is
  dropped/deferred. URLhaus (**CC0**) clears it; OpenPhish community + SB v5 exact terms are a
  **research must-confirm** (does the community feed permit redistribution+attribution? does SB permit
  cache-query at all?).

### Claude's Discretion
- Exact decay params + feed-hit weight values (fitted in planning like calibration).
- Bundle format + versioning scheme; the refresh cadence.
- RDAP (`whodap`) details — timeout, cache TTL, age threshold, weight (URL-04) — technical, off the
  critical path with graceful fallback.
</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Phase scope & requirements
- `.planning/ROADMAP.md` §"Phase 5: URL Threat Intelligence" — goal + 5 success criteria.
- `.planning/REQUIREMENTS.md` — **URL-01…URL-05** (the locked requirements).

### Code this phase extends / connects to
- `backend/detection/url_intel.py` — the existing OFFLINE URL layer (`analyze_url`, `find_urls`,
  `_host`, `_registrable`, `SHORTENERS`, `SUSPICIOUS_TLDS`, brand lexicon). The feed layer sits beside it.
- `backend/detection/engine.py` + `backend/detection/orchestrator.py` — signal fusion (noisy-OR) + the
  `critical_weight` floor a feed hit must stay below; where a new feed Signal is fused.
- `detection-data/calibration.yaml` — `critical_weight` (the floor), and the SSOT/drift-gate discipline
  a fitted feed-hit weight/decay must follow.
- `backend/security.py` — the `FRAUDSAFE_SECRET`/key-from-env + graceful-degradation pattern to mirror
  for the Ed25519 signing key.
- `backend/store.py` — persistent JSON store on the Render disk (`FRAUDSAFE_DATA_DIR`) — the model for
  where the hashed feed cache + signed bundle live.

### Licensing precedent (the D-08 discipline)
- `NOTICE` + `detection-data/LANDSCAPE.md` §7 — how per-source licenses were documented in 03-07; the
  new per-feed license summaries follow this shape.
</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `url_intel.analyze_url` / `find_urls` / `_host` / `_registrable` — URL parsing + the offline signals;
  a feed hit becomes another `Signal` alongside these.
- `url_intel.SHORTENERS` / `SUSPICIOUS_TLDS` — the seed for the D-07 shared-host cap + allowlist.
- `cryptography` (already pinned, runtime) — provides Ed25519 sign/verify; no new crypto dep (D-04).
- `store.py` persistent-disk pattern (`FRAUDSAFE_DATA_DIR`) — where the hashed cache + signed bundle go.
- The **graceful-degradation / opt-in-tier** pattern (`FRAUDSAFE_CLOUD_AI` + missing-`ANTHROPIC_API_KEY`
  → degrade) — the exact model for SB v5's API-key opt-in (D-02) and RDAP timeout/fallback (URL-04).

### Established Patterns
- Signals are **weighted + fused via noisy-OR with a `critical_weight` floor** — a feed hit stays a
  weighted, sub-critical signal (D-05), never a critical single-signal DANGER.
- **Fitted calibration data, not hand-tuned constants** (calibration.yaml SSOT + drift gate) — the
  feed-hit weight + decay params follow the same discipline (D-06).
- **Background refresh → local cache → live path reads the cache** (never a live fetch on the verdict
  path) — the URL-02 latency contract.

### Integration Points
- A new detection module (e.g. `backend/detection/feed_intel.py`) emitting `Signal`s into
  `engine.analyze`, beside `url_intel`.
- The refresh + sign job as a background task / admin endpoint writing the signed bundle to the data dir.
- SB v5 live-query + RDAP as off-critical-path cached lookups with a hard timeout + graceful fallback.
</code_context>

<specifics>
## Specific Ideas

- The load-bearing nuance: **Google Safe Browsing is integrated but NOT bundled** — its terms restrict
  redistributing the data, so it is a cached live-query signal (opt-in key, timeout, graceful
  fallback), while URLhaus + OpenPhish are the redistributable signed bundle. This is what reconciles
  URL-01 (integrate SB) with URL-05 (bundle license must permit redistribution).
- A feed hit must be provably unable to DANGER a shortener/CDN/shared host **alone** — mirror the
  existing `struct:*` conjunction discipline (corroboration required for the top tier).
</specifics>

<deferred>
## Deferred Ideas

None — discussion stayed within phase scope. (The full offline on-device parity engine that *consumes*
these signed bundles is already scoped as Phase 10.)
</deferred>

---

*Phase: 5-url-threat-intelligence*
*Context gathered: 2026-07-22*
