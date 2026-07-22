# Phase 5: URL Threat Intelligence - Context

**Gathered:** 2026-07-22
**Status:** Ready for planning
**Revised:** 2026-07-22 — feed set changed after Phase-5 research (`05-RESEARCH.md`, commit `f79b8a6`):
**OpenPhish dropped** and **Safe Browsing → Google Web Risk** to satisfy the D-08 for-profit licensing
gate. User-approved. See D-01, D-02, D-08.

<domain>
## Phase Boundary

Add a **live URL threat-intelligence layer** on top of the existing offline `url_intel.py`: real
signed threat feeds (**URLhaus** bundled; **Google Web Risk** as a cached live-query) contribute
**weighted, freshness-decayed** signals read from a **local signed cache** that **never blocks** the live
verdict, plus an **RDAP domain-age** signal off the critical path. Requirements URL-01…05 are locked
(ROADMAP).

In scope: feed ingestion + normalization into a hashed cache; Ed25519-signed versioned bundles;
weighted/decayed feed-hit signal with a shared-host cap + high-trust allowlist; RDAP (`whodap`)
domain-age; per-feed license documentation. **Out of scope:** the full offline on-device parity engine
(Phase 10 consumes these signed bundles); new fraud families; any change to the FPR budget.
</domain>

<decisions>
## Implementation Decisions

### Feed rollout & integration
- **D-01:** *(revised 2026-07-22)* **Bundle URLhaus only** (CC0) into the Ed25519-signed local cache.
  **Integrate Google Web Risk's Update API as a SEPARATE cached, off-critical-path signal backed by a
  local hash-prefix DB — NOT redistributed in the bundle.** **OpenPhish is DROPPED** — its community
  Terms forbid *both* commercial use and redistribution, and FraudSafe is for-profit (the same D-08
  discipline that dropped SpamShield + Nazario in Phase 3). This still satisfies URL-01 (**≥2 obtainable
  feeds**: the URLhaus bundle + the Web Risk signal) without breaking URL-05.
  *Why Web Risk, not Safe Browsing:* Google Safe Browsing is licensed "for non-commercial use only";
  **Google Web Risk** is its commercial-safe equivalent with a **free, unlimited Update API** and a local
  hash-prefix database that fits the never-block contract better than a live lookup.
- **D-02:** *(revised 2026-07-22)* Web Risk needs a Google Cloud API key → treat it like the cloud-AI tier:
  **opt-in**, and when the key is absent / over quota / errored, the engine **degrades gracefully** (no
  Web Risk signal) and never blocks the verdict. (Unchanged in shape from the original SB opt-in +
  graceful-degrade decision — only the provider changed.)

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
  dropped/deferred.
  **Research resolution (2026-07-22, `05-RESEARCH.md`):**
  - **URLhaus — CC0**, cross-verified: redistributable → **bundle-eligible** (kept). Now requires a free
    Auth-Key; confirming the server-side fetch volume qualifies for the free tier is a small follow-up,
    not a blocker (the CC0 redistribution right is unaffected either way).
  - **OpenPhish — community Terms forbid commercial use AND redistribution** (quoted verbatim in the
    research) → **fails on two counts → DROPPED.**
  - **Google Safe Browsing — "non-commercial use only"** → **swapped to Google Web Risk** (commercial-
    safe, free unlimited Update API, local hash-prefix DB). Web Risk is a *live-query* signal, not
    bundled, so no redistribution question arises.

### Claude's Discretion
- Exact decay params + feed-hit weight values (fitted in planning like calibration).
- Bundle format + versioning scheme; the refresh cadence.
- RDAP (`whodap`) details — timeout, cache TTL, age threshold, weight (URL-04) — technical, off the
  critical path with graceful fallback. **Note (research):** `.il`/`.io`/`.de` have **no RDAP server** in
  the IANA bootstrap, so graceful fallback is the *common* case for the Israeli audience; the phishing-
  relevant TLDs (`xyz`/`top`/`click`/`link`/`live`) *do* have RDAP, so the young-domain signal still
  fires where it matters. `whodap` is `[ASSUMED]` (slopcheck could not run on 3.14) → gate its install
  behind a `checkpoint:human-verify` (slopcheck + the fail-closed pip-audit gate).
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
  → degrade) — the exact model for Web Risk's API-key opt-in (D-02) and RDAP timeout/fallback (URL-04).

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
- Web Risk live-query + RDAP as off-critical-path cached lookups with a hard timeout + graceful fallback.
</code_context>

<specifics>
## Specific Ideas

- The load-bearing nuance: **Google Web Risk is integrated but NOT bundled** — it is a cached signal
  backed by Web Risk's local hash-prefix Update API (opt-in key, graceful fallback), while **URLhaus
  (CC0)** is the redistributable signed bundle. This is what reconciles URL-01 (integrate ≥2 feeds) with
  URL-05 (a *bundled* feed's license must permit redistribution). (OpenPhish and Safe Browsing were
  dropped/swapped for the D-08 for-profit licensing gate — see D-01/D-08.)
- A feed hit must be provably unable to DANGER a shortener/CDN/shared host **alone** — mirror the
  existing `struct:*` conjunction discipline (corroboration required for the top tier).
</specifics>

<deferred>
## Deferred Ideas

None — discussion stayed within phase scope. (The full offline on-device parity engine that *consumes*
these signed bundles is already scoped as Phase 10.) **OpenPhish** is *dropped, not deferred* on
licensing grounds; revisiting it would require written commercial terms (see D-08).
</deferred>

---

*Phase: 5-url-threat-intelligence*
*Context gathered: 2026-07-22 · Revised 2026-07-22 (feed licensing)*
