# Phase 7 — Deferred Items (out-of-scope discoveries)

Logged during execution; NOT fixed here (SCOPE BOUNDARY — not caused by the current plan's changes).

## D7-DEFER-1: `u:` host extraction collapses all scheme URLs to `u:http:` / `u:https:` — ✅ RESOLVED (2026-07-25, quick 260725-jn3, `aed7956`)

**RESOLUTION:** Fixed in quick task `260725-jn3` — `_indicators()` now routes the raw URL
through `url_intel._host` (the suggested `urlsplit`-style parse), so https/http URLs
fingerprint their real host and scheme-only junk yields no indicator. Regression coverage in
`tests/test_adaptive_url_indicator.py` (6 cases). eval_harness verified BYTE-IDENTICAL
(pristine model → no verdict change, exactly as predicted below). The original write-up is
retained for history.

**Discovered:** 07-01 Task 3 (writing the k=5 gating test for a specific `u:` indicator).

**Where:** `backend/detection/adaptive.py` `_indicators()` — the URL host line:
```python
host = re.sub(r"^https?://", "", u.split("/")[0], flags=re.I).lower()
```
For a scheme URL like `http://evil.top/pay`, `u.split("/")[0]` is `"http:"` (the two `//`
make the host the *third* split segment, not the first), so `re.sub("^https?://", ...)`
leaves `"http:"` and the indicator becomes **`u:http:`** — i.e. EVERY `http://` URL shares
one indicator, and every `https://` URL another. Only the `www.`-form (no scheme) extracts
the real host correctly (`www.evil.top` → `u:www.evil.top`).

**Impact:** the `u:` indicator is imprecise for scheme URLs (all collapse together). It is
NOT a corroboration-gate defect — the k=5 device gate (this plan) applies correctly to
whatever `u:` id is emitted, and the pristine-model eval harness never promotes it, so there
is no eval/FPR effect. The new `s:` template indicator (Task 2) partially compensates by
fingerprinting campaign structure independent of the specific URL.

**Why deferred:** pre-existing (untouched by 07-01); the old `test_adaptive_promotes_specific_indicators_immediately`
masked it by asserting only `startswith("u:")`. Fixing the extraction changes stored
indicator ids and belongs with the LEARN-04/05 feed work (07-03) or a dedicated fix, not the
corroboration re-key. Tests here derive the real `u:` id via `_indicators()` (or use a `www.`
host) rather than hardcode a host, so they validate the gate without depending on the quirk.

**Suggested fix (future):** parse the host with `urllib.parse.urlsplit` (or strip the scheme
before the first `/`), e.g. `urlsplit(u).netloc or u.split("/")[0]`, and re-verify eval_harness
byte-identity (pristine model → expected no verdict change).

## D7-DEFER-2: `ingest_feedback`'s was_fine DAMPENING path has no distinct-device gate

**Discovered:** Phase-07 code review (07-REVIEW.md LOW-01); confirmed during the review-fix pass.

**Where:** `backend/detection/adaptive.py` `ingest_feedback(text, was_fine=True, device_id=...)`
(the `was_fine=True` branch, ~lines 288-298).

**What:** The PROMOTION path (`ingest_report` / `was_fine=False`) is gated on k=5 DISTINCT
devices, but the DAMPENING branch applies `DECAY` (0.9×) to every matched already-weighted
indicator with NO distinct-device requirement. A single device can call `/api/feedback` with
`was_actually_fine=True` on content containing an already-promoted indicator repeatedly (bounded
only by `INGEST_LIMITER`, 12/300s) and, over a few windows, drive that weight below 0.03 and
delete it unilaterally — asymmetric with (and far weaker than) the k=5-gated promotion this phase
hardened.

**Impact / blast radius (bounded):** it can only WEAKEN a signal the adaptive layer already
learned — it cannot fabricate a new false-danger verdict — and the rule-engine + taxonomy layers
are unaffected. Still a real single-device poisoning vector against the "self-correcting false
positives" mechanism (e.g. a scam operator using one device to erase their own domain's learned
weight).

**Why deferred (per the review + review-fix scope):** PRE-EXISTING — these dampening lines are
unchanged by phase 7 (LEARN-03 touched only the `was_fine=False` branch). Gating dampening is a
learning-DESIGN change (its own distinct-device ledger + threshold, and a decision on whether to
require k distinct devices or merely cap per-(device, indicator) cumulative decay), out of scope
for a review-fix pass. It shares the Sybil threat-model surface with 07-REVIEW.md MEDIUM-02
(deferred to a dedicated Sybil-hardening pass), which is the natural home for it.

**Suggested fix (future):** apply the same `CORROBORATION_K`-style distinct-device gate to the
dampening branch, or at minimum cap cumulative decay per (device, indicator) so one device can't
single-handedly zero out a weight it took 5 devices to build. Pair with the MEDIUM-02 Sybil-cost
hardening.

**Update (2026-07-23 — Sybil-hardening pass):** the paired MEDIUM-02 is now **CLOSED** — device
registration carries a proof-of-work (`378f7f1` · `4a3e7db` · `54f6d37`; see 07-REVIEW.md
MEDIUM-02), so minting the devices needed to run this dampening abuse at scale is no longer free.
D7-DEFER-2 (LOW-01) itself **remains OPEN**: the dampening branch is still ungated, and a single
device within `INGEST_LIMITER` can still erode one already-learned weight. The proof-of-work
raises the per-device cost but does not add the distinct-device gate this item asks for — that
stays a future learning-design change.
