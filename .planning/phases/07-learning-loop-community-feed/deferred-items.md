# Phase 7 — Deferred Items (out-of-scope discoveries)

Logged during execution; NOT fixed here (SCOPE BOUNDARY — not caused by the current plan's changes).

## D7-DEFER-1: `u:` host extraction collapses all scheme URLs to `u:http:` / `u:https:`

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
