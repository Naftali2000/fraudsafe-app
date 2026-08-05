---
phase: 06-llm-tier-hardening
reviewed: 2026-07-22T23:24:05Z
depth: deep
diff_range: 155d320..HEAD
files_reviewed: 10
files_reviewed_list:
  - backend/detection/llm_governor.py
  - backend/detection/llm_intent.py
  - backend/detection/orchestrator.py
  - backend/main.py
  - backend/redis_client.py
  - render.yaml
  - requirements.txt
  - tests/test_llm_governance.py
  - tests/test_llm_intent_hardening.py
  - tests/test_redis_client.py
findings:
  high: 4
  medium: 2
  low: 3
  total: 9
status: resolved
resolved: 2026-07-23T00:00:00Z
resolution:
  fixed: 9
  skipped: 0
  gate: pass  # eval_harness byte-identical PASS; detection 96/96; verdict-quality OK; governance 13/13; intent 6/6; redis 4/4; compile unchanged; fit EN/HE fpr 0.000
  commits:
    CR-01: 82e2257  # atomic budget reserve/refund closes the check-then-act race
    CR-02: 1920216  # device_id=None inert before the cache
    CR-03: bc3ad19  # get_redis() wraps from_url -> fail closed on malformed REDIS_URL
    CR-04: 7428834  # /api/metrics compares token as bytes (non-ASCII no longer 500s)
    WR-01: 04c430f  # narrow adjudicate breaker-hook guard to the import/lookup only
    WR-02: 3b3f118  # short-TTL (5 min) the global cache for overturn false-clears
    IN-01: 33f8a81  # stop shadowing the text parameter with the raw LLM response
    IN-02: 540e215  # salt the cache key via security.secret_salt() env-or-keyfile fallback
    IN-03: ef3833d  # _record reuses the _best_effort_escalated helper
---

# Phase 06: LLM Tier Hardening — Code Review Report

**Reviewed:** 2026-07-22T23:24:05Z
**Depth:** deep (cross-file call-chain tracing: main.py → orchestrator.py → llm_governor.py → llm_intent.py → redis_client.py)
**Files Reviewed:** 10
**Status:** resolved (2026-07-23)

> **RESOLUTION — all 9 findings fixed (4 HIGH, 2 MEDIUM, 3 LOW), each in its own atomic commit.**
> CR-01 `82e2257` · CR-02 `1920216` · CR-03 `bc3ad19` · CR-04 `7428834` · WR-01 `04c430f` ·
> WR-02 `3b3f118` · IN-01 `33f8a81` · IN-02 `540e215` · IN-03 `ef3833d`.
> Every fix is backed by a new/adjusted regression test. Full gate green and `tests/eval_harness.py`
> is **byte-identical** (the sacred FPR budget is untouched). Deliberately NOT changed: the
> orchestrator noisy-OR fusion, the LLM-cannot-clear-a-critical-signal floor, the CALIB-04 guard, and
> `should_alert` — WR-02 was implemented purely in the governor's cache TTL, not the fusion, exactly
> as the finding advised. See each finding below for its specific resolution.

## Summary

The governance wrapper is well-designed and the stated invariants (never-block, honest metrics,
fail-cached-never, breaker-wraps-the-raising-seam) are *mostly* implemented correctly and are backed
by a genuinely useful test suite (10+5+3 tests, all green). However, four HIGH-severity defects were
found and **empirically reproduced against the actual repo code** (scripts run during this review, not
just read) that undermine exactly the guarantees this phase exists to provide: bounded LLM cost, an
honest `/api/metrics`, and a hard `device_id=None` fail-closed boundary. None of these are caught by
the current test suite because the tests inject fakes at a seam that bypasses the buggy code path
(`gov._redis = lambda: fake` never exercises the real `get_redis()`; no test calls
`governed_adjudicate(..., device_id=None)`; no test sends concurrent requests; no test sends a
non-ASCII metrics token). Two of the four (the budget race and the `device_id=None` cache leak) trace
back to decisions made in `06-RESEARCH.md` itself — this review does not dispute the reasoning that
produced them, but supplies new empirical evidence that the real-world impact is materially larger
than what was assessed, and recommends revisiting.

Reproduction scripts used for the findings below (read-only, no source modified) are saved at
`C:\Users\nafta\AppData\Local\Temp\claude\C--Users-nafta-OneDrive-Documents-Claud-projects-Fruad-finder\b61a1385-6e72-406a-9f39-f007b3cd0eca\scratchpad\repro_findings.py` and `...\scratchpad\repro_race.py`.

## Critical Issues (HIGH)

### CR-01: Budget check-then-act race lets concurrent requests blow the daily LLM-cost cap by a large, effectively unbounded multiple

**File:** `backend/detection/llm_governor.py:211-229` (check) and `:233-246` (the corresponding `_record` increment)
**Issue:**
`governed_adjudicate` reads the per-device counter (`used_today = int(r.get(_budget_key(device_id)) or 0)`,
line 215), compares it to `_daily_cap()` (line 218), and only *after* the ~3s live LLM call completes
does it `INCR` the counter (line 244, inside `_record`, called from line 229). Any number of concurrent
requests for the *same device* that arrive within that ~3s window will all read the same
pre-increment counter value, all pass the `used_today >= _daily_cap()` check, and all proceed to make
a real, billed Anthropic call — the `INCR` being atomic only prevents *lost updates*, it does nothing
to prevent the check itself from being evaluated by N racers before any of them record.

This is not hypothetical: FastAPI's sync `def` handlers run in a worker threadpool, so genuinely
concurrent `/api/analyze` calls for one device are the normal case, not an edge case, and the app's
own general rate limiter (`security.LIMITER = RateLimiter(limit=120, window=60)`, `backend/security.py:170`)
permits bursts of up to 120 requests for one device with no pacing — far more than enough to blow any
realistic `FRAUDSAFE_LLM_DAILY_CAP`.

I reproduced this directly against the repo (20 threads, `FRAUDSAFE_LLM_DAILY_CAP=5`, a 0.25s mocked
`_raw_call` standing in for the real ~3s Anthropic latency):

```
daily cap configured = 5
concurrent requests fired = 20
requests that got a REAL used=True adjudication = 20
actual live API calls made (billed) = 20
final budget counter in store = 20
```

All 20 concurrent requests were served as real, billed calls against a cap of 5 — a 4x overshoot, and
the ceiling is bounded only by the general rate limiter (120/60s), not by the LLM cap itself.

`06-RESEARCH.md:287` explicitly discusses this exact race and accepts it as "benign... N simultaneous
requests at CAP-1 can all pass and slightly overshoot... not a security limit." That assessment appears
to have significantly understated the real exposure — "slightly overshoot" does not describe a 4x
overshoot with only 20 threads, nor a scenario structurally capped only by a 120-request burst allowance.
Given this is a paid, per-call-billed API and the entire point of Phase 6 is bounded LLM spend, this is
worth re-opening.

**Fix:** Reserve the slot atomically at check time (not at record time), and refund on a failed call —
this closes the race while still preserving "only a real successful call ends up counted":

```python
# (2) BUDGET: reserve FIRST (atomic), so at most `cap` concurrent requests can ever pass.
if r is None or device_id is None:
    return {"used": False}
bkey = _budget_key(device_id)
try:
    n = r.incr(bkey)
    if n == 1:
        r.expire(bkey, _BUDGET_TTL)
except Exception:
    return {"used": False}
if n > _daily_cap():
    return {"used": False}          # reservation is left in place; harmless, self-heals via the date-keyed TTL

t0 = time.monotonic()
adj = llm_intent.adjudicate(text, channel, engine_result, lang)
elapsed_ms = int((time.monotonic() - t0) * 1000)
if not adj.get("used"):
    try:
        r.decr(bkey)                # refund: a failed call must not permanently consume budget
    except Exception:
        pass
    return adj
_record(r, key, adj, device_id, elapsed_ms)   # _record should no longer INCR the budget itself
return adj
```
At minimum, document the *actual* measured overshoot magnitude (not "slightly") so a future reader can
make an informed call about whether the tradeoff is still acceptable.

---

### CR-02: `device_id=None` can still return a real (`used=True`) LLM-sourced verdict via a cache hit — violates the documented fail-closed contract

**File:** `backend/detection/llm_governor.py:186-213`
**Issue:**
The explicit, repeatedly-stated invariant (this module's own docstring, lines 23-25: *"EVERY non-used
exit (Redis None, GET error, over budget, **device_id None**, breaker OpenedState, APITimeoutError)
returns the `{"used": False}` adjudicate contract"*; `06-RESEARCH.md` Assumption A7: *"`device_id=None`
paths... should **skip the LLM**"*; and `backend/main.py`'s inline comments at every call site: *"passing
no device_id makes the governor fail closed... it **stays on the offline engine**"*) is not actually
enforced by the code. The CACHE check (lines 199-209) runs and can `return adj` with `adj["used"] is
True` **before** the `device_id is None` check is ever reached (lines 212-213). A `device_id=None`
caller — which in practice means every background review-suggestion call from `/api/report`,
`/api/feedback`, and `/api/contribute` in `backend/main.py` (lines 251, 276, 307) — will happily receive
a real, previously-cached, cloud-derived verdict (`used=True`, `cache="hit"`) whenever the normalized
text matches an existing cache entry, and that Verdict's `decision_locus` will read `"cloud_escalated"`
(`orchestrator.py:280`), not `"on_device"` as the design intends.

I reproduced this directly:
```
first call (real device) -> True None
second call (device_id=None) -> {..., 'used': True, ..., 'cache': 'hit'}
*** CONFIRMED BUG: device_id=None returned used=True (a cache hit), NOT {'used': False} ***
```

This is untested: no test in `tests/test_llm_governance.py` exercises `device_id=None` at all (every
test passes `"dev-1"`), so there is no regression guard on this invariant despite it being one of the
module's headline claims.

**Fix:** Move the `device_id is None` check to the top of `governed_adjudicate`, before any Redis
access, so a caller with no billing identity truly never touches the LLM tier (cached or not):
```python
def governed_adjudicate(text, channel, engine_result, lang: str = "en", device_id=None) -> dict:
    if device_id is None:
        return {"used": False}      # no billing identity -> never touch the LLM tier, not even the cache
    model = llm_intent._pick_model(engine_result)
    r = _redis()
    if r is None:
        return {"used": False}
    key = _cache_key(text, model)
    ...
```
If serving free cache hits to `device_id=None` callers is actually intentional (it is a defensible
choice — cache hits are free and harmless), then instead fix the *comments* in `main.py` (the three
"stays on the offline engine" comments at lines 248-250, 273-275, 304-306) and the module docstring to
stop claiming an absolute "stays on the offline engine" guarantee, and add a test that locks in the
intended behavior either way.

---

### CR-03: `redis_client.get_redis()` does not catch `Redis.from_url()` construction errors — a malformed `REDIS_URL` crashes `/api/metrics` with an unhandled 500 instead of the documented honest degrade

**File:** `backend/redis_client.py:72-80`, exposed directly at `backend/main.py:476`
**Issue:**
`get_redis()`'s entire contract, per its own docstring and `06-03-PLAN.md`'s `must_haves.truths`
("`get_redis()` returns None when REDIS_URL is unset... never a crash"), is "returns `Redis | None`,
never raises." But the `Redis.from_url(url, ...)` call (line 72) is not wrapped in `try/except`. I
confirmed against the actually-installed `redis==8.0.1` package that `Redis.from_url()` raises
synchronously (not lazily on first command) for a malformed URL scheme:
```
>>> Redis.from_url("not-a-valid-url-at-all", socket_connect_timeout=0.3, ...)
ValueError: Redis URL must specify one of the following schemes (redis://, rediss://, unix://)
```
`backend/main.py`'s `/api/metrics` handler calls `r = redis_client.get_redis()` directly (line 476)
with **no** surrounding `try/except`. If `REDIS_URL` is set but malformed — a very plausible mistake
during the exact Render Key Value setup this phase introduces (wrong scheme, stray whitespace, pasting
an internal hostname without `redis://`) — the very first call to `/api/metrics` in that worker
process raises an uncaught `ValueError` and FastAPI returns a generic 500, not the documented
`{"available": false, "reason": "metrics store unavailable"}`. This directly contradicts the endpoint's
own docstring ("Honest by construction... NEVER a fabricated 0" / never a crash) and is the single most
likely way an operator would first exercise this endpoint (checking their new Redis wiring right after
deploy).

Because `get_redis()` memoizes via the module-global `_tried` flag *before* attempting construction
(line 66), this is a one-shot crash per process: the first caller to hit the bug gets the 500, and
every subsequent call in that process silently gets `None` forever after (masking the misconfiguration
rather than surfacing it repeatedly). `orchestrator.py`'s own metrics-increment block happens to wrap
its `get_redis()` call in `try/except Exception` (`orchestrator.py:134-140`), which incidentally
protects `/api/analyze` *if* it runs after the first (crashing) call — but that protection is
accidental call-ordering, not a guarantee `redis_client.py` itself provides, and does not help
`/api/metrics`, which has no such wrapping and is gated behind `cloud_ai_enabled()==False` by default
(`render.yaml` ships `FRAUDSAFE_CLOUD_AI: "0"`), meaning in the default deployment `/api/metrics` is
essentially guaranteed to be the very first caller of `get_redis()` in the process.

**Fix:** Wrap the construction itself, consistent with the module's own "never a crash" contract:
```python
    try:
        _redis = Redis.from_url(
            url,
            socket_connect_timeout=0.3,
            socket_timeout=0.3,
            retry=Retry(NoBackoff(), retries=0),
            health_check_interval=0,
            max_connections=16,
            decode_responses=True,
        )
    except Exception:
        _redis = None            # malformed URL / bad config -> fail closed, exactly like "unset"
    return _redis
```

---

### CR-04: Non-ASCII `X-Metrics-Token` header crashes `/api/metrics` with a 500 instead of the documented 404 — reveals the endpoint's existence to a prober

**File:** `backend/main.py:473-475`
**Issue:**
```python
admin = os.environ.get("FRAUDSAFE_METRICS_TOKEN")
if not admin or not hmac.compare_digest(x_metrics_token or "", admin):
    raise HTTPException(status_code=404, detail="Not found.")
```
`hmac.compare_digest` raises `TypeError` when given a `str` containing non-ASCII characters (documented
CPython behavior: "comparing strings with non-ASCII characters is not supported"). This is not
wrapped in `try/except`. Confirmed directly against the running endpoint function:
```
main.metrics(_Req(), x_metrics_token='wrong-tökén-with-ünïcödé')
-> UNCAUGHT EXCEPTION (this would be a 500 to the client): TypeError comparing strings with
   non-ASCII characters is not supported
```
The whole point of this endpoint's design (per its own docstring) is "404, not 401 — do not confirm
the endpoint exists." A 500 in response to one crafted header value, versus a 404 for every other path
on this server, is itself a distinguishing oracle: an attacker who sends a single non-ASCII header and
observes a 500 (rather than the 404 every genuinely-undefined route returns) learns that `/api/metrics`
is a live, implemented route with real logic behind it — exactly the existence-disclosure the 404-not-401
design was meant to prevent. This is also reachable by an ordinary buggy/misbehaving client, not just an
attacker, e.g. anything that echoes a previously-received garbled token back verbatim.

**Fix:** Compare bytes, which have no such ASCII restriction:
```python
admin = os.environ.get("FRAUDSAFE_METRICS_TOKEN")
if not admin or not hmac.compare_digest((x_metrics_token or "").encode(), admin.encode()):
    raise HTTPException(status_code=404, detail="Not found.")
```

## Warnings (MEDIUM)

### WR-01: Overly broad `except (ImportError, AttributeError)` silently duplicates a live, billed API call and bypasses the circuit breaker

**File:** `backend/detection/llm_intent.py:170-174`
**Issue:**
```python
try:
    from . import llm_governor
    raw = llm_governor._call_breakered(client, model, prompt)
except (ImportError, AttributeError):
    raw = _raw_call(client, model, prompt)
```
The comment states this is meant to catch only "the governor module or the hook [being] absent." But
the `try` wraps the *entire call* to `_call_breakered(...)`, not just the `from . import llm_governor`
statement. Verified against the installed `purgatory==3.0.1` source: `Context.handle_exception`
(`purgatory/domain/model.py:110-130`) counts *any* exception raised inside the breaker's `with` block as
a failure and then re-raises it unchanged — so a genuine `AttributeError` surfacing from deep inside
`llm_intent._raw_call` (e.g. `msg.usage.input_tokens` if a future/edge SDK response shape omits
`usage`, or `b.text` on a content block that reports `type == "text"` but lacks the attribute) is
correctly counted by the breaker, but then propagates out of `_call_breakered` as a plain
`AttributeError` — which this `except` clause misattributes to "the hook is absent" and silently
retries with a **second, un-breakered, un-budgeted** direct `_raw_call(...)`. That second call is a
real network request to a paid API that the governor's cache/budget bookkeeping never sees as a
distinct attempt, and if it also fails, that failure is invisible to the breaker (it happened outside
the `with` block), undermining "the breaker must see `_raw_call`'s failures" — the exact invariant this
module's own comments (`llm_governor.py:161-174`) say must hold.

This is not currently exercised by any test (`test_adjudicate_degrades_without_breaker` only tests the
*module-absent* `ImportError` path, never an `AttributeError` raised from inside a present hook).

**Fix:** Narrow the `except` to only the import/attribute-lookup, not the invocation:
```python
try:
    from . import llm_governor
    call = llm_governor._call_breakered
except (ImportError, AttributeError):
    call = _raw_call
raw = call(client, model, prompt)
```

---

### WR-02: The new global, cross-device 24h cache turns any single successful LLM prompt-injection into a persistent, widely-served false-clear

**File:** `backend/detection/llm_governor.py:71, 121-131, 240`
**Issue:**
The cache key intentionally omits `device_id` (by design, D-04) and every successful adjudication —
including one where the model returned `"overturn_false_positive": true"` (an on-device false-positive
being cleared) — is cached for `_CACHE_TTL = 24 * 3600` seconds and served to *any* device whose message
normalizes to the same text (`_cache_key`, lines 121-131). Before this phase, a single successful
prompt-injection against the LLM tier (the existing `_neutralize_envelope_tags` defense in
`llm_intent.py` is unchanged by this diff and out of this review's scope, but its robustness is not
something this review can vouch for either way) would affect only the one request that triggered it.
After this phase, the same single success is persisted and automatically replayed to every device that
sends matching-normalized text for up to 24 hours — a material amplification of blast radius for
whatever the existing defense's actual failure rate turns out to be. The orchestrator's critical-signal
danger floor (`orchestrator.py:166-169`, unchanged) still backstops the worst cases (OTP asks, wire
transfers, remote access, spoofed domains can never be cleared regardless of what the LLM says), which
meaningfully limits the damage — but it provides no protection for the ambiguous 0.22–0.80 escalation
band, which is precisely the band the LLM tier exists to adjudicate.

**Fix:** Consider not caching (or caching with a much shorter TTL, e.g. minutes not a day) results
where `overturn_false_positive` is true, since those are exactly the cases where a wrong answer is most
consequential and hardest to detect after the fact; alternatively, require the offline engine's own
confidence to already be low before honoring a cached overturn. This is a judgment call, not a
clear-cut bug — flagged for awareness given the amplification is new in this phase.

## Info (LOW)

### IN-01: Variable shadowing — `text` parameter reused to hold the raw LLM response

**File:** `backend/detection/llm_intent.py:178-181`
**Issue:** Inside `adjudicate(text, channel, engine_result, lang)`, the tuple-unpacking
`text, in_tok, out_tok = raw` reassigns the `text` **function parameter** (the original message being
classified) to hold the model's raw response text instead. Nothing currently reads the original `text`
after this point in the function, so there is no live bug today, but it is a fragile pattern — a future
edit that logs or reuses the original message text after this line (easy to imagine, e.g. adding a
length-based sanity check) would silently operate on the wrong value.
**Fix:** Use a distinct name, e.g. `raw_text, in_tok, out_tok = raw`, and pass `raw_text` to `_parse`.

---

### IN-02: Cache-key salt silently degrades to empty when `FRAUDSAFE_SECRET` is unset, unlike `security.py`'s key-file fallback

**File:** `backend/detection/llm_governor.py:129`
**Issue:** `salt = os.environ.get("FRAUDSAFE_SECRET", "")` — if the env var isn't set, the salt is `""`
(effectively unsalted). `backend/security.py`'s `_get_fernet()` (line 64) has a fallback to a generated
`.fraudsafe.key` file specifically so there's always a real secret even without the env var; this cache
key derivation does not share that fallback, so the "a leaked Redis dump can't confirm which messages
were adjudicated" claim (module docstring, line 34) is weaker than stated whenever `FRAUDSAFE_SECRET`
isn't explicitly exported. In the actual Render deployment this is moot (`render.yaml` sets
`FRAUDSAFE_SECRET: generateValue: true` in the same env block as `REDIS_URL`, so they're always
configured together), and the same bare `os.environ.get("FRAUDSAFE_SECRET", "")` pattern already exists
in pre-existing, unmodified `backend/detection/review_capture.py:130`, so this is a pre-existing
codebase convention this phase followed rather than a new regression. Noting it because it's directly
relevant to this phase's own stated privacy claim.
**Fix:** If tightening is desired, share `security.py`'s secret resolution (env var *or* key-file
fallback) instead of reading the raw env var directly; otherwise no action needed given the Render
deployment always sets both together.

---

### IN-03: Minor duplication — `_best_effort_escalated` helper exists but `_record` doesn't use it

**File:** `backend/detection/llm_governor.py:141-147` vs `:259-260`
**Issue:** `_best_effort_escalated(r)` wraps `r.incr("metrics:escalated")` in a try/except and is used
on the cache-hit path (line 208). `_record()` inlines the identical `r.incr("metrics:escalated")` call
again (line 259) instead of calling the helper, alongside the cost increment in the same try block.
Purely cosmetic — no behavior difference — but two code paths doing the same increment two different
ways invites future drift (e.g. someone "fixing" only one of them).
**Fix:** Have `_record` call `_best_effort_escalated(r)` for the escalation counter, keeping the cost
increment as its own separate best-effort block.

---

_Reviewed: 2026-07-22T23:24:05Z_
_Reviewer: Claude (gsd-code-reviewer)_
_Depth: deep_
