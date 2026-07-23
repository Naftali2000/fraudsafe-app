"""LLM governance tests — the LLM-01..LLM-04 behaviors of backend/detection/llm_governor.py.

Proves the load-bearing properties of the governance wrapper directly, so a regression is a red build
independent of any live Redis or network. Every test injects an in-memory ``FakeRedis`` through the
``llm_governor._redis`` seam and mocks ``llm_intent._raw_call`` (the sanctioned mock-seam idiom,
CLAUDE.md Naming) — NO real Redis server, NO network, NO new test dependency (the repo deliberately
keeps `fakeredis`/pytest out of requirements). The ten behaviors (VALIDATION Per-Task map):

  (1) cache_hit_is_free            — a 2nd identical + an obfuscated variant (for_matching collapses)
                                     call the API ONCE; repeats are served free with a hit marker and
                                     NEVER touch the per-device budget (D-04).
  (2) prompt_version_invalidates   — editing SYSTEM changes PROMPT_VERSION -> the same text MISSES (D-06).
  (3) failures_not_cached          — a {"used": False} result is never cached; the next call retries (Pitfall 4).
  (4) budget_caps_calls            — the (cap+1)th DISTINCT real call is blocked; a cached hit is still
                                     served free to the over-budget device (D-02/D-04).
  (5) over_budget_degrades         — an over-budget device degrades to {"used": False} (offline), no hang.
  (6) redis_down_fails_closed      — _redis() None, and a Redis whose get() raises, both fail CLOSED (D-01).
  (7) breaker_opens_and_shortcircuits — repeated APITimeoutError opens the purgatory breaker; while open
                                     no _raw_call runs and the call count plateaus (D-05/Pitfall 3).
  (8) timeout_falls_offline        — a single APITimeoutError yields {"used": False}, no raise escapes (D-05).
  (9) cost_from_usage              — _cost_usd prices a known model from usage; unknown/None -> None (LLM-04).

  (10) metrics_endpoint_honest    — GET /api/metrics is rate-limited (429 on deny) + admin-gated (404 when
                                     FRAUDSAFE_METRICS_TOKEN is unset OR the header mismatches, constant-time)
                                     and HONEST: real analyzed/escalated/escalation_rate/cost when Redis is up,
                                     available:false (never a fabricated 0) when it is down (D-07/LLM-04).

Run:  py tests/test_llm_governance.py                          (all ten)
      py tests/test_llm_governance.py cache budget             (only tests whose name contains a given
                                                                substring — a task can gate its slice)
"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Throwaway data dir + no cloud key + no Redis URL + a FIXED secret salt — the sanctioned
# test-isolation seam so the import is offline-deterministic and the cache key is stable per run.
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-llm-gov-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.pop("REDIS_URL", None)
os.environ["FRAUDSAFE_SECRET"] = "test-fixed-secret-06-04"

from backend.detection import llm_intent as li            # noqa: E402
from backend.detection import llm_governor as gov          # noqa: E402  (created by Tasks 2-3; RED until then)
from backend.detection import normalize as nm             # noqa: E402
from anthropic import APITimeoutError                       # noqa: E402  (anthropic is a pinned runtime dep)

# A valid used=true adjudication JSON the mocked _raw_call returns (adjudicate parses it, sets used).
_ADJ_JSON = (
    '{"is_scam": true, "scam_likelihood": 0.9, "verdict_family": "otp_theft", '
    '"overturn_false_positive": false, '
    '"reason_en": "This message asks for a one-time code.", '
    '"reason_he": "\\u05d4\\u05d4\\u05d5\\u05d3\\u05e2\\u05d4 \\u05de\\u05d1\\u05e7\\u05e9\\u05ea \\u05e7\\u05d5\\u05d3.", '
    '"action_en": "Do not share the code with anyone.", '
    '"action_he": "\\u05d0\\u05dc \\u05ea\\u05e9\\u05ea\\u05e4\\u05d5 \\u05d0\\u05ea \\u05d4\\u05e7\\u05d5\\u05d3.", '
    '"key_signals": ["asks for a one-time code"]}'
)

# A benign engine read that makes _pick_model() choose the fast (known-price) model — so the cost
# path exercises a real _PRICE entry (novelty < 0.7 and a named family => the haiku tier).
_ENGINE = {"family": "otp_theft", "family_name": "OTP theft", "tactics": [], "rails": [], "novelty": 0.0}


# ---- FakeRedis: a ~10-line in-memory double (06-RESEARCH "FakeRedis test double") -------------
class FakeRedis:
    """decode_responses=True semantics: str in / str out over an in-memory dict. Only the methods the
    governor uses (get/setex/incr/incrbyfloat/expire/ping) — no real connection, no network."""

    def __init__(self):
        self.kv: dict = {}
        self.expires: dict = {}

    def get(self, k):
        return self.kv.get(k)

    def setex(self, k, ttl, v):
        self.kv[k] = v
        self.expires[k] = ttl

    def incr(self, k):
        self.kv[k] = str(int(self.kv.get(k, 0)) + 1)
        return int(self.kv[k])

    def decr(self, k):
        self.kv[k] = str(int(self.kv.get(k, 0)) - 1)   # atomic release/refund of a budget reservation (CR-01)
        return int(self.kv[k])

    def incrbyfloat(self, k, f):
        self.kv[k] = str(float(self.kv.get(k, 0)) + f)
        return float(self.kv[k])

    def expire(self, k, ttl):
        self.expires[k] = ttl
        return True

    def ping(self):
        return True


class ErrorRedis(FakeRedis):
    """A store whose operations RAISE — the Redis-error branch of D-01 (fail closed, never hang).
    Both the cache GET and the atomic budget-reserve INCR raise (CR-01 reserves via INCR, not GET),
    so every Redis-error path still degrades cleanly to offline without an API call."""

    def get(self, k):
        raise RuntimeError("simulated Redis GET error")

    def incr(self, k):
        raise RuntimeError("simulated Redis INCR error")


def _reset():
    """Clean-slate the shared seams + the breaker singleton and return ``(fake, restore)``.

    Installs a fresh FakeRedis through the ``gov._redis`` seam and a fresh breaker so no open-circuit
    or budget state leaks across cases. ``restore()`` (call it in a ``finally``) puts every
    monkeypatched module attribute back to its real original — the save/restore-in-finally idiom.
    """
    fake = FakeRedis()
    orig = {
        "client": li._client,
        "raw": li._raw_call,
        "redis": gov._redis,
        "system": li.SYSTEM,
        "pv": gov.PROMPT_VERSION,
        "has_breaker": hasattr(gov, "_BREAKER"),
        "breaker": getattr(gov, "_BREAKER", None),
    }
    li._client = lambda: object()          # a non-None client so adjudicate does not short-circuit
    gov._redis = lambda: fake              # inject the in-memory double through the seam
    if getattr(gov, "SyncCircuitBreakerFactory", None) is not None and hasattr(gov, "_BREAKER"):
        gov._BREAKER = gov.SyncCircuitBreakerFactory(default_threshold=5, default_ttl=30)

    def restore():
        li._client = orig["client"]
        li._raw_call = orig["raw"]
        gov._redis = orig["redis"]
        li.SYSTEM = orig["system"]
        gov.PROMPT_VERSION = orig["pv"]
        if orig["has_breaker"]:
            gov._BREAKER = orig["breaker"]

    return fake, restore


def test_cache_hit_is_free():
    """D-04: two identical messages + one obfuscated variant that for_matching collapses cause
    _raw_call exactly ONCE; the 2nd/3rd are served from cache with a hit marker; the per-device
    budget counter is UNTOUCHED by the cache hits (a hit is FREE — no API call, no budget, no cost)."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, model, prompt):
        calls["n"] += 1
        return (_ADJ_JSON, 1000, 500)

    li._raw_call = raw
    base = "Verify your bank account now"
    variant = "Ver​ify your ba​nk account now"   # zero-width spaces -> collapses via for_matching
    try:
        assert nm.for_matching(base) == nm.for_matching(variant), \
            "precondition: the obfuscated variant must normalize to the same text (else the test is moot)"
        a1 = gov.governed_adjudicate(base, "text", _ENGINE, "en", "dev-1")
        a2 = gov.governed_adjudicate(base, "text", _ENGINE, "en", "dev-1")
        a3 = gov.governed_adjudicate(variant, "text", _ENGINE, "en", "dev-1")
        assert calls["n"] == 1, f"identical + obfuscated repeats must call the API once, got {calls['n']}"
        assert a1.get("used") is True, "the first (miss) call must be a real used=True adjudication"
        assert a2.get("cache") == "hit" and a3.get("cache") == "hit", "repeats must be served from cache"
        assert a2.get("used") is True and a3.get("used") is True, "a cached hit still carries the verdict"
        bkey = gov._budget_key("dev-1")
        assert fake.kv.get(bkey) == "1", \
            f"only the ONE real call may touch the budget; cache hits are free, got {fake.kv.get(bkey)!r}"
    finally:
        restore()


def test_device_id_none_is_inert():
    """CR-02/D-08 (Pitfall 6): a None billing identity NEVER touches the LLM tier — not the budget,
    not the API, and NOT EVEN the free global cache. Even when the SAME text was already cached by a
    real device, a device_id=None caller (the eval harness + the background /api/report,/feedback,
    /contribute review-suggestion calls) gets {"used": False} and stays on the offline engine — it is
    never served a cached used=True cloud verdict. Locks the invariant the module docstring claims."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, model, prompt):
        calls["n"] += 1
        return (_ADJ_JSON, 1000, 500)

    li._raw_call = raw
    text = "Verify your account now or it will be locked"
    try:
        a = gov.governed_adjudicate(text, "text", _ENGINE, "en", "dev-1")   # a real device populates the cache
        assert a.get("used") is True and calls["n"] == 1, "the real device must make the one real call"
        b = gov.governed_adjudicate(text, "text", _ENGINE, "en", None)      # same text, NO identity
        assert b == {"used": False}, f"device_id=None must be inert (offline), never a cache hit, got {b!r}"
        c = gov.governed_adjudicate(text, "text", _ENGINE, "en")            # defaulted device_id is also None
        assert c == {"used": False}, f"a defaulted None device_id must be inert, got {c!r}"
        assert calls["n"] == 1, "no None-identity call may ever invoke the API"
        assert "cache" not in b and "cache" not in c, "a None caller must not even be told about the cache"
    finally:
        restore()


def test_prompt_version_invalidates():
    """D-06: PROMPT_VERSION = sha256(SYSTEM)[:12]; editing SYSTEM must change the cache key so a
    previously-cached text now MISSES and a fresh _raw_call runs (a prompt change never serves stale)."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, model, prompt):
        calls["n"] += 1
        return (_ADJ_JSON, 1000, 500)

    li._raw_call = raw
    text = "Your parcel is held, pay the customs fee to release it"
    try:
        gov.governed_adjudicate(text, "text", _ENGINE, "en", "dev-1")     # miss -> cached
        assert calls["n"] == 1, "the first call must be a real (miss) adjudication"
        # Edit the SYSTEM prompt and recompute the auto-derived version (D-06 auto-invalidation).
        li.SYSTEM = li.SYSTEM + "\nADDING A NEW ADJUDICATION RULE (prompt v2)."
        gov.PROMPT_VERSION = hashlib.sha256(li.SYSTEM.encode()).hexdigest()[:12]
        gov.governed_adjudicate(text, "text", _ENGINE, "en", "dev-1")     # different key -> MISS
        assert calls["n"] == 2, "a changed SYSTEM prompt must invalidate the cache (a fresh _raw_call runs)"
    finally:
        restore()


def test_failures_not_cached():
    """Pitfall 4: a {"used": False} result is NEVER cached, so the next identical call RETRIES — a
    single transient failure must not serve 'no verdict' for the 24h TTL."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, model, prompt):
        calls["n"] += 1
        return ("this is not valid json", 10, 10)         # unparseable -> adjudicate returns {"used": False}

    li._raw_call = raw
    text = "Is this message a scam or a real bank alert"
    model = li._pick_model(_ENGINE)
    try:
        a1 = gov.governed_adjudicate(text, "text", _ENGINE, "en", "dev-1")
        assert a1.get("used") is not True, "an unparseable adjudication must be a non-used result"
        assert gov._cache_key(text, model) not in fake.kv, "a failure must NOT be cached (Pitfall 4)"
        assert int(fake.kv.get(gov._budget_key("dev-1")) or 0) == 0, \
            "a failed call must NET-ZERO the daily budget (CR-01: atomic reserve, then refund on non-used)"
        gov.governed_adjudicate(text, "text", _ENGINE, "en", "dev-1")
        assert calls["n"] == 2, "the next identical call must RETRY (nothing was cached)"
    finally:
        restore()


def test_budget_reserved_before_call():
    """CR-01: the budget slot is reserved ATOMICALLY *before* the ~3s live call (not INCR'd after it),
    so concurrent racers for one device can't all pass a stale pre-increment check and overshoot the
    cap. Proven deterministically: the mocked _raw_call reads the counter mid-flight and already sees
    its own reservation counted (==1). A refund on a non-used call still nets to zero (see
    test_failures_not_cached)."""
    fake, restore = _reset()
    seen = {}

    def raw(client, model, prompt):
        seen["counter_during_call"] = fake.kv.get(gov._budget_key("dev-1"))
        return (_ADJ_JSON, 1000, 500)

    li._raw_call = raw
    try:
        gov.governed_adjudicate("a fresh message to adjudicate", "text", _ENGINE, "en", "dev-1")
        assert seen.get("counter_during_call") == "1", \
            f"the slot must be reserved BEFORE the call (atomic reserve, CR-01), saw {seen.get('counter_during_call')!r}"
        assert fake.kv.get(gov._budget_key("dev-1")) == "1", \
            "a single successful call leaves the counter at exactly 1 (reserved once, never double-counted)"
    finally:
        restore()


def test_budget_caps_calls():
    """D-02/D-04: with a small daily cap the (cap+1)th DISTINCT real call returns {"used": False};
    a previously-cached message is STILL served (free) to the now over-budget device."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, model, prompt):
        calls["n"] += 1
        return (_ADJ_JSON, 1000, 500)

    li._raw_call = raw
    orig_cap = os.environ.get("FRAUDSAFE_LLM_DAILY_CAP")
    try:
        os.environ["FRAUDSAFE_LLM_DAILY_CAP"] = "2"        # read at CALL time by _daily_cap()
        a = gov.governed_adjudicate("message A about a prize", "text", _ENGINE, "en", "dev-1")
        b = gov.governed_adjudicate("message B about a refund", "text", _ENGINE, "en", "dev-1")
        assert a.get("used") and b.get("used"), "the first two distinct calls are under the cap"
        assert calls["n"] == 2 and fake.kv.get(gov._budget_key("dev-1")) == "2", \
            "only real calls decrement the budget; two distinct calls -> counter 2"
        c = gov.governed_adjudicate("message C about a package", "text", _ENGINE, "en", "dev-1")
        assert c.get("used") is False, "the (cap+1)th DISTINCT real call must be blocked -> offline"
        assert calls["n"] == 2, "an over-budget call must NOT invoke the API"
        again = gov.governed_adjudicate("message A about a prize", "text", _ENGINE, "en", "dev-1")
        assert again.get("cache") == "hit" and again.get("used") is True, \
            "a cache hit is served FREE even to an over-budget device (D-04)"
        assert calls["n"] == 2, "the over-budget cache hit must NOT invoke the API"
    finally:
        if orig_cap is None:
            os.environ.pop("FRAUDSAFE_LLM_DAILY_CAP", None)
        else:
            os.environ["FRAUDSAFE_LLM_DAILY_CAP"] = orig_cap
        restore()


def test_over_budget_degrades():
    """D-02: an already over-budget device gets {"used": False} from governed_adjudicate (the caller
    then uses the offline engine) — a clean degrade, never a hang and never a raise."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, model, prompt):
        calls["n"] += 1
        return (_ADJ_JSON, 1000, 500)

    li._raw_call = raw
    orig_cap = os.environ.get("FRAUDSAFE_LLM_DAILY_CAP")
    try:
        os.environ["FRAUDSAFE_LLM_DAILY_CAP"] = "3"
        fake.kv[gov._budget_key("dev-1")] = "3"            # pre-seed the counter AT the cap
        adj = gov.governed_adjudicate("a brand new unique message", "text", _ENGINE, "en", "dev-1")
        assert adj == {"used": False}, f"an over-budget device must degrade to offline, got {adj!r}"
        assert calls["n"] == 0, "an over-budget device must NOT invoke the API"
    finally:
        if orig_cap is None:
            os.environ.pop("FRAUDSAFE_LLM_DAILY_CAP", None)
        else:
            os.environ["FRAUDSAFE_LLM_DAILY_CAP"] = orig_cap
        restore()


def test_redis_down_fails_closed():
    """D-01: with the Redis seam returning None, and (variant 2) a Redis whose get() raises, the
    governor fails CLOSED to {"used": False} (offline) — no exception escapes, no API call."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, model, prompt):
        calls["n"] += 1
        return (_ADJ_JSON, 1000, 500)

    li._raw_call = raw
    try:
        gov._redis = lambda: None                          # variant 1: no store at all
        a = gov.governed_adjudicate("some message to screen", "text", _ENGINE, "en", "dev-1")
        assert a == {"used": False}, f"a None Redis must fail closed -> offline, got {a!r}"

        gov._redis = lambda: ErrorRedis()                  # variant 2: a store whose reads raise
        b = gov.governed_adjudicate("another message to screen", "text", _ENGINE, "en", "dev-1")
        assert b == {"used": False}, f"a Redis GET error must fail closed -> offline, got {b!r}"
        assert calls["n"] == 0, "a fail-closed path must NEVER invoke the API (cost-safe)"
    finally:
        restore()


def test_breaker_opens_and_shortcircuits():
    """D-05/Pitfall 3: _raw_call raising APITimeoutError repeatedly opens the purgatory breaker;
    while open, governed_adjudicate returns {"used": False} WITHOUT invoking _raw_call (the call
    count plateaus) — the breaker wraps the RAISING _raw_call, never the swallowing adjudicate."""
    fake, restore = _reset()
    assert gov.SyncCircuitBreakerFactory is not None, \
        "purgatory must be installed for the breaker (project invariant: redis/purgatory pinned)"
    calls = {"n": 0}

    def raw(client, model, prompt):
        calls["n"] += 1
        raise APITimeoutError(request=None)

    li._raw_call = raw
    try:
        gov._BREAKER = gov.SyncCircuitBreakerFactory(default_threshold=3, default_ttl=30)  # small + deterministic
        counts, useds = [], []
        for i in range(8):
            adj = gov.governed_adjudicate(f"unique failing message {i}", "text", _ENGINE, "en", "dev-1")
            counts.append(calls["n"])
            useds.append(adj.get("used"))
        assert all(u is False for u in useds), f"every failing/short-circuited call must be non-used, got {useds}"
        assert counts[-1] < 8, f"the open breaker must SHORT-CIRCUIT (fewer _raw_call than calls), got {counts}"
        assert counts[-1] == counts[-2] == counts[-3], \
            f"_raw_call must plateau once the circuit is open (no calls while open), got {counts}"
        assert counts[-1] == 3, f"_raw_call runs exactly threshold(3) times then stops, got {counts}"
    finally:
        restore()


def test_timeout_falls_offline():
    """D-05: a single _raw_call raising APITimeoutError yields {"used": False}; the breaker counts the
    failure but NO exception escapes governed_adjudicate (the sacred never-block invariant)."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, model, prompt):
        calls["n"] += 1
        raise APITimeoutError(request=None)

    li._raw_call = raw
    try:
        adj = gov.governed_adjudicate("a slow-to-answer message", "text", _ENGINE, "en", "dev-1")
        assert adj == {"used": False}, f"a timeout must fall to offline, got {adj!r}"
        assert calls["n"] == 1, "the single attempt must have happened (breaker closed on the first failure)"
    finally:
        restore()


def test_overturn_gets_short_cache_ttl():
    """WR-02: a normal success is cached for the full 24h, but an 'overturn_false_positive' clear —
    the highest-blast-radius wrong answer if the LLM is ever prompt-injected — is cached only for a
    short window (minutes), bounding how long ONE poisoned false-clear can be replayed globally to
    other devices. (The orchestrator critical-signal floor, untouched, still blocks a poisoned clear
    from clearing a critical scam; this only bounds the ambiguous-band amplification.)"""
    fake, restore = _reset()
    overturn_json = (
        '{"is_scam": false, "scam_likelihood": 0.05, "verdict_family": "legitimate", '
        '"overturn_false_positive": true, "reason_en": "This looks like a genuine delivery notice.", '
        '"reason_he": "x", "action_en": "No action needed.", "action_he": "x", "key_signals": []}'
    )
    try:
        # a normal (non-overturn) success -> full 24h TTL
        li._raw_call = lambda c, m, p: (_ADJ_JSON, 100, 50)
        gov.governed_adjudicate("a scam that asks for a one-time code", "text", _ENGINE, "en", "dev-1")
        normal_key = gov._cache_key("a scam that asks for a one-time code", li._pick_model(_ENGINE))
        assert fake.expires.get(normal_key) == gov._CACHE_TTL, \
            f"a normal success must cache for the full 24h TTL, got {fake.expires.get(normal_key)!r}"
        # an overturn success -> SHORT TTL (bounded replay window)
        li._raw_call = lambda c, m, p: (overturn_json, 100, 50)
        gov.governed_adjudicate("a perfectly genuine delivery notice", "text", _ENGINE, "en", "dev-1")
        overturn_key = gov._cache_key("a perfectly genuine delivery notice", li._pick_model(_ENGINE))
        assert fake.expires.get(overturn_key) == gov._OVERTURN_CACHE_TTL, \
            f"an overturn must cache for the SHORT TTL, got {fake.expires.get(overturn_key)!r}"
        assert 0 < gov._OVERTURN_CACHE_TTL < gov._CACHE_TTL, \
            "the overturn TTL must be a positive value shorter than the default 24h"
    finally:
        restore()


def test_cost_from_usage():
    """LLM-04: cost = real usage x per-model price for a known model; an unknown model or missing
    token counts price to None (the honesty gate — never a fabricated number)."""
    expected_haiku = round(1000 * (1.0 / 1e6) + 500 * (5.0 / 1e6), 6)
    expected_sonnet = round(1000 * (3.0 / 1e6) + 500 * (15.0 / 1e6), 6)
    assert gov._cost_usd("claude-haiku-4-5-20251001", 1000, 500) == expected_haiku, \
        "a known model must price from real usage"
    assert gov._cost_usd("claude-sonnet-4-6", 1000, 500) == expected_sonnet, \
        "the strong model must price from its own rate"
    assert gov._cost_usd("some-unknown-model", 10, 10) is None, \
        "an unknown model must price to None (honest — never a fabricated cost)"
    assert gov._cost_usd("claude-haiku-4-5-20251001", None, None) is None, \
        "missing token counts must price to None (honest unknown, never a fabricated 0)"


def test_metrics_endpoint_honest():
    """LLM-04/D-07: GET /api/metrics is rate-limited, admin-gated, and HONEST.

    Exercises the route function DIRECTLY (no live server) with a FakeRedis injected through the
    redis_client.get_redis seam main.py reads. With FRAUDSAFE_METRICS_TOKEN set and a matching
    X-Metrics-Token it returns available:true with the real counters and escalation_rate =
    round(escalated/analyzed, 4). An UNSET token OR a wrong/missing header 404s (hide existence,
    fail closed — constant-time hmac.compare_digest). A down store (get_redis() None or a read that
    raises) returns available:false with a reason — NEVER a fabricated 0 (the honesty gate). A denied
    rate-limiter returns 429. No new dependency: reuses the module's FakeRedis/ErrorRedis doubles."""
    from backend import main                            # local import: loads the FastAPI app once, offline
    from fastapi import HTTPException

    class _Client:
        host = "203.0.113.7"

    class _Req:                                         # the minimal request the route reads (request.client.host)
        client = _Client()

    orig_token = os.environ.get("FRAUDSAFE_METRICS_TOKEN")
    orig_get_redis = main.redis_client.get_redis
    orig_allow = main.security.LIMITER.allow
    try:
        # (1) available:true — a matching token + a FakeRedis carrying the real counters.
        fake = FakeRedis()
        fake.kv["metrics:analyzed"] = "40"             # decode_responses=True → str in/str out
        fake.kv["metrics:escalated"] = "10"
        fake.kv["metrics:cost_usd"] = "0.1234"
        main.redis_client.get_redis = lambda: fake
        os.environ["FRAUDSAFE_METRICS_TOKEN"] = "s3cret-admin"
        out = main.metrics(_Req(), x_metrics_token="s3cret-admin")
        assert out.get("available") is True, f"a matching token + live Redis must be available, got {out!r}"
        assert out["analyzed"] == 40 and out["escalated"] == 10, \
            f"the counters must be the real values, got {out!r}"
        assert out["escalation_rate"] == round(10 / 40, 4), \
            f"escalation_rate must be round(escalated/analyzed, 4), got {out!r}"
        assert out["cost_usd_cumulative"] == 0.1234, f"cost must be the real cumulative figure, got {out!r}"

        # (2) UNSET token → 404 (never expose spend/traffic; hide the endpoint's existence).
        os.environ.pop("FRAUDSAFE_METRICS_TOKEN", None)
        try:
            main.metrics(_Req(), x_metrics_token="s3cret-admin")
            assert False, "an UNSET FRAUDSAFE_METRICS_TOKEN must 404 (fail closed, hide existence)"
        except HTTPException as e:
            assert e.status_code == 404, f"unset token must 404, got {e.status_code}"

        # (3) WRONG / MISSING / NON-ASCII header → 404 (constant-time BYTES compare, never a crash).
        # The non-ASCII case (CR-04) would raise TypeError from hmac.compare_digest on a str and 500 —
        # a distinguishing oracle amid the 404s — so it must be safely compared as bytes and 404 too.
        os.environ["FRAUDSAFE_METRICS_TOKEN"] = "s3cret-admin"
        for bad in ("wrong-token", None, "wrong-tökén-with-ünïcödé"):
            try:
                main.metrics(_Req(), x_metrics_token=bad)
                assert False, f"a {bad!r} X-Metrics-Token must 404"
            except HTTPException as e:
                assert e.status_code == 404, f"token {bad!r} must 404, got {e.status_code}"

        # (4) Redis DOWN (get_redis None) → available:false, NEVER a fabricated 0 (D-07 honesty).
        main.redis_client.get_redis = lambda: None
        out = main.metrics(_Req(), x_metrics_token="s3cret-admin")
        assert out.get("available") is False and "reason" in out, \
            f"a down metrics store must report available:false with a reason, got {out!r}"
        assert "analyzed" not in out, "an unavailable store must NOT fabricate a 0 analyzed count"

        # (4b) a store whose read RAISES also degrades to available:false (never a crash / fake 0).
        main.redis_client.get_redis = lambda: ErrorRedis()
        out = main.metrics(_Req(), x_metrics_token="s3cret-admin")
        assert out.get("available") is False, f"a Redis read error must report available:false, got {out!r}"

        # (5) a DENIED rate-limiter → 429 (rate-limited like /api/coverage).
        main.redis_client.get_redis = lambda: fake
        main.security.LIMITER.allow = lambda key: False
        try:
            main.metrics(_Req(), x_metrics_token="s3cret-admin")
            assert False, "a denied rate limiter must 429"
        except HTTPException as e:
            assert e.status_code == 429, f"a denied limiter must 429, got {e.status_code}"
    finally:
        main.redis_client.get_redis = orig_get_redis
        main.security.LIMITER.allow = orig_allow
        if orig_token is None:
            os.environ.pop("FRAUDSAFE_METRICS_TOKEN", None)
        else:
            os.environ["FRAUDSAFE_METRICS_TOKEN"] = orig_token


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    filters = sys.argv[1:]
    all_tests = [(t, f) for t, f in sorted(globals().items()) if t.startswith("test_") and callable(f)]
    selected = [(t, f) for t, f in all_tests if any(sub in t for sub in filters)] if filters else all_tests
    failed = 0
    for name, fn in selected:
        try:
            fn()
            print(f"  ok    {name}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL  {name}: {e}")
        except Exception as e:
            failed += 1
            print(f"  ERROR {name}: {type(e).__name__}: {e}")
    tag = f"  (filters: {filters})" if filters else ""
    print(f"\n{len(selected) - failed}/{len(selected)} passed{tag}")
    sys.exit(1 if failed else 0)
