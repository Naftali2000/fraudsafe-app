"""Vision-tier governance tests — the Plan-06-06 gap-closure behaviors of governed_vision().

The vision tier (POST /api/analyze-image -> orchestrator.analyze_image -> vision.analyze_image) is the
SECOND paid Anthropic door. This suite proves it is now governed by the SAME machinery as the text tier
(06-VERIFICATION human-item 5), directly and offline, so a regression is a red build independent of any
live Redis or network. Every test injects an in-memory ``FakeRedis`` through the ``llm_governor._redis``
seam and mocks ``vision._raw_vision_call`` (the sanctioned mock-seam idiom, CLAUDE.md Naming) — NO real
Redis server, NO network, NO new test dependency (the repo deliberately keeps fakeredis/pytest out of
requirements). It mirrors tests/test_llm_governance.py's FakeRedis + _reset + _raw_call-mock idiom.

The behaviors (Plan 06-06 Task 1):
  vision_cache_hit_is_free        — the same image twice calls the API ONCE; the 2nd is served from the
                                    image-content cache and NEVER touches the per-device budget (LLM-01 parity).
  vision_budget_caps_calls        — with a small cap the (cap+1)th DISTINCT real image degrades to None
                                    (the offline neutral signal), no API call (LLM-02).
  vision_shares_text_budget       — a text used=true call THEN a vision call draw down the SAME
                                    llm:budget:{device}:{date} key (combined FRAUDSAFE_LLM_DAILY_CAP).
  vision_device_id_none_inert     — device_id=None never touches the tier (no budget, no API, no Redis) -> None.
  vision_redis_down_fails_closed  — _redis() None AND a Redis whose get()/incr() raise both fail CLOSED -> None.
  vision_breaker_opens            — repeated _raw_vision_call failures open the SEPARATE 'llm-vision'
                                    circuit; while open no _raw_vision_call runs (the count plateaus) (LLM-03).
  vision_timeout_falls_offline    — a single APITimeoutError yields None, no raise escapes; budget net-zero.
  vision_failure_not_cached       — a failed vision call is NEVER SETEX'd and nets zero budget (Pitfall 4).
  vision_cost_from_usage          — metrics:cost_usd / metrics:escalated move on a real used=true call;
                                    an unknown model -> cost None (no fabricated number) (LLM-04).
  vision_analyze_image_end_to_end — the full vision.analyze_image wiring: a real device -> used_llm=True
                                    signals; device_id=None -> the neutral offline fallback (used_llm=False).

Run:  py tests/test_vision_governance.py                    (all)
      py tests/test_vision_governance.py cache budget        (only tests whose name contains a substring)
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Throwaway data dir + no cloud key + no Redis URL + a FIXED secret salt — the sanctioned
# test-isolation seam so the import is offline-deterministic and the image cache key is stable per run.
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-vision-gov-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.pop("REDIS_URL", None)
os.environ["FRAUDSAFE_SECRET"] = "test-fixed-secret-06-06"

from backend.detection import llm_intent as li            # noqa: E402
from backend.detection import llm_governor as gov          # noqa: E402  (governed_vision created by Task 2; RED until then)
from backend.detection import vision as vis                # noqa: E402
from anthropic import APITimeoutError                       # noqa: E402  (anthropic is a pinned runtime dep)

# A valid used=true TEXT adjudication JSON (adjudicate parses it) — for the shared-budget test only.
_ADJ_JSON = (
    '{"is_scam": true, "scam_likelihood": 0.9, "verdict_family": "otp_theft", '
    '"overturn_false_positive": false, '
    '"reason_en": "This message asks for a one-time code.", '
    '"reason_he": "x", "action_en": "Do not share the code.", "action_he": "x", '
    '"key_signals": ["asks for a one-time code"]}'
)
# A benign engine read so _pick_model() chooses the fast (known-price) text model.
_ENGINE = {"family": "otp_theft", "family_name": "OTP theft", "tactics": [], "rails": [], "novelty": 0.0}

# The parsed vision-assessment dict a mocked _raw_vision_call returns (the shape vision.analyze_image
# builds signals from). A fresh copy is returned per call so the module-level constant is never mutated.
_VISION_ASSESS = {
    "scam_likelihood": 0.82,
    "kind": "screenshot",
    "tactic": "impersonation:bank",
    "reason_en": "This looks like a fake bank-alert screenshot urging you to verify your account.",
    "reason_he": "זה נראה כמו צילום מסך מזויף.",
    "evidence_en": ["urgent language", "asks to verify your account"],
    "deepfake_suspected": False,
}


# ---- FakeRedis: the same in-memory double as tests/test_llm_governance.py (decode_responses=True) ----
class FakeRedis:
    """str in / str out over an in-memory dict; only the methods the governor uses. No connection, no net."""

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
        self.kv[k] = str(int(self.kv.get(k, 0)) - 1)   # atomic release/refund of a budget reservation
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
    """A store whose get()/incr() RAISE — the Redis-error fail-closed branch (never hang, never an API call)."""

    def get(self, k):
        raise RuntimeError("simulated Redis GET error")

    def incr(self, k):
        raise RuntimeError("simulated Redis INCR error")


def _reset():
    """Clean-slate the shared seams + the breaker singleton and return ``(fake, restore)``.

    Installs a fresh FakeRedis through ``gov._redis`` and a fresh breaker factory (which resets BOTH the
    'llm-adjudicate' and the 'llm-vision' circuits off the shared factory) so no open-circuit or budget
    state leaks across cases. ``restore()`` (call it in a ``finally``) puts every monkeypatched attribute
    back to its real original — the save/restore-in-finally idiom.
    """
    fake = FakeRedis()
    orig = {
        "client": li._client,
        "raw": li._raw_call,
        "redis": gov._redis,
        "vraw": getattr(vis, "_raw_vision_call", None),   # created by Task 2 (RED until then)
        "vclient": vis._client,
        "vmodel": vis.MODEL,
        "vpv": getattr(gov, "VISION_PROMPT_VERSION", None),
        "has_breaker": hasattr(gov, "_BREAKER"),
        "breaker": getattr(gov, "_BREAKER", None),
    }
    li._client = lambda: object()          # a non-None client so the governor/vision do not short-circuit
    vis._client = lambda: object()         # vision's OWN `from .llm_intent import _client` binding
    gov._redis = lambda: fake              # inject the in-memory double through the seam
    if getattr(gov, "SyncCircuitBreakerFactory", None) is not None and hasattr(gov, "_BREAKER"):
        gov._BREAKER = gov.SyncCircuitBreakerFactory(default_threshold=5, default_ttl=30)

    def restore():
        li._client = orig["client"]
        li._raw_call = orig["raw"]
        gov._redis = orig["redis"]
        if orig["vraw"] is not None:
            vis._raw_vision_call = orig["vraw"]
        vis._client = orig["vclient"]
        vis.MODEL = orig["vmodel"]
        if orig["vpv"] is not None:
            gov.VISION_PROMPT_VERSION = orig["vpv"]
        if orig["has_breaker"]:
            gov._BREAKER = orig["breaker"]

    return fake, restore


def test_vision_cache_hit_is_free():
    """LLM-01 parity: submitting the SAME image bytes twice calls _raw_vision_call exactly ONCE; the 2nd
    is served from the image-content cache; the per-device budget counter is UNTOUCHED by the hit (a hit
    is FREE — no API call, no budget draw). Only the ONE real call reserves a budget slot."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, image_b64, media_type):
        calls["n"] += 1
        return (dict(_VISION_ASSESS), 1200, 400)

    vis._raw_vision_call = raw
    img = "aW1hZ2Vib2R5QUFB"   # a stable pseudo-base64 image body
    try:
        a1 = gov.governed_vision(img, "image/png", "dev-v1")
        a2 = gov.governed_vision(img, "image/png", "dev-v1")
        assert calls["n"] == 1, f"an identical resubmitted image must call the API once, got {calls['n']}"
        assert a1 and a2, "both calls must return the assessment dict (miss then cache hit)"
        assert a2.get("scam_likelihood") == _VISION_ASSESS["scam_likelihood"], "the cache serves the same assessment"
        bkey = gov._budget_key("dev-v1")
        assert fake.kv.get(bkey) == "1", \
            f"only the ONE real call may touch the budget; the cache hit is free, got {fake.kv.get(bkey)!r}"
    finally:
        restore()


def test_vision_budget_caps_calls():
    """LLM-02: with a small daily cap the (cap+1)th DISTINCT real image degrades to None (the offline
    neutral signal, used_llm=False downstream) and makes NO API call — a graceful cost-safe degrade."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, image_b64, media_type):
        calls["n"] += 1
        return (dict(_VISION_ASSESS), 1200, 400)

    vis._raw_vision_call = raw
    orig_cap = os.environ.get("FRAUDSAFE_LLM_DAILY_CAP")
    try:
        os.environ["FRAUDSAFE_LLM_DAILY_CAP"] = "2"          # read at CALL time by _daily_cap()
        a = gov.governed_vision("imgA", "image/png", "dev-v1")
        b = gov.governed_vision("imgB", "image/png", "dev-v1")
        assert a and b, "the first two distinct images are under the cap"
        assert calls["n"] == 2 and fake.kv.get(gov._budget_key("dev-v1")) == "2", \
            "only real calls draw the budget; two distinct images -> counter 2"
        c = gov.governed_vision("imgC", "image/png", "dev-v1")
        assert c is None, "the (cap+1)th DISTINCT real image must degrade to None (offline neutral)"
        assert calls["n"] == 2, "an over-budget image must NOT invoke the vision API"
    finally:
        if orig_cap is None:
            os.environ.pop("FRAUDSAFE_LLM_DAILY_CAP", None)
        else:
            os.environ["FRAUDSAFE_LLM_DAILY_CAP"] = orig_cap
        restore()


def test_vision_shares_text_budget():
    """Combined cap: a TEXT used=true call THEN a VISION call draw down the SAME llm:budget:{device}:{date}
    key, so FRAUDSAFE_LLM_DAILY_CAP bounds TOTAL per-device cloud spend across both paid doors."""
    fake, restore = _reset()

    def traw(client, model, prompt):
        return (_ADJ_JSON, 1000, 500)

    def vraw(client, image_b64, media_type):
        return (dict(_VISION_ASSESS), 1200, 400)

    li._raw_call = traw
    vis._raw_vision_call = vraw
    try:
        t = gov.governed_adjudicate("a message that asks for a one-time code", "text", _ENGINE, "en", "dev-both")
        assert t.get("used") is True, "the text call must be a real used=True adjudication"
        assert fake.kv.get(gov._budget_key("dev-both")) == "1", "the text call reserves slot 1 of the shared budget"
        v = gov.governed_vision("an-image-from-the-same-device", "image/png", "dev-both")
        assert v is not None, "the vision call must be a real used=true assessment"
        assert fake.kv.get(gov._budget_key("dev-both")) == "2", \
            "the vision call draws the SAME budget key -> 2 (combined text+vision cap)"
    finally:
        restore()


def test_vision_device_id_none_inert():
    """A None billing identity NEVER touches the vision tier — not the budget, not the API, and not even
    Redis: governed_vision returns None BEFORE any store access, so it stays honestly offline (mirrors the
    text tier's device_id-None-inert invariant)."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, image_b64, media_type):
        calls["n"] += 1
        return (dict(_VISION_ASSESS), 1200, 400)

    vis._raw_vision_call = raw
    try:
        a = gov.governed_vision("imgbytes", "image/png", None)
        assert a is None, f"device_id=None must be inert -> None (offline neutral), got {a!r}"
        assert calls["n"] == 0, "a None-identity image must never invoke the vision API"
        assert fake.kv.get("metrics:analyzed") is None, \
            "a None caller must not even touch Redis (no metrics:analyzed increment)"
    finally:
        restore()


def test_vision_redis_down_fails_closed():
    """With the Redis seam returning None, and (variant 2) a Redis whose get()/incr() raise, governed_vision
    fails CLOSED to None (offline) — no exception escapes, no API call (cost-safe)."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, image_b64, media_type):
        calls["n"] += 1
        return (dict(_VISION_ASSESS), 1200, 400)

    vis._raw_vision_call = raw
    try:
        gov._redis = lambda: None                            # variant 1: no store at all
        a = gov.governed_vision("img", "image/png", "dev-v1")
        assert a is None, f"a None Redis must fail closed -> None, got {a!r}"

        gov._redis = lambda: ErrorRedis()                    # variant 2: a store whose reads/writes raise
        b = gov.governed_vision("img", "image/png", "dev-v1")
        assert b is None, f"a Redis error must fail closed -> None, got {b!r}"
        assert calls["n"] == 0, "a fail-closed path must NEVER invoke the vision API"
    finally:
        restore()


def test_vision_breaker_opens():
    """LLM-03/Pitfall 3: _raw_vision_call raising repeatedly opens the SEPARATE 'llm-vision' purgatory
    circuit; while open, governed_vision returns None WITHOUT invoking _raw_vision_call (the call count
    plateaus) — the breaker wraps the RAISING vision seam, not the swallowing analyze_image."""
    fake, restore = _reset()
    assert gov.SyncCircuitBreakerFactory is not None, \
        "purgatory must be installed for the breaker (project invariant: redis/purgatory pinned)"
    calls = {"n": 0}

    def raw(client, image_b64, media_type):
        calls["n"] += 1
        raise APITimeoutError(request=None)

    vis._raw_vision_call = raw
    try:
        gov._BREAKER = gov.SyncCircuitBreakerFactory(default_threshold=3, default_ttl=30)  # small + deterministic
        counts, results = [], []
        for i in range(8):
            r = gov.governed_vision(f"unique-failing-image-{i}", "image/png", "dev-v1")
            counts.append(calls["n"])
            results.append(r)
        assert all(x is None for x in results), f"every failing/short-circuited vision call must be None, got {results}"
        assert counts[-1] < 8, f"the open breaker must SHORT-CIRCUIT (fewer _raw_vision_call than calls), got {counts}"
        assert counts[-1] == counts[-2] == counts[-3] == 3, \
            f"_raw_vision_call runs exactly threshold(3) times then plateaus once the circuit is open, got {counts}"
    finally:
        restore()


def test_vision_timeout_falls_offline():
    """A single _raw_vision_call raising APITimeoutError yields None; the breaker counts the failure but NO
    exception escapes governed_vision (the never-block invariant), and the budget reservation is refunded."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, image_b64, media_type):
        calls["n"] += 1
        raise APITimeoutError(request=None)

    vis._raw_vision_call = raw
    try:
        a = gov.governed_vision("a-slow-image", "image/png", "dev-v1")
        assert a is None, f"a timeout must fall to offline -> None, got {a!r}"
        assert calls["n"] == 1, "the single attempt must have happened (breaker closed on the first failure)"
        assert int(fake.kv.get(gov._budget_key("dev-v1")) or 0) == 0, \
            "a timed-out call must NET-ZERO the daily budget (reserve then refund on the non-used call)"
    finally:
        restore()


def test_vision_failure_not_cached():
    """Pitfall 4: a failed/raising vision call is NEVER cached (SETEX'd), so a single transient failure can
    not serve 'no verdict' for the 24h TTL; it also nets zero budget (reserve then refund)."""
    fake, restore = _reset()

    def raw(client, image_b64, media_type):
        raise APITimeoutError(request=None)

    vis._raw_vision_call = raw
    img = "an-image-that-fails"
    try:
        a = gov.governed_vision(img, "image/png", "dev-v1")
        assert a is None, "a failed vision call must degrade to None"
        assert gov._vision_cache_key(img, vis.MODEL) not in fake.kv, "a failure must NOT be cached (Pitfall 4)"
        assert int(fake.kv.get(gov._budget_key("dev-v1")) or 0) == 0, "a failed call must net-zero the daily budget"
    finally:
        restore()


def test_vision_cost_from_usage():
    """LLM-04: metrics:cost_usd = real usage x per-model price and metrics:escalated both move on a real
    used=true vision call; an UNKNOWN model prices to None (the honesty gate) and adds 0.0 to the cumulative
    cost — never a fabricated number."""
    fake, restore = _reset()

    def raw(client, image_b64, media_type):
        return (dict(_VISION_ASSESS), 1000, 500)

    vis._raw_vision_call = raw
    try:
        price = gov._PRICE.get(vis.MODEL)
        assert price is not None, f"precondition: the default vision MODEL {vis.MODEL!r} must be a known-price model"
        data = gov.governed_vision("a-priced-image", "image/png", "dev-v1")
        assert data is not None, "a real vision call returns the assessment"
        expected = round(1000 * price[0] + 500 * price[1], 6)
        assert float(fake.kv.get("metrics:cost_usd")) == expected, \
            f"cost must be real usage x the per-model price, got {fake.kv.get('metrics:cost_usd')!r}"
        assert int(fake.kv.get("metrics:escalated")) == 1, "a real vision call increments the escalated counter"

        # An unknown model prices to None directly (the honesty gate)...
        assert gov._cost_usd("some-unknown-vision-model", 10, 10) is None, \
            "an unknown model must price to None (honest — never a fabricated cost)"
        # ...and through the full path it adds 0.0 (never fabricates) while still escalating.
        cost_before = float(fake.kv.get("metrics:cost_usd"))
        vis.MODEL = "some-unknown-vision-model"
        d2 = gov.governed_vision("another-priced-image", "image/png", "dev-v1")
        assert d2 is not None, "an unknown-model call still serves the assessment"
        assert float(fake.kv.get("metrics:cost_usd")) == cost_before, \
            "an unknown model must add 0.0 to cumulative cost (honest — never a fabricated price)"
    finally:
        restore()


def test_vision_analyze_image_end_to_end():
    """The full vision.analyze_image wiring (route -> orchestrator -> vision -> governor): with cloud on and
    a real device_id, a governed call returns used_llm=True with the model's signals; a device_id=None falls
    to the neutral offline signal (used_llm=False) and never makes a second API call."""
    fake, restore = _reset()
    calls = {"n": 0}

    def raw(client, image_b64, media_type):
        calls["n"] += 1
        return (dict(_VISION_ASSESS), 900, 300)

    vis._raw_vision_call = raw
    orig_cloud = os.environ.get("FRAUDSAFE_CLOUD_AI")
    try:
        os.environ["FRAUDSAFE_CLOUD_AI"] = "1"               # the cloud privacy gate vision.analyze_image reads
        out = vis.analyze_image("img-e2e", "image/png", device_id="dev-v1")
        signals, used_llm = out[0], out[4]
        assert used_llm is True, "a real governed vision call must set used_llm=True"
        assert any(getattr(s, "detector", "") == "vision" for s in signals), "the assessment must build vision signals"
        assert calls["n"] == 1, "the real device made exactly one vision API call"

        out2 = vis.analyze_image("img-e2e-none", "image/png", device_id=None)
        assert out2[4] is False, "device_id=None must fall to the neutral offline signal (used_llm=False)"
        assert calls["n"] == 1, "the device_id=None path must NOT invoke the vision API"
    finally:
        if orig_cloud is None:
            os.environ.pop("FRAUDSAFE_CLOUD_AI", None)
        else:
            os.environ["FRAUDSAFE_CLOUD_AI"] = orig_cloud
        restore()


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
