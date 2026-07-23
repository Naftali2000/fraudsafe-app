"""Fail-fast shared Redis client tests — the Phase-6 get_redis() seam (LLM-01/LLM-02, D-01/D-08).

Proves the load-bearing properties of backend/redis_client.py directly, so a regression is a red
build independent of any live Redis. NO real Redis server and NO network ever run: the unset-URL
paths return before any construction, and the fail-fast build is exercised through a fake
Redis/Retry/NoBackoff swapped onto the module (the sanctioned mock-seam idiom, CLAUDE.md Naming):

  (1) URL UNSET -> None       — with REDIS_URL unset, get_redis() returns None (the D-01 fail-closed
                                store): callers skip the LLM and fall to the offline verdict, never a crash.
  (2) MISS IS MEMOIZED        — after a first None, the module memoizes via `_tried` and does NOT
                                re-probe: a second call returns None WITHOUT re-entering the build path
                                (no per-request os.environ read / no re-construction).
  (3) FAIL-FAST BUILD         — with REDIS_URL set, get_redis() builds the client ONCE with the
                                never-block kwargs (06-RESEARCH Pitfall 1): 0.3s connect + 0.3s op
                                timeouts, a ZERO-retry Retry, decode_responses=True.

Run:  py tests/test_redis_client.py   (or via pytest)
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Throwaway data dir + no cloud key + no Redis URL — the sanctioned test-isolation seam so the
# import is offline-deterministic and the fail-closed (unset-URL) path is the default.
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-redis-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.pop("REDIS_URL", None)

from backend import redis_client                                # noqa: E402


def _reset() -> None:
    """Clear the module singleton + the REDIS_URL env so tests never contaminate each other."""
    redis_client._redis = None
    redis_client._tried = False
    os.environ.pop("REDIS_URL", None)


def test_no_url_returns_none():
    """(1) With REDIS_URL unset, get_redis() returns None — the fail-closed store (D-01): callers
    skip the LLM and fall to the offline verdict, never a crash."""
    _reset()
    assert redis_client.get_redis() is None, "no REDIS_URL must yield None (fail closed → offline)"


def test_missing_url_is_memoized():
    """(2) After a first None (URL unset), get_redis() memoizes via `_tried` and does NOT re-probe:
    a second call returns None WITHOUT re-entering the build path — even if a URL appears meanwhile
    (no re-read of os.environ, no re-construction). Proven by spying that the build path is not
    re-entered: a booby-trapped Redis.from_url would raise if the memoized miss were re-probed."""
    _reset()
    assert redis_client.get_redis() is None, "first call: no URL → None"
    assert redis_client._tried is True, "the miss must be memoized (_tried set) so it is not re-probed"

    class _Boom:
        @staticmethod
        def from_url(*args, **kwargs):
            raise AssertionError("build path re-entered after a memoized miss — memoization failed")

    orig = redis_client.Redis
    try:
        redis_client.Redis = _Boom
        os.environ["REDIS_URL"] = "redis://should-not-be-read:6379"   # memoization must short-circuit first
        assert redis_client.get_redis() is None, "second call must still return None (memoized)"
    finally:
        redis_client.Redis = orig
        os.environ.pop("REDIS_URL", None)


def test_client_built_failfast():
    """(3) With REDIS_URL set, get_redis() builds the client ONCE with the fail-fast kwargs
    (06-RESEARCH Pitfall 1): 0.3s connect + 0.3s op timeouts, a ZERO-retry Retry, decode_responses.
    A fake Redis/Retry/NoBackoff records the construction — no real redis, no network."""
    _reset()
    rec: dict = {}

    class _FakeRetry:
        def __init__(self, backoff, retries):
            self.backoff = backoff
            self.retries = retries                 # record so the test can assert zero retries

    class _FakeRedis:
        @staticmethod
        def from_url(url, **kwargs):
            rec["url"] = url
            rec["kwargs"] = kwargs
            return object()                        # a sentinel "client" — never a real connection

    orig_redis, orig_retry, orig_backoff = (
        redis_client.Redis, redis_client.Retry, redis_client.NoBackoff)
    try:
        redis_client.Redis = _FakeRedis
        redis_client.Retry = _FakeRetry
        redis_client.NoBackoff = lambda: "no-backoff"
        os.environ["REDIS_URL"] = "redis://fake-kv:6379"
        client = redis_client.get_redis()
        assert client is not None, "a set REDIS_URL must build a client"
        kw = rec["kwargs"]
        assert kw["socket_connect_timeout"] == 0.3, \
            f"connect timeout must be 0.3s (never-block), got {kw.get('socket_connect_timeout')!r}"
        assert kw["socket_timeout"] == 0.3, \
            f"op timeout must be 0.3s (never-block), got {kw.get('socket_timeout')!r}"
        assert kw["retry"].retries == 0, \
            f"retry must carry 0 retries (kill the redis-py 8.0 10-retry default), got {kw['retry'].retries!r}"
        assert kw["decode_responses"] is True, "decode_responses must be True (str in/out for JSON)"
    finally:
        (redis_client.Redis, redis_client.Retry, redis_client.NoBackoff) = (
            orig_redis, orig_retry, orig_backoff)
        _reset()


def test_malformed_url_fails_closed():
    """(4) CR-03/D-08: a malformed/unusable REDIS_URL must FAIL CLOSED (None), never raise —
    Redis.from_url() raises synchronously on a bad scheme, and get_redis()'s 'never a crash'
    contract requires that to degrade to offline (exactly like 'unset'). Memoized via `_tried`, so the
    misconfiguration is probed at most once and stays None thereafter (masking, not re-crashing)."""
    _reset()

    class _Boom:
        @staticmethod
        def from_url(*args, **kwargs):
            raise ValueError("Redis URL must specify one of the following schemes (redis://, rediss://, unix://)")

    orig = redis_client.Redis
    try:
        redis_client.Redis = _Boom
        os.environ["REDIS_URL"] = "not-a-valid-url-at-all"
        assert redis_client.get_redis() is None, "a malformed REDIS_URL must fail closed (None), not raise"
        assert redis_client._tried is True, "the failed build must be memoized (_tried set) — probed at most once"
        # A second call must return the memoized None WITHOUT re-entering the (still-booby-trapped) build.
        assert redis_client.get_redis() is None, "a subsequent call must return the memoized None (no re-probe)"
    finally:
        redis_client.Redis = orig
        _reset()


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    failed = 0
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    for name, fn in tests:
        try:
            fn()
            print(f"  ok    {name}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL  {name}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
