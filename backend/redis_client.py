"""Fail-fast shared Redis client — the single Render Key Value seam (Phase 6, LLM-01/LLM-02).

WHY THIS EXISTS
    The LLM governance layer (Plan 06-04) and the admin /api/metrics endpoint (Plan 06-05) need a
    request cache + per-device daily budget counter + cost/escalation counters that live in Render's
    managed Key Value (Redis-compatible) service. This module owns the ONE connection lifecycle they
    reach through — a pooled client built once from REDIS_URL — so no caller ever constructs its own.
    It is deliberately SHARED: Phase 9 (BACKEND-04) reuses this very get_redis() for the stateless
    rate-limiter/cache (the STATE cross-phase note), which is why it lives at the backend root rather
    than inside detection/.

NEVER-BLOCK / FAIL-FAST (D-08, CLAUDE.md "Latency")
    The live verdict path must NEVER block on the network. redis-py 8.0 ships defaults that are
    dangerous for a latency-critical caller: a 5s socket timeout AND a retry object with 10 retries
    plus backoff (06-RESEARCH Pitfall 1) — an unreachable Redis would stall the live verdict for many
    seconds. We therefore build the client FAIL-FAST — aggressive 0.3s connect/read timeouts and ZERO
    retries — so a Redis outage surfaces within ~0.3s instead of a multi-second hang. The never-block
    invariant is satisfied at the client itself, before any caller logic runs.

FAIL CLOSED TO OFFLINE (D-01)
    get_redis() returns None when REDIS_URL is unset (local dev, the eval harness, any box with no Key
    Value provisioned) — memoized so a missing URL is probed at most once, never re-read on every
    request. On None, callers fail CLOSED: treat the device as over-budget, skip the LLM, and return
    the offline rules/ML verdict exactly as the app runs today with no Redis. This is also cost-safe —
    "no budget store" means "over budget" to every caller, so a Redis outage can never open an
    uncapped-LLM-spend hole. The guarded `from redis import Redis` degrades to None if redis is not
    installed at all (mirrors the security.py / ml_signal.py / rdap_intel.py guarded-import idiom).

Run:  py tests/test_redis_client.py   (no real Redis / no network — the redis symbols are mocked).
"""
from __future__ import annotations

import os

# ---- guarded optional runtime import (degrade to offline, never crash the verdict path) ----
# Mirrors security.py:27-32 / ml_signal.py:55-65 / rdap_intel.py:50-58. If redis is not installed
# the module still imports and get_redis() returns None (fail closed → the offline verdict stands).
try:
    from redis import Redis
    from redis.retry import Retry
    from redis.backoff import NoBackoff
except ImportError:  # pragma: no cover - exercised only where redis is absent; degrades to None
    Redis = None
    Retry = None
    NoBackoff = None

# ---- build-once module singleton (the llm_intent._client / security._get_fernet idiom) ----
_redis: Redis | None = None
_tried = False


def get_redis() -> Redis | None:
    """Return the shared, pooled, FAIL-FAST Redis client, or None when unconfigured/unavailable.

    None when REDIS_URL is unset (local dev / no Key Value) — callers then fail CLOSED and skip the
    LLM (D-01), never a crash. Built once and memoized via `_tried` so a missing URL is probed at
    most once, not re-read on every request. SHARED — Phase 9 (BACKEND-04) reuses this seam.

    Fail-fast by construction (06-RESEARCH Pitfall 1): short connect/read timeouts + ZERO retries so
    an unreachable Redis raises within ~0.3s instead of the redis-py 8.0 default 10-retry / 5s hang,
    satisfying the never-block invariant (D-08) at the client itself.
    """
    global _redis, _tried
    if _redis is not None or _tried:
        return _redis                 # memoized: a built client OR a prior None (never re-probe)
    _tried = True
    if Redis is None:                 # redis not installed → degrade to offline (fail closed)
        return None
    url = os.environ.get("REDIS_URL")
    if not url:
        return None                   # local dev / no Key Value provisioned → fail closed (skip LLM)
    # NEVER A CRASH (D-08): Redis.from_url() raises SYNCHRONOUSLY (redis 8.0, confirmed) on a malformed
    # URL — wrong/missing scheme, stray whitespace, an internal hostname pasted without redis:// — the
    # exact mistake likely during the Render Key Value setup this phase introduces. Wrap construction so
    # a bad URL fails CLOSED to None (identical to "unset"), keeping /api/metrics honest instead of an
    # uncaught 500 that would leak the endpoint's existence. `_tried=True` above still memoizes it, so a
    # misconfigured URL is probed at most once and stays None thereafter.
    try:
        _redis = Redis.from_url(
            url,
            socket_connect_timeout=0.3,             # NEVER-BLOCK: redis-py 8.0 default is 5s — cap the connect
            socket_timeout=0.3,                     # NEVER-BLOCK: bound EVERY op so a stalled read can't hang the verdict
            retry=Retry(NoBackoff(), retries=0),    # NEVER-BLOCK: kill the redis-py 8.0 default 10-retry/backoff storm
            health_check_interval=0,                # no periodic PING adding latency to a borrowed connection
            max_connections=16,                     # bound the pool (free Key Value ~100 conns, single instance)
            decode_responses=True,                  # str in/out so callers round-trip JSON directly
        )
    except Exception:
        _redis = None                 # malformed / unusable REDIS_URL → fail closed, exactly like "unset"
    return _redis
