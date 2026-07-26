"""Shared (multi-instance) rate limiting (Phase 9, BACKEND-04).

A stateless API tier runs N instances behind a load balancer. With a per-process window an attacker
gets N x the intended limit, and every deploy hands out a fresh quota — so the limit that gates
device minting (the Sybil defense the whole k=5 corroboration gate rests on) is only as strong as
the number of instances. These tests pin the two properties that fix that:

  • **Cross-instance:** two separate RateLimiter objects sharing a namespace enforce ONE window.
  • **Cross-restart:** a freshly constructed limiter still sees quota already spent (SC4).

…plus the honest degradation: with Redis unavailable the limiter still enforces per-instance and
`/api/health` reports `rate_limit: "local_only"` (D-03) rather than pretending limits are shared.

Needs Redis; skips loudly without REDIS_URL. CI/staging provide one.

    py tests/test_rate_limit_shared.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import uuid
from pathlib import Path

os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-ratelimit-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

URL_ENV = "REDIS_URL"


def _redis_available() -> bool:
    if not (os.environ.get(URL_ENV) or "").strip():
        return False
    try:
        from backend import redis_client
        r = redis_client.get_redis()
        if r is None:
            return False
        r.ping()
        return True
    except Exception:                                     # noqa: BLE001
        return False


def _skip() -> int:
    print(f"  SKIPPED test_rate_limit_shared: no reachable {URL_ENV} — this suite proves limits are "
          f"shared across instances and needs Redis.")
    print(f"          Set {URL_ENV} (e.g. redis://localhost:6379/0) to run it.")
    return 0


def _fresh_name() -> str:
    """A unique limiter namespace per case so runs never collide in a shared Redis."""
    return "test-" + uuid.uuid4().hex[:8]


# ---- checks ------------------------------------------------------------------
def test_two_instances_share_one_window(fails: list[str]) -> None:
    """The multi-instance proof: instance B sees the quota instance A already spent."""
    from backend.security import RateLimiter
    name, key = _fresh_name(), "device-1"
    a = RateLimiter(limit=3, window=60, name=name)
    b = RateLimiter(limit=3, window=60, name=name)

    if not (a.allow(key) and a.allow(key)):
        fails.append("the first two calls must be allowed (non-vacuity)")
    if not b.allow(key):                                  # 3rd overall, still under the limit
        fails.append("instance B must allow the 3rd call — the shared window has room")
    if b.allow(key):                                      # 4th overall -> over the limit
        fails.append("instance B must REJECT the 4th call: the window is shared, not per-process")


def test_limit_survives_restart(fails: list[str]) -> None:
    """SC4: a redeploy/restart must not hand out a fresh quota."""
    from backend.security import RateLimiter
    name, key = _fresh_name(), "device-2"
    first = RateLimiter(limit=2, window=60, name=name)
    first.allow(key)
    first.allow(key)                                      # quota exhausted
    reborn = RateLimiter(limit=2, window=60, name=name)   # simulates a process restart
    if reborn.allow(key):
        fails.append("a restarted instance must NOT reset the window (limits would reset on deploy)")


def test_distinct_keys_and_limiters_do_not_collide(fails: list[str]) -> None:
    """Namespacing: different limiters and different keys hold independent windows."""
    from backend.security import RateLimiter
    n1, n2 = _fresh_name(), _fresh_name()
    a = RateLimiter(limit=1, window=60, name=n1)
    b = RateLimiter(limit=1, window=60, name=n2)
    if not a.allow("k"):
        fails.append("first call on limiter A must be allowed")
    if not b.allow("k"):
        fails.append("a DIFFERENT limiter must not share limiter A's window")
    if not a.allow("other-key"):
        fails.append("a DIFFERENT key must not share the first key's window")


def test_health_reports_shared(fails: list[str]) -> None:
    from backend import security
    security.LIMITER.allow("health-probe-key")            # exercise the Redis path
    if security.rate_limit_backend() != "shared":
        fails.append(f"with Redis reachable, health must report rate_limit 'shared', got "
                     f"{security.rate_limit_backend()!r}")


def test_degrades_locally_when_redis_is_gone(fails: list[str]) -> None:
    """D-03: no Redis => still enforced per-instance, and health says so."""
    from backend import security
    original = security.RateLimiter._allow_shared
    try:
        security.RateLimiter._allow_shared = lambda self, key, now: None   # simulate an outage
        security._mark_rate_limit_degraded("simulated outage")
        lim = security.RateLimiter(limit=2, window=60, name=_fresh_name())
        if not (lim.allow("k") and lim.allow("k")):
            fails.append("the local fallback must still allow calls under the limit")
        if lim.allow("k"):
            fails.append("the local fallback must still ENFORCE the limit (not fail open)")
        if security.rate_limit_backend() != "local_only":
            fails.append("health must report rate_limit 'local_only' while degraded")
    finally:
        security.RateLimiter._allow_shared = original


CHECKS = [
    ("two instances share one window", test_two_instances_share_one_window),
    ("limit survives a restart", test_limit_survives_restart),
    ("namespaces do not collide", test_distinct_keys_and_limiters_do_not_collide),
    ("health reports shared", test_health_reports_shared),
    ("degrades locally without redis", test_degrades_locally_when_redis_is_gone),
]


def run() -> int:
    if not _redis_available():
        return _skip()
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        try:
            check(fails)
        except Exception as e:                            # noqa: BLE001
            fails.append(f"{name}: {type(e).__name__}: {e}")
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print(f"  - {f}")
        return 1
    print(f"\nShared rate-limit invariants OK - {len(CHECKS)} checks "
          f"(cross-instance, cross-restart, honest local_only fallback)")
    return 0


def test_rate_limit_shared_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
