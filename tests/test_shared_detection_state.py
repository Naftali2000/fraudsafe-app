"""Shared detection state across a stateless tier (Phase 9, BACKEND-04 / D-01, D-02).

Two kinds of state, deliberately stored differently:

  • **Learned adaptive weights → Postgres (durable).** They are earned slowly — an indicator only
    promotes after k=5 DISTINCT devices corroborate it — and the free-tier Redis has NO persistence,
    so a flush would erase the one thing this system accumulates and cannot regenerate.
  • **Conversation arcs → Redis (ephemeral, TTL'd).** A long-con arc only matters for as long as the
    sender is active, and it must be visible to whichever instance the next message lands on.

Both are **fail-soft**: a store outage degrades LEARNING or arc-joining, never DETECTION (D-02) —
a verdict that arrives late is worthless.

And the invariant that protects the FPR budget: an ISOLATED model (one whose `_MODEL_FILE` was
rebound, which is how `eval_harness._reset_adaptive()` works) must never read or write shared state,
so a configured database can never leak learned weights into an eval run.

Skips loudly per-backend when Postgres/Redis are absent; CI provides both.

    py tests/test_shared_detection_state.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-shared-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dbtest  # noqa: E402


def _redis_ok() -> bool:
    if not (os.environ.get("REDIS_URL") or "").strip():
        return False
    try:
        from backend import redis_client
        r = redis_client.get_redis()
        return r is not None and bool(r.ping())
    except Exception:                                   # noqa: BLE001
        return False


# ---- adaptive weights in Postgres -------------------------------------------
def test_weights_shared_across_instances(fails: list[str]) -> None:
    """A weight promoted on instance A is visible to a freshly constructed instance B."""
    if not dbtest.available():
        return
    dbtest.reset_schema()
    import backend.detection.adaptive as adaptive

    # Point BOTH the live path and the default at one temp file so this model is NOT "isolated"
    # and therefore does use shared state (production behavior).
    d = Path(tempfile.mkdtemp(prefix="fraudsafe-shared-model-"))
    saved_default, saved_file, saved_dir = (adaptive._DEFAULT_MODEL_FILE,
                                            adaptive._MODEL_FILE, adaptive._DATA_DIR)
    try:
        adaptive._DATA_DIR = d
        adaptive._MODEL_FILE = adaptive._DEFAULT_MODEL_FILE = d / "adaptive_model.json"

        a = adaptive.AdaptiveModel()
        text = "quixotrone voucher claim inside"
        ind = next(i for i in adaptive._indicators(text) if i == "t:quixotrone")
        for i in range(adaptive.CORROBORATION_K):        # k=5 distinct devices -> promote
            a.ingest_report(text, device_id=f"shared-dev-{i}")
        if a.weights.get(ind, 0.0) <= 0.0:
            fails.append("setup: the k=5 gate should have promoted the indicator")
            return
        if not (d / "adaptive_model.json").exists():
            pass                                         # expected: it went to Postgres, not the file

        b = adaptive.AdaptiveModel()                     # a "new instance" — loads shared state
        if b.weights.get(ind, 0.0) <= 0.0:
            fails.append("a new instance must load the weight promoted by another instance "
                         "(shared durable state)")
    finally:
        adaptive._DEFAULT_MODEL_FILE, adaptive._MODEL_FILE, adaptive._DATA_DIR = (
            saved_default, saved_file, saved_dir)


def test_isolated_model_never_touches_shared_state(fails: list[str]) -> None:
    """THE eval-protection invariant: a rebound _MODEL_FILE means no shared reads/writes."""
    if not dbtest.available():
        return
    import backend.detection.adaptive as adaptive
    d = Path(tempfile.mkdtemp(prefix="fraudsafe-isolated-"))
    saved_file, saved_dir = adaptive._MODEL_FILE, adaptive._DATA_DIR
    try:
        adaptive._DATA_DIR = d
        adaptive._MODEL_FILE = d / "adaptive_model.json"   # rebound => isolated (default unchanged)
        if not adaptive._is_isolated():
            fails.append("a rebound model file must be reported as isolated")
        m = adaptive.AdaptiveModel()
        if m.weights:
            fails.append("an isolated model must start PRISTINE even with a database configured "
                         "(otherwise eval_harness would inherit live learned weights)")
        if m._shared_load() is not None:
            fails.append("an isolated model must not read shared state")
        if m._shared_save({"weights": {"t:leak": 1.0}}) is not False:
            fails.append("an isolated model must not write shared state")
    finally:
        adaptive._MODEL_FILE, adaptive._DATA_DIR = saved_file, saved_dir


def test_adaptive_fails_soft_without_database(fails: list[str]) -> None:
    """No database (or a broken one) must not break construction — learning degrades, not detection."""
    import backend.detection.adaptive as adaptive
    saved = os.environ.pop("FRAUDSAFE_DATABASE_URL", None)
    try:
        m = adaptive.AdaptiveModel()                     # must not raise
        if m._shared_load() is not None:
            fails.append("with no database, shared load must return None (file path is used)")
    except Exception as e:                               # noqa: BLE001
        fails.append(f"constructing a model without a database must not raise: {type(e).__name__}: {e}")
    finally:
        if saved is not None:
            os.environ["FRAUDSAFE_DATABASE_URL"] = saved


# ---- conversation arcs in Redis ---------------------------------------------
def test_arc_shared_across_trackers(fails: list[str]) -> None:
    """An arc recorded by one instance is visible to another — the multi-instance arc fix."""
    if not _redis_ok():
        return
    import time as _t
    import uuid
    from backend.detection import conversation
    sender = "+9725" + uuid.uuid4().hex[:7]
    a, b = conversation.ConversationTracker(), conversation.ConversationTracker()
    a.record(sender, ["trust_build"], "pig_butchering", [], "safe")
    hist = b._recent(conversation._key(sender), _t.time())
    if not hist:
        fails.append("tracker B must see the arc recorded by tracker A (shared Redis state)")
    # non-vacuity: B has nothing of its own in memory, so a hit proves the SHARED read worked
    if b._threads:
        fails.append("tracker B should have no local history — the hit must come from shared state")


def test_arc_stores_no_message_text(fails: list[str]) -> None:
    """Canary: only non-content arc fields may be persisted."""
    if not _redis_ok():
        return
    from backend.detection import conversation
    import uuid, time as _t
    sender = "+9725" + uuid.uuid4().hex[:7]
    t = conversation.ConversationTracker()
    t.record(sender, ["trust_build"], "pig_butchering", ["crypto"], "caution")
    hist = t._shared_get(conversation._key(sender))
    if hist is None:
        fails.append("expected shared arc state to be readable")
        return
    allowed = {"ts", "tactics", "family", "rails", "risk"}
    for entry in hist:
        extra = set(entry) - allowed
        if extra:
            fails.append(f"arc entry carries unexpected fields (possible content leak): {extra}")


def test_arc_falls_back_locally(fails: list[str]) -> None:
    """With Redis unavailable the tracker still works in-process (D-02)."""
    from backend.detection.conversation import ConversationTracker
    t = ConversationTracker()
    original = ConversationTracker._shared_get
    try:
        ConversationTracker._shared_get = lambda self, key: None      # simulate an outage
        t.record("+972500000001", ["trust_build"], "pig_butchering", [], "safe")
        import time as _t
        from backend.detection import conversation
        hist = t._recent(conversation._key("+972500000001"), _t.time())
        if not hist:
            fails.append("with Redis down the tracker must still keep local arc history")
    finally:
        ConversationTracker._shared_get = original


CHECKS = [
    ("weights shared across instances", test_weights_shared_across_instances),
    ("isolated model never touches shared state", test_isolated_model_never_touches_shared_state),
    ("adaptive fails soft without a database", test_adaptive_fails_soft_without_database),
    ("arc shared across trackers", test_arc_shared_across_trackers),
    ("arc stores no message text", test_arc_stores_no_message_text),
    ("arc falls back locally", test_arc_falls_back_locally),
]


def run() -> int:
    have_db, have_redis = dbtest.available(), _redis_ok()
    if not have_db and not have_redis:
        print("  SKIPPED test_shared_detection_state: neither FRAUDSAFE_DATABASE_URL nor a reachable "
              "REDIS_URL is configured — this suite proves state is shared across instances.")
        return 0
    if not have_db:
        print("  note: no FRAUDSAFE_DATABASE_URL — the Postgres (adaptive) cases are skipped")
    if not have_redis:
        print("  note: no reachable REDIS_URL — the Redis (arc) cases are skipped")
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        try:
            check(fails)
        except Exception as e:                          # noqa: BLE001
            fails.append(f"{name}: {type(e).__name__}: {e}")
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print(f"  - {f}")
        return 1
    print(f"\nShared detection-state invariants OK - {len(CHECKS)} checks "
          f"(durable weights, TTL'd arcs, fail-soft, eval isolation preserved)")
    return 0


def test_shared_detection_state_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
