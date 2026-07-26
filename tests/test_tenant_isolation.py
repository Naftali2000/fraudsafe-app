"""Per-tenant isolation — negative authorization tests (Phase 8, BACKEND-03).

The multi-user promise in one sentence: **device B can never read or mutate device A's data.**
These are deliberately NEGATIVE tests — they assert what must NOT be reachable — plus the positive
counterparts, because an isolation suite that only proves denial would also pass if the feature were
simply broken for everyone.

Tenancy is enforced at ONE choke point (`repository._scoped` + `repository.Scope`), so this suite
also pins the choke point's own fail-closed behavior: an empty scope RAISES rather than widening to
"every row".

Needs a database; skips loudly without FRAUDSAFE_DATABASE_URL (CI always provides one).

    py tests/test_tenant_isolation.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-tenant-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dbtest  # noqa: E402


def _verdict(**kw):
    from backend.schema import Verdict
    base = {"channel": "text", "risk_level": "danger", "confidence": 0.9}
    base.update(kw)
    return Verdict(**base)


def _two_devices():
    from backend import store
    dbtest.reset_schema()
    a = store.register_device("Device A")
    b = store.register_device("Device B")
    return a, b


# ---- negative: cross-tenant reads --------------------------------------------
def test_device_b_cannot_read_device_a_log(fails: list[str]) -> None:
    from backend import store
    a, b = _two_devices()
    v = _verdict(content_preview="A's private message")
    store.add_log(v, a["device_id"])

    if len(store.get_log(a["device_id"])) != 1:
        fails.append("device A must see its own log entry (non-vacuity)")
    b_log = store.get_log(b["device_id"])
    if b_log:
        fails.append(f"device B must NOT see device A's log entries (got {len(b_log)})")


def test_device_b_cannot_read_device_a_blocklist(fails: list[str]) -> None:
    from backend import store
    a, b = _two_devices()
    store.add_block("evil-a.example", None, a["device_id"])

    if len(store.get_blocklist(a["device_id"])) != 1:
        fails.append("device A must see its own block (non-vacuity)")
    if store.get_blocklist(b["device_id"]):
        fails.append("device B must NOT see device A's blocklist")
    # and A's block must not silently apply to B
    if store.blocked_match(b["device_id"], "evil-a.example", "") is not None:
        fails.append("device A's personal block must NOT match for device B")


def test_device_b_cannot_read_device_a_stats(fails: list[str]) -> None:
    from backend import store
    a, b = _two_devices()
    for _ in range(3):
        store.add_log(_verdict(), a["device_id"])
    if store.stats(a["device_id"])["checked"] != 3:
        fails.append("device A's own stats must count its own scans (non-vacuity)")
    if store.stats(b["device_id"])["checked"] != 0:
        fails.append("device B's stats must NOT include device A's activity")


def test_outsider_cannot_see_a_family(fails: list[str]) -> None:
    from backend import store
    a, b = _two_devices()
    store.create_family(a["device_id"], "A's family")
    if store.family_view(b["device_id"]) is not None:
        fails.append("a device in no family must NOT get a family view")
    outsider = store.register_device("Outsider")
    store.create_family(outsider["device_id"], "Other family")
    va = store.family_view(a["device_id"])
    if any(m["name"] == "Outsider" for m in va["members"]):
        fails.append("one family's view must never contain another family's members")


def test_guardian_view_excludes_other_families_threats(fails: list[str]) -> None:
    """The guardian's cross-member read is scoped to HER family's members, nobody else's."""
    from backend import store
    dbtest.reset_schema()
    head = store.register_device("Guardian")
    kid = store.register_device("Kid")
    fam = store.create_family(head["device_id"], "Ours")
    store.join_family(kid["device_id"], fam["code"])

    stranger = store.register_device("Stranger")
    store.add_log(_verdict(content_preview="stranger's message",
                           should_alert=True), stranger["device_id"])
    store.add_log(_verdict(content_preview="kid's message", should_alert=True), kid["device_id"])

    view = store.family_view(head["device_id"])
    previews = [t["preview"] for t in view["threats"]]
    if not any("kid's message" in p for p in previews):
        fails.append("the guardian must see her own family member's threat (non-vacuity)")
    if any("stranger's message" in p for p in previews):
        fails.append("the guardian must NEVER see a non-member's threat")
    # head logged nothing, kid logged once, the stranger logged once elsewhere: the family tally
    # must be exactly 1. A 2 would mean the stranger's scan leaked into this family's aggregate.
    if view["tally"]["checked"] != 1:
        fails.append(f"family tally must count ONLY its own members' scans (expected 1, got "
                     f"{view['tally']['checked']} — a non-member's activity leaked in)")


# ---- negative: cross-tenant writes -------------------------------------------
def test_device_b_cannot_act_on_device_a_verdict(fails: list[str]) -> None:
    from backend import store
    a, b = _two_devices()
    v = _verdict(fraud_family="phishing_bank")
    store.add_log(v, a["device_id"])

    if store.set_user_action(v.id, "blocked", a["device_id"]) is not True:
        fails.append("the owning device must be able to record an action (non-vacuity)")
    if store.set_user_action(v.id, "reported", b["device_id"]) is not False:
        fails.append("device B must NOT be able to act on device A's verdict")
    if store.verdict_family_for(v.id, a["device_id"]) != "phishing_bank":
        fails.append("the owner must read its own verdict's family (non-vacuity)")
    if store.verdict_family_for(v.id, b["device_id"]) is not None:
        fails.append("device B must NOT read the family of device A's verdict (H-02 provenance)")


def test_non_head_cannot_block_for_the_family(fails: list[str]) -> None:
    from backend import store
    dbtest.reset_schema()
    head = store.register_device("Head")
    kid = store.register_device("Kid")
    fam = store.create_family(head["device_id"], "Fam")
    store.join_family(kid["device_id"], fam["code"])
    try:
        store.family_block(kid["device_id"], "target.example")
        fails.append("a non-head must NOT be able to block for the whole family")
    except PermissionError:
        pass


def test_consent_purge_is_device_scoped(fails: list[str]) -> None:
    """Revoking A's consent must not delete B's pending captures."""
    from backend import store
    dbtest.reset_schema()
    store.set_training_consent("dev-a", True)
    store.set_training_consent("dev-b", True)
    store.enqueue_review({"device_id": "dev-a", "review_status": "pending", "text": "a"})
    store.enqueue_review({"device_id": "dev-b", "review_status": "pending", "text": "b"})

    store.set_training_consent("dev-a", False)          # revocation purges A only
    remaining = [r.get("device_id") for r in store.read_review_queue()]
    if "dev-a" in remaining:
        fails.append("revoking A's consent must purge A's pending captures")
    if "dev-b" not in remaining:
        fails.append("revoking A's consent must NOT touch B's captures")


# ---- the choke point itself --------------------------------------------------
def test_empty_scope_fails_closed(fails: list[str]) -> None:
    """An unscoped query must RAISE, never silently return every tenant's rows."""
    from backend import db, repository
    dbtest.reset_schema()
    empty = repository.Scope()                          # no device ids, not unrestricted
    try:
        db.run_sync(lambda: repository.list_log(empty))
        fails.append("an empty Scope must raise TenantScopeError, not return all rows")
    except repository.TenantScopeError:
        pass
    # the operator escape hatch still works (offline tooling)
    try:
        db.run_sync(lambda: repository.list_log(repository.Scope.operator()))
    except Exception as e:                              # noqa: BLE001
        fails.append(f"Scope.operator() must still work for tooling: {type(e).__name__}: {e}")


def test_every_route_scopes_from_authenticated_device(fails: list[str]) -> None:
    """Source check: no /api/* data route may take a device id from the request body — the scope
    must come from _auth's verified token (main.py `dev["id"]`)."""
    src = (Path(__file__).resolve().parent.parent / "backend" / "main.py").read_text(encoding="utf-8")
    for bad in ("store.get_log(req.", "store.stats(req.", "store.set_user_action(req.verdict_id, req.",
                "store.family_view(req.", "store.get_blocklist(req."):
        if bad in src:
            fails.append(f"a data route derives its scope from the request body: {bad!r}")
    if 'store.get_log(dev["id"])' not in src:
        fails.append("expected the log route to scope from the authenticated dev['id'] "
                     "(non-vacuity for this source check)")


CHECKS = [
    ("B cannot read A's log", test_device_b_cannot_read_device_a_log),
    ("B cannot read A's blocklist", test_device_b_cannot_read_device_a_blocklist),
    ("B cannot read A's stats", test_device_b_cannot_read_device_a_stats),
    ("outsider cannot see a family", test_outsider_cannot_see_a_family),
    ("guardian view excludes non-members", test_guardian_view_excludes_other_families_threats),
    ("B cannot act on A's verdict", test_device_b_cannot_act_on_device_a_verdict),
    ("non-head cannot family-block", test_non_head_cannot_block_for_the_family),
    ("consent purge is device-scoped", test_consent_purge_is_device_scoped),
    ("empty scope fails closed", test_empty_scope_fails_closed),
    ("routes scope from authenticated device", test_every_route_scopes_from_authenticated_device),
]


def run() -> int:
    if not dbtest.available():
        return dbtest.skip("test_tenant_isolation")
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
    print(f"\nTenant isolation OK - {len(CHECKS)} checks "
          f"(cross-device reads/writes denied, guardian view member-scoped, choke point fail-closed)")
    return 0


def test_tenant_isolation_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
