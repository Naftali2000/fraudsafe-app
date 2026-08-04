"""Data-subject erasure and access — `POST /api/delete-account`, `GET /api/export-data`.

The privacy policy has promised deletion since it was written, and until this suite landed no
route performed it. A Google Play listing requires one. That gap is the reason these are
NEGATIVE-first tests: the dangerous failure is not a crash, it is a delete that reports success
while leaving rows behind, which is a broken privacy promise with no observable symptom.

The load-bearing check here is `test_purge_covers_every_device_scoped_table`. It walks SQLAlchemy's
mapper registry and fails if any table carries a `device_id` column that `purge_device` does not
delete from. Without it, adding a device-scoped table in six months silently reintroduces the exact
bug this suite exists to close — and nothing would fail.

Needs a database; skips loudly without FRAUDSAFE_DATABASE_URL (CI always provides one).

    py tests/test_account_deletion.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-erasure-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dbtest  # noqa: E402


def _verdict(**kw):
    from backend.schema import Verdict
    base = {"channel": "text", "risk_level": "danger", "confidence": 0.9}
    base.update(kw)
    return Verdict(**base)


def _seed(device_id: str, tag: str) -> None:
    """Put a row in every device-scoped table for this device."""
    from backend import store
    store.add_log(_verdict(content_preview=f"{tag} message"), device_id)
    store.add_block(f"evil-{tag}.example", None, device_id)
    store.add_report(f"scammer-{tag}@example.com", None, False, device_id)
    store.set_training_consent(device_id, True)
    store.enqueue_review({"device_id": device_id, "review_status": "pending",
                          "content": f"{tag} captured text", "channel": "text", "lang": "en"})


def _two_devices():
    from backend import store
    dbtest.reset_schema()
    a = store.register_device("Device A")
    b = store.register_device("Device B")
    return a, b


def _counts(device_id: str) -> dict:
    from backend import repository, store
    return store._run(lambda: repository.device_row_counts(device_id))


# ---- erasure actually erases -------------------------------------------------
def test_delete_empties_every_device_scoped_table(fails: list[str]) -> None:
    from backend import store
    a, _ = _two_devices()
    _seed(a["device_id"], "a")

    before = _counts(a["device_id"])
    if not all(before[t] > 0 for t in ("audit_log", "blocklist", "reports", "review_queue")):
        fails.append(f"non-vacuity: seed must populate every table, got {before}")
    if before["devices"] != 1:
        fails.append(f"non-vacuity: device row must exist before deletion, got {before}")

    store.delete_device_data(a["device_id"])

    after = _counts(a["device_id"])
    leftovers = {t: n for t, n in after.items() if n}
    if leftovers:
        fails.append(f"deletion left rows behind: {leftovers}")


def test_delete_reports_what_it_removed(fails: list[str]) -> None:
    from backend import store
    a, _ = _two_devices()
    _seed(a["device_id"], "a")
    removed = store.delete_device_data(a["device_id"])
    for table in ("audit_log", "blocklist", "reports", "review_queue", "devices"):
        if removed.get(table, 0) < 1:
            fails.append(f"reported count for {table} must be >= 1, got {removed.get(table)!r}")


def test_delete_does_not_touch_another_device(fails: list[str]) -> None:
    """The negative test. Erasure is a global DELETE away from being a catastrophe."""
    from backend import store
    a, b = _two_devices()
    _seed(a["device_id"], "a")
    _seed(b["device_id"], "b")

    store.delete_device_data(a["device_id"])

    kept = _counts(b["device_id"])
    for table in ("audit_log", "blocklist", "reports", "review_queue"):
        if kept[table] < 1:
            fails.append(f"device B lost its {table} rows when device A was deleted ({kept})")
    if kept["devices"] != 1:
        fails.append("device B's own row was removed when device A was deleted")
    if store.verify_device(b["device_id"], b["token"]) is None:
        fails.append("device B's credential stopped working when device A was deleted")


def test_delete_is_idempotent(fails: list[str]) -> None:
    from backend import store
    a, _ = _two_devices()
    _seed(a["device_id"], "a")
    store.delete_device_data(a["device_id"])
    try:
        second = store.delete_device_data(a["device_id"])
    except Exception as e:                              # noqa: BLE001
        fails.append(f"re-deleting must be a no-op, raised {type(e).__name__}: {e}")
        return
    if any(second.values()):
        fails.append(f"re-deleting must remove nothing, got {second}")


def test_deleted_device_token_stops_working(fails: list[str]) -> None:
    from backend import store
    a, _ = _two_devices()
    _seed(a["device_id"], "a")
    if store.verify_device(a["device_id"], a["token"]) is None:
        fails.append("non-vacuity: the token must work before deletion")
    store.delete_device_data(a["device_id"])
    if store.verify_device(a["device_id"], a["token"]) is not None:
        fails.append("a deleted device's token must no longer authenticate")


# ---- the guard that keeps this fix true ---------------------------------------
def test_purge_covers_every_device_scoped_table(fails: list[str]) -> None:
    """Fail if any mapped table carries a device_id column that purge_device ignores.

    This is the durability check. `purge_device` enumerates its tables explicitly (on purpose —
    see its docstring), which is safe only while something notices when a new one appears.
    """
    from backend import repository
    covered = {m.__tablename__ for m in repository.DEVICE_SCOPED_MODELS}
    missing = []
    for mapper in repository.Base.registry.mappers:
        cls = mapper.class_
        table = cls.__tablename__
        if table in covered or cls is repository.Device:
            continue
        if any(c.name == "device_id" for c in mapper.local_table.columns):
            missing.append(table)
    if missing:
        fails.append(f"tables with a device_id column not covered by purge_device: {missing}. "
                     f"Add them to purge_device() and DEVICE_SCOPED_MODELS.")


# ---- families: deletion must not orphan anyone --------------------------------
# NOTE ON WHAT THESE ASSERT AGAINST: `family_view()` deliberately does NOT expose member
# device ids — members see names, roles and tallies, never each other's identifiers. That is a
# privacy decision, not an omission, so membership and headship are asserted against the stored
# family record (`_family_of`) while the user-visible shape is checked through the view.
def test_deleting_a_member_leaves_the_family_intact(fails: list[str]) -> None:
    from backend import store
    a, b = _two_devices()
    fam = store.create_family(a["device_id"], "Test family")
    store.join_family(b["device_id"], fam["code"])

    store.delete_device_data(b["device_id"])

    rec = store._family_of(a["device_id"])
    if rec is None:
        fails.append("the family must survive a member deleting their account")
        return
    ids = [m["device_id"] for m in (rec.get("members") or [])]
    if b["device_id"] in ids:
        fails.append("a deleted member must not remain in the family member list")
    if a["device_id"] not in ids:
        fails.append("the remaining head must still be a member")
    view = store.family_view(a["device_id"])
    if view is None or len(view.get("members") or []) != 1:
        fails.append(f"the head's view must show exactly one remaining member, got {view}")


def test_deleting_the_head_promotes_and_does_not_orphan(fails: list[str]) -> None:
    from backend import store
    a, b = _two_devices()
    fam = store.create_family(a["device_id"], "Test family")
    store.join_family(b["device_id"], fam["code"])

    store.delete_device_data(a["device_id"])

    rec = store._family_of(b["device_id"])
    if rec is None:
        fails.append("the remaining member must still have a family after the head deletes")
        return
    if rec.get("head") != b["device_id"]:
        fails.append(f"headship must transfer to the remaining member, head={rec.get('head')!r}")
    ids = [m["device_id"] for m in (rec.get("members") or [])]
    if a["device_id"] in ids:
        fails.append("the deleted head must not remain in the member list")
    promoted = store._device(b["device_id"])
    if promoted is None or promoted.get("role") != "head":
        fails.append(f"the promoted member's device row must say role=head, got {promoted}")


def test_deleting_the_last_member_dissolves_the_family(fails: list[str]) -> None:
    from backend import repository, store
    a, _ = _two_devices()
    fam = store.create_family(a["device_id"], "Solo family")
    store.delete_device_data(a["device_id"])
    if store._run(lambda: repository.get_family(fam["id"])) is not None:
        fails.append("a family with no members left must be removed, not left headless")


# ---- export -------------------------------------------------------------------
def test_export_returns_this_device_and_not_another(fails: list[str]) -> None:
    from backend import store
    a, b = _two_devices()
    _seed(a["device_id"], "a")
    _seed(b["device_id"], "b")

    dump = store.export_device_data(a["device_id"])

    blob = repr(dump)
    if "a message" not in blob:
        fails.append("export must include this device's own history")
    if "b message" in blob or "evil-b.example" in blob:
        fails.append("export leaked another device's data")
    if "token_hash" in blob:
        fails.append("export must not include the device token hash")
    if not dump.get("not_included"):
        fails.append("export must state what it deliberately does not include (pooled learning)")


def test_export_of_unknown_device_raises(fails: list[str]) -> None:
    from backend import store
    dbtest.reset_schema()
    try:
        store.export_device_data("no-such-device")
    except ValueError:
        return
    except Exception as e:                              # noqa: BLE001
        fails.append(f"expected ValueError for an unknown device, got {type(e).__name__}: {e}")
        return
    fails.append("exporting an unknown device must raise, not return an empty dump")


CHECKS = [
    ("delete empties every device-scoped table", test_delete_empties_every_device_scoped_table),
    ("delete reports what it removed", test_delete_reports_what_it_removed),
    ("delete does not touch another device", test_delete_does_not_touch_another_device),
    ("delete is idempotent", test_delete_is_idempotent),
    ("deleted token stops authenticating", test_deleted_device_token_stops_working),
    ("purge covers every device-scoped table", test_purge_covers_every_device_scoped_table),
    ("deleting a member leaves the family intact", test_deleting_a_member_leaves_the_family_intact),
    ("deleting the head promotes, no orphans", test_deleting_the_head_promotes_and_does_not_orphan),
    ("deleting the last member dissolves the family", test_deleting_the_last_member_dissolves_the_family),
    ("export is device-scoped and token-free", test_export_returns_this_device_and_not_another),
    ("export of an unknown device raises", test_export_of_unknown_device_raises),
]


def run() -> int:
    if not dbtest.available():
        return dbtest.skip("test_account_deletion")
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
    print(f"\nAccount deletion OK - {len(CHECKS)} checks "
          f"(erasure complete, tenant-safe, idempotent, families not orphaned, export scoped)")
    return 0


def test_account_deletion_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
