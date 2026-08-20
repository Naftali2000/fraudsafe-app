"""Postgres-backed store parity + at-rest tests (Phase 8, BACKEND-01).

The store swapped its backing from JSON files to Postgres BEHIND an unchanged interface. This suite
is the proof that the swap is faithful: every rule the JSON store enforced still holds, the data is
still ciphertext at rest, and the Alembic migration that ships the schema upgrades AND downgrades
cleanly.

Needs a database. Without FRAUDSAFE_DATABASE_URL it SKIPS LOUDLY (exit 0) so offline development is
not blocked — CI always provides a Postgres service, so these run for real on every push.

Point it at a SCRATCH database — the suite drops and recreates every table:

    FRAUDSAFE_DATABASE_URL=postgresql+asyncpg://postgres:pw@localhost:5432/fraudsafe_test
    py tests/test_store_postgres.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-pgtest-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dbtest  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def _verdict(**kw):
    """A minimal valid Verdict — only channel/risk_level/confidence are required."""
    from backend.schema import Verdict
    base = {"channel": "text", "risk_level": "danger", "confidence": 0.9}
    base.update(kw)
    return Verdict(**base)


# ---- interface parity --------------------------------------------------------
def test_device_roundtrip_and_token_rules(fails: list[str]) -> None:
    from backend import store
    dbtest.reset_schema()
    reg = store.register_device("Mom's phone")
    if not reg.get("token") or not reg.get("device_id"):
        fails.append("register_device must return a device_id and a one-time token")
    dev = store.verify_device(reg["device_id"], reg["token"])
    if not dev or dev["name"] != "Mom's phone":
        fails.append("verify_device must round-trip the device incl. its name")
    if store.verify_device(reg["device_id"], "not-the-token") is not None:
        fails.append("a wrong token must be rejected")
    if store.verify_device("no-such-device", reg["token"]) is not None:
        fails.append("an unknown device id must be rejected")
    rot = store.refresh_token(reg["device_id"], reg["token"])
    if not rot or rot["token"] == reg["token"]:
        fails.append("refresh_token must issue a NEW token")
    elif store.verify_device(reg["device_id"], reg["token"]) is not None:
        fails.append("the OLD token must stop working after rotation")


def test_records_are_ciphertext_at_rest(fails: list[str]) -> None:
    """The at-rest promise, ported from files to rows: no plaintext personal/message content."""
    from backend import db, repository, store
    dbtest.reset_schema()
    reg = store.register_device("Grandma Ruth")
    store.add_log(_verdict(content_preview="send the gift card code now",
                           sender="+972501112233"), reg["device_id"])

    async def _rows():
        async with db.get_sessionmaker()() as s:
            dev = await s.get(repository.Device, reg["device_id"])
            from sqlalchemy import select
            log = (await s.execute(select(repository.LogEntryRow))).scalars().first()
            return bytes(dev.payload), (bytes(log.payload) if log else b"")

    dev_blob, log_blob = db.run_sync(_rows)
    if b"Grandma Ruth" in dev_blob:
        fails.append("device name must NOT be readable in the stored payload")
    if b"gift card" in log_blob or b"+972501112233" in log_blob:
        fails.append("log content/sender must NOT be readable in the stored payload")


def test_family_roles_and_guardian_view(fails: list[str]) -> None:
    from backend import store
    dbtest.reset_schema()
    head = store.register_device("Grandpa Joe")
    kid = store.register_device("Danny")
    fam = store.create_family(head["device_id"], "The Cohens")
    store.join_family(kid["device_id"], fam["code"])

    hv = store.family_view(head["device_id"])
    kv = store.family_view(kid["device_id"])
    if hv["role"] != "head" or kv["role"] != "member":
        fails.append("roles must be head/member respectively")
    if not hv["code"] or kv["code"] is not None:
        fails.append("only the head may see the join code")
    if {m["name"] for m in hv["members"]} != {"Grandpa Joe", "Danny"}:
        fails.append("both members must appear in the family view")

    # head-only enforcement
    try:
        store.family_block(kid["device_id"], "evil@example.test")
        fails.append("a non-head must NOT be able to family_block (expected PermissionError)")
    except PermissionError:
        pass
    # the head's block reaches the whole family
    store.family_block(head["device_id"], "+972501234567")
    if store.blocked_match(kid["device_id"], "+972501234567", "") != "+972501234567":
        fails.append("a guardian block must apply to every member")


def test_should_alert_gates_the_guardian_alert(fails: list[str]) -> None:
    """D-04: the family alert follows the server-computed should_alert, not risk_level."""
    from backend import store
    dbtest.reset_schema()
    head = store.register_device("Head")
    kid = store.register_device("Kid")
    fam = store.create_family(head["device_id"], "Levis")
    store.join_family(kid["device_id"], fam["code"])

    store.add_log(_verdict(should_alert=True), kid["device_id"])
    after_true = len(store.family_view(head["device_id"])["alerts"])
    store.add_log(_verdict(should_alert=False), kid["device_id"])
    after_false = len(store.family_view(head["device_id"])["alerts"])
    if after_true != 1:
        fails.append(f"a should_alert=True danger must raise exactly one alert (got {after_true})")
    if after_false != after_true:
        fails.append("a should_alert=False danger must NOT raise a guardian alert")


def test_ownership_gate_on_user_action(fails: list[str]) -> None:
    """ME-02: set_user_action / verdict_family_for only match a verdict THIS device received."""
    from backend import store
    dbtest.reset_schema()
    a = store.register_device("A")
    b = store.register_device("B")
    v = _verdict(fraud_family="phishing_bank")
    store.add_log(v, a["device_id"])

    if store.set_user_action(v.id, "blocked", a["device_id"]) is not True:
        fails.append("the owning device must be able to record a user action")
    if store.set_user_action(v.id, "blocked", b["device_id"]) is not False:
        fails.append("a NON-owning device must not be able to act on another device's verdict")
    if store.verdict_family_for(v.id, a["device_id"]) != "phishing_bank":
        fails.append("verdict_family_for must return the stored family for the owner")
    if store.verdict_family_for(v.id, b["device_id"]) is not None:
        fails.append("verdict_family_for must return None for a non-owning device")


def test_history_hides_safe_but_the_counter_still_counts(fails: list[str]) -> None:
    """History is what needs acting on. The counter is proof of work. They are not the same list.

    Filtering happens on READ, and this check exists to keep it that way. Dropping safe rows at
    WRITE time is the obvious implementation and it is wrong: stats() tallies the same table, so
    the home screen's "Scanned" figure would quietly have become "threats found" under an
    unchanged label, and someone using the app constantly would see a number saying they had
    barely used it.

    Third assertion, easy to lose in a refactor: a safe verdict must retain NO content_preview.
    That field is ~140 characters of whatever was pasted; for a benign message it is a fragment
    of ordinary private correspondence with no protective value, and nothing ever re-reads it.
    The row survives only because the counter reads it, and a counter does not need the text.
    """
    from backend import repository, store
    dbtest.reset_schema()
    did = store.register_device("Historian")["device_id"]
    store.add_log(_verdict(risk_level="safe", confidence=0.05,
                           content_preview="see you at dinner tonight"), did)
    store.add_log(_verdict(risk_level="caution", confidence=0.50,
                           content_preview="odd link from the bank"), did)
    store.add_log(_verdict(risk_level="danger", confidence=0.95,
                           content_preview="send gift cards now"), did)

    levels = sorted((r.get("verdict") or {}).get("risk_level") for r in store.get_log(did))
    if "safe" in levels:
        fails.append(f"get_log must EXCLUDE safe verdicts — history is for what needs acting "
                     f"on; got {levels}")
    elif levels != ["caution", "danger"]:
        fails.append(f"get_log must keep caution + danger; got {levels}")

    checked = store.stats(did).get("checked")
    if checked != 3:
        fails.append(f"stats must still count EVERY scan including safe (that is what 'Scanned' "
                     f"claims); expected 3, got {checked}")

    stored = store._run(lambda: repository.list_log(store._scope(did)))
    safe_rows = [r for r in stored if (r.get("verdict") or {}).get("risk_level") == "safe"]
    if not safe_rows:
        fails.append("the safe row must still be STORED — the counter reads it; it is only "
                     "hidden from history")
    elif safe_rows[0]["verdict"].get("content_preview"):
        fails.append("a safe verdict must store an EMPTY content_preview, got "
                     f"{safe_rows[0]['verdict']['content_preview']!r}")


def test_log_cap_is_enforced(fails: list[str]) -> None:
    """The global retention cap (JSON store: log[:1000]) still trims oldest-first."""
    from backend import repository, store
    dbtest.reset_schema()
    dev = store.register_device("Capper")
    original = repository.LOG_CAP
    repository.LOG_CAP = 5                       # keep the test fast; same code path
    try:
        for _ in range(9):
            store.add_log(_verdict(), dev["device_id"])
        n = len(store.get_log())
        if n > 5:
            fails.append(f"log must be capped at LOG_CAP rows, got {n}")
    finally:
        repository.LOG_CAP = original


def test_review_queue_cap_and_consent_purge(fails: list[str]) -> None:
    """LEARN-01: refuse at the cap (never evict), and revocation purges pending captures."""
    from backend import repository, store
    dbtest.reset_schema()
    dev_id = "consent-device"
    store.set_training_consent(dev_id, True)
    if not store.has_training_consent(dev_id):
        fails.append("consent must be readable after being set (upsert path)")

    ok = store.enqueue_review({"device_id": dev_id, "review_status": "pending", "text": "x"})
    if not ok:
        fails.append("a capture must enqueue when encryption is available and the queue has room")

    original = repository.REVIEW_QUEUE_MAX
    repository.REVIEW_QUEUE_MAX = 1              # already 1 row -> the next must be REFUSED
    try:
        if store.enqueue_review({"device_id": dev_id, "review_status": "pending"}) is not False:
            fails.append("a full queue must REFUSE (never evict the oldest) — D-05.3")
    finally:
        repository.REVIEW_QUEUE_MAX = original

    store.set_training_consent(dev_id, False)    # revocation purges pending
    if any(r.get("device_id") == dev_id and r.get("review_status") == "pending"
           for r in store.read_review_queue()):
        fails.append("revoking consent must purge that device's PENDING captures (D-05.1)")
    if store.has_training_consent(dev_id):
        fails.append("consent must read False after revocation")


def test_leave_family_preserves_documented_behavior(fails: list[str]) -> None:
    """P1-6 is DEFERRED: the swap must not silently change head-transfer behavior."""
    from backend import store
    dbtest.reset_schema()
    head = store.register_device("Head")
    kid = store.register_device("Kid")
    fam = store.create_family(head["device_id"], "Fam")
    store.join_family(kid["device_id"], fam["code"])
    store.leave_family(head["device_id"])
    view = store.family_view(kid["device_id"])
    if not view or view["role"] != "head":
        fails.append("the remaining member is still promoted to head (unchanged P1-6 behavior)")
    store.leave_family(kid["device_id"])          # last member out disbands the family
    if store.family_view(kid["device_id"]) is not None:
        fails.append("a family with no members must be removed")


def test_no_database_raises_loudly(fails: list[str]) -> None:
    """The no-silent-empty contract: a data call without a DB RAISES, never returns []."""
    from backend import db
    saved = os.environ.pop(db.ENV_URL, None)
    try:
        if db.configured():
            fails.append("configured() must be False once the URL is unset")
        try:
            db.run_sync(lambda: None)
            fails.append("a data call with no database must raise, not return empty")
        except db.DatabaseNotConfigured:
            pass
    finally:
        if saved is not None:
            os.environ[db.ENV_URL] = saved


def test_alembic_upgrade_and_downgrade(fails: list[str]) -> None:
    """The shipped schema comes from Alembic — prove it applies AND reverses (BACKEND-02 needs a
    tested downgrade). Runs the real CLI in a subprocess against the same database."""
    env = dict(os.environ)
    for args in (["downgrade", "base"], ["upgrade", "head"]):
        r = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=str(REPO_ROOT),
                           env=env, capture_output=True, text=True)
        if r.returncode != 0:
            fails.append(f"alembic {' '.join(args)} failed: {(r.stderr or '')[-300:]}")
            return


def test_register_dedup_by_fingerprint(fails: list[str]) -> None:
    """A phone that re-registers with the SAME stable fingerprint reuses its device row
    (its token rotates); a different fingerprint is a distinct device; no fingerprint falls
    back to always-create so the PWA never accidentally merges two people."""
    from backend import store
    dbtest.reset_schema()
    a = store.register_device("My Android", fingerprint="android-abc123")
    b = store.register_device("My Android", fingerprint="android-abc123")   # same phone, reinstall
    if a["device_id"] != b["device_id"]:
        fails.append("same fingerprint must REUSE the device row — no duplicate created")
    if b["token"] == a["token"]:
        fails.append("a reused device must be handed a freshly rotated token")
    if store.verify_device(a["device_id"], a["token"]) is not None:
        fails.append("the old token must stop working after a fingerprint re-register")
    if store.verify_device(b["device_id"], b["token"]) is None:
        fails.append("the rotated token must authenticate the reused device")
    c = store.register_device("My Android", fingerprint="android-different")
    if c["device_id"] == a["device_id"]:
        fails.append("a different fingerprint must create a distinct device")
    d = store.register_device("My phone")                                   # no fingerprint (PWA)
    e = store.register_device("My phone")
    if d["device_id"] == e["device_id"]:
        fails.append("a blank fingerprint must fall back to always-create, never merge devices")


CHECKS = [
    ("device round-trip + token rules", test_device_roundtrip_and_token_rules),
    ("register dedup by fingerprint", test_register_dedup_by_fingerprint),
    ("records are ciphertext at rest", test_records_are_ciphertext_at_rest),
    ("family roles + guardian view", test_family_roles_and_guardian_view),
    ("should_alert gates guardian alert", test_should_alert_gates_the_guardian_alert),
    ("ownership gate on user action", test_ownership_gate_on_user_action),
    ("history hides safe, counter counts it", test_history_hides_safe_but_the_counter_still_counts),
    ("audit-log cap enforced", test_log_cap_is_enforced),
    ("review-queue cap + consent purge", test_review_queue_cap_and_consent_purge),
    ("leave_family behavior preserved", test_leave_family_preserves_documented_behavior),
    ("no database raises loudly", test_no_database_raises_loudly),
    ("alembic upgrade + downgrade", test_alembic_upgrade_and_downgrade),
]


def run() -> int:
    if not dbtest.available():
        return dbtest.skip("test_store_postgres")
    dbtest.reset_schema()
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        try:
            check(fails)
        except Exception as e:                    # noqa: BLE001 — surface any error as a failure
            fails.append(f"{name}: {type(e).__name__}: {e}")
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print(f"  - {f}")
        return 1
    print(f"\nPostgres store parity OK - {len(CHECKS)} checks "
          f"(interface unchanged, ciphertext at rest, caps + ownership gates preserved)")
    return 0


# pytest entry points
def test_store_postgres_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
