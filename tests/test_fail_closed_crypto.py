"""Fail-closed encryption + corrupt-read tests (Phase 8, BACKEND-06).

Two promises that must not degrade quietly:

  1. **Production refuses plaintext.** If `cryptography` is missing (or no secret is available) and
     encryption is required, the process REFUSES TO BOOT rather than writing family data in the
     clear while reporting healthy. Local dev and the loopback demo still run — the gate defaults
     off outside production and `FRAUDSAFE_REQUIRE_ENCRYPTION` overrides it in both directions.
  2. **A corrupt record is loud.** A stored row that cannot be decrypted raises
     `StoreCorruptionError` instead of reading back as "no data" — the P0-1 failure mode where the
     old JSON store returned `[]` and the next write destroyed the file. `/api/health` reports
     `store_status: "degraded"` instead of pretending everything is fine.

Most cases need no database. The corrupt-read and health cases do, and skip loudly without one.

    py tests/test_fail_closed_crypto.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-failclosed-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dbtest  # noqa: E402


class _Env:
    """Set/restore environment variables around a case."""

    def __init__(self, **kw):
        self.kw, self.saved = kw, {}

    def __enter__(self):
        for k, v in self.kw.items():
            self.saved[k] = os.environ.get(k)
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        return self

    def __exit__(self, *exc):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


# ---- the require_encryption() decision ---------------------------------------
def test_default_is_on_in_production_off_locally(fails: list[str]) -> None:
    from backend import security
    with _Env(FRAUDSAFE_REQUIRE_ENCRYPTION=None, FRAUDSAFE_ENV=None, RENDER=None):
        if security.require_encryption():
            fails.append("encryption must NOT be required by default on a laptop/demo")
    with _Env(FRAUDSAFE_REQUIRE_ENCRYPTION=None, FRAUDSAFE_ENV="production", RENDER=None):
        if not security.require_encryption():
            fails.append("encryption MUST be required by default when FRAUDSAFE_ENV=production")
    with _Env(FRAUDSAFE_REQUIRE_ENCRYPTION=None, FRAUDSAFE_ENV=None, RENDER="true"):
        if not security.require_encryption():
            fails.append("encryption MUST be required by default on Render (RENDER=true)")


def test_explicit_flag_overrides_both_ways(fails: list[str]) -> None:
    from backend import security
    with _Env(FRAUDSAFE_REQUIRE_ENCRYPTION="1", FRAUDSAFE_ENV=None, RENDER=None):
        if not security.require_encryption():
            fails.append("FRAUDSAFE_REQUIRE_ENCRYPTION=1 must force the gate ON locally")
    for off in ("0", "false", "no", "off"):
        with _Env(FRAUDSAFE_REQUIRE_ENCRYPTION=off, FRAUDSAFE_ENV="production", RENDER=None):
            if security.require_encryption():
                fails.append(f"FRAUDSAFE_REQUIRE_ENCRYPTION={off!r} must force the gate OFF "
                             f"even in production (documented override)")


# ---- boot refusal ------------------------------------------------------------
def test_boot_refuses_on_reduced_plaintext(fails: list[str]) -> None:
    """Required + no crypto => refuse to start."""
    from backend import security
    original = security._HAVE_CRYPTO
    try:
        security._HAVE_CRYPTO = False                    # simulate `cryptography` being absent
        if security.encryption_status() != "reduced_plaintext":
            fails.append("setup: encryption_status() should report reduced_plaintext")
        with _Env(FRAUDSAFE_REQUIRE_ENCRYPTION="1"):
            try:
                security.enforce_encryption_or_die()
                fails.append("boot MUST be refused when encryption is required but unavailable")
            except security.EncryptionRequiredError:
                pass
        # non-vacuity: with the gate off, the very same state boots fine (the demo path)
        with _Env(FRAUDSAFE_REQUIRE_ENCRYPTION="0"):
            try:
                security.enforce_encryption_or_die()
            except Exception as e:                        # noqa: BLE001
                fails.append(f"dev/demo must still boot in reduced mode: {type(e).__name__}: {e}")
    finally:
        security._HAVE_CRYPTO = original


def test_boot_allowed_when_encryption_is_available(fails: list[str]) -> None:
    """The normal production path: crypto present + a secret => boots."""
    from backend import security
    with _Env(FRAUDSAFE_REQUIRE_ENCRYPTION="1"):
        if security.encryption_status() != "encrypted_at_rest":
            fails.append("setup: cryptography should be installed in this environment")
            return
        try:
            security.enforce_encryption_or_die()
        except Exception as e:                            # noqa: BLE001
            fails.append(f"a properly-encrypted deployment must boot: {type(e).__name__}: {e}")


def test_missing_secret_refuses_boot(fails: list[str]) -> None:
    """Required + crypto present but NO secret basis => refuse (empty key basis is not acceptable)."""
    from backend import security
    original = security.secret_salt
    try:
        security.secret_salt = lambda: ""                 # simulate no env secret and no key file
        with _Env(FRAUDSAFE_REQUIRE_ENCRYPTION="1"):
            try:
                security.enforce_encryption_or_die()
                fails.append("boot MUST be refused when no secret basis is available")
            except security.EncryptionRequiredError:
                pass
    finally:
        security.secret_salt = original


# ---- corrupt reads are loud --------------------------------------------------
def test_corrupt_payload_raises_not_empty(fails: list[str]) -> None:
    """The P0-1 contract: an unreadable stored record RAISES; it never reads back as empty."""
    from backend import repository
    try:
        repository._dec(b"\x00\x01 not encrypted, not json \xff")
        fails.append("an undecryptable payload must raise StoreCorruptionError, not return a value")
    except repository.StoreCorruptionError:
        pass
    try:
        repository._dec(None)                             # a NULL payload is corruption too
        fails.append("a NULL payload must raise StoreCorruptionError")
    except repository.StoreCorruptionError:
        pass
    # non-vacuity: a well-formed payload still round-trips
    if repository._dec(repository._enc({"a": 1})) != {"a": 1}:
        fails.append("a valid payload must still decode (non-vacuity)")


def test_corrupt_row_surfaces_as_degraded_health(fails: list[str]) -> None:
    """A corrupt row must make /api/health report store_status: degraded, not ok."""
    if not dbtest.available():
        return                                            # DB-only case; suite-level skip covers it
    dbtest.reset_schema()
    from backend import db, main, repository, store
    from sqlalchemy import select

    store.add_report("evil.example", None, False, "dev-x")
    if main._store_status() != "ok":
        fails.append("a healthy store must report store_status: ok (non-vacuity)")

    async def _corrupt():
        async with db.get_sessionmaker()() as s:
            async with s.begin():
                row = (await s.execute(select(repository.ReportItem))).scalars().first()
                row.payload = b"\x00\x01 corrupted \xff"
    db.run_sync(_corrupt)

    if main._store_status() != "degraded":
        fails.append("a corrupt record MUST make store_status report 'degraded', not 'ok'")


def test_health_reports_unconfigured_without_a_database(fails: list[str]) -> None:
    from backend import db, main
    saved = os.environ.pop(db.ENV_URL, None)
    try:
        if main._store_status() != "unconfigured":
            fails.append("with no database, store_status must be 'unconfigured' (honest, not 'ok')")
    finally:
        if saved is not None:
            os.environ[db.ENV_URL] = saved


def test_review_queue_still_fails_closed(fails: list[str]) -> None:
    """The pre-existing discipline this gate generalizes must still hold."""
    from backend import security, store
    original = security._HAVE_CRYPTO
    try:
        security._HAVE_CRYPTO = False
        if store.enqueue_review({"device_id": "d", "review_status": "pending"}) is not False:
            fails.append("enqueue_review must refuse when encryption is unavailable")
    finally:
        security._HAVE_CRYPTO = original


CHECKS = [
    ("default on in prod, off locally", test_default_is_on_in_production_off_locally),
    ("explicit flag overrides both ways", test_explicit_flag_overrides_both_ways),
    ("boot refuses on reduced_plaintext", test_boot_refuses_on_reduced_plaintext),
    ("boot allowed when encrypted", test_boot_allowed_when_encryption_is_available),
    ("missing secret refuses boot", test_missing_secret_refuses_boot),
    ("corrupt payload raises, not empty", test_corrupt_payload_raises_not_empty),
    ("corrupt row => degraded health", test_corrupt_row_surfaces_as_degraded_health),
    ("no database => unconfigured", test_health_reports_unconfigured_without_a_database),
    ("review queue still fails closed", test_review_queue_still_fails_closed),
]


def run() -> int:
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
    note = "" if dbtest.available() else f"  (DB-backed cases skipped — no {dbtest.URL_ENV})"
    print(f"\nFail-closed crypto invariants OK - {len(CHECKS)} checks{note}")
    return 0


def test_fail_closed_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
