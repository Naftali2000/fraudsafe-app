"""JSON -> Postgres migration tests (Phase 8, BACKEND-02).

Proves the cutover is trustworthy BEFORE it is ever run on real family data:

  • seed encrypted JSON across all six stores -> migrate -> verify PASSES -> content is ciphertext
    in the database -> downgrade restores the sources and empties the tables;
  • a TAMPERED row makes `verify` fail loudly (non-zero) rather than quietly disagreeing;
  • a corrupt source file ABORTS the migration instead of migrating it as an empty store;
  • a NEAR-EMPTY store (the expected live case, D-01) migrates and verifies with the checks actually
    executed — an empty pass, not a skipped one;
  • re-running `migrate` is idempotent (already-migrated data is skipped, never duplicated).

Needs a database; skips loudly without FRAUDSAFE_DATABASE_URL (CI always provides one).

    py tests/test_migration.py
"""
from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dbtest  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def _fresh_data_dir() -> Path:
    """A clean FRAUDSAFE_DATA_DIR, with the migrator + store rebound to it."""
    d = Path(tempfile.mkdtemp(prefix="fraudsafe-migration-"))
    os.environ["FRAUDSAFE_DATA_DIR"] = str(d)
    return d


def _migrator():
    """Import (or re-import) the migrator so it picks up the current FRAUDSAFE_DATA_DIR."""
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    import migrate_json_to_postgres as m
    importlib.reload(m)
    return m


def _seed(data_dir: Path) -> dict:
    """Write representative ENCRYPTED source files across all six stores."""
    from backend import security
    devices = [
        {"id": "dev-aaa", "token_hash": "h1", "name": "Grandma Ruth", "family_id": "fam-1",
         "role": "head", "created_at": 1.0, "token_issued_at": 2.0},
        {"id": "dev-bbb", "token_hash": "h2", "name": "Danny", "family_id": "fam-1",
         "role": "member", "created_at": 3.0, "token_issued_at": 4.0,
         "training_capture_consent": True, "consent_ts": 5.0},
    ]
    families = [{"id": "fam-1", "name": "The Cohens", "code": "ABC123", "head": "dev-aaa",
                 "members": [{"device_id": "dev-aaa", "name": "Grandma Ruth", "role": "head",
                              "joined_at": 1.0},
                             {"device_id": "dev-bbb", "name": "Danny", "role": "member",
                              "joined_at": 2.0}],
                 "blocklist": [{"target": "+972501234567", "by": "Grandma Ruth", "ts": 6.0}],
                 "alerts": [], "notices": []}]
    audit_log = [{"verdict": {"id": "v-1", "created_at": "2026-07-25T10:00:00+00:00",
                              "channel": "text", "risk_level": "danger", "confidence": 0.91,
                              "content_preview": "send the gift card code now",
                              "sender": "+972501112233", "fraud_family": "phishing_bank"},
                  "user_action": None, "device_id": "dev-bbb"}]
    blocklist = [{"target": "evil.example", "verdict_id": "v-1", "device_id": "dev-bbb"}]
    reports = [{"target": "evil.example", "verdict_id": "v-1", "to_authority": True,
                "device_id": "dev-bbb"}]
    review_queue = [{"device_id": "dev-bbb", "review_status": "pending",
                     "text": "scrubbed capture text"}]
    payloads = {"devices.json": devices, "families.json": families, "audit_log.json": audit_log,
                "blocklist.json": blocklist, "reports.json": reports,
                "review_queue.json": review_queue}
    for fname, obj in payloads.items():
        (data_dir / fname).write_bytes(
            security.encrypt(json.dumps(obj, ensure_ascii=False).encode("utf-8")))
    return payloads


# ---- checks ------------------------------------------------------------------
def test_roundtrip_migrate_verify_downgrade(fails: list[str]) -> None:
    dbtest.reset_schema()
    data_dir = _fresh_data_dir()
    seeded = _seed(data_dir)
    m = _migrator()

    if m.migrate() != 0:
        fails.append("migrate() must succeed on a well-formed source")
        return
    if m.verify(quiet=True) != 0:
        fails.append("verify() must pass immediately after a successful migrate()")

    # every seeded record landed
    from backend import store
    if len(store.get_log()) != len(seeded["audit_log.json"]):
        fails.append("audit-log rows must all be migrated")
    fam = store._family_of("dev-bbb")
    if not fam or fam["name"] != "The Cohens":
        fails.append("family payload must round-trip through the migration")
    if not store.has_training_consent("dev-bbb"):
        fails.append("per-device training consent must survive the migration")

    # content is ciphertext at rest in the database
    from backend import db, repository
    from sqlalchemy import select

    async def _log_blob():
        async with db.get_sessionmaker()() as s:
            row = (await s.execute(select(repository.LogEntryRow))).scalars().first()
            return bytes(row.payload) if row else b""
    if b"gift card" in db.run_sync(_log_blob):
        fails.append("migrated log content must be ciphertext at rest, not plaintext")

    # backup exists and is sha256-manifested
    backups = sorted((m.BACKUP_ROOT).iterdir()) if m.BACKUP_ROOT.exists() else []
    if not backups:
        fails.append("migrate() must leave an immutable backup behind")
    else:
        manifest = json.loads((backups[-1] / m.MANIFEST_NAME).read_text(encoding="utf-8"))
        if not all(f.get("sha256") for f in manifest["files"].values() if f.get("present")):
            fails.append("every backed-up file needs a sha256 in the manifest")

    # source files were never destroyed
    if not (data_dir / "devices.json").exists():
        fails.append("the source JSON must never be deleted by the migration")

    # downgrade restores + empties
    if m.downgrade() != 0:
        fails.append("downgrade() must succeed")
    if store.get_log():
        fails.append("downgrade() must empty the migrated tables")
    if not (data_dir / "devices.json").exists():
        fails.append("downgrade() must leave the source files in place")


def test_tampered_row_fails_verification(fails: list[str]) -> None:
    """A single altered record must make verify() fail loudly — the whole point of checksums."""
    dbtest.reset_schema()
    data_dir = _fresh_data_dir()
    _seed(data_dir)
    m = _migrator()
    if m.migrate() != 0:
        fails.append("setup migrate() should succeed")
        return

    # Tamper with the DATABASE side: rewrite one blocklist record's target.
    from backend import db, repository
    from sqlalchemy import select

    async def _tamper():
        async with db.get_sessionmaker()() as s:
            async with s.begin():
                row = (await s.execute(select(repository.BlockItem))).scalars().first()
                rec = repository._dec(row.payload)
                rec["target"] = "tampered.example"
                row.payload = repository._enc(rec)
    db.run_sync(_tamper)

    if m.verify(quiet=True) == 0:
        fails.append("verify() MUST fail after a migrated record is tampered with")


def test_corrupt_source_aborts(fails: list[str]) -> None:
    """A source file that exists but cannot be read must ABORT, not migrate as empty (P0-1)."""
    dbtest.reset_schema()
    data_dir = _fresh_data_dir()
    _seed(data_dir)
    (data_dir / "reports.json").write_bytes(b"\x00\x01 not encrypted, not json \xff")
    m = _migrator()
    try:
        m.migrate()
        fails.append("a corrupt source file must raise MigrationError, not migrate as empty")
    except m.MigrationError:
        pass


def test_near_empty_store_passes_with_checks_run(fails: list[str]) -> None:
    """The EXPECTED live case (D-01): no data at all still migrates and VERIFIES for real."""
    dbtest.reset_schema()
    _fresh_data_dir()                      # no seed at all — zero source files
    m = _migrator()
    if m.migrate() != 0:
        fails.append("an empty store must migrate successfully")
    if m.verify(quiet=True) != 0:
        fails.append("verification must PASS (0 == 0) on an empty store, having actually run")
    # non-vacuity: the same verify() must be capable of failing. Re-import the migrator so it
    # re-reads FRAUDSAFE_DATA_DIR — it captures the path at import time.
    dbtest.reset_schema()
    data_dir = _fresh_data_dir()
    _seed(data_dir)
    m = _migrator()
    if m.verify(quiet=True) == 0:
        fails.append("verify() must FAIL when the source has rows the (empty) database lacks — "
                     "proves the empty-store pass was a real check, not a skip")


def test_migrate_is_idempotent(fails: list[str]) -> None:
    """Re-running migrate() must skip already-migrated stores, never duplicate them."""
    dbtest.reset_schema()
    data_dir = _fresh_data_dir()
    _seed(data_dir)
    m = _migrator()
    if m.migrate() != 0:
        fails.append("first migrate() should succeed")
        return
    from backend import store
    before = len(store.get_log())
    if m.migrate() != 0:
        fails.append("a second migrate() must be a safe no-op, not an error")
    if len(store.get_log()) != before:
        fails.append("re-running migrate() must NOT duplicate rows")


def test_cli_exits_nonzero_on_failure(fails: list[str]) -> None:
    """The CLI contract: a failed verification is a non-zero exit an operator/CI can act on."""
    dbtest.reset_schema()
    data_dir = _fresh_data_dir()
    _seed(data_dir)                        # source has rows, database is empty -> must fail
    env = dict(os.environ)
    r = subprocess.run([sys.executable, "tools/migrate_json_to_postgres.py", "verify"],
                       cwd=str(REPO_ROOT), env=env, capture_output=True, text=True)
    if r.returncode == 0:
        fails.append("`verify` CLI must exit non-zero when source and database disagree")


CHECKS = [
    ("round-trip migrate/verify/downgrade", test_roundtrip_migrate_verify_downgrade),
    ("tampered row fails verification", test_tampered_row_fails_verification),
    ("corrupt source aborts", test_corrupt_source_aborts),
    ("near-empty store verifies for real", test_near_empty_store_passes_with_checks_run),
    ("migrate is idempotent", test_migrate_is_idempotent),
    ("CLI exits non-zero on failure", test_cli_exits_nonzero_on_failure),
]


def run() -> int:
    if not dbtest.available():
        return dbtest.skip("test_migration")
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
    print(f"\nMigration invariants OK - {len(CHECKS)} checks "
          f"(backup-first, checksum verify, tested downgrade, near-empty safe)")
    return 0


def test_migration_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
