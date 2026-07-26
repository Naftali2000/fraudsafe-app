"""One-shot JSON -> Postgres migrator (Phase 8, BACKEND-02).

Moves a pre-Phase-8 FraudSafe deployment's JSON files into the Postgres schema, with the safety
properties a family-data migration has to have:

  1. **Back up first, immutably.** Every source file is copied byte-for-byte (still encrypted) into a
     timestamped, read-only directory with a sha256 manifest — BEFORE anything is written. If the
     backup fails, the migration does not start.
  2. **Never destroy the source.** The JSON files are left exactly where they are, so a rollback is
     always possible.
  3. **Verify, don't assume.** After inserting, row counts AND per-record field checksums are
     compared between source and database. Any mismatch fails the whole run, loudly, with a non-zero
     exit — there is no "mostly migrated" state to reason about later.
  4. **Reversible.** `downgrade` restores the source files from the checksum-verified backup and
     empties the tables.

Near-empty is the expected case (08-CONTEXT D-01: the live store has little or no real data yet).
The checks still RUN on an empty store — a 0-vs-0 count and an empty checksum set is a genuine pass,
never a skipped verification. That is the point: the machinery is proven now, while the stakes are
low, so it can be trusted later.

Usage (run from the repo root, with FRAUDSAFE_DATABASE_URL set and the schema applied):

    py -m alembic upgrade head
    py tools/migrate_json_to_postgres.py migrate     # backup + insert + verify (the normal path)
    py tools/migrate_json_to_postgres.py verify      # re-check source vs database
    py tools/migrate_json_to_postgres.py backup      # backup only
    py tools/migrate_json_to_postgres.py downgrade   # restore source, empty the tables

Exit code 0 = success; non-zero = the migration/verification failed and nothing should be trusted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import db, repository, security  # noqa: E402
from sqlalchemy import delete, select  # noqa: E402

DATA_DIR = Path(os.environ.get("FRAUDSAFE_DATA_DIR", Path(__file__).resolve().parent.parent
                               / "backend" / "data"))
BACKUP_ROOT = DATA_DIR / "_migration_backup"
MANIFEST_NAME = "manifest.json"


class MigrationError(RuntimeError):
    """Any condition that must stop the migration. Always surfaced with a non-zero exit."""


# ---- the six stores ----------------------------------------------------------
# Each entry: the legacy file, and the fixed key list used to build a comparable canonical record.
# Fixed key lists matter: a source record may simply omit an optional key while the database always
# materializes it, so both sides are normalized to the same shape before checksumming.
STORES: dict[str, dict] = {
    "devices": {
        "file": "devices.json",
        "keys": ["id", "token_hash", "name", "family_id", "role", "created_at",
                 "token_issued_at", "training_capture_consent", "consent_ts"],
        "defaults": {"training_capture_consent": False, "created_at": 0.0, "name": "My device"},
    },
    "families": {
        "file": "families.json",
        "keys": ["id", "name", "code", "head", "members", "blocklist", "alerts", "notices"],
        "defaults": {"members": [], "blocklist": [], "alerts": [], "notices": [],
                     "name": "My family"},
    },
    "audit_log": {
        "file": "audit_log.json",
        "keys": ["verdict", "user_action", "device_id"],
        "defaults": {},
    },
    "blocklist": {
        "file": "blocklist.json",
        "keys": ["target", "verdict_id", "device_id"],
        "defaults": {},
    },
    "reports": {
        "file": "reports.json",
        "keys": ["target", "verdict_id", "to_authority", "device_id"],
        "defaults": {},
    },
    "review_queue": {
        "file": "review_queue.json",
        "keys": None,          # opaque capture records — compare the whole dict
        "defaults": {},
    },
}


# ---- source reading ----------------------------------------------------------
def _source_path(store: str) -> Path:
    return DATA_DIR / STORES[store]["file"]


def _read_source(store: str) -> list:
    """Read a legacy JSON store through the same decrypt ladder store._read used.

    A file that EXISTS but cannot be decrypted or parsed raises — a corrupt source must never be
    read as "empty" and silently migrated as zero rows (that is precisely the P0-1 failure mode this
    phase exists to close).
    """
    path = _source_path(store)
    if not path.exists():
        return []
    raw = path.read_bytes()
    if not raw.strip():
        return []
    try:
        return json.loads(security.decrypt(raw))
    except ValueError:
        pass                                   # not encrypted (legacy plaintext) — try as-is
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise MigrationError(
            f"source {path.name} exists ({len(raw)} bytes) but could not be decrypted or parsed. "
            f"Refusing to migrate — a corrupt source must not be treated as an empty store. "
            f"Check FRAUDSAFE_SECRET matches the key this file was written with."
        ) from e


def _canonical(store: str, rec: dict) -> str:
    """Normalize a record to a stable string for checksumming, identical on both sides."""
    keys = STORES[store]["keys"]
    defaults = STORES[store]["defaults"]
    if keys is None:
        norm = rec
    else:
        norm = {}
        for k in keys:
            v = rec.get(k, defaults.get(k))
            if k == "training_capture_consent":
                v = bool(v)
            norm[k] = v
    return json.dumps(norm, sort_keys=True, ensure_ascii=False, default=str)


def _checksums(store: str, records: list) -> list[str]:
    return sorted(hashlib.sha256(_canonical(store, r).encode("utf-8")).hexdigest()
                  for r in records)


# ---- database side -----------------------------------------------------------
def _db_records(store: str) -> list:
    """Read every migrated record back out of Postgres, decrypted, in store-record shape.

    Uses `Scope.operator()` — the migrator legitimately spans every tenant (it is verifying the
    WHOLE store), and it is offline tooling, never reachable from an /api/* route. That is exactly
    the case the unrestricted scope exists for (BACKEND-03).
    """
    everything = repository.Scope.operator()
    if store == "devices":
        return db.run_sync(repository.list_devices)
    if store == "families":
        return db.run_sync(repository.list_families)
    if store == "audit_log":
        return db.run_sync(lambda: repository.list_log(everything))
    if store == "blocklist":
        return db.run_sync(lambda: repository.list_blocks(everything))
    if store == "reports":
        return db.run_sync(lambda: repository.list_reports(everything))
    if store == "review_queue":
        return db.run_sync(repository.read_review_queue)
    raise MigrationError(f"unknown store {store!r}")


def _insert(store: str, records: list) -> None:
    """Insert a store's records in ONE transaction — all or nothing.

    Rows are written through the repository's own models and `_enc`, so migrated data is encrypted
    exactly like data the running app writes. The audit log is inserted directly rather than through
    add_log_entry so the retention cap does not trim mid-migration; the source file was already
    capped by the old store.
    """
    async def _go() -> None:
        async with db.get_sessionmaker()() as s:
            async with s.begin():
                for rec in records:
                    if store == "devices":
                        s.add(repository.Device(
                            id=rec["id"], token_hash=rec.get("token_hash"),
                            family_id=rec.get("family_id"), role=rec.get("role"),
                            created_at=rec.get("created_at") or 0.0,
                            token_issued_at=rec.get("token_issued_at"),
                            training_capture_consent=bool(rec.get("training_capture_consent", False)),
                            consent_ts=rec.get("consent_ts"),
                            payload=repository._enc({"name": rec.get("name") or "My device"})))
                    elif store == "families":
                        s.add(repository.Family(
                            id=rec["id"], code=rec["code"], head=rec.get("head"),
                            payload=repository._enc({
                                "name": rec.get("name") or "My family",
                                "members": rec.get("members") or [],
                                "blocklist": rec.get("blocklist") or [],
                                "alerts": rec.get("alerts") or [],
                                "notices": rec.get("notices") or []})))
                    elif store == "audit_log":
                        verdict = rec.get("verdict") or {}
                        s.add(repository.LogEntryRow(
                            verdict_id=verdict.get("id") or "",
                            device_id=rec.get("device_id"),
                            created_at=verdict.get("created_at"),
                            payload=repository._enc(rec)))
                    elif store == "blocklist":
                        s.add(repository.BlockItem(
                            device_id=rec.get("device_id"), verdict_id=rec.get("verdict_id"),
                            payload=repository._enc(rec)))
                    elif store == "reports":
                        s.add(repository.ReportItem(
                            device_id=rec.get("device_id"), verdict_id=rec.get("verdict_id"),
                            payload=repository._enc(rec)))
                    elif store == "review_queue":
                        s.add(repository.ReviewQueueItem(
                            device_id=rec.get("device_id"),
                            review_status=rec.get("review_status"),
                            payload=repository._enc(rec)))
    db.run_sync(_go)


def _truncate(store: str) -> None:
    model = {"devices": repository.Device, "families": repository.Family,
             "audit_log": repository.LogEntryRow, "blocklist": repository.BlockItem,
             "reports": repository.ReportItem, "review_queue": repository.ReviewQueueItem}[store]

    async def _go() -> None:
        async with db.get_sessionmaker()() as s:
            async with s.begin():
                await s.execute(delete(model))
    db.run_sync(_go)


# ---- backup ------------------------------------------------------------------
def backup() -> Path:
    """Copy every source file into a timestamped, read-only directory with a sha256 manifest.

    Copies the files BYTE-FOR-BYTE — they are already Fernet-encrypted, so nothing is ever decrypted
    to disk. Returns the backup directory.
    """
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    # A backup directory is never reused: its files are deliberately read-only, so writing into an
    # existing one would fail (two runs inside the same second used to collide). Suffix instead —
    # each run gets its own immutable snapshot.
    dest = BACKUP_ROOT / stamp
    n = 1
    while dest.exists():
        dest = BACKUP_ROOT / f"{stamp}-{n}"
        n += 1
    dest.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, dict] = {"created_at": stamp, "files": {}}
    for store, spec in STORES.items():
        src = _source_path(store)
        if not src.exists():
            manifest["files"][spec["file"]] = {"present": False}
            continue
        raw = src.read_bytes()
        shutil.copy2(src, dest / spec["file"])
        manifest["files"][spec["file"]] = {
            "present": True, "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    (dest / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # Make the backup read-only (best effort — a POSIX chmod on Windows only clears the write bit,
    # which is still the intended "don't casually overwrite this" signal).
    for p in dest.iterdir():
        try:
            os.chmod(p, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)   # 0o444
        except OSError:
            pass
    print(f"  backup: {dest} ({sum(1 for f in manifest['files'].values() if f.get('present'))} "
          f"file(s) copied, sha256 manifest written, read-only)")
    return dest


def _latest_backup() -> Path:
    if not BACKUP_ROOT.exists():
        raise MigrationError(f"no backup directory at {BACKUP_ROOT} — nothing to restore from")
    dirs = sorted((d for d in BACKUP_ROOT.iterdir() if d.is_dir()), reverse=True)
    if not dirs:
        raise MigrationError(f"no backups under {BACKUP_ROOT}")
    return dirs[0]


# ---- verify ------------------------------------------------------------------
def verify(quiet: bool = False) -> int:
    """Compare source vs database: row counts AND per-record field checksums.

    Runs its full logic on an empty store — 0 == 0 with two empty checksum sets is a real pass, not
    a skipped check.
    """
    problems: list[str] = []
    for store in STORES:
        src = _read_source(store)
        dst = _db_records(store)
        if len(src) != len(dst):
            problems.append(f"{store}: row count mismatch — source {len(src)}, database {len(dst)}")
            continue
        src_sums, dst_sums = _checksums(store, src), _checksums(store, dst)
        if src_sums != dst_sums:
            only_src = set(src_sums) - set(dst_sums)
            only_dst = set(dst_sums) - set(src_sums)
            problems.append(
                f"{store}: field-checksum mismatch over {len(src)} record(s) — "
                f"{len(only_src)} only in source, {len(only_dst)} only in database "
                f"(first divergence: {sorted(only_src or only_dst)[0][:16]}…)")
            continue
        if not quiet:
            print(f"  ok    {store:<13} {len(src)} record(s), checksums match")
    if problems:
        print("\nVERIFICATION FAILED:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    if not quiet:
        print("  verification passed (row counts + field checksums)")
    return 0


# ---- migrate -----------------------------------------------------------------
def migrate() -> int:
    if not db.configured():
        raise MigrationError(
            f"{db.ENV_URL} is not set — nothing to migrate into. Set it and run "
            "`py -m alembic upgrade head` first.")

    # 1. Read every source first: a corrupt file must abort BEFORE anything is written or backed up.
    source = {store: _read_source(store) for store in STORES}
    total = sum(len(v) for v in source.values())
    print(f"  source: {total} record(s) across {len(STORES)} store(s)"
          + ("  (near-empty — verification still runs in full)" if total == 0 else ""))

    # 2. Back up immutably BEFORE any write.
    backup()

    # 3. Insert, per store, transactionally. Idempotent: an already-migrated store whose contents
    #    match is skipped; a non-empty store that does NOT match refuses rather than duplicating.
    for store, records in source.items():
        existing = _db_records(store)
        if existing:
            if _checksums(store, existing) == _checksums(store, records):
                print(f"  skip  {store:<13} already migrated ({len(existing)} record(s) match)")
                continue
            raise MigrationError(
                f"{store}: the table already holds {len(existing)} record(s) that do NOT match the "
                f"source ({len(records)}). Refusing to insert — that would duplicate data. "
                f"Empty the table (or run `downgrade`) and re-run.")
        if records:
            _insert(store, records)
        print(f"  ok    {store:<13} migrated {len(records)} record(s)")

    # 4. Verify — the migration is not "done" until source and database agree.
    print("  verifying…")
    if verify() != 0:
        raise MigrationError("post-migration verification FAILED — the database does not match the "
                             "source. Nothing further should be trusted; restore with `downgrade`.")
    print("\nMigration complete and verified.")
    return 0


# ---- downgrade ---------------------------------------------------------------
def downgrade() -> int:
    """Restore the source files from the newest checksum-verified backup and empty the tables."""
    backup_dir = _latest_backup()
    manifest_path = backup_dir / MANIFEST_NAME
    if not manifest_path.exists():
        raise MigrationError(f"backup {backup_dir} has no {MANIFEST_NAME} — refusing to restore "
                             f"from an unverifiable backup")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    # Verify every backed-up file against its recorded sha256 BEFORE restoring anything.
    for fname, meta in manifest["files"].items():
        if not meta.get("present"):
            continue
        blob = (backup_dir / fname).read_bytes()
        actual = hashlib.sha256(blob).hexdigest()
        if actual != meta["sha256"]:
            raise MigrationError(
                f"backup file {fname} FAILED its integrity check "
                f"(expected {meta['sha256'][:16]}…, got {actual[:16]}…). Refusing to restore.")

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    restored = 0
    for fname, meta in manifest["files"].items():
        if not meta.get("present"):
            continue
        dst = DATA_DIR / fname
        try:
            if dst.exists():
                os.chmod(dst, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        shutil.copyfile(backup_dir / fname, dst)
        try:
            os.chmod(dst, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        restored += 1

    if db.configured():
        for store in STORES:
            _truncate(store)
    print(f"  restored {restored} source file(s) from {backup_dir} (sha256-verified); "
          f"tables emptied")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FraudSafe JSON -> Postgres migrator (BACKEND-02)")
    parser.add_argument("command", choices=["migrate", "verify", "backup", "downgrade"])
    args = parser.parse_args(argv)
    try:
        if args.command == "migrate":
            return migrate()
        if args.command == "verify":
            return verify()
        if args.command == "backup":
            backup()
            return 0
        return downgrade()
    except MigrationError as e:
        print(f"\nERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
