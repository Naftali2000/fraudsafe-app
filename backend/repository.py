"""Postgres persistence: ORM models + the async repository behind backend.store (BACKEND-01).

This module is the ONLY place that talks SQL. `store.py` keeps its exact public interface and all of
its business logic (family role rules, blocklist matching, the guardian view); it calls in here for
the raw data operations that used to be `_read`/`_write` against JSON files.

## At-rest encryption (unchanged promise)

The JSON store encrypted whole FILES with Fernet. Rows are the new files: identity and lookup keys
stay plaintext columns so the database can index and filter on them, and everything that carries
personal or message-derived content is stored in a Fernet-encrypted `payload` blob via the SAME
`security.encrypt/decrypt` path. Concretely:

  plaintext (indexable)      : device id, token_hash, family_id, role, join code, family head,
                               verdict_id, device_id, review_status, timestamps, consent flag
  encrypted (payload blob)   : device NAME, family name/members/blocklist/alerts/notices,
                               the whole audit-log entry (a Verdict carries content_preview),
                               blocklist targets, report records, and every review-queue capture

So a leaked table dump yields ids and timings — never a message, a family member's name, or a
blocked sender. `token_hash` is already a SHA-256 hash, never a credential.

## Why rows are read and filtered in Python

Several operations (the guardian's family view, blocklist matching) need the decrypted payload to
decide, so they load the caller's rows and filter in Python — exactly as the JSON store did, which
is what keeps behavior identical rather than subtly re-derived in SQL. The audit log is capped at
LOG_CAP rows globally (the same cap the JSON store enforced), so these scans stay bounded.

## Ordering

The JSON store did `log.insert(0, entry)` — newest first. Rows carry an autoincrement `seq`, and
every log/blocklist/report read is `ORDER BY seq DESC`, which reproduces that order exactly.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Boolean, Float, Index, Integer, LargeBinary, String, delete, func, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from . import db, security

# The audit log keeps a short retention window — the SAME 1000-entry global cap the JSON store
# applied via `log[:1000]`, preserved so retention behavior does not silently change.
LOG_CAP = 1000

# A full review queue is a flood signal — refuse, don't evict (D-05.3). Mirrors store.REVIEW_QUEUE_MAX.
REVIEW_QUEUE_MAX = 5000


class StoreCorruptionError(ValueError):
    """A stored row exists but its payload could not be decrypted or parsed.

    Raised instead of degrading to an empty default value: a corrupt record must be loud, never
    silently read back as "no data". This is the P0-1 class of bug BACKEND-06 closes — the old JSON
    store returned `[]` when a file failed to decrypt, so the next write silently destroyed it.
    /api/health surfaces this as store_status: "degraded".
    """


class TenantScopeError(RuntimeError):
    """A data query reached the choke point without a tenant to scope it to.

    Fail-closed by construction: an empty scope raises instead of quietly widening to "every row",
    so a future coding mistake surfaces as a loud error rather than a silent cross-tenant leak.
    """


@dataclass(frozen=True)
class Scope:
    """WHO a query is allowed to see — the single tenancy primitive (BACKEND-03).

    Every read and every ownership-checked write funnels through `_scoped()` with one of these, so
    tenancy is enforced in ONE place rather than re-derived per call site. Build it from the
    authenticated device (`Scope.device`) or, for the guardian's cross-member view, from the family's
    member list (`Scope.family`) — never from anything the client supplies.

    `Scope.operator()` is the deliberate, greppable exception for offline tooling (the human-review
    export, the Phase-8 migrator) that legitimately spans tenants. It is never constructed from a
    request path.
    """
    device_ids: tuple[str, ...] = ()
    unrestricted: bool = False

    @classmethod
    def device(cls, device_id: str | None) -> "Scope":
        """Just this device's own rows."""
        return cls(device_ids=(device_id,) if device_id else ())

    @classmethod
    def family(cls, member_ids) -> "Scope":
        """Every member of the caller's family — the guardian view's legitimate cross-device read."""
        return cls(device_ids=tuple(m for m in member_ids if m))

    @classmethod
    def operator(cls) -> "Scope":
        """UNRESTRICTED — offline operator tooling only. Never reachable from an /api/* route."""
        return cls(unrestricted=True)


def _scoped(stmt, column, scope: Scope):
    """THE tenancy choke point. Every scoped query passes through here."""
    if scope.unrestricted:
        return stmt
    if not scope.device_ids:
        raise TenantScopeError(
            "refusing to run an unscoped tenant query — a Scope with no device ids would return "
            "every tenant's rows. Pass Scope.device(...)/Scope.family(...), or Scope.operator() "
            "for offline tooling.")
    return stmt.where(column.in_(scope.device_ids))


class Base(DeclarativeBase):
    pass


# ---- models ------------------------------------------------------------------
class Device(Base):
    """One registered device. `token_hash` is a SHA-256 hash — never the bearer token itself."""
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    # Indexed so a lookup is O(log n) instead of the JSON store's full-list linear scan (P1-10).
    token_hash: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    # Peppered hash of a stable Android device fingerprint (ANDROID_ID-derived). Indexed for
    # the register-time dedup lookup, nullable because the PWA and pre-fingerprint installs
    # have none. NOT unique at the DB level: a null fingerprint must be allowed on many rows,
    # and dedup is enforced in store.register_device, which treats only a NON-empty match as
    # the same device (see security.fingerprint_hash).
    fp_hash: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    family_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    role: Mapped[str | None] = mapped_column(String(16), nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=0.0)
    token_issued_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    training_capture_consent: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    consent_ts: Mapped[float | None] = mapped_column(Float, nullable=True)
    # {"name": "Mom's phone"} — the device name is personal, so it lives encrypted.
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


class Family(Base):
    """One family ("constellation"). Members/blocklist/alerts/notices live in the encrypted payload
    because alerts carry message previews and members carry people's names."""
    __tablename__ = "families"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    code: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    head: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


class LogEntryRow(Base):
    """One audit-log entry. The whole LogEntry (Verdict + user_action) is encrypted; only the ids and
    ordering key are plaintext so reads can filter by device and order newest-first."""
    __tablename__ = "audit_log"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    verdict_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    device_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    # ISO-8601 STRING, not an epoch float — Verdict.created_at is `str` (schema.py:80,
    # default_factory=_now_iso) and is echoed back to clients verbatim. Storing it as text keeps it
    # byte-identical through the round trip; ordering uses `seq` anyway.
    created_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


class BlockItem(Base):
    """A blocked sender/link. The target is message-derived, so it is encrypted."""
    __tablename__ = "blocklist"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    verdict_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


class ReportItem(Base):
    """A user report of a scam. Target + flags encrypted."""
    __tablename__ = "reports"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    verdict_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


class AdaptiveState(Base):
    """The learned adaptive model, as ONE durable encrypted row (Phase 9, BACKEND-04 / D-01).

    Why Postgres and not Redis: these weights are earned slowly — an indicator only promotes after
    k=5 DISTINCT devices corroborate it — and Render's free Key Value tier has **no persistence**.
    A cache flush would silently erase everything the community built, which is the one piece of
    state this product accumulates and cannot regenerate. Ephemeral conversation arcs go to Redis;
    durable learning goes here.

    The payload is the SAME dict `AdaptiveModel._save` already serializes, Fernet-encrypted — it
    holds message-derived fragments (harvested vocab, campaign samples), so it is never plaintext.
    """
    __tablename__ = "adaptive_state"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    updated_at: Mapped[float] = mapped_column(Float, default=0.0)
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


ADAPTIVE_STATE_KEY = "model"


async def load_adaptive_state() -> dict | None:
    """The persisted adaptive model, or None when nothing has been saved yet."""
    async with _session() as s:
        row = await s.get(AdaptiveState, ADAPTIVE_STATE_KEY)
        return _dec(row.payload) if row else None


async def save_adaptive_state(payload: dict) -> None:
    """Upsert the adaptive model as a single encrypted row."""
    async with _session() as s:
        async with s.begin():
            row = await s.get(AdaptiveState, ADAPTIVE_STATE_KEY)
            blob, now = _enc(payload), time.time()
            if row is None:
                s.add(AdaptiveState(id=ADAPTIVE_STATE_KEY, updated_at=now, payload=blob))
            else:
                row.payload, row.updated_at = blob, now


class ReviewQueueItem(Base):
    """A consented training capture awaiting human review (LEARN-01). Holds raw (PII-scrubbed)
    message text, so — like the JSON store — this table FAILS CLOSED on encryption."""
    __tablename__ = "review_queue"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    review_status: Mapped[str | None] = mapped_column(String(24), index=True, nullable=True)
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


# Composite index for purge_pending_for(device_id): the (status, device) pair it filters on.
Index("ix_review_queue_status_device", ReviewQueueItem.review_status, ReviewQueueItem.device_id)


class LabelAudit(Base):
    """One immutable audit row per dashboard label action (who/when/what — never content).

    Append-only by construction: the admin router exposes no delete or update on this table,
    so a compromised admin token can mislabel queue rows but cannot erase the evidence. All
    columns are plaintext deliberately — they hold label METADATA (verdict/family/status),
    never message text, so there is nothing here the at-rest encryption promise covers.
    """
    __tablename__ = "label_audit"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[float] = mapped_column(Float, default=0.0)
    queue_seq: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(24), nullable=False)      # label | unlabel | park
    verdict: Mapped[str | None] = mapped_column(String(16), nullable=True)
    family: Mapped[str | None] = mapped_column(String(64), nullable=True)
    channel: Mapped[str | None] = mapped_column(String(16), nullable=True)
    lang: Mapped[str | None] = mapped_column(String(8), nullable=True)
    fp: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source: Mapped[str] = mapped_column(String(8), default="web", nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(48), nullable=True)
    token_fp: Mapped[str | None] = mapped_column(String(16), nullable=True)
    prev_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    new_status: Mapped[str | None] = mapped_column(String(24), nullable=True)


# ---- payload codec -----------------------------------------------------------
def _enc(obj: Any) -> bytes:
    """Fernet-encrypt a JSON-serializable record. Falls through to plaintext bytes when the
    `cryptography` package is unavailable — the documented reduced mode (08-04 makes that refuse to
    boot in production)."""
    return security.encrypt(json.dumps(obj, ensure_ascii=False).encode("utf-8"))


def _dec(blob: bytes) -> Any:
    """Decrypt + parse a payload. Mirrors store._read's ladder (encrypted → legacy plaintext) but
    RAISES on an unreadable payload instead of degrading to empty: a row that exists but cannot be
    read is corruption, not absence."""
    if blob is None:
        raise StoreCorruptionError("record payload is NULL")
    try:
        return json.loads(security.decrypt(blob))
    except ValueError:
        pass                                  # not encrypted (legacy/reduced mode) — try plaintext
    try:
        return json.loads(blob)
    except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as e:
        raise StoreCorruptionError("stored record could not be decrypted or parsed") from e


def _session():
    return db.get_sessionmaker()()


# ---- devices -----------------------------------------------------------------
def _device_dict(row: Device) -> dict:
    """Rebuild the exact dict shape store.py callers expect from devices.json."""
    payload = _dec(row.payload)
    return {"id": row.id, "token_hash": row.token_hash, "name": payload.get("name") or "My device",
            "family_id": row.family_id, "role": row.role, "created_at": row.created_at,
            "token_issued_at": row.token_issued_at,
            "training_capture_consent": bool(row.training_capture_consent),
            "consent_ts": row.consent_ts}


async def add_device(dev: dict) -> None:
    async with _session() as s:
        async with s.begin():
            s.add(Device(id=dev["id"], token_hash=dev.get("token_hash"),
                         fp_hash=(dev.get("fp_hash") or None),
                         family_id=dev.get("family_id"), role=dev.get("role"),
                         created_at=dev.get("created_at") or time.time(),
                         token_issued_at=dev.get("token_issued_at"),
                         training_capture_consent=bool(dev.get("training_capture_consent", False)),
                         consent_ts=dev.get("consent_ts"),
                         payload=_enc({"name": dev.get("name") or "My device"})))


async def find_device_by_fp(fp_hash: str) -> dict | None:
    """The register-time dedup lookup: return the existing device carrying this fingerprint
    hash, or None. A blank fp_hash never matches (returns None) so a device with no
    fingerprint can never collide with another. Newest row wins if duplicates predate the
    fingerprint rollout (deterministic, and the caller rotates its token either way)."""
    if not fp_hash:
        return None
    async with _session() as s:
        row = (await s.execute(
            select(Device).where(Device.fp_hash == fp_hash)
            .order_by(Device.created_at.desc()).limit(1))).scalars().first()
        return _device_dict(row) if row else None


async def get_device(device_id: str) -> dict | None:
    """Primary-key lookup — the O(1) replacement for the JSON store's linear scan (P1-10)."""
    if not device_id:
        return None
    async with _session() as s:
        row = await s.get(Device, device_id)
        return _device_dict(row) if row else None


async def list_devices() -> list[dict]:
    """Every device row. Used by the Phase-8 migrator's verification pass (tools/); the live request
    path never enumerates devices — it looks them up by primary key."""
    async with _session() as s:
        rows = (await s.execute(select(Device).order_by(Device.id))).scalars().all()
        return [_device_dict(r) for r in rows]


async def update_device(device_id: str, **fields) -> None:
    """Patch a device row. `name` is routed into the encrypted payload; everything else is a column."""
    async with _session() as s:
        async with s.begin():
            row = await s.get(Device, device_id)
            if row is None:
                return
            if "name" in fields:
                payload = _dec(row.payload)
                payload["name"] = (fields.pop("name") or payload.get("name") or "My device")
                row.payload = _enc(payload)
            for k, v in fields.items():
                if hasattr(row, k):
                    setattr(row, k, v)


async def set_training_consent(device_id: str, on: bool) -> None:
    """Upsert the consent flag. Mirrors store's documented upsert: an unknown id still records the
    flag on a minimal, inert row (token_hash NULL keeps it un-authenticatable) so consent set via
    tooling or tests is honored rather than silently lost."""
    async with _session() as s:
        async with s.begin():
            row = await s.get(Device, device_id)
            if row is None:
                s.add(Device(id=device_id, token_hash=None, created_at=time.time(),
                             training_capture_consent=bool(on), consent_ts=time.time(),
                             payload=_enc({"name": "My device"})))
            else:
                row.training_capture_consent = bool(on)
                row.consent_ts = time.time()


# ---- families ----------------------------------------------------------------
def _family_dict(row: Family) -> dict:
    payload = _dec(row.payload)
    return {"id": row.id, "code": row.code, "head": row.head,
            "name": payload.get("name") or "My family",
            "members": payload.get("members") or [], "blocklist": payload.get("blocklist") or [],
            "alerts": payload.get("alerts") or [], "notices": payload.get("notices") or []}


async def get_family(family_id: str) -> dict | None:
    if not family_id:
        return None
    async with _session() as s:
        row = await s.get(Family, family_id)
        return _family_dict(row) if row else None


async def list_families() -> list[dict]:
    """Every family row. Migrator verification only — see list_devices()."""
    async with _session() as s:
        rows = (await s.execute(select(Family).order_by(Family.id))).scalars().all()
        return [_family_dict(r) for r in rows]


async def find_family_by_code(code: str) -> dict | None:
    async with _session() as s:
        row = (await s.execute(select(Family).where(Family.code == code))).scalars().first()
        return _family_dict(row) if row else None


async def save_family(fam: dict) -> None:
    """Upsert a family (the whole dict, as store.py hands it over)."""
    async with _session() as s:
        async with s.begin():
            payload = _enc({"name": fam.get("name") or "My family",
                            "members": fam.get("members") or [],
                            "blocklist": fam.get("blocklist") or [],
                            "alerts": fam.get("alerts") or [],
                            "notices": fam.get("notices") or []})
            row = await s.get(Family, fam["id"])
            if row is None:
                s.add(Family(id=fam["id"], code=fam["code"], head=fam.get("head"), payload=payload))
            else:
                row.code, row.head, row.payload = fam["code"], fam.get("head"), payload


async def delete_family(family_id: str) -> None:
    async with _session() as s:
        async with s.begin():
            await s.execute(delete(Family).where(Family.id == family_id))


# ---- audit log ---------------------------------------------------------------
async def add_log_entry(entry: dict, device_id: str | None, verdict_id: str,
                        created_at: str | None) -> None:
    """Append an entry and enforce the global LOG_CAP, in ONE transaction (the JSON store's
    read-modify-write of the whole file, minus the lost-update window)."""
    async with _session() as s:
        async with s.begin():
            s.add(LogEntryRow(verdict_id=verdict_id, device_id=device_id,
                              created_at=created_at, payload=_enc(entry)))
            await s.flush()
            total = (await s.execute(select(func.count()).select_from(LogEntryRow))).scalar_one()
            if total > LOG_CAP:
                # Trim the oldest rows beyond the cap — the row-wise equivalent of `log[:1000]`.
                cutoff = (await s.execute(
                    select(LogEntryRow.seq).order_by(LogEntryRow.seq.desc())
                    .offset(LOG_CAP).limit(1))).scalars().first()
                if cutoff is not None:
                    await s.execute(delete(LogEntryRow).where(LogEntryRow.seq <= cutoff))


async def delete_log_entry(verdict_id: str, scope: Scope) -> bool | None:
    """Delete a logged verdict, SCOPED to the owner (the same ownership rule set_user_action
    relies on) — a forged verdict_id from another device deletes nothing. Used by the unified
    scanner's category-correction re-run so a correction REPLACES the original history row
    instead of adding a second one.

    Returns the deleted row's `should_alert` (True/False) so the caller can tell whether the
    superseded scan had ALREADY paged the guardian — a safe→danger correction (old row did NOT
    alert) must still page, while a danger→danger correction (old row already alerted) must not
    double-page. Returns None when no owned row matched (nothing deleted)."""
    async with _session() as s:
        async with s.begin():
            stmt = _scoped(select(LogEntryRow).where(LogEntryRow.verdict_id == verdict_id),
                           LogEntryRow.device_id, scope)
            row = (await s.execute(stmt.order_by(LogEntryRow.seq.desc()).limit(1))).scalars().first()
            if row is None:
                return None
            had_alert = bool((_dec(row.payload).get("verdict") or {}).get("should_alert"))
            await s.delete(row)
            return had_alert


async def list_log(scope: Scope) -> list[dict]:
    """Newest-first, matching the JSON store's insert(0, ...) ordering.

    Scoped in SQL, not in Python: the guardian's family view used to load EVERY device's log and
    filter afterwards, which pulled other families' rows into memory to discard them. Now the
    database only ever returns the caller's tenant.
    """
    async with _session() as s:
        stmt = _scoped(select(LogEntryRow), LogEntryRow.device_id, scope)
        return [_dec(r.payload)
                for r in (await s.execute(stmt.order_by(LogEntryRow.seq.desc()))).scalars().all()]


async def set_user_action(verdict_id: str, action: str, scope: Scope) -> bool:
    """Record a user action on a logged verdict. Returns True only when a matching entry (same
    verdict_id, owned within `scope`) was found. That ownership match is the per-item authorization
    signal /api/alert-feedback relies on (ME-02) — so the scope is what stops device B from acting
    on device A's verdict."""
    async with _session() as s:
        async with s.begin():
            stmt = _scoped(select(LogEntryRow).where(LogEntryRow.verdict_id == verdict_id),
                           LogEntryRow.device_id, scope)
            row = (await s.execute(stmt.order_by(LogEntryRow.seq.desc()).limit(1))).scalars().first()
            if row is None:
                return False
            entry = _dec(row.payload)
            entry["user_action"] = action
            row.payload = _enc(entry)
            return True


async def get_verdict_family(verdict_id: str, scope: Scope) -> str | None:
    """The engine-computed fraud_family of a STORED verdict this device received (H-02 provenance)."""
    async with _session() as s:
        stmt = _scoped(select(LogEntryRow).where(LogEntryRow.verdict_id == verdict_id),
                       LogEntryRow.device_id, scope)
        row = (await s.execute(stmt.order_by(LogEntryRow.seq.desc()).limit(1))).scalars().first()
        if row is None:
            return None
        return (_dec(row.payload).get("verdict") or {}).get("fraud_family")


# ---- blocklist ---------------------------------------------------------------
async def add_block(record: dict) -> None:
    async with _session() as s:
        async with s.begin():
            s.add(BlockItem(device_id=record.get("device_id"),
                            verdict_id=record.get("verdict_id"), payload=_enc(record)))


async def list_blocks(scope: Scope) -> list[dict]:
    async with _session() as s:
        stmt = _scoped(select(BlockItem), BlockItem.device_id, scope)
        return [_dec(r.payload)
                for r in (await s.execute(stmt.order_by(BlockItem.seq.desc()))).scalars().all()]


async def delete_block(target: str, scope: Scope) -> bool:
    """Remove a block by its (decrypted) target, SCOPED to the owner — a forged target from
    another device removes nothing. The target lives inside the encrypted payload, so it can't be
    filtered in SQL; decrypt this device's own rows and delete any that match. Returns True if a
    row was removed. Powers the Block Undo and the blocklist Remove control (a mis-tapped block on
    a caution verdict must be reversible — it silently gates call screening)."""
    async with _session() as s:
        async with s.begin():
            stmt = _scoped(select(BlockItem), BlockItem.device_id, scope)
            removed = False
            for r in (await s.execute(stmt)).scalars().all():
                if _dec(r.payload).get("target") == target:
                    await s.delete(r)
                    removed = True
            return removed


# ---- reports -----------------------------------------------------------------
async def add_report(record: dict) -> None:
    async with _session() as s:
        async with s.begin():
            s.add(ReportItem(device_id=record.get("device_id"),
                             verdict_id=record.get("verdict_id"), payload=_enc(record)))


async def list_reports(scope: Scope) -> list[dict]:
    async with _session() as s:
        stmt = _scoped(select(ReportItem), ReportItem.device_id, scope)
        return [_dec(r.payload)
                for r in (await s.execute(stmt.order_by(ReportItem.seq.desc()))).scalars().all()]


# ---- training-capture review queue (LEARN-01) --------------------------------
async def enqueue_review(record: dict) -> bool:
    """Append a capture to the encrypted review queue.

    FAILS CLOSED on encryption (the queue holds message content) and refuses at the cap rather than
    evicting the oldest — a full queue is a flood signal a human should see (D-05.3). Both rules are
    carried over verbatim from the JSON store.
    """
    if security.encryption_status() != "encrypted_at_rest":
        return False
    async with _session() as s:
        async with s.begin():
            total = (await s.execute(select(func.count()).select_from(ReviewQueueItem))).scalar_one()
            if total >= REVIEW_QUEUE_MAX:
                return False
            s.add(ReviewQueueItem(device_id=record.get("device_id"),
                                  review_status=record.get("review_status"),
                                  payload=_enc(record)))
    return True


async def read_review_queue() -> list[dict]:
    """Every capture, oldest-first (the JSON queue appended, so insertion order is chronological)."""
    async with _session() as s:
        stmt = select(ReviewQueueItem).order_by(ReviewQueueItem.seq.asc())
        return [_dec(r.payload) for r in (await s.execute(stmt)).scalars().all()]


async def write_review_queue(records: list[dict]) -> int:
    """Persist edits to existing queue rows, positionally against `read_review_queue`.

    The human-review CLI reads the whole queue, mutates records in place (a confirmed
    label, an exported marker) and writes the list back — a shape inherited from the
    JSON store, where the file WAS the queue. That writer called `store._write`, which
    the Phase-8 Postgres migration removed, so every write path out of the review queue
    has raised AttributeError since. It went unnoticed because the consent toggle was
    never wired into the UI, so the queue was always empty and `confirm` was never
    reached on real data.

    Positional by `seq` because that is exactly the contract `read_review_queue`
    already hands out and the CLI's indices are taken from. Rows are UPDATED, never
    deleted and recreated: `seq` is the queue's identity, and rewriting it would
    invalidate any index a reviewer is holding. Extra records beyond the current row
    count are ignored rather than inserted — this is an editor, not an ingress; the
    only ingress is `enqueue_review`, which enforces consent and the flood cap.
    """
    if security.encryption_status() != "encrypted_at_rest":
        raise RuntimeError("refusing to persist the review queue unencrypted")
    written = 0
    async with _session() as s:
        async with s.begin():
            rows = (await s.execute(
                select(ReviewQueueItem).order_by(ReviewQueueItem.seq.asc()))).scalars().all()
            for row, rec in zip(rows, records):
                row.payload = _enc(rec)
                row.review_status = rec.get("review_status")
                written += 1
    return written


async def purge_pending_for(device_id: str) -> int:
    """Drop a device's un-reviewed (pending) captures; returns the count removed. Confirmed/exported
    records are left alone — once a human has acted, revocation cannot rewrite that history (D-05.1)."""
    async with _session() as s:
        async with s.begin():
            result = await s.execute(
                delete(ReviewQueueItem).where(ReviewQueueItem.review_status == "pending",
                                              ReviewQueueItem.device_id == device_id))
            return int(result.rowcount or 0)


# ---- admin dashboard: seq-addressed review + label audit (ops, D-04/CALIB-05) --
async def read_review_queue_with_seq() -> list[dict]:
    """Every capture WITH its stable DB `seq`, oldest-first.

    The web dashboard addresses rows by `seq`, never by list position: the CLI's
    positional contract (`write_review_queue`) can mis-assign a label if a
    consent-revocation purge deletes rows between read and write. `seq` survives
    concurrent deletes — a stale seq simply becomes "unknown row", never a write
    landing on the wrong capture.
    """
    async with _session() as s:
        stmt = select(ReviewQueueItem).order_by(ReviewQueueItem.seq.asc())
        out = []
        for row in (await s.execute(stmt)).scalars().all():
            rec = _dec(row.payload)
            rec["seq"] = row.seq
            out.append(rec)
        return out


async def label_review_item(seq: int, transform, audit: dict) -> dict:
    """Atomically transform ONE queue row (by seq) and append its audit row.

    `transform(record) -> (record, new_status)` runs INSIDE the transaction with the
    row locked (SELECT ... FOR UPDATE), so validation (exported-row refusal, family
    rules) and the write are one unit — no decide-then-write race with a concurrent
    purge or a second reviewer tab. Raises KeyError on an unknown seq; whatever
    `transform` raises (ValueError for domain refusals) aborts both writes.

    The audit append shares the transaction deliberately: a label that was written
    but not audited would defeat the trail's whole purpose (§3.5 of the ops spec).
    """
    if security.encryption_status() != "encrypted_at_rest":
        raise RuntimeError("refusing to persist the review queue unencrypted")
    async with _session() as s:
        async with s.begin():
            row = (await s.execute(
                select(ReviewQueueItem).where(ReviewQueueItem.seq == seq)
                .with_for_update())).scalar_one_or_none()
            if row is None:
                raise KeyError("no review-queue row with seq %d" % seq)
            rec = _dec(row.payload)
            prev_status = rec.get("review_status")
            rec, new_status = transform(rec)
            # The payload's review_status key and the row's status COLUMN must agree: the CLI
            # export path reads payloads (`read_review_queue`), so a column-only update would
            # make a web-staged label invisible to export — the exact split this line prevents.
            rec["review_status"] = new_status
            rec.pop("seq", None)              # seq is the row's identity, not payload data
            row.payload = _enc(rec)
            row.review_status = new_status
            s.add(LabelAudit(ts=time.time(), queue_seq=seq,
                             action=audit.get("action") or "label",
                             verdict=audit.get("verdict"), family=audit.get("family"),
                             channel=audit.get("channel"), lang=audit.get("lang"),
                             fp=bool(audit.get("fp")), source=audit.get("source") or "web",
                             request_id=audit.get("request_id"), ip=audit.get("ip"),
                             token_fp=audit.get("token_fp"),
                             prev_status=prev_status, new_status=new_status))
            rec["seq"] = seq
            return rec


async def list_label_audit(limit: int = 200) -> list[dict]:
    """Audit rows newest-first. Read-only — there is deliberately no delete/update."""
    async with _session() as s:
        stmt = select(LabelAudit).order_by(LabelAudit.seq.desc()).limit(max(1, min(limit, 1000)))
        return [{
            "seq": r.seq, "ts": r.ts, "queue_seq": r.queue_seq, "action": r.action,
            "verdict": r.verdict, "family": r.family, "channel": r.channel, "lang": r.lang,
            "fp": r.fp, "source": r.source, "request_id": r.request_id, "ip": r.ip,
            "token_fp": r.token_fp, "prev_status": r.prev_status, "new_status": r.new_status,
        } for r in (await s.execute(stmt)).scalars().all()]


async def list_label_audit_for(queue_seqs: list[int]) -> dict[int, list[dict]]:
    """Audit rows grouped by queue_seq — the export CLI's --show-audit read."""
    if not queue_seqs:
        return {}
    async with _session() as s:
        stmt = (select(LabelAudit).where(LabelAudit.queue_seq.in_(queue_seqs))
                .order_by(LabelAudit.seq.asc()))
        out: dict[int, list[dict]] = {}
        for r in (await s.execute(stmt)).scalars().all():
            out.setdefault(r.queue_seq, []).append(
                {"ts": r.ts, "action": r.action, "verdict": r.verdict, "family": r.family,
                 "source": r.source, "token_fp": r.token_fp, "ip": r.ip})
        return out


async def adaptive_state_age() -> float | None:
    """Seconds since the fleet's adaptive state was last saved, or None when there is none.
    Reads only the timestamp column — never decrypts the payload."""
    async with _session() as s:
        row = await s.get(AdaptiveState, ADAPTIVE_STATE_KEY)
        return (time.time() - row.updated_at) if row else None


# ---- operator-tolerant scans (the dashboard's all-tenant reads) --------------
# The per-device app path is deliberately FAIL-LOUD on a corrupt row (BACKEND-06): a device
# reading its OWN unreadable row is real corruption to surface. But the operator dashboard is
# the one caller that scans EVERY tenant at once, so a single orphaned row — a historical
# FRAUDSAFE_SECRET change leaves rows no current key can decrypt — must not take the whole
# page down. These reads SKIP an undecryptable row and report how many they skipped, so the
# dashboard shows the readable fleet plus an honest "N unreadable" count instead of a 500.
def _decode_tolerant(rows, decode) -> tuple[list, int]:
    good, bad = [], 0
    for r in rows:
        try:
            good.append(decode(r))
        except StoreCorruptionError:
            bad += 1
    return good, bad


async def list_devices_operator() -> tuple[list[dict], int]:
    async with _session() as s:
        rows = (await s.execute(select(Device))).scalars().all()
    return _decode_tolerant(rows, _device_dict)


async def list_log_operator() -> tuple[list[dict], int]:
    """Every tenant's log, newest-first (LOG_CAP already bounds the table at write time)."""
    async with _session() as s:
        rows = (await s.execute(
            select(LogEntryRow).order_by(LogEntryRow.seq.desc()))).scalars().all()
    return _decode_tolerant(rows, lambda r: _dec(r.payload))


async def list_reports_operator() -> tuple[list[dict], int]:
    async with _session() as s:
        rows = (await s.execute(
            select(ReportItem).order_by(ReportItem.seq.desc()))).scalars().all()
    return _decode_tolerant(rows, lambda r: _dec(r.payload))


async def list_families_operator() -> tuple[list[dict], int]:
    async with _session() as s:
        rows = (await s.execute(select(Family))).scalars().all()
    return _decode_tolerant(rows, _family_dict)


async def read_review_queue_operator() -> tuple[list[dict], int]:
    """The queue with each row's stable seq, tolerant of an undecryptable capture."""
    def _dec_with_seq(r):
        rec = _dec(r.payload)
        rec["seq"] = r.seq
        return rec
    async with _session() as s:
        rows = (await s.execute(
            select(ReviewQueueItem).order_by(ReviewQueueItem.seq.asc()))).scalars().all()
    return _decode_tolerant(rows, _dec_with_seq)


# ---- erasure (data-subject rights) -------------------------------------------
async def purge_device(device_id: str) -> dict[str, int]:
    """Erase every row this device owns, in ONE transaction, and report what was removed.

    The tables are enumerated EXPLICITLY rather than derived from a `device_id` column scan,
    because a silent miss here is a privacy promise broken with no observable symptom — the
    delete would report success while leaving rows behind. Adding a device-scoped table
    without adding it here must therefore fail a test (see tests/test_account_deletion.py,
    which asserts this list covers every mapper carrying a device_id column).

    NOT covered, deliberately, and this is a real limit rather than an oversight:

      • `adaptive_state` is a single pooled row. A contribution only moves a weight after
        k=5 DISTINCT devices corroborate it, and what persists is an anonymised fragment
        with no device attribution — there is nothing to select by, so an individual
        contribution cannot be unmixed. This is anonymised aggregate, not personal data,
        which is why erasure does not reach it. The privacy policy says so in those words.
      • Review-queue captures a human has already CONFIRMED or EXPORTED are left alone by
        `purge_pending_for`'s existing D-05.1 rule (revocation cannot rewrite a human
        decision already acted on). `purge_device` deliberately goes further than that and
        removes ALL of this device's captures regardless of status: D-05.1 governs consent
        withdrawal for an account that continues to exist, whereas this is erasure of the
        account itself, and a promise to delete "your data" that silently retains message
        text would be false.
    """
    counts: dict[str, int] = {}
    async with _session() as s:
        async with s.begin():
            for name, model in (("audit_log", LogEntryRow), ("blocklist", BlockItem),
                                ("reports", ReportItem), ("review_queue", ReviewQueueItem)):
                res = await s.execute(delete(model).where(model.device_id == device_id))
                counts[name] = int(res.rowcount or 0)
            res = await s.execute(delete(Device).where(Device.id == device_id))
            counts["devices"] = int(res.rowcount or 0)
    return counts


async def device_row_counts(device_id: str) -> dict[str, int]:
    """How many rows this device still owns, per table. Used by the deletion test to prove
    erasure actually happened rather than trusting the reported counts."""
    out: dict[str, int] = {}
    async with _session() as s:
        for name, model in (("audit_log", LogEntryRow), ("blocklist", BlockItem),
                            ("reports", ReportItem), ("review_queue", ReviewQueueItem)):
            stmt = select(func.count()).select_from(model).where(model.device_id == device_id)
            out[name] = int((await s.execute(stmt)).scalar_one())
        stmt = select(func.count()).select_from(Device).where(Device.id == device_id)
        out["devices"] = int((await s.execute(stmt)).scalar_one())
    return out


# Every mapper that carries a device_id column, so a test can prove purge_device() covers
# them all. Device is listed separately because its column is the primary key `id`.
DEVICE_SCOPED_MODELS = (LogEntryRow, BlockItem, ReportItem, ReviewQueueItem)


# Back-compat alias for the name this class carried when it was introduced in 08-01.
RecordCorruptionError = StoreCorruptionError
