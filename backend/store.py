"""Persistence: devices, families, per-device audit log, blocklists, reports.

Backed by **Postgres** (SQLAlchemy 2.0 async + Alembic) since Phase 8 — but this module's PUBLIC
INTERFACE is unchanged and is a milestone invariant: every function below keeps the exact name,
signature, and return shape it had when the backing store was JSON files, so `backend/main.py` and
the tools never needed to change. All SQL lives in `backend/repository.py`; the business rules
(family roles, blocklist matching, the guardian view) stay here, where they always were.

Everything personal or message-derived is still encrypted at rest with the SAME Fernet path — see
`repository.py` for the column-by-column split between indexable plaintext keys and encrypted
payloads. What changed underneath:

  • writes are transactional — a crash mid-write can no longer leave a half-written store (the old
    full-file rewrite could);
  • device lookup is a primary-key hit, not a linear scan of every device;
  • a corrupt record RAISES instead of silently reading back as empty.

Data model (tables; see repository.py for the ORM):

  devices       {id, token_hash, name, family_id, role, created_at, token_issued_at, consent…}
  families      {id, name, code, head, members[], blocklist[], alerts[], notices[]}
  audit_log     {verdict, user_action, device_id}
  blocklist     {target, verdict_id, device_id}
  reports       {target, verdict_id, to_authority, device_id}
  review_queue  consent-gated training captures (fails closed on encryption)

Family model ("constellation"):
  • One head (guardian) creates the family and shares a join code.
  • Members join by code — joining IS the consent to share threat metadata.
  • Every danger verdict on a member device raises an alert the head can see;
    the head can "stop the attack": block the sender for the WHOLE family.
  • Members see guardian actions as notices ("your guardian blocked …").

Configuration: `FRAUDSAFE_DATABASE_URL` selects the database (see backend/db.py). Importing this
module never opens a connection — only calling a data function does — which is what keeps the
detection/eval suite offline and database-free.
"""
from __future__ import annotations

import os
import re
import threading
import time
from pathlib import Path

from .schema import Verdict, LogEntry
from . import db, repository, security

# Retained for the on-disk artifacts that are NOT the data store: the generated `.fraudsafe.key`
# fallback (backend/security.py) and the pre-cutover JSON backup the Phase-8 migrator reads/writes
# (tools/migrate_json_to_postgres.py). The *.json paths below name the legacy source files the
# migrator consumes — they are no longer read or written on the live request path.
DATA_DIR = Path(os.environ.get("FRAUDSAFE_DATA_DIR", Path(__file__).parent / "data"))
LOG_FILE = DATA_DIR / "audit_log.json"
BLOCK_FILE = DATA_DIR / "blocklist.json"
REPORT_FILE = DATA_DIR / "reports.json"
REVIEW_QUEUE_FILE = DATA_DIR / "review_queue.json"   # LEARN-01 capture substrate — encrypted, human-gated
DEVICE_FILE = DATA_DIR / "devices.json"
FAMILY_FILE = DATA_DIR / "families.json"

# Kept from the JSON era: several operations below are read-modify-write across more than one
# repository call (create_family, add_block's duplicate check, leave_family). The lock preserves the
# same single-process atomicity those flows always had. Per-statement durability is now the
# database's job; this is only about compound operations inside one process.
_lock = threading.RLock()

# Re-exported so callers that referenced store.REVIEW_QUEUE_MAX keep working.
REVIEW_QUEUE_MAX = repository.REVIEW_QUEUE_MAX

# Hard ceiling on a family blocklist. Every entry is tested against every incoming message,
# so this bounds per-message work — but the reason it exists is abuse, not performance: an
# unbounded list lets one guardian accumulate arbitrarily many restrictions on one person.
FAMILY_BLOCK_MAX = 200


def _run(factory):
    """Drive an async repository call from this synchronous module."""
    return db.run_sync(factory)


def _scope(device_id: str | None) -> repository.Scope:
    """Build the tenant scope for a caller (BACKEND-03).

    `device_id` is always the SERVER-issued id from main.py's `_auth()` — never a value out of a
    request body. A `None` device_id means an offline/tooling caller (store.get_log() with no
    argument), which maps to the deliberate unrestricted scope; every /api/* route passes a real
    device id, so no request path can reach that branch.
    """
    return repository.Scope.device(device_id) if device_id else repository.Scope.operator()


# ---- devices ---------------------------------------------------------------
def register_device(name: str, fingerprint: str | None = None) -> dict:
    """Create OR reuse a device identity. The bearer token is returned ONCE; only its hash
    is persisted.

    Dedup: if the caller presents a stable device `fingerprint` (the Android shell derives it
    from Settings.Secure.ANDROID_ID, which survives reinstall / update / clear-data) and a
    device already carries its peppered hash, that SAME device is reused — its token is
    rotated and returned — instead of a second row being inserted. This is what stops the
    "same phone shown many times" duplicate pile-up. A blank/absent fingerprint (the PWA and
    older clients) falls back to always-create, exactly as before."""
    with _lock:
        fp = security.fingerprint_hash(fingerprint or "")
        if fp:
            existing = _run(lambda: repository.find_device_by_fp(fp))
            if existing:
                token = security.new_token()
                _run(lambda: repository.update_device(
                    existing["id"], token_hash=security.hash_token(token),
                    token_issued_at=time.time()))
                nm = existing.get("name") or (name or "My device")[:40]
                return {"device_id": existing["id"], "token": token, "name": nm}
        token = security.new_token()
        dev = {"id": security.new_device_id(), "token_hash": security.hash_token(token),
               "fp_hash": fp or None,
               "name": (name or "My device")[:40], "family_id": None, "role": None,
               "created_at": time.time(), "token_issued_at": time.time()}
        _run(lambda: repository.add_device(dev))
        return {"device_id": dev["id"], "token": token, "name": dev["name"]}


def verify_device(device_id: str, token: str) -> dict | None:
    if not device_id or not token:
        return None
    d = _run(lambda: repository.get_device(device_id))
    if not d or not d.get("token_hash"):
        return None                     # unknown device, or an inert consent-only row (no credential)
    if not security.token_matches(token, d["token_hash"]):
        return None
    if security.token_expired(d.get("token_issued_at")):
        return None                     # token past its TTL — device must re-register
    return d


def refresh_token(device_id: str, old_token: str) -> dict | None:
    """Rotate to a fresh token given a still-valid one, so a long-lived device
    never has to re-register. Returns the new token once."""
    with _lock:
        dev = verify_device(device_id, old_token)
        if not dev:
            return None
        token = security.new_token()
        _run(lambda: repository.update_device(device_id, token_hash=security.hash_token(token),
                                              token_issued_at=time.time()))
        return {"device_id": device_id, "token": token,
                "should_refresh": False}


def rename_device(device_id: str, name: str) -> None:
    with _lock:
        dev = _device(device_id)
        if not dev:
            return
        new_name = (name or dev["name"])[:40]
        _run(lambda: repository.update_device(device_id, name=new_name))
        _sync_member_name(device_id, name)


def _update_device(device_id: str, **fields) -> None:
    _run(lambda: repository.update_device(device_id, **fields))


def _device(device_id: str) -> dict | None:
    return _run(lambda: repository.get_device(device_id))


# ---- families --------------------------------------------------------------
def _family_of(device_id: str) -> dict | None:
    dev = _device(device_id)
    if not dev or not dev.get("family_id"):
        return None
    return _run(lambda: repository.get_family(dev["family_id"]))


def _save_family(fam: dict) -> None:
    _run(lambda: repository.save_family(fam))


def _sync_member_name(device_id: str, name: str) -> None:
    fam = _family_of(device_id)
    if fam:
        for m in fam["members"]:
            if m["device_id"] == device_id:
                m["name"] = (name or m["name"])[:40]
        _save_family(fam)


def create_family(device_id: str, family_name: str) -> dict:
    """The creator becomes the family head (guardian)."""
    import secrets as _s
    with _lock:
        dev = _device(device_id)
        if not dev:
            raise ValueError("unknown device")
        if dev.get("family_id"):
            raise ValueError("already in a family")
        code = "".join(_s.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(6))
        fam = {"id": security.new_device_id(), "name": (family_name or "My family")[:40],
               "code": code, "head": device_id,
               "members": [{"device_id": device_id, "name": dev["name"], "role": "head",
                            "joined_at": time.time()}],
               "blocklist": [], "alerts": [], "notices": []}
        _save_family(fam)
        _update_device(device_id, family_id=fam["id"], role="head")
        return fam


def join_family(device_id: str, code: str) -> dict:
    with _lock:
        dev = _device(device_id)
        if not dev:
            raise ValueError("unknown device")
        if dev.get("family_id"):
            raise ValueError("already in a family")
        code = (code or "").strip().upper()
        fam = _run(lambda: repository.find_family_by_code(code))
        if fam:
            fam["members"].append({"device_id": device_id, "name": dev["name"],
                                   "role": "member", "joined_at": time.time()})
            _save_family(fam)
            _update_device(device_id, family_id=fam["id"], role="member")
            return fam
        raise ValueError("no family with that code")


def leave_family(device_id: str) -> None:
    with _lock:
        fam = _family_of(device_id)
        if not fam:
            return
        fam["members"] = [m for m in fam["members"] if m["device_id"] != device_id]
        # NOTE (P1-6, deliberately UNCHANGED in Phase 8): when the head leaves, the first remaining
        # member is promoted with no consent step. Reviewed during 08-CONTEXT and DEFERRED as a
        # family-governance change; the Postgres swap preserves the existing behavior rather than
        # silently altering it. Do not "fix" this here — it needs its own task.
        if fam["head"] == device_id and fam["members"]:
            fam["head"] = fam["members"][0]["device_id"]
            fam["members"][0]["role"] = "head"
            _update_device(fam["head"], role="head")
        if fam["members"]:
            _save_family(fam)
        else:
            _run(lambda: repository.delete_family(fam["id"]))
        _update_device(device_id, family_id=None, role=None)


def delete_device_data(device_id: str) -> dict:
    """Erase a device and everything it owns (data-subject erasure / Play listing requirement).

    Order matters and is the whole reason this is a compound operation rather than one DELETE:
    the family exit runs FIRST, while the device row still exists, because `leave_family`
    promotes a new head and rewrites the family payload — and it needs `_update_device` to
    succeed to do that. Purging the device first would strand the family with a `head` id
    pointing at a row that no longer exists, which `family_view` would then read as a family
    with no guardian.

    `_lock` is an RLock, so re-entering it via leave_family() is safe and keeps the exit and
    the purge atomic within this process (the same guarantee the other compound flows have).

    Returns per-table removal counts. Idempotent: deleting an already-deleted device removes
    nothing and reports zeroes rather than raising, so a client that retries after a dropped
    response does not get an error for succeeding twice.
    """
    with _lock:
        if not device_id:
            raise ValueError("device_id required")
        leave_family(device_id)          # no-op when the device is not in a family
        counts = _run(lambda: repository.purge_device(device_id))
    return counts


def export_device_data(device_id: str) -> dict:
    """Everything held about a device, for the access-rights half of the same obligation.

    Deliberately built from the SAME scope the API reads use (`_scope`), so an export cannot
    show a user something the product would not otherwise let them see, and cannot miss
    something it would. Content is decrypted here because it is being handed to the person it
    belongs to — this is the one place that is the correct thing to do.
    """
    with _lock:
        dev = _device(device_id)
        if not dev:
            raise ValueError("unknown device")
        scope = _scope(device_id)
        fam = _family_of(device_id)
        # A person's copy is THEIR data plus the plain verdicts we showed them — nothing about
        # how the engine reached them. We deliberately project each stored log entry down to the
        # user-facing fields only: the internal machinery (detection signals, confidence scores,
        # decision locus, fraud-family ids, ruleset/model versions, should_alert, tactic) is our
        # system's reasoning, not the person's record, and showing it was both confusing and a
        # D-12 "no raw scores to users" smell. Trimmed HERE, server-side, so the raw route cannot
        # leak internals to anyone who calls it directly.
        raw_log = _run(lambda: repository.list_log(scope))
        scans = []
        for e in raw_log:
            v = e.get("verdict") or {}
            scans.append({
                "date": v.get("created_at"),
                "from": v.get("sender") or "",
                "type": v.get("channel") or "text",
                "message_you_received": v.get("content_preview") or "",
                "our_verdict": v.get("risk_level") or "",
                "why": v.get("plain_explanation") or "",
                "what_we_advised": v.get("recommended_action") or "",
                "what_you_did": e.get("user_action") or "",
            })
        blocks = _run(lambda: repository.list_blocks(scope))
        reps = _run(lambda: repository.list_reports(scope))
        return {
            "exported_at": time.time(),
            "you": {
                "device_name": dev.get("name"),
                "family": (fam["name"] if fam else None),
            },
            "your_scans": scans,
            "senders_you_blocked": [b.get("target") for b in blocks],
            "scams_you_reported": [r.get("target") for r in reps],
            "not_included": [
                "How FraudSafe reaches a verdict — the detection signals, scores and model "
                "details behind the scenes — is not part of your record. You get the same plain "
                "verdict and advice the app showed you, and nothing about the machinery behind it.",
                "Pooled anonymous learning. Once at least five different devices report the "
                "same scam indicator, it becomes part of a shared anonymous total with no "
                "record of who contributed. There is nothing left that identifies you, so "
                "there is nothing to show you here or to delete.",
            ],
        }


def family_block(head_id: str, target: str, alert_id: str | None = None) -> dict:
    """Head-only: block a sender/number/link for the entire family and notify
    every member. This is the guardian's 'stop the attack' action."""
    with _lock:
        fam = _family_of(head_id)
        if not fam:
            raise ValueError("not in a family")
        if fam["head"] != head_id:
            raise PermissionError("only the family head can block for the family")
        target = (target or "").strip()
        if not target:
            raise ValueError("empty target")
        if len(target) < 3:
            raise ValueError("that block is too short to be a real sender or link")
        # Bounded: an unbounded family blocklist is both a storage problem and an abuse
        # vector — every entry is checked against every incoming message, and a guardian
        # could otherwise accumulate thousands of blocks against one person.
        if len(fam["blocklist"]) >= FAMILY_BLOCK_MAX:
            raise ValueError(f"this family already has the maximum of {FAMILY_BLOCK_MAX} blocks")
        head_name = next((m["name"] for m in fam["members"] if m["device_id"] == head_id), "Guardian")
        if not any(b["target"].lower() == target.lower() for b in fam["blocklist"]):
            fam["blocklist"].insert(0, {"target": target, "by": head_name, "ts": time.time()})
            fam["notices"].insert(0, {"target": target, "by": head_name, "ts": time.time()})
            fam["notices"] = fam["notices"][:30]
        if alert_id:
            for a in fam["alerts"]:
                if a["id"] == alert_id:
                    a["stopped"] = True
        _save_family(fam)
        return fam


def family_unblock(device_id: str, target: str) -> dict:
    """Remove a family block. Available to ANY member, not only the guardian.

    This is the counterweight to `family_block`. A guardian can restrict what reaches a
    member; without a route back, that restriction is permanent and — before this change —
    invisible to the person living under it. For a product whose users are vulnerable
    adults, and whose own research says the most likely abuser is a family member, "the
    guardian decides what you may receive, forever, and you cannot see it" is not an
    acceptable default.

    The removal is NOT silent either: it raises a notice, so the guardian sees that a block
    was lifted and by whom. Symmetry is the point — neither direction happens in the dark.
    Removing a block a guardian added is a safety-relevant act too (a coerced person could
    be told to lift one), so it is recorded rather than hidden.
    """
    with _lock:
        fam = _family_of(device_id)
        if not fam:
            raise ValueError("not in a family")
        t = (target or "").strip().lower()
        before = len(fam["blocklist"])
        fam["blocklist"] = [b for b in fam["blocklist"] if b["target"].strip().lower() != t]
        if len(fam["blocklist"]) != before:
            who = next((m["name"] for m in fam["members"] if m["device_id"] == device_id), "A member")
            fam["notices"].insert(0, {"target": target, "by": who, "ts": time.time(),
                                      "action": "unblocked"})
            fam["notices"] = fam["notices"][:30]
            _save_family(fam)
        return fam


def dismiss_alert(head_id: str, alert_id: str) -> None:
    with _lock:
        fam = _family_of(head_id)
        if not fam or fam["head"] != head_id:
            return
        fam["alerts"] = [a for a in fam["alerts"] if a["id"] != alert_id]
        _save_family(fam)


def _tally(log: list, device_id: str) -> dict:
    mine = [e for e in log if e.get("device_id") == device_id]
    return {"checked": len(mine),
            "threats": sum(1 for e in mine if e["verdict"]["risk_level"] == "danger"),
            "caution": sum(1 for e in mine if e["verdict"]["risk_level"] == "caution"),
            "blocked": sum(1 for e in mine if e.get("user_action") == "blocked")}


def family_view(device_id: str) -> dict | None:
    """Role-aware family snapshot. The head sees every member's threats and the
    live alert queue; members see aggregates, their own data, and guardian
    notices. Threat previews are truncated — metadata sharing, not mailbox
    access (consent is given by joining)."""
    fam = _family_of(device_id)
    if not fam:
        return None
    is_head = fam["head"] == device_id
    member_ids = {m["device_id"] for m in fam["members"]}
    # BACKEND-03: scoped to THIS family's members in SQL. Previously this read the entire global
    # audit log and filtered by member_ids in Python — correct output, but it pulled other
    # families' rows into memory to throw them away. The database now never returns them.
    log = _run(lambda: repository.list_log(repository.Scope.family(member_ids)))
    names = {m["device_id"]: m["name"] for m in fam["members"]}

    members = [{**{k: m[k] for k in ("name", "role")}, **_tally(log, m["device_id"]),
                "is_you": m["device_id"] == device_id} for m in fam["members"]]
    total_threats = sum(m["threats"] for m in members)
    total_checked = sum(m["checked"] for m in members)

    threats = []
    if is_head:
        # ME-05: align the guardian "threats" feed with add_log()'s should_alert
        # gate. A spam-tagged family (lottery_prize / premium_rate_smishing /
        # prize_spin) is still DETECTED (its danger/caution risk_level is unchanged)
        # but must never surface in the guardian's view — the same "the guardian is
        # never seeing spam" intent the alerts queue already enforces. This feed stays
        # intentionally BROADER than alerts (it still shows non-spam cautions, not just
        # interrupt-worthy dangers); it just no longer leaks spam. fam_class comes from
        # the same compiled SSOT the orchestrator reads; the import is lazy because
        # store is imported before the detection package (avoids an import cycle).
        from .detection._generated.taxonomy import FAMILY_BY_ID
        for e in log:
            v = e["verdict"]
            fam_class = (FAMILY_BY_ID.get(v.get("fraud_family")) or {}).get("class", "fraud")
            if (e.get("device_id") in member_ids
                    and v["risk_level"] in ("danger", "caution")
                    and fam_class != "spam"):
                threats.append({"member": names.get(e.get("device_id"), "?"),
                                "risk": v["risk_level"], "channel": v["channel"],
                                "family": v.get("fraud_family_name") or v.get("tactic") or "",
                                "target": v.get("sender") or "",
                                "preview": (v.get("content_preview") or "")[:80],
                                "ts": v["created_at"], "verdict_id": v["id"]})
                if len(threats) >= 25:
                    break

    return {"id": fam["id"], "name": fam["name"], "role": "head" if is_head else "member",
            "code": fam["code"] if is_head else None,
            "guardian": names.get(fam["head"], "?"),
            "members": members,
            "tally": {"checked": total_checked, "threats": total_threats},
            "threats": threats,
            "alerts": [a for a in fam["alerts"] if not a.get("stopped")][:15] if is_head else [],
            # Members see the blocklist too. It used to be head-only, which meant a person
            # could have every message mentioning a given word flagged as an attack without
            # any way to discover why. What restricts you must be visible to you; the
            # alerts queue stays head-only because that carries OTHER members' message
            # previews, which is a genuine privacy reason the blocklist does not have.
            "blocklist": fam["blocklist"][:FAMILY_BLOCK_MAX],
            "notices": fam["notices"][:10]}


def _raise_family_alert(device_id: str, verdict: Verdict) -> None:
    fam = _family_of(device_id)
    if not fam or fam["head"] == device_id:
        return  # the head's own threats appear in the feed, not as alerts
    name = next((m["name"] for m in fam["members"] if m["device_id"] == device_id), "?")
    fam["alerts"].insert(0, {
        "id": verdict.id, "member": name, "risk": verdict.risk_level,
        "channel": verdict.channel, "family": verdict.fraud_family_name or "",
        "target": verdict.sender or "", "preview": (verdict.content_preview or "")[:80],
        "ts": verdict.created_at, "stopped": False})
    fam["alerts"] = fam["alerts"][:50]
    _save_family(fam)


# ---- blocklist matching (device + family) ----------------------------------
# A blocked target may be matched against a message BODY only when it is a structured
# artifact — a domain/link, an email address, an @handle, a phone number or a wallet
# address. Never a bare word.
#
# This is the whole of the guardian-abuse fix, and it is worth being precise about why.
# The body test used to be `len(target) >= 6 and target in content`. "police" is exactly
# six characters, so a guardian who blocked that string caused EVERY message their
# relative received mentioning the police to be returned as danger 0.95 with an alert —
# permanently, invisibly, and with no way for that person to see or undo it. In a product
# for vulnerable elderly users, where the abuser is most often a family member, a
# protection tool that can be turned into an isolation tool is a safeguarding failure,
# not a tuning problem.
#
# Restricting BODY matching to artifacts fixes it structurally rather than by blacklisting
# words (which is unbounded, locale-specific, and would silently differ between English and
# Hebrew). A guardian can still block a sender called "police" — that is a legitimate if
# unwise choice — but it now only affects messages actually FROM that sender, and the
# member can see it and remove it.
_ARTIFACT_HOSTISH = re.compile(r"^[a-z0-9][a-z0-9._-]*\.[a-z]{2,}$", re.I)
_ARTIFACT_HANDLE = re.compile(r"^@[a-z0-9_.]{2,}$", re.I)
_ARTIFACT_WALLET = re.compile(r"^(0x[a-f0-9]{6,}|[13][a-km-zA-HJ-NP-Z1-9]{20,}|bc1[a-z0-9]{10,})$", re.I)
# Phone-like runs inside a message body. Mirrors adaptive._PHONE_RE's shape so the two agree
# on what looks like a number.
_BODY_PHONE_RE = re.compile(r"\+?\d[\d\s().-]{6,}\d")


def _block_artifact(target: str) -> str | None:
    """Normalised artifact form of `target`, or None when it is not one.

    Phone numbers collapse to their digits so "+972-50-123-4567" and "0501234567" are the
    same block; everything else is lower-cased. A URL is reduced to its host, so blocking a
    full link also blocks the domain it points at.
    """
    t = (target or "").strip().lower()
    if not t:
        return None
    digits = re.sub(r"\D", "", t)
    if len(digits) >= 7 and re.fullmatch(r"[+\d\s().-]+", t):
        # Last NINE digits, not ten. Ten breaks Israeli numbers, which is the market this
        # ships to: +972-50-123-4567 -> 972501234567, whose last ten is "2501234567" —
        # carrying a fragment of the country code — while the national form a message
        # actually contains is "0501234567". Nine is the national significant number in
        # both forms ("501234567"), so the international and local spellings of the same
        # phone are recognised as the same block.
        return "tel:" + digits[-9:]
    if "@" in t and _ARTIFACT_HOSTISH.match(t.split("@", 1)[-1]):
        return "mail:" + t                                   # email address
    if _ARTIFACT_HANDLE.match(t):
        return "at:" + t
    if _ARTIFACT_WALLET.match(t):
        return "wal:" + t
    host = t
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0].split("?", 1)[0].strip()
    if _ARTIFACT_HOSTISH.match(host):
        return "host:" + host
    return None


def _sender_hit(target_lower: str, sender_lower: str) -> bool:
    """True when a blocked target matches a SENDER.

    Exact match, or the target appearing in the sender on word boundaries — never a naked
    substring, which would make the block "bit" fire on a sender called "Bituach Leumi".
    """
    if not sender_lower:
        return False
    if sender_lower == target_lower:
        return True
    return re.search(r"(?<![a-z0-9])" + re.escape(target_lower) + r"(?![a-z0-9])",
                     sender_lower) is not None


def blocked_match(device_id: str, sender: str | None, content: str) -> str | None:
    """Return the blocked target if this message comes from (or contains) a
    sender/link the user or their guardian already blocked."""
    targets = [b["target"] for b in _run(lambda: repository.list_blocks(_scope(device_id)))]
    fam = _family_of(device_id)
    if fam:
        targets += [b["target"] for b in fam["blocklist"]]
    s = (sender or "").strip().lower()
    c = (content or "").lower()
    # Phone-like runs are extracted INDIVIDUALLY rather than by flattening every digit in the
    # message into one string: concatenating them lets a match straddle two unrelated numbers
    # (an amount followed by a reference code can spell out someone else's phone), which would
    # be a false DANGER on a benign message — the failure mode this whole fix exists to avoid.
    body_phones = {re.sub(r"\D", "", m)[-9:] for m in _BODY_PHONE_RE.findall(c)}
    for t in targets:
        tl = t.strip().lower()
        if not tl:
            continue
        if _sender_hit(tl, s):
            return t
        art = _block_artifact(tl)
        if not art:
            continue                    # bare words never match a message BODY (see above)
        kind, _, value = art.partition(":")
        if kind == "tel":
            if value and value in body_phones:
                return t
        elif value and value in c:
            return t
    return None


# ---- audit log --------------------------------------------------------------
def add_log(verdict: Verdict, device_id: str | None = None,
            replaces_verdict_id: str | None = None) -> None:
    with _lock:
        # Category-correction re-run: delete the superseded row FIRST, scoped to this device
        # (a forged id from another device deletes nothing — same ownership rule as
        # set_user_action). delete_log_entry returns whether that row had ALREADY paged the
        # guardian (its should_alert), so below we suppress the alert ONLY for a
        # danger→danger correction (no double-page) while still paging on a safe→danger
        # correction that newly warrants it — a correction must never HIDE a real escalation.
        superseded_alert = None
        if replaces_verdict_id:
            superseded_alert = _run(lambda: repository.delete_log_entry(replaces_verdict_id, _scope(device_id)))
        # A safe verdict keeps NO message text. content_preview is ~140 characters of whatever
        # the person pasted, and for a benign message that is a fragment of ordinary private
        # correspondence with no protective value: the row is never shown in history (get_log
        # filters it) and nothing re-reads the preview of a safe scan. It is retained only so
        # the "Scanned" counter stays honest, and a counter does not need the text.
        # The verdict RETURNED to the caller is untouched — the person still sees their own
        # message echoed in the result on screen; it just is not what we keep.
        stored = verdict.model_copy(update={"content_preview": ""}) if verdict.risk_level == "safe" else verdict
        entry = LogEntry(verdict=stored).model_dump()
        entry["device_id"] = device_id
        _run(lambda: repository.add_log_entry(entry, device_id, verdict.id, verdict.created_at))
        # Single-source alert policy (D-04): the guardian family-alert gates on the
        # server-computed should_alert — the SAME decision the PWA/Android push on —
        # not on risk_level == "danger". So a spam-tagged or sub-alert_floor danger
        # is still logged for the member but does NOT push a guardian alert, while a
        # high-confidence non-spam danger and a blocked attacker (should_alert True)
        # still do. The guardian is never re-deriving the decision or seeing spam.
        if device_id and verdict.should_alert and superseded_alert is not True:
            _raise_family_alert(device_id, verdict)


def set_user_action(verdict_id: str, action: str, device_id: str | None = None) -> bool:
    """Record a user action on a logged verdict. Returns True only when a matching
    entry (same verdict_id, and — when device_id is given — owned by that device)
    was found and updated; False otherwise. The boolean lets a caller treat a real,
    device-owned verdict as a per-item authorization signal: /api/alert-feedback's
    consent bypass is honored only for a verdict this device actually received, so a
    fabricated verdict_id cannot fill the fail-closed review queue (ME-02)."""
    with _lock:
        return _run(lambda: repository.set_user_action(verdict_id, action, _scope(device_id)))


def verdict_family_for(verdict_id: str, device_id: str | None = None) -> str | None:
    """The engine-computed `fraud_family` of a STORED verdict this device received.

    Server-derived provenance for the community feed (H-02): the family credited to
    the public aggregate must come from the verdict the ENGINE actually produced for
    THIS device — never from a client-supplied `fraud_family` tag, which is a free,
    unvalidated string. Mirrors set_user_action's ownership check (same verdict_id +
    device_id match). Returns the stored family (which may itself be None when the
    engine classified no family), or None when no matching device-owned verdict is in
    the short-retention log; the caller then re-derives the family server-side rather
    than trusting the request body."""
    return _run(lambda: repository.get_verdict_family(verdict_id, _scope(device_id)))


def get_log(device_id: str | None = None) -> list:
    """The history feed — CAUTION and DANGER only.

    History is a list of things to act on, not a log of everything. A person who checks a dozen
    harmless messages a day would otherwise have to scroll past them to find the one that
    mattered, which is the opposite of what this screen is for, and it gets worse the longer
    they use the app — the pile-up penalises the careful user.

    Filtered on READ, not dropped on write, and the distinction is deliberate:
      * stats() below still counts every scan, so the "Scanned" figure on the home screen stays
        truthful. Dropping safe rows at write time would have quietly turned that counter into
        "threats found" while still calling itself "Scanned".
      * a safe row keeps no message text either way — add_log() blanks the preview (see there).
    """
    return [e for e in _run(lambda: repository.list_log(_scope(device_id)))
            if (e.get("verdict") or {}).get("risk_level") != "safe"]


def stats(device_id: str) -> dict:
    # Scoped to this device in SQL — no other tenant's rows are read to be discarded.
    # Deliberately NOT filtered like get_log(): this counts everything the device has checked,
    # which is what "Scanned" claims to mean.
    return _tally(_run(lambda: repository.list_log(_scope(device_id))), device_id)


# ---- blocklist ---------------------------------------------------------------
def add_block(target: str, verdict_id: str | None, device_id: str | None = None) -> None:
    with _lock:
        items = _run(lambda: repository.list_blocks(_scope(device_id)))
        if not any(i["target"] == target and i.get("device_id") == device_id for i in items):
            record = {"target": target, "verdict_id": verdict_id, "device_id": device_id}
            _run(lambda: repository.add_block(record))
        if verdict_id:
            set_user_action(verdict_id, "blocked", device_id)


def get_blocklist(device_id: str | None = None) -> list:
    return _run(lambda: repository.list_blocks(_scope(device_id)))


def remove_block(target: str, device_id: str | None = None) -> bool:
    """Undo a block: delete this device's block(s) on `target`. Scoped to the device (a forged
    target from another device removes nothing). Returns True if something was removed."""
    with _lock:
        return _run(lambda: repository.delete_block(target, _scope(device_id)))


# ---- reports ------------------------------------------------------------------
def add_report(target: str, verdict_id: str | None, to_authority: bool,
               device_id: str | None = None) -> dict:
    with _lock:
        record = {"target": target, "verdict_id": verdict_id,
                  "to_authority": to_authority, "device_id": device_id}
        _run(lambda: repository.add_report(record))
        if verdict_id:
            set_user_action(verdict_id, "reported", device_id)
    return record


def get_reports() -> list:
    """Every report. Operator/tooling read — deliberately unrestricted (not an /api/* route)."""
    return _run(lambda: repository.list_reports(repository.Scope.operator()))


# ---- training-capture review queue (LEARN-01) -------------------------------
# The review queue is the ingress half of the consent-gated corpus-growth
# pipeline (LEARN-01 / D-05). A consented, rate-limited capture lands here as a
# PENDING record — it is NEVER the eval corpus and NEVER an adaptive weight. The
# only sanctioned path out is a human's per-case confirmation (the offline
# operator tool, 03-05); that human gate is the corpus-poisoning defense (a
# malicious tester can flood the queue but cannot reach the corpus). This table
# holds raw (PII-scrubbed) message text, so unlike the other stores it FAILS
# CLOSED on encryption: if Fernet is unavailable we refuse to write rather than
# fall through to the plaintext-degrade path reports tolerates.
def enqueue_review(record: dict) -> bool:
    """Append a capture to the encrypted review queue. Returns False (refuses)
    when encryption is unavailable or the queue is at its cap — it never drops
    the oldest record to make room, because a full queue is something a human
    should see (a possible flood), not something to silently trim."""
    if security.encryption_status() != "encrypted_at_rest":
        return False                      # fail closed — the queue holds message content
    with _lock:
        return _run(lambda: repository.enqueue_review(record))


def read_review_queue() -> list:
    """Every capture on the queue (decrypted). For the offline human-review
    operator tool only — this is deliberately not exposed through any API route."""
    return _run(lambda: repository.read_review_queue())


def write_review_queue(records: list) -> int:
    """Persist edits to review-queue rows (human-confirmed labels, export markers).

    The offline review tool owns this path — there is deliberately no HTTP route that
    reaches it, because a write here is a write to the detection ground truth.
    """
    with _lock:
        return _run(lambda: repository.write_review_queue(list(records)))


def purge_pending_for(device_id: str) -> int:
    """Drop a device's un-reviewed (pending) captures; returns the count removed.
    Called on consent revocation so opting out retroactively erases anything a
    human has not yet confirmed (D-05.1). Confirmed/exported records are left
    alone — once a human has acted, revocation cannot rewrite that history."""
    with _lock:
        return _run(lambda: repository.purge_pending_for(device_id))


# ---- training-capture consent (opt-in, revocable) ---------------------------
def set_training_consent(device_id: str, on: bool) -> None:
    """Set the per-device training-capture consent flag. This is a SEPARATE,
    affirmative opt-in from core-protection consent — a tester consented to
    protect their device, not to donate data (D-05.1). Revoking (on=False) also
    purges that device's pending captures so opt-out is retroactive.

    Upserts: in the live flow the device is always pre-registered (consent is set
    behind _auth), so the row is updated. If the id is unknown we still record
    the flag on a minimal, inert record (token_hash=None keeps it
    un-authenticatable) so consent set directly — via tooling or tests — is
    honored rather than silently lost."""
    with _lock:
        _run(lambda: repository.set_training_consent(device_id, on))
        if not on:
            purge_pending_for(device_id)


def has_training_consent(device_id: str) -> bool:
    """True only when the device has explicitly opted in. Default False — capture
    is opt-in, so the absence of the flag means no capture (checked before every
    enqueue)."""
    dev = _device(device_id)
    return bool(dev and dev.get("training_capture_consent", False))
