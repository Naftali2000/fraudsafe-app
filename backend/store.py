"""Persistence: devices, families, per-device audit log, blocklists, reports.

Every file is encrypted at rest via backend.security (Fernet). Legacy plaintext
files from older versions are still readable; the first write re-encrypts them.

Data model (JSON-file backed; swaps to the encrypted relational store described
in the Technical Architecture doc without touching the API layer):

  devices.json   [{id, token_hash, name, family_id, role, created_at}]
  families.json  [{id, name, code, head, members[], blocklist[], alerts[], notices[]}]
  audit_log.json [{verdict, user_action, device_id}]
  blocklist.json [{target, verdict_id, device_id}]
  reports.json   [{target, verdict_id, to_authority, device_id}]

Family model ("constellation"):
  • One head (guardian) creates the family and shares a join code.
  • Members join by code — joining IS the consent to share threat metadata.
  • Every danger verdict on a member device raises an alert the head can see;
    the head can "stop the attack": block the sender for the WHOLE family.
  • Members see guardian actions as notices ("your guardian blocked …").
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from .schema import Verdict, LogEntry
from . import security

DATA_DIR = Path(os.environ.get("FRAUDSAFE_DATA_DIR", Path(__file__).parent / "data"))
LOG_FILE = DATA_DIR / "audit_log.json"
BLOCK_FILE = DATA_DIR / "blocklist.json"
REPORT_FILE = DATA_DIR / "reports.json"
REVIEW_QUEUE_FILE = DATA_DIR / "review_queue.json"   # LEARN-01 capture substrate — encrypted, human-gated
DEVICE_FILE = DATA_DIR / "devices.json"
FAMILY_FILE = DATA_DIR / "families.json"

_lock = threading.RLock()


def _ensure() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def _read(f: Path) -> list:
    _ensure()
    if not f.exists():
        return []
    raw = f.read_bytes()
    if not raw.strip():
        return []
    try:
        return json.loads(security.decrypt(raw))
    except ValueError:
        pass
    try:  # legacy plaintext file — readable until the next (encrypted) write
        return json.loads(raw)
    except json.JSONDecodeError:
        return []


def _write(f: Path, data: list) -> None:
    _ensure()
    payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
    f.write_bytes(security.encrypt(payload))


# ---- devices ---------------------------------------------------------------
def register_device(name: str) -> dict:
    """Create a device identity. The bearer token is returned ONCE; only its
    hash is persisted."""
    with _lock:
        devices = _read(DEVICE_FILE)
        token = security.new_token()
        dev = {"id": security.new_device_id(), "token_hash": security.hash_token(token),
               "name": (name or "My device")[:40], "family_id": None, "role": None,
               "created_at": time.time(), "token_issued_at": time.time()}
        devices.append(dev)
        _write(DEVICE_FILE, devices)
        return {"device_id": dev["id"], "token": token, "name": dev["name"]}


def verify_device(device_id: str, token: str) -> dict | None:
    if not device_id or not token:
        return None
    for d in _read(DEVICE_FILE):
        if d["id"] == device_id and security.token_matches(token, d["token_hash"]):
            if security.token_expired(d.get("token_issued_at")):
                return None                 # token past its TTL — device must re-register
            return d
    return None


def refresh_token(device_id: str, old_token: str) -> dict | None:
    """Rotate to a fresh token given a still-valid one, so a long-lived device
    never has to re-register. Returns the new token once."""
    with _lock:
        dev = verify_device(device_id, old_token)
        if not dev:
            return None
        token = security.new_token()
        devices = _read(DEVICE_FILE)
        for d in devices:
            if d["id"] == device_id:
                d["token_hash"] = security.hash_token(token)
                d["token_issued_at"] = time.time()
        _write(DEVICE_FILE, devices)
        return {"device_id": device_id, "token": token,
                "should_refresh": False}


def rename_device(device_id: str, name: str) -> None:
    with _lock:
        devices = _read(DEVICE_FILE)
        for d in devices:
            if d["id"] == device_id:
                d["name"] = (name or d["name"])[:40]
        _write(DEVICE_FILE, devices)
        _sync_member_name(device_id, name)


def _update_device(device_id: str, **fields) -> None:
    devices = _read(DEVICE_FILE)
    for d in devices:
        if d["id"] == device_id:
            d.update(fields)
    _write(DEVICE_FILE, devices)


def _device(device_id: str) -> dict | None:
    for d in _read(DEVICE_FILE):
        if d["id"] == device_id:
            return d
    return None


# ---- families --------------------------------------------------------------
def _family_of(device_id: str) -> dict | None:
    dev = _device(device_id)
    if not dev or not dev.get("family_id"):
        return None
    for fam in _read(FAMILY_FILE):
        if fam["id"] == dev["family_id"]:
            return fam
    return None


def _save_family(fam: dict) -> None:
    fams = _read(FAMILY_FILE)
    for i, f in enumerate(fams):
        if f["id"] == fam["id"]:
            fams[i] = fam
            break
    else:
        fams.append(fam)
    _write(FAMILY_FILE, fams)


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
        for fam in _read(FAMILY_FILE):
            if fam["code"] == code:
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
        if fam["head"] == device_id and fam["members"]:
            fam["head"] = fam["members"][0]["device_id"]
            fam["members"][0]["role"] = "head"
            _update_device(fam["head"], role="head")
        fams = _read(FAMILY_FILE)
        if fam["members"]:
            for i, f in enumerate(fams):
                if f["id"] == fam["id"]:
                    fams[i] = fam
        else:
            fams = [f for f in fams if f["id"] != fam["id"]]
        _write(FAMILY_FILE, fams)
        _update_device(device_id, family_id=None, role=None)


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
    log = _read(LOG_FILE)
    member_ids = {m["device_id"] for m in fam["members"]}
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
            "blocklist": fam["blocklist"][:20] if is_head else [],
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
def blocked_match(device_id: str, sender: str | None, content: str) -> str | None:
    """Return the blocked target if this message comes from (or contains) a
    sender/link the user or their guardian already blocked."""
    targets = [b["target"] for b in _read(BLOCK_FILE) if b.get("device_id") == device_id]
    fam = _family_of(device_id)
    if fam:
        targets += [b["target"] for b in fam["blocklist"]]
    s = (sender or "").strip().lower()
    c = (content or "").lower()
    for t in targets:
        tl = t.strip().lower()
        if not tl:
            continue
        if s and (s == tl or tl in s):
            return t
        if len(tl) >= 6 and tl in c:  # blocked links/handles inside the body
            return t
    return None


# ---- audit log --------------------------------------------------------------
def add_log(verdict: Verdict, device_id: str | None = None) -> None:
    with _lock:
        log = _read(LOG_FILE)
        entry = LogEntry(verdict=verdict).model_dump()
        entry["device_id"] = device_id
        log.insert(0, entry)
        _write(LOG_FILE, log[:1000])  # cap retained entries (short retention)
        # Single-source alert policy (D-04): the guardian family-alert gates on the
        # server-computed should_alert — the SAME decision the PWA/Android push on —
        # not on risk_level == "danger". So a spam-tagged or sub-alert_floor danger
        # is still logged for the member but does NOT push a guardian alert, while a
        # high-confidence non-spam danger and a blocked attacker (should_alert True)
        # still do. The guardian is never re-deriving the decision or seeing spam.
        if device_id and verdict.should_alert:
            _raise_family_alert(device_id, verdict)


def set_user_action(verdict_id: str, action: str, device_id: str | None = None) -> bool:
    """Record a user action on a logged verdict. Returns True only when a matching
    entry (same verdict_id, and — when device_id is given — owned by that device)
    was found and updated; False otherwise. The boolean lets a caller treat a real,
    device-owned verdict as a per-item authorization signal: /api/alert-feedback's
    consent bypass is honored only for a verdict this device actually received, so a
    fabricated verdict_id cannot fill the fail-closed review queue (ME-02)."""
    with _lock:
        log = _read(LOG_FILE)
        matched = False
        for entry in log:
            if entry["verdict"]["id"] == verdict_id and \
               (device_id is None or entry.get("device_id") == device_id):
                entry["user_action"] = action
                matched = True
                break
        _write(LOG_FILE, log)
    return matched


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
    with _lock:
        for entry in _read(LOG_FILE):
            if entry["verdict"]["id"] == verdict_id and \
               (device_id is None or entry.get("device_id") == device_id):
                return entry["verdict"].get("fraud_family")
    return None


def get_log(device_id: str | None = None) -> list:
    log = _read(LOG_FILE)
    if device_id is None:
        return log
    return [e for e in log if e.get("device_id") == device_id]


def stats(device_id: str) -> dict:
    return _tally(_read(LOG_FILE), device_id)


# ---- blocklist ---------------------------------------------------------------
def add_block(target: str, verdict_id: str | None, device_id: str | None = None) -> None:
    with _lock:
        items = _read(BLOCK_FILE)
        if not any(i["target"] == target and i.get("device_id") == device_id for i in items):
            items.insert(0, {"target": target, "verdict_id": verdict_id, "device_id": device_id})
            _write(BLOCK_FILE, items)
        if verdict_id:
            set_user_action(verdict_id, "blocked", device_id)


def get_blocklist(device_id: str | None = None) -> list:
    items = _read(BLOCK_FILE)
    if device_id is None:
        return items
    return [i for i in items if i.get("device_id") == device_id]


# ---- reports ------------------------------------------------------------------
def add_report(target: str, verdict_id: str | None, to_authority: bool,
               device_id: str | None = None) -> dict:
    with _lock:
        reports = _read(REPORT_FILE)
        record = {"target": target, "verdict_id": verdict_id,
                  "to_authority": to_authority, "device_id": device_id}
        reports.insert(0, record)
        _write(REPORT_FILE, reports)
        if verdict_id:
            set_user_action(verdict_id, "reported", device_id)
    return record


def get_reports() -> list:
    return _read(REPORT_FILE)


# ---- training-capture review queue (LEARN-01) -------------------------------
# The review queue is the ingress half of the consent-gated corpus-growth
# pipeline (LEARN-01 / D-05). A consented, rate-limited capture lands here as a
# PENDING record — it is NEVER the eval corpus and NEVER an adaptive weight. The
# only sanctioned path out is a human's per-case confirmation (the offline
# operator tool, 03-05); that human gate is the corpus-poisoning defense (a
# malicious tester can flood the queue but cannot reach the corpus). This file
# holds raw (PII-scrubbed) message text, so unlike the other stores it FAILS
# CLOSED on encryption: if Fernet is unavailable we refuse to write rather than
# fall through to the plaintext-degrade path reports.json tolerates.
REVIEW_QUEUE_MAX = 5000   # a full queue is a flood signal — refuse, don't evict (D-05.3)


def enqueue_review(record: dict) -> bool:
    """Append a capture to the encrypted review queue. Returns False (refuses)
    when encryption is unavailable or the queue is at its cap — it never drops
    the oldest record to make room, because a full queue is something a human
    should see (a possible flood), not something to silently trim."""
    if security.encryption_status() != "encrypted_at_rest":
        return False                      # fail closed — the queue holds message content
    with _lock:
        queue = _read(REVIEW_QUEUE_FILE)
        if len(queue) >= REVIEW_QUEUE_MAX:
            return False
        queue.append(record)
        _write(REVIEW_QUEUE_FILE, queue)
    return True


def read_review_queue() -> list:
    """Every capture on the queue (decrypted). For the offline human-review
    operator tool only — this is deliberately not exposed through any API route."""
    return _read(REVIEW_QUEUE_FILE)


def purge_pending_for(device_id: str) -> int:
    """Drop a device's un-reviewed (pending) captures; returns the count removed.
    Called on consent revocation so opting out retroactively erases anything a
    human has not yet confirmed (D-05.1). Confirmed/exported records are left
    alone — once a human has acted, revocation cannot rewrite that history."""
    with _lock:
        queue = _read(REVIEW_QUEUE_FILE)
        keep = [r for r in queue
                if not (r.get("review_status") == "pending" and r.get("device_id") == device_id)]
        removed = len(queue) - len(keep)
        if removed:
            _write(REVIEW_QUEUE_FILE, keep)
    return removed


# ---- training-capture consent (opt-in, revocable) ---------------------------
def set_training_consent(device_id: str, on: bool) -> None:
    """Set the per-device training-capture consent flag. This is a SEPARATE,
    affirmative opt-in from core-protection consent — a tester consented to
    protect their device, not to donate data (D-05.1). Revoking (on=False) also
    purges that device's pending captures so opt-out is retroactive.

    Upserts: in the live flow the device is always pre-registered (consent is set
    behind _auth), so the loop updates it. If the id is unknown we still record
    the flag on a minimal, inert record (token_hash=None keeps it
    un-authenticatable) so consent set directly — via tooling or tests — is
    honored rather than silently lost."""
    with _lock:
        devices = _read(DEVICE_FILE)
        for d in devices:
            if d["id"] == device_id:
                d["training_capture_consent"] = on
                d["consent_ts"] = time.time()
                break
        else:
            devices.append({"id": device_id, "token_hash": None,
                            "training_capture_consent": on, "consent_ts": time.time()})
        _write(DEVICE_FILE, devices)
        if not on:
            purge_pending_for(device_id)


def has_training_consent(device_id: str) -> bool:
    """True only when the device has explicitly opted in. Default False — capture
    is opt-in, so the absence of the flag means no capture (checked before every
    enqueue)."""
    dev = _device(device_id)
    return bool(dev and dev.get("training_capture_consent", False))
