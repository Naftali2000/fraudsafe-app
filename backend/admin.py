"""Operator dashboard API — the web deployment of the local console, done per its own docstring.

`tools/console.py` names the seam for exposing itself: mount the reads "behind the SAME
constant-time admin gate `/api/metrics` already uses", leave corpus-write routes out, add an
audit trail, and record the privacy decision. This module IS that work (ops dashboard spec,
2026-08-16):

  * Every route sits behind `_admin` — per-IP rate limit, then a constant-time bytes compare
    of `X-Admin-Token` against `FRAUDSAFE_ADMIN_TOKEN`; unset token or mismatch both 404, so
    the routes are invisible until an operator configures the gate (the main.py:metrics idiom,
    including the CR-04 encode-before-compare detail).
  * ONE write route exists: staging a human label on a review-queue row, addressed by stable
    DB `seq` (never list position) and paired atomically with an append-only `label_audit` row.
    There is deliberately NO export/promote route — corpus writes stay the local CLI + git PR +
    CI path (`tools/review_queue.py`), so a stolen admin token can mislabel visibly but can
    never silently reach the corpus or the adaptive weights.
  * Privacy decision, recorded: the dashboard DISPLAYS what the store already retains under
    consent (scrubbed queue content, caution/danger previews) and creates no new retention —
    the audit table holds label metadata only, and every admin response carries
    `Cache-Control: no-store` (set in main.py's security-headers middleware).

The engine suggests, a human confirms (CALIB-05/D-04): label validation enforces the same
family-must-resolve rule as the CLI, and the UI never pre-selects the engine's suggestion.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
from pathlib import Path

from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field

from . import logging_setup, redis_client, repository, security, store
from .detection import fraud_taxonomy, review_capture
from .detection._generated import calibration as CAL

_log = logging.getLogger(__name__)
_ROOT = Path(__file__).resolve().parent.parent

# NOTE existence-oracle defense: Starlette's default trailing-slash 307 ("/api/admin/x/"
# redirects on real routes, 404s on fakes) would let a credential-less prober enumerate the
# gated surface. A sub-router's redirect_slashes flag is IGNORED after include_router, so
# the defense lives in main.py's api_slash_guard middleware, which 404s every "/api/*/"
# path uniformly (covering /api/metrics/ too).
router = APIRouter(prefix="/api/admin")


# ---- the gate ---------------------------------------------------------------
def _admin(request: Request, x_admin_token: str | None = Header(None)) -> str:
    """Admin gate — the exact /api/metrics idiom (main.py), shared by every route here.

    Rate limit first (429 leaks nothing an anonymous caller can't learn elsewhere), then the
    constant-time compare on ENCODED BYTES (a non-ASCII header must fail closed, never 500 —
    CR-04), and 404 on unset-or-mismatch so the admin surface's existence is never confirmed.
    Returns the presenting token's fingerprint for audit rows and access logs.
    """
    ip = request.client.host if request.client else "anon"
    if not security.LIMITER.allow("admin:" + ip):
        raise HTTPException(status_code=429, detail="Too many requests — slow down.")
    admin = os.environ.get("FRAUDSAFE_ADMIN_TOKEN")
    if not admin or not hmac.compare_digest((x_admin_token or "").encode("utf-8"),
                                            admin.encode("utf-8")):
        raise HTTPException(status_code=404, detail="Not found.")
    token_fp = hashlib.sha256((x_admin_token or "").encode("utf-8")).hexdigest()[:16]
    # The console docstring's minimum for web exposure: an audit trail on every read.
    # Structured + content-free by logging_setup's own rules; carries the request id.
    _log.info("admin access route=%s ip=%s token_fp=%s", request.url.path, ip, token_fp)
    return token_fp


def _op():
    """The cross-tenant read scope — one place, so it stays greppable (BACKEND-03)."""
    return repository.Scope.operator()


def _run(coro_factory):
    return store._run(coro_factory)


# ---- the valid human-label space (the CLI's rule, re-stated server-side) ----
def _valid_families() -> set[str]:
    """A confirmed scam family must RESOLVE (CALIB-05): a compiled taxonomy family or one the
    corpus already uses. Mirrors tools/review_queue._valid_families — reimplemented here
    because backend code must not import tools/** (excluded from Render deploy triggers and
    carrying git/subprocess machinery)."""
    fams = set((getattr(fraud_taxonomy, "FAMILY_BY_ID", {}) or {}).keys())
    try:                                       # tests/ ships in the deployed tree; belt+braces
        from tests.corpus import all_cases
        fams |= {c["family"] for c in all_cases() if c.get("family")}
    except Exception:                          # pragma: no cover - corpus import is best-effort
        _log.warning("admin: tests.corpus unavailable — family list is taxonomy-only")
    return fams


def _is_critical(family: str | None) -> bool:
    try:
        from tests.corpus import CRITICAL_FAMILIES
        return bool(family and family in CRITICAL_FAMILIES)
    except Exception:                          # pragma: no cover
        return False


# ---- overview ---------------------------------------------------------------
def _holdout_baseline() -> dict:
    """The RECORDED ratchet floor, not a live measurement (see console._holdout_baseline).
    Served with its file date so the UI can label how stale the floor is; tests/** changes
    do not trigger a Render deploy, so the mtime here is the deployed build's copy."""
    p = _ROOT / "tests" / "holdout" / "baseline.json"
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        d["_mtime"] = time.strftime("%Y-%m-%d", time.localtime(p.stat().st_mtime))
        return d
    except Exception:
        return {}


def _source() -> dict:
    """Which database this API is serving from — never the URL (it carries the password)."""
    url = os.environ.get("FRAUDSAFE_DATABASE_URL", "")
    live = ("render" in url) or ("onrender" in url)
    if not url:
        return {"source": "no database configured", "live": False}
    return {"source": "PRODUCTION database" if live else "local database", "live": live}


@router.get("/overview")
def overview(token_fp: str = Depends(_admin)) -> dict:
    # Tolerant all-tenant scans: a single orphaned row (a past FRAUDSAFE_SECRET change) must
    # not 500 the dashboard — skip it and report the count honestly (see repository).
    devices, d_bad = _run(lambda: repository.list_devices_operator())
    log, l_bad = _run(lambda: repository.list_log_operator())
    queue, q_bad = _run(lambda: repository.read_review_queue_operator())
    families, f_bad = _run(lambda: repository.list_families_operator())
    reports, r_bad = _run(lambda: repository.list_reports_operator())
    adaptive_age = _run(lambda: repository.adaptive_state_age())
    unreadable = d_bad + l_bad + q_bad + f_bad + r_bad

    risk = {"danger": 0, "caution": 0, "safe": 0}
    corrections = {"marked_safe": 0, "confirmed_scam": 0, "reported": 0}
    for e in log:
        v = e.get("verdict") or {}
        risk[v.get("risk_level", "safe")] = risk.get(v.get("risk_level", "safe"), 0) + 1
        a = e.get("user_action") or v.get("user_action")
        if a in corrections:
            corrections[a] += 1

    q_status: dict[str, int] = {}
    parked = 0
    for r in queue:
        q_status[r.get("review_status", "pending")] = q_status.get(r.get("review_status", "pending"), 0) + 1
        if r.get("parked"):
            parked += 1

    base = _holdout_baseline()
    return {
        "fleet": {
            "devices": len(devices),
            "families": len(families),
            # Column name is `training_capture_consent` — .get("training_consent") reads as
            # "nobody consented", the exact wrong answer on a consent dashboard (console.py:129).
            "consenting": sum(1 for d in devices if d.get("training_capture_consent")),
        },
        # LOG_CAP honesty: the log is globally capped, so these are WINDOWED tallies, not
        # lifetime totals. The UI labels them "last N scans" using log_cap.
        "activity": {"scans": len(log), "reports": len(reports), **risk,
                     "log_cap": repository.LOG_CAP},
        "corrections": corrections,
        "queue": {"total": len(queue), "parked": parked, **q_status,
                  "max": repository.REVIEW_QUEUE_MAX,
                  "fill_pct": round(100.0 * len(queue) / repository.REVIEW_QUEUE_MAX, 1)},
        "detection": {
            "families": len(getattr(fraud_taxonomy, "FAMILY_BY_ID", {}) or {}),
            "danger_t": CAL.CALIBRATION.get("danger_t"),
            "caution_t": CAL.CALIBRATION.get("caution_t"),
            "critical_weight": CAL.CALIBRATION.get("critical_weight"),
            "ruleset_version": getattr(CAL, "RULESET_VERSION", None),
            "model_version": getattr(CAL, "MODEL_VERSION", None),
        },
        "holdout": {
            "recall": base.get("recall"),
            "critical_danger_recall": base.get("critical_danger_recall"),
            "fpr": base.get("fpr"),
            "recall_en": base.get("recall_en"), "recall_he": base.get("recall_he"),
            "fpr_en": base.get("fpr_en"), "fpr_he": base.get("fpr_he"),
            "evasions": base.get("evasions_working"),
            # Sample sizes so the UI can render a denominator (a rate on n=37 is not a
            # precise measurement) and read the evasion count from data, never a
            # hard-coded "of 32". These are aggregate counts, NOT the per-case id lists
            # /holdout deliberately withholds (M10).
            "evasions_tested": base.get("evasions_tested"),
            "scams": base.get("scams"), "benign": base.get("benign"),
            "_mtime": base.get("_mtime"),
        },
        "learning_age_seconds": adaptive_age,
        # Honest count of rows no current key can decrypt (a past secret change orphaned them).
        # 0 in the normal case; shown as a warning tile when non-zero rather than hidden.
        "unreadable_rows": unreadable,
        "store": _source(),
    }


# ---- devices ----------------------------------------------------------------
@router.get("/devices")
def devices(token_fp: str = Depends(_admin)) -> list[dict]:
    """The fleet. Deliberately NO token material — hashes are never exposed and no admin
    route can reveal one (console.py:176 discipline, kept)."""
    devs, _ = _run(lambda: repository.list_devices_operator())
    log, _ = _run(lambda: repository.list_log_operator())
    fams = {f["id"]: f for f in _run(lambda: repository.list_families_operator())[0]}

    per: dict[str, dict] = {}
    for e in log:
        d = e.get("device_id")
        if not d:
            continue
        slot = per.setdefault(d, {"scans": 0, "danger": 0, "last": None})
        slot["scans"] += 1
        v = e.get("verdict") or {}
        if v.get("risk_level") == "danger":
            slot["danger"] += 1
        # ISO-8601 strings compared AS strings — deliberate (console.py:194-199).
        ts = v.get("created_at") or e.get("created_at")
        if ts and (slot["last"] is None or str(ts) > str(slot["last"])):
            slot["last"] = ts

    out = []
    for d in devs:
        fam = fams.get(d.get("family_id") or "")
        s = per.get(d["id"], {})
        out.append({
            "id": d["id"],
            "name": d.get("name") or "",
            "created_at": d.get("created_at"),
            "training_consent": bool(d.get("training_capture_consent")),
            "family": (fam or {}).get("name"),
            "is_head": bool(fam and fam.get("head") == d["id"]),
            "scans": s.get("scans", 0),
            "danger": s.get("danger", 0),
            "last_seen": s.get("last"),        # None when entries aged past LOG_CAP — honest "—"
        })
    out.sort(key=lambda r: str(r["last_seen"] or ""), reverse=True)
    return out


class PruneIn(BaseModel):
    """Prune registration-ORPHAN devices. dry_run defaults TRUE — deletion is opt-in per
    call. min_age_hours protects a device still mid-onboarding from being swept.

    include_family_members (default FALSE) also sweeps low-scan devices in a DEAD family — one
    where NO device is above the scan threshold — for the churn case where the same phone
    re-registered and recreated a family many times. A family with ANY device above the
    threshold is kept in full (head included). So a real, used family survives intact and only
    never-used churn families are swept.

    max_scans (default 0) raises the "never used" bar: a device is prunable when its scan
    count is <= max_scans. 0 = only never-scanned orphans (the safe default). Set to 1-2 to
    also clear the leftover test churn where the same phone re-registered and did a scan or
    two on each copy before re-registering again. WARNING: any value > 0 deletes devices that
    DO have real (if minimal) scan history — always dry-run and review first."""
    dry_run: bool = True
    min_age_hours: float = Field(24.0, ge=0.0, le=8760.0)
    include_family_members: bool = False
    max_scans: int = Field(0, ge=0, le=1_000_000)


@router.post("/devices/prune")
def prune_devices(body: PruneIn, request: Request, token_fp: str = Depends(_admin)) -> dict:
    """Delete registration-ORPHAN devices — rows that registered but were never used.

    WHY they accumulate: register_device() always INSERTs a new row (store.py) and the
    client re-registers whenever it lacks valid local credentials — on every server-URL
    change (app.html setServer), 'delete my data', reinstall, 'clear data', or localStorage
    loss. Nothing deletes the old rows, so the fleet fills with never-used orphans.

    A device is prunable ONLY when ALL hold: its scan count is <= max_scans (default 0, i.e.
    never scanned), it was created more than min_age_hours ago (a just-registered device is
    never touched), it is NOT in a family that has any device above max_scans, and — unless
    include_family_members is set — it belongs to no family at all. With
    include_family_members=True, a low-scan device in a DEAD family (nobody above max_scans,
    head included) is also swept; a family with any device above the threshold survives in full.
    Raising max_scans above 0 deletes devices that DO carry some scan history — the leftover
    "same phone re-registered and did a scan or two" test churn — so always dry-run first.

    dry_run=True (the default) reports what WOULD be deleted and deletes nothing. Each real
    deletion goes through repository.purge_device — the same all-tables transaction the
    'delete my data' flow uses — and is logged. CAVEAT: 'scans' is read from the LOG_CAP-
    windowed log, so on a busy long-lived fleet a device whose activity aged out of the
    window could read as 0-scan; review the dry-run listing before confirming.
    """
    devs, _ = _run(lambda: repository.list_devices_operator())
    log, _ = _run(lambda: repository.list_log_operator())
    counts: dict[str, int] = {}
    for e in log:
        did = e.get("device_id")
        if did:
            counts[did] = counts.get(did, 0) + 1

    def _scans(d: dict) -> int:
        return counts.get(d["id"], 0)

    # A family is "live" if ANY of its devices is ABOVE the scan threshold. Every device in a
    # live family (its head included) is then kept — a real guardian at or below the threshold
    # still belongs to a family that is in use. A "dead" family (nobody above the threshold) is
    # churn: the re-register-and-recreate-a-family loop leaves single-device families behind.
    live_families = {d.get("family_id") for d in devs
                     if d.get("family_id") and _scans(d) > body.max_scans}
    cutoff = time.time() - body.min_age_hours * 3600.0

    def _prunable(d: dict) -> bool:
        if _scans(d) > body.max_scans:                   return False   # used more than allowed
        if float(d.get("created_at") or 0.0) >= cutoff:  return False   # too fresh
        fid = d.get("family_id")
        if fid:
            if fid in live_families:                     return False   # a used family — keep all
            if not body.include_family_members:          return False   # dead family — opt-in only
        return True

    orphans = [d for d in devs if _prunable(d)]
    listing = [{"id": d["id"], "name": d.get("name") or "", "scans": _scans(d),
                "created_at": d.get("created_at")} for d in orphans]

    if body.dry_run:
        _log.info("admin prune DRY-RUN would_delete=%d of=%d token_fp=%s",
                  len(orphans), len(devs), token_fp)
        return {"dry_run": True, "total_devices": len(devs),
                "would_delete": len(orphans), "kept": len(devs) - len(orphans),
                "criteria": {"max_scans": body.max_scans, "min_age_hours": body.min_age_hours,
                             "include_family_members": body.include_family_members},
                "devices": listing[:500]}

    deleted = 0
    for d in orphans:
        counts = _run(lambda did=d["id"]: repository.purge_device(did))
        deleted += int(counts.get("devices", 0))
    _log.info("admin prune DELETED=%d of=%d token_fp=%s", deleted, len(devs), token_fp)
    return {"dry_run": False, "total_devices": len(devs), "deleted": deleted,
            "remaining": len(devs) - deleted, "device_ids": [d["id"] for d in orphans]}


# ---- verdicts (the false-positive hunting ground) ---------------------------
@router.get("/verdicts")
def verdicts(limit: int = 500, risk: str | None = None, action: str | None = None,
             token_fp: str = Depends(_admin)) -> list[dict]:
    """Every logged verdict, newest first, with the user's own correction attached.
    `marked_safe` rows are the live false-alarm signal the holdout corpus is too small to hold."""
    log, _ = _run(lambda: repository.list_log_operator())
    out = []
    for e in log:
        v = e.get("verdict") or {}
        row = {
            "id": v.get("id"),
            "device_id": e.get("device_id"),
            "created_at": v.get("created_at") or e.get("created_at"),
            "risk": v.get("risk_level"),
            "confidence": v.get("confidence"),
            "family": v.get("fraud_family"),
            "channel": v.get("channel"),
            # Verdict.lang, stamped from AnalyzeRequest.lang (#49/L2). Additive allow-list field
            # so a live EN/HE split is possible; null on rows persisted before it shipped, which
            # the dashboard renders as an explicit "unknown" bucket rather than folding into en/he.
            "lang": v.get("lang"),
            "should_alert": v.get("should_alert"),
            "decision_locus": v.get("decision_locus"),
            "preview": v.get("content_preview") or "",
            "action": e.get("user_action") or v.get("user_action"),
            "signals": [s.get("detector") for s in (v.get("signals") or []) if s.get("detector")],
        }
        if risk and row["risk"] != risk:
            continue
        if action == "corrected" and row["action"] not in ("marked_safe", "confirmed_scam"):
            continue
        if action and action != "corrected" and row["action"] != action:
            continue
        out.append(row)
    out.sort(key=lambda r: str(r["created_at"] or ""), reverse=True)
    return out[:max(1, min(limit, 1000))]


# ---- review queue (verification center) -------------------------------------
@router.get("/queue")
def queue(status: str | None = None, token_fp: str = Depends(_admin)) -> dict:
    """The verification center's inbox: every capture WITH its stable seq, plus the valid
    family list the classify form is allowed to use."""
    q, _ = _run(lambda: repository.read_review_queue_operator())
    rows = []
    for r in q:
        st = r.get("review_status", "pending")
        if status and status != "all" and st != status:
            continue
        rows.append({
            "seq": r.get("seq"),
            "status": st,
            "content": r.get("content") or "",
            "channel": r.get("channel"), "lang": r.get("lang"),
            "captured_at": r.get("capture_ts") or r.get("captured_at") or r.get("ts"),
            "suggestion": r.get("engine_suggestion") or {},
            "user_assertion": r.get("user_assertion"),
            "label": r.get("label"),
            "parked": r.get("parked"),
            "origin": r.get("origin"),
            "reporter": (r.get("reporter_pseudonym") or "")[:12],
        })
    return {"rows": rows, "families": sorted(_valid_families())}


@router.get("/queue/{seq}/evidence")
def evidence(seq: int, token_fp: str = Depends(_admin)) -> dict:
    """Re-run the engine READ-ONLY on one capture and return the full current verdict.

    `suggest_readonly` passes observe=False, so no adaptive state is written on this path
    (the D-14 boundary, proven byte-identical in tests/test_alert_feedback.py). The verdict
    is labeled with today's ruleset version — it may legitimately differ from the suggestion
    recorded at capture time.

    Known cosmetic skew, accepted: with cloud AI on, analyze() bumps the metrics:analyzed
    counter but this path can never escalate (no device budget identity), so heavy operator
    use of "Explain now" nudges the Ops panel's escalation RATE downward. The counters stay
    honest counts of engine runs; only the ratio's denominator gains operator clicks."""
    q, _ = _run(lambda: repository.read_review_queue_operator())
    rec = next((r for r in q if r.get("seq") == seq), None)
    if rec is None:
        raise HTTPException(status_code=400, detail="No review-queue row with that seq.")
    verdict = review_capture.suggest_readonly(
        rec.get("channel") or "text", rec.get("content") or "", rec.get("lang") or "en")
    return {"seq": seq, "verdict": verdict,
            "ruleset_version": getattr(CAL, "RULESET_VERSION", None)}


class LabelIn(BaseModel):
    """Value-space matches the CLI's: lang is en|he (review_queue.py --lang choices) and
    channel is capped to the audit column's width — unvalidated free strings would 500 on
    the String(16) column and ride junk into exported corpus tuples."""
    verdict: str                    # "scam" | "false_positive" | "benign" | "unsure" | "unlabel"
    family: str | None = Field(None, max_length=64)
    channel: str = Field("text", max_length=16)
    lang: Literal["en", "he"] = "en"


@router.post("/queue/{seq}/label")
def label(seq: int, body: LabelIn, request: Request,
          token_fp: str = Depends(_admin)) -> dict:
    """Stage a human classification on ONE queue row — the admin surface's ONLY write.

    Verdicts: scam (family must resolve — CALIB-05), false_positive (a benign hard-negative
    the FPR budget needs, flagged fp), benign, unsure (parks: review_status STAYS "pending"
    so the D-05.1 consent-revocation purge still covers the row — parking is a payload flag,
    never a status), unlabel (confirmed → pending; refused once exported).

    The label lands in the CLI-compatible `label` shape (review_queue.py:176-184) so the
    unchanged local export consumes it; the write and its audit row are one transaction.
    """
    verdict = body.verdict
    if verdict not in ("scam", "false_positive", "benign", "unsure", "unlabel"):
        raise HTTPException(status_code=400, detail="Unknown verdict %r." % verdict)

    family = body.family
    if verdict == "scam":
        if not family or family not in _valid_families():
            raise HTTPException(
                status_code=400,
                detail="family %r does not resolve against the taxonomy — a confirmed label "
                       "must be a real family (CALIB-05)." % family)
    else:
        family = None                # benign/FP rows carry no family_hint (corpus rule)

    def transform(rec: dict) -> tuple[dict, str]:
        st = rec.get("review_status")
        if st == "exported":
            raise ValueError("this row was already exported to the corpus — labels are final")
        if verdict == "unsure":
            rec["parked"] = time.time()
            return rec, st or "pending"          # pending stays pending (D-05.1)
        if verdict == "unlabel":
            if st != "confirmed":
                raise ValueError("only a confirmed row can be unlabeled")
            rec.pop("label", None)
            rec.pop("parked", None)
            return rec, "pending"
        stored = "benign" if verdict in ("false_positive", "benign") else "scam"
        rec.pop("parked", None)
        rec["label"] = {                          # HUMAN-confirmed; engine_suggestion stays distinct
            "verdict": stored,
            "family": family,
            "channel": body.channel,
            "lang": body.lang,
            "critical": _is_critical(family),
            "confirmed_ts": time.time(),
        }
        if verdict == "false_positive":
            rec["label"]["fp"] = True             # inert to export; preserved for measurement
        return rec, "confirmed"

    audit = {
        "action": {"unsure": "park", "unlabel": "unlabel"}.get(verdict, "label"),
        "verdict": None if verdict in ("unsure", "unlabel")
                   else ("benign" if verdict in ("false_positive", "benign") else "scam"),
        "family": family, "channel": body.channel, "lang": body.lang,
        "fp": verdict == "false_positive", "source": "web",
        "request_id": logging_setup.get_request_id(),
        "ip": request.client.host if request.client else None,
        "token_fp": token_fp,
    }
    try:
        rec = _run(lambda: repository.label_review_item(seq, transform, audit))
    except KeyError:
        raise HTTPException(status_code=400, detail="No review-queue row with that seq.")
    except repository.StoreCorruptionError:
        # A ValueError subclass — must not fall through to the 409 domain-conflict arm.
        raise HTTPException(status_code=503, detail="Store record unreadable — see server logs.")
    except RuntimeError as e:
        # The encryption fail-closed guard: an operator problem, not a label conflict.
        raise HTTPException(status_code=503, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"ok": True, "seq": seq, "status": rec.get("review_status"),
            "label": rec.get("label"), "parked": rec.get("parked")}


# ---- reports (metadata only — no content exists for unconsented devices) -----
@router.get("/reports")
def reports(token_fp: str = Depends(_admin)) -> list[dict]:
    rows, _ = _run(lambda: repository.list_reports_operator())
    return [{"target": r.get("target"), "verdict_id": r.get("verdict_id"),
             "device_id": r.get("device_id"), "to_authority": r.get("to_authority"),
             "created_at": r.get("created_at")} for r in rows]


# ---- learning ---------------------------------------------------------------
@router.get("/learning")
def learning(token_fp: str = Depends(_admin)) -> dict:
    """The adaptive layer's state — with the console's provenance gate kept VERBATIM:
    if the shared store holds no adaptive state, refuse the panel rather than render this
    process's local fallback file as if it were the fleet's learning (console.py:308-320)."""
    shared = _run(lambda: repository.load_adaptive_state())
    if not shared:
        return {"unavailable": True,
                "reason": "This database holds no adaptive state, so the only numbers "
                          "available would come from a local development file — this "
                          "machine's, not the fleet's. Showing nothing is the honest answer."}
    from .detection.adaptive import MODEL
    try:
        stats = MODEL.stats()
    except Exception as e:                                  # pragma: no cover
        stats = {"error": str(e)}
    try:
        campaigns = MODEL.active_campaigns(limit=12)
    except Exception:                                       # pragma: no cover
        campaigns = []
    weights = getattr(MODEL, "weights", {}) or {}
    top = sorted(weights.items(), key=lambda kv: -(kv[1] if isinstance(kv[1], (int, float))
                                                   else kv[1].get("w", 0)))[:25]
    age = _run(lambda: repository.adaptive_state_age())
    return {
        "stats": stats,
        "campaigns": campaigns,
        "age_seconds": age,
        "top_indicators": [
            {"indicator": k, "weight": (v if isinstance(v, (int, float)) else v.get("w"))}
            for k, v in top
        ],
    }


# ---- detection health -------------------------------------------------------
@router.get("/detection")
def detection(token_fp: str = Depends(_admin)) -> dict:
    fams = getattr(fraud_taxonomy, "FAMILY_BY_ID", {}) or {}
    rows = []
    crit = CAL.CALIBRATION.get("critical_weight") or 1
    for fid, f in fams.items():
        pats = f.get("match") or f.get("patterns") or []
        he = sum(1 for m in pats
                 if any("֐" <= ch <= "׿" for ch in (m.get("pattern", "") if isinstance(m, dict) else str(m))))
        weight = f.get("base_weight") or 0
        # R3: a family floors DANGER on one lone hit ONLY when its weight reaches the
        # critical floor AND it is floor_eligible. Four families match a TOPIC rather than a
        # demand (booking_travel, celeb_endorsement, health_insurance, smishing_delivery) and
        # carry floor_eligible: False; orchestrator._critical_present honours the same flag.
        # `above_floor` therefore mirrors the ENGINE now — it was weight-only, which was wrong
        # for exactly those 4 rows. `weight_above_floor` is returned too so the UI can mark a
        # demoted family (weight reaches the floor, but eligibility was dropped) distinctly.
        floor_eligible = bool(f.get("floor_eligible", True))
        weight_above_floor = weight >= crit
        rows.append({
            "id": fid,
            "category": f.get("category"),
            "base_weight": f.get("base_weight"),
            "patterns": len(pats),
            "hebrew_patterns": he,
            "floor_eligible": floor_eligible,
            "weight_above_floor": weight_above_floor,
            "above_floor": weight_above_floor and floor_eligible,
        })
    rows.sort(key=lambda r: (-(r["base_weight"] or 0), r["id"]))
    return {"families": rows, "calibration": dict(CAL.CALIBRATION)}


# ---- holdout (the honest floor) ---------------------------------------------
@router.get("/holdout")
def holdout(token_fp: str = Depends(_admin)) -> dict:
    """The recorded ratchet floor — AGGREGATE rates and sample sizes ONLY (M10).

    baseline.json also carries the per-case id lists `misses` / `false_alarms` /
    `evaded`. Those are the IDENTITIES of held-out cases, and the research §5.3
    failure-interface rule keeps per-case held-out outcomes off every operator
    surface — a rule author must never learn which specific cases the held-out
    corpus holds, because that is precisely the fitting signal the holdout exists
    to withhold. So this returns an explicit ALLOW-LIST of aggregate fields, never
    a blocklist: a new id field added to baseline.json later cannot leak by default.
    """
    base = _holdout_baseline()
    if not base:
        return {"available": False, "reason": "baseline.json unreadable in this build"}
    keep = ("scams", "benign", "recall", "critical_danger_recall", "fpr",
            "recall_en", "fpr_en", "recall_he", "fpr_he",
            "evasions_tested", "evasions_working", "_mtime")
    out: dict = {k: base.get(k) for k in keep}
    out["available"] = True
    out["semantics"] = ("recorded ratchet floor, not a live measurement — run "
                        "`py tests/test_holdout_eval.py` locally for today's number")
    return out


# ---- ops --------------------------------------------------------------------
@router.get("/ops")
def ops(token_fp: str = Depends(_admin)) -> dict:
    """Service health + LLM-tier economics, aggregated so the dashboard needs ONE token.

    Reads the same primitives /api/health and /api/metrics read; the Redis counters keep
    the metrics contract — honest `available: false` when the store is down, never a
    fabricated zero (D-07)."""
    from .main import _store_status, FEED_STALE_AFTER_HOURS      # late import — no cycle at import time
    from .detection.orchestrator import cloud_ai_enabled
    from .feeds import FEEDS, bundle as feed_bundle, refresh as feed_refresh

    built_at = FEEDS.built_at
    age_hours = round((time.time() - built_at) / 3600.0, 1) if built_at else None
    if not feed_bundle.is_pin_configured():
        feed_status = "unconfigured"
    elif built_at == 0:
        feed_status = "loading"
    elif age_hours is not None and age_hours > FEED_STALE_AFTER_HOURS:
        feed_status = "stale"
    else:
        feed_status = "ok"

    cloud = cloud_ai_enabled()
    r = redis_client.get_redis()
    if r is None:
        llm = {"available": False, "reason": "metrics store unavailable"}
    else:
        try:
            analyzed = int(r.get("metrics:analyzed") or 0)
            escalated = int(r.get("metrics:escalated") or 0)
            cost = float(r.get("metrics:cost_usd") or 0.0)
            llm = {"available": True, "analyzed": analyzed, "escalated": escalated,
                   "escalation_rate": round(escalated / analyzed, 4) if analyzed else 0.0,
                   "cost_usd_cumulative": round(cost, 4),
                   # Free Render KV has no persistence — counters read "since last KV reset".
                   "persistence": "none (free KV tier — counters reset with the store)"}
        except Exception:
            llm = {"available": False, "reason": "metrics store unavailable"}

    return {
        "store_status": _store_status(),
        "security": {"data_at_rest": security.encryption_status(),
                     "key_source": security.key_source(),
                     "encryption_required": security.require_encryption(),
                     "rate_limit": security.rate_limit_backend()},
        "feeds": {"version": FEEDS.version, "built_at": built_at,
                  "age_hours": age_hours, "status": feed_status,
                  "detail": feed_refresh.last_refresh_status()},
        "llm": {"enabled": bool(os.environ.get("ANTHROPIC_API_KEY")) and cloud,
                "cloud_ai_optin": cloud, **llm},
        "latency": {"available": False,
                    "reason": "no latency instrumentation — see the Render dashboard"},
    }


# ---- label audit ------------------------------------------------------------
@router.get("/labels/audit")
def labels_audit(limit: int = 200, token_fp: str = Depends(_admin)) -> list[dict]:
    return _run(lambda: repository.list_label_audit(limit))
