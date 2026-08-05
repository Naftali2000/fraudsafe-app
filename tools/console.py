"""FraudSafe operator console — a LOCAL dashboard over everything the service knows.

    py tools/console.py                 # http://127.0.0.1:8787
    py tools/console.py --port 9000
    py tools/console.py --corpus /tmp/probe_corpus.py   # dry-run export target

WHY THIS IS LOCAL-ONLY, AND WHY THAT IS NOT AN ACCIDENT
-------------------------------------------------------
`tools/review_queue.py` states the rule this file inherits: review and export
WRITE the detection ground truth, so they are privileged, and "there is
deliberately NO `/api` route for review/export." A dashboard is that same power
with a nicer face. Putting it on the public origin would mean scrubbed victim
message text, the whole device fleet, and a corpus-write button sitting behind
one token on an internet-facing URL — and an attacker who reached it could
poison the corpus every future verdict is measured against.

So: this binds 127.0.0.1 and refuses anything else (see `_guard_host`). It is a
tool you run on your own machine, pointed at whichever database you configure.

DEPLOYING IT LATER, IF YOU EVER WANT TO
---------------------------------------
The seam is `router` — a bare APIRouter carrying every read and write below. To
expose it you would mount that router in `backend/main.py` behind the SAME
constant-time admin gate `/api/metrics` already uses, and you would want, at
minimum: the write routes (`/label`, `/export`) left OUT of the mounted set, an
audit trail on every read, and a decision recorded about the privacy policy,
which today promises message bodies are not retained beyond the consented
review queue. None of that is done here, deliberately. Nothing in this file
imports into the server app.

WHICH DATABASE IT READS
-----------------------
Whatever `FRAUDSAFE_DATABASE_URL` points at, exactly like the server. It is
REQUIRED: since Phase 8 the store is fail-closed on Postgres and raises
`DatabaseNotConfigured` rather than falling back to files, so there is no
"just run it and see something" mode.
  • local postgres  -> your dev database
  • the Render URL  -> LIVE PRODUCTION DATA (read the warning the console prints)
`FRAUDSAFE_SECRET` must match whatever encrypted those rows, or reads raise
`StoreCorruptionError` — also by design (a corrupt read is loud, never silent).
Reads span tenants through `repository.Scope.operator()` — the sanctioned,
greppable exception for offline tooling (BACKEND-03), never built from a request.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from fastapi import APIRouter, FastAPI, HTTPException          # noqa: E402
from fastapi.responses import HTMLResponse, JSONResponse       # noqa: E402
from pydantic import BaseModel                                 # noqa: E402

from backend import repository, store                          # noqa: E402
from backend.detection import fraud_taxonomy                    # noqa: E402
from backend.detection._generated import calibration as CAL     # noqa: E402
from tools import review_queue                                  # noqa: E402

CONSOLE_HTML = Path(__file__).resolve().parent / "console.html"
router = APIRouter()

# Export target, overridable so a dry run can point at a temp file instead of the
# real corpus. `review_queue.export` already parameterises this for its own tests.
_CORPUS_TARGET: Path = review_queue.CORPUS_PATH


def _op():
    """The cross-tenant read scope. One place, so it stays greppable."""
    return repository.Scope.operator()


def _run(coro_factory):
    return store._run(coro_factory)


# ---- overview ---------------------------------------------------------------
def _holdout_baseline() -> dict:
    """The RECORDED ratchet floor, not a live measurement.

    Worth being pedantic about on a dashboard: `baseline.json` is what the held-out
    runner refuses to regress below, updated only when someone runs `--record`. It
    therefore lags real performance whenever a change improves things and nobody has
    re-recorded — as of writing it reads 58.7% recall / 18.9% FPR while the engine
    actually measures 61.9% / 16.2%. Showing the floor labelled as "current quality"
    would be the same class of drift this project fails builds over, so the UI labels
    it as a floor and says how to get a live number.
    """
    p = _ROOT / "tests" / "holdout" / "baseline.json"
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        d["_mtime"] = time.strftime("%Y-%m-%d", time.localtime(p.stat().st_mtime))
        return d
    except Exception:
        return {}


@router.get("/api/overview")
def overview() -> dict:
    devices = _run(lambda: repository.list_devices())
    log = _run(lambda: repository.list_log(_op()))
    queue = _run(lambda: repository.read_review_queue())
    families = _run(lambda: repository.list_families())
    reports = _run(lambda: repository.list_reports(_op()))

    risk = {"danger": 0, "caution": 0, "safe": 0}
    corrections = {"marked_safe": 0, "confirmed_scam": 0, "reported": 0}
    for e in log:
        v = e.get("verdict") or {}
        risk[v.get("risk_level", "safe")] = risk.get(v.get("risk_level", "safe"), 0) + 1
        a = e.get("user_action") or v.get("user_action")
        if a in corrections:
            corrections[a] += 1

    q_status: dict[str, int] = {}
    for r in queue:
        q_status[r.get("review_status", "pending")] = q_status.get(r.get("review_status", "pending"), 0) + 1

    base = _holdout_baseline()
    return {
        "fleet": {
            "devices": len(devices),
            "families": len(families),
            # The column is `training_capture_consent`; `.get("training_consent")`
            # returns None silently and reads as "nobody consented" — which is exactly
            # the wrong answer to show on a dashboard about consent.
            "consenting": sum(1 for d in devices if d.get("training_capture_consent")),
        },
        "activity": {"scans": len(log), "reports": len(reports), **risk},
        "corrections": corrections,
        "queue": {"total": len(queue), **q_status},
        "detection": {
            "families": len(getattr(fraud_taxonomy, "FAMILY_BY_ID", {}) or {}),
            "danger_t": CAL.CALIBRATION.get("danger_t"),
            "caution_t": CAL.CALIBRATION.get("caution_t"),
            "critical_weight": CAL.CALIBRATION.get("critical_weight"),
            # Module constants, not CALIBRATION keys — `.get()` on the dict returns
            # None and renders as "ruleset ?", which looks like a broken build.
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
            "_mtime": base.get("_mtime"),
        },
        "store": _source(),
    }


def _source() -> dict:
    """Where this console is pointed, and whether that is production.

    Surfaced in the sidebar because the console labels and exports detection ground
    truth: doing that against live data by accident is the mistake worth making loud.
    The URL itself is never returned — it carries the database password.
    """
    import os
    url = os.environ.get("FRAUDSAFE_DATABASE_URL", "")
    live = ("render" in url) or ("onrender" in url)
    if not url:
        return {"source": "no database configured", "live": False}
    return {"source": "PRODUCTION database" if live else "local database", "live": live}


# ---- devices ----------------------------------------------------------------
@router.get("/api/devices")
def devices() -> list[dict]:
    """The fleet. Deliberately NO token material — hashes are not shown, and the
    console has no route that could reveal one."""
    devs = _run(lambda: repository.list_devices())
    log = _run(lambda: repository.list_log(_op()))
    fams = {f["id"]: f for f in _run(lambda: repository.list_families())}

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
        # created_at is an ISO-8601 STRING here, not a float epoch. Kept as a string
        # and compared as one — ISO-8601 sorts lexicographically, and coercing to a
        # number would only reintroduce the str/int mix that crashed the sort.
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
            "is_head": bool(fam and fam.get("head_id") == d["id"]),
            "scans": s.get("scans", 0),
            "danger": s.get("danger", 0),
            "last_seen": s.get("last"),
        })
    out.sort(key=lambda r: str(r["last_seen"] or ""), reverse=True)
    return out


# ---- alerts -----------------------------------------------------------------
@router.get("/api/alerts")
def alerts(limit: int = 500) -> list[dict]:
    """Every logged verdict, newest first, with the user's own correction attached.

    `marked_safe` is the single most valuable row in this table: a human telling
    you the engine cried wolf. Those are the false positives the held-out corpus
    is far too small to represent.
    """
    log = _run(lambda: repository.list_log(_op()))
    out = []
    for e in log:
        v = e.get("verdict") or {}
        out.append({
            "id": v.get("id"),
            "device_id": e.get("device_id"),
            "created_at": v.get("created_at") or e.get("created_at"),
            "risk": v.get("risk_level"),
            "confidence": v.get("confidence"),
            "family": v.get("fraud_family"),
            "channel": v.get("channel"),
            "should_alert": v.get("should_alert"),
            "preview": v.get("content_preview") or "",
            "action": e.get("user_action") or v.get("user_action"),
            "signals": [s.get("detector") for s in (v.get("signals") or []) if s.get("detector")],
        })
    out.sort(key=lambda r: (r["created_at"] or 0), reverse=True)
    return out[:limit]


# ---- review queue -----------------------------------------------------------
@router.get("/api/queue")
def queue() -> dict:
    """Pending captures awaiting a human label — the training pipeline's inbox."""
    q = _run(lambda: repository.read_review_queue())
    rows = []
    for i, r in enumerate(q):
        rows.append({
            "index": i,
            "status": r.get("review_status"),
            "content": r.get("content") or "",
            "channel": r.get("channel"), "lang": r.get("lang"),
            "captured_at": r.get("captured_at") or r.get("ts"),
            "suggestion": r.get("engine_suggestion") or {},
            "user_assertion": r.get("user_assertion"),
            "label": r.get("label"),
            "reporter": (r.get("reporter_pseudonym") or "")[:12],
        })
    return {"rows": rows, "families": sorted(review_queue._valid_families())}


class LabelIn(BaseModel):
    index: int
    verdict: str = "scam"          # "scam" | "benign"
    family: str | None = None
    channel: str = "text"
    lang: str = "en"


@router.post("/api/queue/label")
def label(body: LabelIn) -> dict:
    """Human-confirm one case. Delegates to `review_queue.confirm` so the console
    goes through the SAME gate as the CLI — a label written here is subject to the
    identical taxonomy check, and the engine's guess stays in a separate key."""
    try:
        rec = review_queue.confirm(body.index, body.family, body.channel, body.lang,
                                   verdict=body.verdict)
    except (IndexError, ValueError) as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "label": rec.get("label")}


@router.post("/api/queue/export")
def export() -> dict:
    """Append every CONFIRMED case to the corpus. Deliberate, never automatic —
    same function the CLI calls, including its defense-in-depth re-scrub."""
    rows = review_queue.export(target=_CORPUS_TARGET)
    return {"ok": True, "exported": len(rows), "target": str(_CORPUS_TARGET)}


# ---- learning ---------------------------------------------------------------
@router.get("/api/learning")
def learning() -> dict:
    """What the adaptive layer has actually learned, and from whom.

    Indicators are salted-hash fingerprints by design, so this shows weights and
    shapes — never a reconstructed message.

    PROVENANCE GATE. `adaptive.MODEL` falls back to a local
    `backend/data/adaptive_model.json` whenever the shared store has no state, and
    logs a warning nobody reads. On this console that fallback would render one
    developer's machine as if it were the fleet's learning — the most convincing
    kind of wrong number, because every figure is real, just not the fleet's. So
    check the database FIRST and refuse the panel rather than show local state.
    """
    shared = _run(lambda: repository.load_adaptive_state())
    if not shared:
        return {"unavailable": True,
                "reason": "This database holds no adaptive state, so the only numbers "
                          "available would come from a local development file — this "
                          "machine's, not the fleet's. Showing nothing is the honest answer."}
    from backend.detection.adaptive import MODEL
    try:
        stats = MODEL.stats()
    except Exception as e:                                  # pragma: no cover
        stats = {"error": str(e)}
    try:
        campaigns = MODEL.active_campaigns(limit=12)
    except Exception:
        campaigns = []
    weights = getattr(MODEL, "weights", {}) or {}
    top = sorted(weights.items(), key=lambda kv: -(kv[1] if isinstance(kv[1], (int, float))
                                                   else kv[1].get("w", 0)))[:25]
    return {
        "stats": stats,
        "campaigns": campaigns,
        "top_indicators": [
            {"indicator": k, "weight": (v if isinstance(v, (int, float)) else v.get("w"))}
            for k, v in top
        ],
    }


# ---- detection health -------------------------------------------------------
@router.get("/api/detection")
def detection() -> dict:
    fams = getattr(fraud_taxonomy, "FAMILY_BY_ID", {}) or {}
    rows = []
    for fid, f in fams.items():
        pats = f.get("match") or f.get("patterns") or []
        he = sum(1 for m in pats
                 if any("֐" <= ch <= "׿" for ch in (m.get("pattern", "") if isinstance(m, dict) else str(m))))
        rows.append({
            "id": fid,
            "category": f.get("category"),
            "base_weight": f.get("base_weight"),
            "patterns": len(pats),
            "hebrew_patterns": he,
            "above_floor": (f.get("base_weight") or 0) >= (CAL.CALIBRATION.get("critical_weight") or 1),
        })
    rows.sort(key=lambda r: (-(r["base_weight"] or 0), r["id"]))
    return {"families": rows, "calibration": dict(CAL.CALIBRATION)}


# ---- app --------------------------------------------------------------------
@router.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    if not CONSOLE_HTML.exists():                            # pragma: no cover
        return HTMLResponse("<h1>console.html missing</h1>", status_code=500)
    return HTMLResponse(CONSOLE_HTML.read_text(encoding="utf-8"))


def build_app() -> FastAPI:
    app = FastAPI(title="FraudSafe operator console", docs_url=None, redoc_url=None)
    app.include_router(router)

    @app.exception_handler(Exception)
    async def _boom(_request, exc):                          # pragma: no cover
        return JSONResponse({"error": type(exc).__name__, "detail": str(exc)}, status_code=500)

    return app


def _guard_host(host: str) -> str:
    """Refuse to serve anywhere but loopback.

    Not paranoia theatre: every route above spans tenants and two of them write
    the corpus. If you want this reachable from elsewhere, that is a deliberate
    decision with a threat model attached (see the module docstring) — not a flag.
    """
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit(
            "refusing to bind %r — the operator console is loopback-only.\n"
            "It spans every tenant and can write the detection corpus; exposing it\n"
            "needs the admin-gate work described in tools/console.py's docstring." % host)
    return host


def main(argv: list[str]) -> int:
    global _CORPUS_TARGET
    ap = argparse.ArgumentParser(description="FraudSafe operator console (local only)")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--corpus", default=None,
                    help="export target (default: the real tests/corpus.py)")
    args = ap.parse_args(argv)
    host = _guard_host(args.host)
    if args.corpus:
        _CORPUS_TARGET = Path(args.corpus)

    import os
    db = os.environ.get("FRAUDSAFE_DATABASE_URL", "")
    where = "local JSON store (backend/data/)" if not db else (
        "PRODUCTION database" if "render" in db or "onrender" in db else "configured database")
    print("FraudSafe operator console")
    print("  data source : %s" % where)
    print("  export target: %s" % _CORPUS_TARGET)
    if "render" in db or "onrender" in db:
        print("  ** LIVE DATA — labels and exports here are real **")
    print("  open        : http://%s:%d" % (host, args.port))

    import uvicorn
    uvicorn.run(build_app(), host=host, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
