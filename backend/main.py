"""FraudSafe — API + mobile web app.

Run:  python -m uvicorn backend.main:app --reload   (from the fraudsafe-app/ folder)
Then open http://127.0.0.1:8000  (mobile-style app) — works on a phone too.

Security model: every data endpoint requires a device identity (X-Device-Id +
X-Device-Token headers, issued once by /api/register). All stored data is
encrypted at rest and scoped to the device — or shared with the family guardian
through the consent-based family endpoints.
"""
from __future__ import annotations

import hmac
import html
import logging
import os
import re
import time
from pathlib import Path


def _load_dotenv() -> None:
    """Minimal .env loader (no dependency): KEY=value lines into os.environ."""
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


_load_dotenv()

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .schema import (
    AnalyzeRequest, BlockRequest, ReportRequest, FeedbackRequest,
    RegisterRequest, RenameRequest, ConsentRequest, ContributeRequest,
    AlertFeedbackRequest, DeleteAccountRequest,
    FamilyCreateRequest, FamilyJoinRequest, FamilyBlockRequest, AlertActionRequest,
)
from .detection import orchestrator, review_capture
from . import store, security, redis_client, repository, logging_setup
from .feeds import FEEDS, bundle as feed_bundle, refresh as feed_refresh

# Fail-closed encryption gate (BACKEND-06). Runs at IMPORT, before the app object exists, so a
# production process that cannot encrypt at rest never binds a port — uvicorn fails fast and the
# deploy is visibly broken instead of quietly serving plaintext. Local dev and the loopback demo are
# unaffected (the gate defaults off outside production; FRAUDSAFE_REQUIRE_ENCRYPTION overrides
# either way). Mirrors the discipline store.enqueue_review has always had.
logging_setup.configure()          # structured, content-free logs before anything logs
security.enforce_encryption_or_die()

app = FastAPI(title="FraudSafe", version="3.0.0")

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

_log = logging.getLogger(__name__)

# A feed bundle older than this many hours is reported "stale" in /api/health. The
# refresh daemon runs every 6 h (refresh.REFRESH_SECONDS), so 24 h is ~4 missed
# cycles in a row — a clear "the refresh loop is not keeping the feed fresh" signal
# rather than a single transient miss. Overridden by "unconfigured": an un-repinned
# placeholder pin can never look merely stale (see health()).
FEED_STALE_AFTER_HOURS = 24

# The Android app (Capacitor) serves its UI from the device and calls this API
# cross-origin. Auth is header-token based (no cookies), so these local-shell
# origins are safe to allow.
#
# FRAUDSAFE_ADMIN_ORIGINS (comma-separated, exact scheme+host, no trailing slash) adds the
# ops dashboard's Vercel origin(s), and X-Admin-Token joins allow_headers so the browser
# preflight for /api/admin/* passes. Empty/unset means no extra origins — the admin routes
# themselves stay 404 until FRAUDSAFE_ADMIN_TOKEN is also configured (see backend/admin.py).
from fastapi.middleware.cors import CORSMiddleware
_admin_origins = [o.strip().rstrip("/") for o in
                  os.environ.get("FRAUDSAFE_ADMIN_ORIGINS", "").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost", "https://localhost", "capacitor://localhost",
                   "ionic://localhost"] + _admin_origins,
    allow_methods=["*"],
    allow_headers=["Content-Type", "X-Device-Id", "X-Device-Token", "X-Admin-Token"],
)


@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    """Give every request a correlation id (BACKEND-05).

    Honors an inbound X-Request-Id so a proxy's trace survives into our logs, else mints one. The id
    lives in a contextvar, so every log line emitted while handling this request carries it without
    threading it through call signatures, and it is echoed back so a user can quote it in a report.
    The request BODY is never logged.
    """
    rid = (request.headers.get("X-Request-Id") or "").strip() or logging_setup.new_request_id()
    logging_setup.set_request_id(rid)
    response = await call_next(request)
    response.headers.setdefault("X-Request-Id", logging_setup.get_request_id())
    return response


@app.middleware("http")
async def api_slash_guard(request: Request, call_next):
    """Kill the trailing-slash existence oracle on the API surface.

    Starlette 307-redirects "/api/admin/overview/" -> "/api/admin/overview" but 404s a
    fake path — letting an anonymous prober enumerate which gated routes exist (the
    admin gate and /api/metrics both answer 404 to hide precisely that). No API client
    uses trailing slashes, so every "/api/*/" gets the same uniform 404 a fake path gets.
    """
    p = request.url.path
    if p.startswith("/api/") and p.endswith("/"):
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "Not found."}, status_code=404)
    return await call_next(request)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for k, v in security.SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    # Admin responses carry consented message text and fleet data — no intermediary or
    # browser cache may retain them (ops dashboard privacy decision, backend/admin.py).
    if request.url.path.startswith("/api/admin"):
        response.headers["Cache-Control"] = "no-store"
    return response


# The operator dashboard's admin surface (backend/admin.py): read routes + ONE audited
# label write, all behind the FRAUDSAFE_ADMIN_TOKEN constant-time gate — 404 until the
# operator configures the token, exactly like /api/metrics.
from . import admin as _admin_module
app.include_router(_admin_module.router)


def _auth(request: Request,
          x_device_id: str | None, x_device_token: str | None) -> dict:
    """Verify the device identity and apply rate limiting."""
    key = x_device_id or (request.client.host if request.client else "anon")
    if not security.LIMITER.allow(key):
        raise HTTPException(status_code=429, detail="Too many requests — slow down.")
    dev = store.verify_device(x_device_id or "", x_device_token or "")
    if not dev:
        raise HTTPException(status_code=401, detail="Unknown or invalid device credentials.")
    return dev


class ImageRequest(BaseModel):
    image_b64: str
    media_type: str = "image/png"
    lang: str = "en"
    # Category-correction re-run (unified-input flow): replace this history row, don't add a
    # second one. None → existing callers unchanged. See AnalyzeRequest.replaces_verdict_id.
    replaces_verdict_id: str | None = Field(None, max_length=64)


# ---- identity ---------------------------------------------------------------
@app.get("/api/register-challenge")
def register_challenge(request: Request):
    """Mint a stateless, HMAC-signed proof-of-work challenge for /api/register
    (M-02, Sybil hardening). Rate-limited per IP by REGISTER_CHALLENGE_LIMITER (same
    class/config as the register limiter) so the signing endpoint can't be farmed.
    Returns {} — no challenge — when the check is disabled or no server secret is
    configured; the client then registers WITHOUT a proof and the server fail-opens,
    so onboarding never dead-ends against an un-secret'd or older deployment."""
    ip = request.client.host if request.client else "anon"
    if not security.REGISTER_CHALLENGE_LIMITER.allow(ip):
        raise HTTPException(status_code=429, detail="Too many registrations.")
    return security.make_register_challenge() or {}


@app.post("/api/register")
def register(req: RegisterRequest, request: Request):
    ip = request.client.host if request.client else "anon"
    if not security.REGISTER_LIMITER.allow(ip):
        raise HTTPException(status_code=429, detail="Too many registrations.")
    # M-02 Sybil hardening: verify the proof-of-work BEFORE issuing a token, so mass
    # self-service registration (which the k=5 corroboration gate and the community
    # feed both assume away) must pay a real per-device compute cost. Fail-open is
    # INFRA-ONLY — a missing server secret logs a loud warning and skips the check
    # rather than refusing to onboard (availability first for a guardian app).
    status, reason = security.check_register_proof(req.challenge, req.sig, req.pow)
    if status == "skip" and reason == "no-secret":
        _log.warning("register PoW skipped — no server secret configured (fail-open); "
                     "set FRAUDSAFE_SECRET to enable registration Sybil hardening")
    elif status == "reject":
        # A missing proof from an enabled+secret'd server means an out-of-date client:
        # the shipped app.html always solves the challenge, and the cache-version bump
        # forces installed PWAs to update. Forged/stale/weak/replayed all 400 too.
        detail = ("Registration proof required — please update the app."
                  if reason == "missing"
                  else "Registration proof invalid — please try again.")
        raise HTTPException(status_code=400, detail=detail)
    return store.register_device(req.name, req.fingerprint)


@app.post("/api/rename")
def rename(req: RenameRequest, request: Request,
           x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    store.rename_device(dev["id"], req.name)
    return {"ok": True}


@app.post("/api/refresh")
def refresh(request: Request,
            x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    """Rotate this device's token before it expires. The app calls this on start
    when the current token is getting old."""
    if not security.LIMITER.allow(x_device_id or "anon"):
        raise HTTPException(status_code=429, detail="Too many requests.")
    result = store.refresh_token(x_device_id or "", x_device_token or "")
    if not result:
        raise HTTPException(status_code=401, detail="Invalid or expired device credentials.")
    return result


def _store_status() -> str:
    """"ok" | "degraded" | "unconfigured" — an HONEST read of whether persistence works.

    Performs a real, cheap read rather than reporting configuration: a database that is configured
    but unreachable, or a row that cannot be decrypted (StoreCorruptionError — the P0-1 case), is
    exactly what an operator needs surfaced. Never raises: health must answer even when the store
    cannot.
    """
    from . import db
    if not db.configured():
        return "unconfigured"
    try:
        store.get_reports()          # bounded operator-scope read; touches decrypt + the connection
        return "ok"
    except repository.StoreCorruptionError:
        _log.critical("store_status=degraded: a stored record could not be decrypted "
                      "(possible key change or corruption) — refusing to report healthy")
        return "degraded"
    except Exception as e:           # noqa: BLE001 — any store failure is a degraded store
        _log.critical("store_status=degraded: %s: %s", type(e).__name__, e)
        return "degraded"


@app.get("/healthz")
def healthz():
    """LIVENESS — is this process alive? Does NO I/O, on purpose (BACKEND-05).

    A liveness probe that touches dependencies is a footgun: when the database blips, the
    orchestrator concludes every pod is broken and restarts the whole healthy fleet, turning a
    dependency wobble into an outage. Readiness is what should react to dependencies — see /readyz.
    """
    return {"status": "ok"}


@app.get("/readyz")
def readyz(response: Response):
    """READINESS — can this instance actually serve requests?

    Returns 503 with short reasons when it cannot, so a rolling deploy holds traffic instead of
    sending users to an instance that would fail. Reasons are coarse strings — never URLs, secrets,
    or key material.
    """
    reasons: list[str] = []
    store_state = _store_status()
    if store_state == "degraded":
        reasons.append("store_degraded")
    if store_state == "unconfigured" and security.require_encryption():
        # Unconfigured is fine on a laptop; in a production posture it means a broken deploy.
        reasons.append("store_unconfigured")
    if security.require_encryption() and security.encryption_status() != "encrypted_at_rest":
        reasons.append("encryption_unavailable")
    if reasons:
        response.status_code = 503
        return {"status": "not_ready", "reasons": reasons}
    return {"status": "ready"}


@app.get("/api/health")
def health(x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    from .detection.orchestrator import cloud_ai_enabled
    dev = store.verify_device(x_device_id or "", x_device_token or "") if x_device_id else None
    cloud = cloud_ai_enabled()
    # Feed bundle staleness + placeholder-pin flag (Phase 5). Status is computed in a
    # strict precedence that mirrors security.encryption_status()'s degraded reporting:
    # an un-repinned placeholder pin is "unconfigured" and OVERRIDES version/staleness
    # (it must never look healthy), then no-bundle-yet is "loading", then an over-age
    # bundle is "stale", else "ok". age_hours is None until a bundle exists (honest).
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
    return {"status": "ok",
            # cloud AI is only truly on when a key is present AND consent is given
            "llm_enabled": bool(os.environ.get("ANTHROPIC_API_KEY")) and cloud,
            "cloud_ai": cloud,
            "token_should_refresh": bool(dev and security.token_should_refresh(dev.get("token_issued_at"))),
            # Honest persistence status (BACKEND-06): "ok" only when the store actually answers.
            # An unreachable database or a record that cannot be decrypted reports "degraded" rather
            # than letting a broken deployment look healthy — the same honest-degradation discipline
            # as feeds:"unconfigured" and data_at_rest:"reduced_plaintext".
            "store_status": _store_status(),
            "security": {"data_at_rest": security.encryption_status(),
                         "key_source": security.key_source(),
                         "encryption_required": security.require_encryption(),
                         "cloud_ai_optin": cloud,
                         "auth": "device-token", "rate_limited": True,
                         # "shared" = one Redis window across every instance; "local_only" = the
                         # per-process fallback is in force, so N instances allow N x the limit.
                         # Reported honestly rather than hidden (BACKEND-04 / D-03).
                         "rate_limit": security.rate_limit_backend()},
            # Threat-feed bundle status: version + build time + honest age + a status
            # string. feeds:"unconfigured" is the LOUD flag that PINNED_PUBKEY_B64 is
            # still the placeholder — a forgotten 05-07 re-pin is a degraded status,
            # never a silent empty-cache-forever no-op (T-05-10).
            # `detail` is the last refresh cycle's outcome in words. `status` alone cannot tell a
            # missing signing key from a missing URLhaus key from a key/pin mismatch — all three sit
            # at "loading" forever — which is exactly how a dead feed URL survived a whole phase
            # unnoticed. Secret-free by construction (see refresh._set_status).
            "feeds": {"version": FEEDS.version, "built_at": built_at,
                      "age_hours": age_hours, "status": feed_status,
                      "detail": feed_refresh.last_refresh_status()}}


# ---- analysis ---------------------------------------------------------------
@app.post("/api/analyze")
def analyze(req: AnalyzeRequest, request: Request,
            x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    # Known attacker? Instant verdict — the shield already learned this one.
    hit = store.blocked_match(dev["id"], req.sender, req.content or "")
    # Thread the SERVER-issued device id (never request free-text) as the LLM budget
    # identity (LLM-02): this is the ONE analyze() call that may bill a device. The
    # background review-suggestion calls below deliberately pass none (Pitfall 6).
    verdict = orchestrator.blocked_verdict(req, hit) if hit else orchestrator.analyze(req, device_id=dev["id"])
    store.add_log(verdict, dev["id"], replaces_verdict_id=req.replaces_verdict_id)
    return verdict.model_dump()


# ~10 MB of image data once base64 overhead (~4/3) is accounted for.
MAX_IMAGE_B64_CHARS = 14_000_000


@app.post("/api/analyze-image")
def analyze_image(req: ImageRequest, request: Request,
                  x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    if len(req.image_b64) > MAX_IMAGE_B64_CHARS:
        raise HTTPException(status_code=413, detail="Image too large (max ~10 MB).")
    # Thread the SERVER-issued device id (never request free-text) as the vision-tier budget identity
    # (LLM-02): this is the SECOND paid door that may bill a device, now under the same combined per-device
    # cap + circuit breaker + honest metrics as /api/analyze (Plan 06-06).
    verdict = orchestrator.analyze_image(req.image_b64, req.media_type, req.lang, device_id=dev["id"])
    store.add_log(verdict, dev["id"], replaces_verdict_id=req.replaces_verdict_id)
    return verdict.model_dump()


# ---- per-device data ----------------------------------------------------------
@app.get("/api/log")
def get_log(request: Request,
            x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    return {"entries": store.get_log(dev["id"])}


@app.post("/api/block")
def block(req: BlockRequest, request: Request,
          x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    store.add_block(req.target, req.verdict_id, dev["id"])
    return {"ok": True, "blocklist": store.get_blocklist(dev["id"])}


@app.post("/api/unblock")
def unblock(req: BlockRequest, request: Request,
            x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    # Reverse a block (Undo, or the blocklist Remove control). Scoped to the device in the store.
    dev = _auth(request, x_device_id, x_device_token)
    store.remove_block(req.target, dev["id"])
    return {"ok": True, "blocklist": store.get_blocklist(dev["id"])}


@app.get("/api/blocklist")
def blocklist(request: Request,
              x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    return {"blocklist": store.get_blocklist(dev["id"])}


@app.post("/api/report")
def report(req: ReportRequest, request: Request,
           x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    record = store.add_report(req.target, req.verdict_id, req.to_authority, dev["id"])
    # Feed the adaptive learning layer: a reported scam strengthens its indicators
    # and joins a campaign cluster — BUT only when the report is tied to a verdict
    # THIS device actually received (F5 ownership gate) and within the per-device
    # ingest cap. Without the gate any registered device could POST crafted content
    # with a fabricated/foreign verdict_id and drive a real bank's domain/phone
    # toward MAX_WEIGHT, pushing legitimate mail toward a false DANGER — a false
    # alarm erodes trust as badly as a miss. set_user_action returns True only for a
    # device-owned verdict (the same ME-02 signal /api/alert-feedback uses).
    owns = bool(req.verdict_id) and store.set_user_action(req.verdict_id, "reported", dev["id"])
    campaign = None
    if owns and req.content and security.INGEST_LIMITER.allow("ingest:" + dev["id"]):
        from .detection.adaptive import MODEL as ADAPTIVE
        # H-02: credit the community FAMILY ledger from the SERVER-derived family, NEVER
        # the client's req.fraud_family (a free, unvalidated string — a device could tag
        # innocuous content with any real family id and fabricate a "trending scam family"
        # on the exact honest feed this phase built, D-08). Prefer the family the engine
        # computed for the verdict THIS device actually received (F5-owned); if that
        # verdict carried no family (or has aged out of the short-retention log), re-derive
        # it offline from the reported content — mirroring the tactic axis, which is
        # likewise text-derived. The request body's fraud_family is ignored for the feed.
        verified_family = store.verdict_family_for(req.verdict_id, dev["id"])
        if verified_family is None:
            verified_family = orchestrator.analyze(
                AnalyzeRequest(channel="text", content=req.content), observe=False).fraud_family
        campaign = ADAPTIVE.ingest_report(req.content, verified_family, device_id=dev["id"])
    # BESIDE (never through) the adaptive path above: if the user opted into
    # training-capture, also enqueue this reported message for human review so it
    # can grow the corpus (LEARN-01). This writes ONLY to the encrypted review
    # queue and moves NO adaptive weight — the ingest_report call above is left
    # exactly as-is (D-06).
    if req.content and store.has_training_consent(dev["id"]):
        # No billing identity on a background suggestion (Pitfall 6): passing no device_id
        # makes the governor fail closed, so this /api/report capture never burns the
        # user's daily LLM budget — it stays on the offline engine.
        suggestion = orchestrator.analyze(AnalyzeRequest(channel="text", content=req.content))
        review_capture.enqueue(dev["id"], req.content, suggestion.model_dump(), "text", "en",
                               origin="report")
    return {"ok": True, "report": record, "campaign": campaign and campaign.get("id")}


@app.post("/api/feedback")
def feedback(req: FeedbackRequest, request: Request,
             x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    # set_user_action returns True only when verdict_id is a verdict THIS device
    # received. Gate the adaptive weight move on that ownership (F5) + the per-device
    # ingest cap: otherwise a device could decay a real scam's indicators (was_fine)
    # or, via ingest_report, promote a legit domain — both with fabricated verdict_ids.
    owns = store.set_user_action(
        req.verdict_id, "marked_safe" if req.was_actually_fine else "confirmed_scam", dev["id"])
    if owns and req.content and security.INGEST_LIMITER.allow("ingest:" + dev["id"]):
        from .detection.adaptive import MODEL as ADAPTIVE
        ADAPTIVE.ingest_feedback(req.content, req.was_actually_fine, device_id=dev["id"])
    # Consent-gated capture beside the adaptive path (D-06): a "was actually fine"
    # hard-negative is as valuable to the corpus as a confirmed scam — the human
    # reviewer, not the engine, decides the label (CALIB-05).
    if req.content and store.has_training_consent(dev["id"]):
        # No billing identity on a background suggestion (Pitfall 6): passing no device_id
        # makes the governor fail closed, so this /api/feedback capture never burns the
        # user's daily LLM budget — it stays on the offline engine.
        suggestion = orchestrator.analyze(AnalyzeRequest(channel="text", content=req.content))
        review_capture.enqueue(dev["id"], req.content, suggestion.model_dump(), "text", "en",
                               origin="feedback")
    return {"ok": True}


# ---- training-capture (consent-gated corpus growth, LEARN-01) ----------------
@app.post("/api/consent")
def consent(req: ConsentRequest, request: Request,
            x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    """Opt in/out of training-capture — a SEPARATE, revocable consent from core
    protection (D-05.1). Opting out also purges this device's pending captures.
    No message is ever captured for training without this flag on."""
    dev = _auth(request, x_device_id, x_device_token)
    store.set_training_consent(dev["id"], req.training_capture)
    return {"ok": True, "training_capture": req.training_capture}


@app.post("/api/contribute")
def contribute(req: ContributeRequest, request: Request,
               x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    """Explicit 'add this message to the training set' action. Consent-gated and
    rate-limited (a dedicated flood guard, like /api/family/join). The message is
    analyzed only to PRE-FILL an engine SUGGESTION for the human reviewer; it is
    never auto-labeled and never auto-added to the corpus (CALIB-05). Writes ONLY
    to the encrypted review queue."""
    dev = _auth(request, x_device_id, x_device_token)
    if not security.CAPTURE_LIMITER.allow(dev["id"]):
        raise HTTPException(status_code=429, detail="Too many contributions — slow down.")
    # No billing identity on a background suggestion (Pitfall 6): passing no device_id
    # makes the governor fail closed, so this /api/contribute capture never burns the
    # user's daily LLM budget — it stays on the offline engine.
    suggestion = orchestrator.analyze(
        AnalyzeRequest(channel=req.channel, content=req.content, lang=req.lang))
    # rate_limit=False: the CAPTURE_LIMITER pre-check above already consumed one hit
    # (and would have raised the 429), so enqueue() must not charge it again (ME-01).
    queued = review_capture.enqueue(dev["id"], req.content, suggestion.model_dump(),
                                    req.channel, req.lang, rate_limit=False,
                                    origin="contribute")
    return {"ok": True, "queued": queued}


@app.post("/api/alert-feedback")
def alert_feedback(req: AlertFeedbackRequest, request: Request,
                   x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    """Per-alert verdict correction from the verdict-detail view (FEEDBACK-01).

    The HARD D-14 boundary, and why it is a NEW route and not /api/feedback: the
    latter drives the active-learning path that moves adaptive weights; this one
    must never move the shipping model. It enqueues the user's correction (+ an
    optional note) into the encrypted, PII-scrubbed, human-gated review queue as a
    strong-but-human-confirmed SUGGESTION and writes NO adaptive state. The explicit
    submit tap is the per-item training consent, so it captures even when the
    standing consent toggle is off — still rate-limited (CAPTURE_LIMITER), still
    PII-scrubbed, still human-gated. A person confirms via tools/review_queue.py
    before anything reaches the corpus; nothing here auto-updates the model. This
    handler never imports or calls the adaptive model."""
    dev = _auth(request, x_device_id, x_device_token)
    if not security.CAPTURE_LIMITER.allow(dev["id"]):
        raise HTTPException(status_code=429, detail="Too much feedback at once — slow down.")
    # Record the user's quick correction on the logged verdict (same action verbs
    # as /api/feedback). set_user_action returns whether it matched a verdict THIS
    # device actually received.
    matched = store.set_user_action(
        req.verdict_id,
        "marked_safe" if req.correction == "safe" else "confirmed_scam",
        dev["id"])
    # ME-02: the per-item consent bypass (the submit tap IS the consent — D-14) is
    # honored ONLY when the correction corresponds to a real verdict this device
    # received (matched) OR the device has standing training consent. Otherwise any
    # registered device could enqueue fabricated verdict_ids/content indefinitely
    # and fill the fail-closed review queue (REVIEW_QUEUE_MAX), denying capture to
    # every genuine user — a correction to a verdict you never received is not consent.
    if not matched and not store.has_training_consent(dev["id"]):
        return {"ok": True, "queued": False}
    # Full fused verdict as a review SUGGESTION, computed WITHOUT touching the
    # adaptive model (suggest_readonly runs analyze with observe=False — D-14). We
    # then enqueue with the user_assertion so the reviewer sees the correction beside
    # the engine's guess. NO adaptive weight is moved anywhere on this path.
    suggestion = review_capture.suggest_readonly(req.channel, req.content, req.lang)
    # rate_limit=False: the CAPTURE_LIMITER pre-check above already consumed one hit
    # (and would have raised the 429), so enqueue() must not charge it again (ME-01).
    queued = review_capture.enqueue(
        dev["id"], req.content, suggestion, req.channel, req.lang,
        user_assertion={"correction": req.correction, "note": req.note},
        rate_limit=False, origin="alert-feedback")
    return {"ok": True, "queued": queued}


@app.get("/api/stats")
def stats(request: Request,
          x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    return store.stats(dev["id"])


# ---- family (guardian constellation) ------------------------------------------
@app.get("/api/family")
def family(request: Request,
           x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    view = store.family_view(dev["id"])
    return {"family": view, "device_name": dev["name"]}


@app.post("/api/family/create")
def family_create(req: FamilyCreateRequest, request: Request,
                  x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    try:
        store.create_family(dev["id"], req.family_name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "family": store.family_view(dev["id"])}


@app.post("/api/family/join")
def family_join(req: FamilyJoinRequest, request: Request,
                x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    # Dedicated brute-force guard on the join code (separate from the general limit).
    if not security.JOIN_LIMITER.allow(dev["id"]):
        raise HTTPException(status_code=429, detail="Too many join attempts — wait a while and try again.")
    try:
        store.join_family(dev["id"], req.code)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "family": store.family_view(dev["id"])}


@app.post("/api/family/leave")
def family_leave(request: Request,
                 x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    store.leave_family(dev["id"])
    return {"ok": True}


@app.post("/api/family/block")
def family_block(req: FamilyBlockRequest, request: Request,
                 x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    """Guardian 'stop the attack': block the target for every family member."""
    dev = _auth(request, x_device_id, x_device_token)
    try:
        store.family_block(dev["id"], req.target, req.alert_id)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "family": store.family_view(dev["id"])}


@app.post("/api/family/unblock")
def family_unblock(req: FamilyBlockRequest, request: Request,
                   x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    """Remove a family block. Deliberately NOT head-only.

    `family_block` is the guardian's power to restrict what reaches a member; this is the
    member's route back. Without it a block is permanent and, until now, invisible to the
    person living under it — which in a product for vulnerable adults turns a protection
    feature into an isolation one. The removal raises a notice, so the guardian sees it:
    neither blocking nor unblocking happens silently.
    """
    dev = _auth(request, x_device_id, x_device_token)
    try:
        store.family_unblock(dev["id"], req.target)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "family": store.family_view(dev["id"])}


@app.post("/api/family/dismiss")
def family_dismiss(req: AlertActionRequest, request: Request,
                   x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    store.dismiss_alert(dev["id"], req.alert_id)
    return {"ok": True, "family": store.family_view(dev["id"])}


# ---- data-subject rights (access + erasure) ----------------------------------
# The privacy policy promises deletion; until now there was no route that performed it, and
# a listing on Google Play requires one. Both endpoints are scoped by `_auth()` to the
# calling device, so neither can reach another tenant's data.
@app.get("/api/export-data")
def export_data(request: Request,
                x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    """Everything held about the calling device, decrypted, for the person it belongs to."""
    dev = _auth(request, x_device_id, x_device_token)
    try:
        return store.export_device_data(dev["id"])
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/delete-account")
def delete_account(req: DeleteAccountRequest, request: Request,
                   x_device_id: str | None = Header(None), x_device_token: str | None = Header(None)):
    """Erase this device and every row it owns. Irreversible.

    Requires `confirm: true` on top of a valid token — see DeleteAccountRequest for why the
    token alone is not treated as intent. Returns per-table removal counts so the caller can
    show the user what actually went, rather than an unfalsifiable "done".

    The device's credential dies with its row, so the token in the caller's hand stops working
    the moment this returns; the client must clear its local credentials and return to the
    unregistered state.
    """
    dev = _auth(request, x_device_id, x_device_token)
    if not req.confirm:
        raise HTTPException(status_code=400, detail="Confirmation required to delete your data.")
    removed = store.delete_device_data(dev["id"])
    return {"ok": True, "removed": removed}


# ---- public, non-personal endpoints --------------------------------------------
@app.get("/api/coverage")
def coverage(request: Request):
    """What the detection engine covers — families, era span, learning stats.

    Public + non-personal by design, but AGGREGATE-ONLY and rate-limited (F3):
    it returns counts, family ids and campaign ages only — never raw
    message-derived text (active_campaigns() no longer emits the per-campaign
    sample, and stats() is pure counts). Rate-limited per IP so an anonymous
    caller can't hammer it."""
    ip = request.client.host if request.client else "anon"
    if not security.LIMITER.allow("coverage:" + ip):
        raise HTTPException(status_code=429, detail="Too many requests — slow down.")
    from .detection import engine
    from .detection.adaptive import MODEL as ADAPTIVE
    return {"engine": engine.coverage(), "learning": ADAPTIVE.stats(),
            "campaigns": ADAPTIVE.active_campaigns()}


# ---- admin ops metrics (LLM tier cost + escalation rate, D-07/LLM-04) -----------
@app.get("/api/metrics")
def metrics(request: Request, x_metrics_token: str | None = Header(None)):
    """Cumulative LLM cost + escalation-rate from the Redis counters — HONEST or nothing.

    Rate-limited per IP exactly like /api/coverage, then ADMIN-GATED: spend + traffic
    economics are sensitive, so it is guarded by a constant-time compare against
    FRAUDSAFE_METRICS_TOKEN. An UNSET token OR a mismatch both return 404 — hiding the
    endpoint's very existence from the public (fail closed), rather than a 401 that would
    confirm it is there. Honest by construction (the D-07 honesty gate, mirroring
    health()'s honest-unknown age_hours): when the metrics store is down — get_redis()
    None or a read that raises — it returns available:false with a reason, NEVER a
    fabricated 0. Numerator/denominator are the metrics:escalated / metrics:analyzed
    counters the governor + orchestrator keep; escalation_rate is 0.0 until any traffic."""
    ip = request.client.host if request.client else "anon"
    if not security.LIMITER.allow("metrics:" + ip):
        raise HTTPException(status_code=429, detail="Too many requests — slow down.")
    # Fail closed on an unset token (endpoint effectively invisible until an operator sets
    # it) AND on any mismatch; hmac.compare_digest is constant-time (reuses the
    # security.token_matches idiom). 404, not 401 — do not confirm the endpoint exists.
    # Compare BYTES, not str: hmac.compare_digest raises TypeError on a non-ASCII str, so a
    # crafted non-ASCII X-Metrics-Token (or a buggy client echoing a garbled token) would
    # otherwise 500 — and a 500 amid the 404s every other path returns is itself an oracle
    # that the endpoint exists. Encoded bytes have no ASCII restriction (CR-04).
    admin = os.environ.get("FRAUDSAFE_METRICS_TOKEN")
    if not admin or not hmac.compare_digest((x_metrics_token or "").encode("utf-8"), admin.encode("utf-8")):
        raise HTTPException(status_code=404, detail="Not found.")
    r = redis_client.get_redis()
    if r is None:
        # Honest "unknown" — the metrics store is unconfigured/unreachable. Never a fake 0.
        return {"available": False, "reason": "metrics store unavailable"}
    try:
        analyzed = int(r.get("metrics:analyzed") or 0)
        escalated = int(r.get("metrics:escalated") or 0)
        cost = float(r.get("metrics:cost_usd") or 0.0)
    except Exception:
        # A read error is also an honest unavailable — never fabricate counters.
        return {"available": False, "reason": "metrics store unavailable"}
    return {"available": True,
            "analyzed": analyzed,
            "escalated": escalated,
            "escalation_rate": round(escalated / analyzed, 4) if analyzed else 0.0,
            "cost_usd_cumulative": round(cost, 4)}


# ---- signed threat-feed bundle (served same-origin for verify-before-swap, D-03) ----
# Public + non-personal (the bundle is already-signed public feed data, not user
# data), but rate-limited per IP like /api/coverage and 404 until a bundle is built.
# The RAW signed bytes are served so a consumer (the Phase-10 on-device engine, an
# external verifier) can re-check the detached Ed25519 signature over the EXACT
# canonical bytes before swapping the bundle in (T-05-01).
#
# SERVED FROM MEMORY, not the data disk. These read `feed_refresh.DATA_DIR` until
# 2026-08-04, which silently never worked on the free Render plan: there is no
# mounted disk, so the refresh job's `write_bundle` raised on /var/data and its
# best-effort `except` swallowed it. The in-memory swap still succeeded, so
# /api/health reported feeds:"ok" with 14,697 live entries while both of these
# endpoints returned 404 — server-side detection healthy, device distribution
# dead, and nothing surfaced the split. URL-02 and OFFLINE-03 both depend on
# these endpoints, so that gap was load-bearing for Phase 10.
#
# `published_bundle()` is set ONLY after verify-before-swap succeeds, so what is
# served here is byte-for-byte what the pinned key validated.
@app.get("/api/feed-bundle")
def feed_bundle_json(request: Request):
    ip = request.client.host if request.client else "anon"
    if not security.LIMITER.allow("feed-bundle:" + ip):
        raise HTTPException(status_code=429, detail="Too many requests — slow down.")
    pub = feed_refresh.published_bundle()
    if pub is None:
        raise HTTPException(status_code=404, detail="No feed bundle available yet.")
    return Response(content=pub[0], media_type="application/json")


@app.get("/api/feed-bundle.sig")
def feed_bundle_signature(request: Request):
    ip = request.client.host if request.client else "anon"
    if not security.LIMITER.allow("feed-bundle-sig:" + ip):
        raise HTTPException(status_code=429, detail="Too many requests — slow down.")
    pub = feed_refresh.published_bundle()
    if pub is None:
        raise HTTPException(status_code=404, detail="No feed bundle signature available yet.")
    return Response(content=pub[1], media_type="application/octet-stream")


# Community threat radar (LEARN-04/05) - an HONEST, k-anonymous aggregate of the
# scam FAMILIES and social-engineering TACTICS the most DISTINCT devices reported
# lately (D-07, both axes). The old fabricated demo feed of made-up spiking
# percentages is gone: below the k=5 surfacing threshold this returns an honest
# not-enough-data status, the same honest-unknown idiom as /api/metrics
# `available:false` - never an invented number.
#
# Fresh recency bound - deliberately NOT a Phase-5 feed_* calibration key (those
# tune the signed detection feed, a different plane): 30 days keeps a long-dead
# campaign from surfacing, aligned with the coarse month-scale `as_of` the
# aggregate publishes.
COMMUNITY_WINDOW_DAYS = 30


@app.get("/api/community")
def community(request: Request, lang: str = "en"):
    """Public, aggregate-only community trend feed - UNAUTHENTICATED and rate-limited
    per IP exactly like /api/coverage. Reads the salted, k>=5 distinct-device ledger
    (adaptive.community_trends, family AND tactic axes, D-07) and is HONEST-OR-NOTHING:
    an empty aggregate returns an honest not-enough-data status, never a fabricated number
    (D-08, the CLAUDE.md honesty constraint). Served items carry only public SSOT
    ids + labels, distinct-device counts, and coarse ages - no message-derived text
    (D-10, canary-tested in tests/test_community_kanon.py)."""
    ip = request.client.host if request.client else "anon"
    if not security.LIMITER.allow("community:" + ip):
        raise HTTPException(status_code=429, detail="Too many requests — slow down.")
    from .detection.adaptive import MODEL as ADAPTIVE
    # lang selects the SSOT label locale (M-04): "he" serves the Hebrew SSOT labels the
    # feed had been dropping (family name_he / tactic index 3), so Hebrew users don't see
    # English scam-family/tactic names beside otherwise-localized chrome. Response shape
    # and the salted/aggregate-only/no-raw-text contract are unchanged.
    trends = ADAPTIVE.community_trends(k=5, window_days=COMMUNITY_WINDOW_DAYS, lang=lang)
    if not trends:
        return {"trends": [], "status": "not_enough_data"}
    return {"trends": trends, "status": "ok"}


# ---- Mobile web app (served at /) -----------------------------------------
@app.get("/")
def index():
    return FileResponse(FRONTEND_DIR / "app.html")


@app.get("/manifest.webmanifest")
def manifest():
    return FileResponse(FRONTEND_DIR / "manifest.webmanifest", media_type="application/manifest+json")


@app.get("/sw.js")
def service_worker():
    # Must be served from the root so it can control the whole app scope.
    return FileResponse(FRONTEND_DIR / "sw.js", media_type="application/javascript",
                        headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})


# ---- operator dashboard, served SAME-ORIGIN (the backend/admin.py routes) --
# Served straight out of the deployed tree rather than a separate Vercel origin,
# for the same reason the privacy policy is (below): a second host is a second
# place to drift and break — which it did. Same-origin also means the dashboard's
# admin fetches need no CORS and no preflight (FRAUDSAFE_ADMIN_ORIGINS becomes
# irrelevant for this path). The page ships NO secrets: the operator types the
# admin token into it, and every /api/admin route stays behind the token gate.
# Public + noindex by design — it is an empty shell until a token is entered.
_OPS_FILE = Path(__file__).resolve().parent.parent / "ops" / "index.html"


@app.get("/ops", response_class=HTMLResponse)
def ops_dashboard():
    if not _OPS_FILE.exists():                                 # pragma: no cover
        raise HTTPException(status_code=404, detail="Not found.")
    return HTMLResponse(
        _OPS_FILE.read_text("utf-8"),
        headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY",
                 "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex, nofollow"})


# ---- privacy policy, served from the deployed source (Play requirement) ----
# Google Play requires a publicly reachable privacy-policy URL. Hosting it separately
# (a Doc, a Pages site) is how the published policy drifts away from the app that is
# actually running — which already happened here: it claimed data went only to your own
# server while the RDAP domain lookup was live. Serving PRIVACY-POLICY.md straight out of
# the deployed tree makes that drift impossible: the policy IS the code's policy, and a
# correction ships with the same deploy that changes the behaviour.
#
# Unauthenticated and uncached by design — a reviewer, an app-store listing, and a
# frightened user's relative must all be able to open it with no account and no JS.
_POLICY_FILE = Path(__file__).resolve().parent.parent / "PRIVACY-POLICY.md"

# A deliberately SMALL markdown subset — headings, bullets, bold, emphasis, inline code,
# links, rules. The input is a file we commit, never user input, but it is escaped first
# regardless so this can never become an injection surface if that ever stops being true.
# Anything unrecognised falls through as plain text: a future table would look plain
# rather than break the page, which is the right failure for a legal document.
_MD_INLINE = (
    (re.compile(r"\*\*(.+?)\*\*"), r"<strong>\1</strong>"),
    (re.compile(r"`([^`]+)`"), r"<code>\1</code>"),
    (re.compile(r"\[([^\]]+)\]\(([^)]+)\)"), r'<a href="\2">\1</a>'),
    (re.compile(r"(?<![*\w])\*([^*]+)\*(?![*\w])"), r"<em>\1</em>"),
    # _emphasis_ — the lookarounds keep it off snake_case env vars like FRAUDSAFE_CLOUD_AI,
    # where the inner underscores are always flanked by word characters.
    (re.compile(r"(?<![\w_])_([^_]+)_(?![\w_])"), r"<em>\1</em>"),
)


def _md_inline(s: str) -> str:
    for pat, rep in _MD_INLINE:
        s = pat.sub(rep, s)
    return s


def _render_policy(md: str) -> str:
    """Markdown subset -> HTML.

    The load-bearing detail is SOFT WRAPS: PRIVACY-POLICY.md is hard-wrapped at ~75
    columns, and markdown joins consecutive non-blank lines into one paragraph. Treating
    each source line as its own <p> renders a legal document as a column of orphaned
    half-sentences — which is what the first cut of this did.
    """
    out: list[str] = []
    items: list[list[str]] = []      # the open <ul>'s items; each is a list of paragraphs
    para: list[str] = []             # the open paragraph's soft-wrapped source lines

    def flush_para() -> None:
        nonlocal para
        if not para:
            return
        text = _md_inline(" ".join(para))
        para = []
        if items:
            items[-1].append(text)   # belongs to the open list item, not the document
        else:
            out.append(f"<p>{text}</p>")

    def flush_list() -> None:
        nonlocal items
        if not items:
            return
        out.append("<ul>")
        for paras in items:
            lead, rest = (paras[0] if paras else ""), paras[1:]
            # Continuations render INSIDE the <li> — a <p> as a direct child of <ul>
            # is invalid HTML and browsers reflow it out of the list.
            out.append(f"<li>{lead}" + "".join(f'<p class="cont">{p}</p>' for p in rest) + "</li>")
        out.append("</ul>")              # omit this and the browser swallows the rest of the page
        items = []

    for raw in md.splitlines():
        line = html.escape(raw.rstrip())
        stripped = line.strip()
        if not stripped:                                   # blank: ends a paragraph, not a list
            flush_para()
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            flush_para(); flush_list()
            lvl = min(len(heading.group(1)) + 1, 6)         # h1 is reserved for the page title
            out.append(f"<h{lvl}>{_md_inline(heading.group(2))}</h{lvl}>")
            continue
        if re.fullmatch(r"-{3,}", stripped):                # a rule, not a bullet (no space after -)
            flush_para(); flush_list()
            out.append("<hr>")
            continue
        bullet = re.match(r"^[-*]\s+(.*)$", stripped)
        if bullet:
            flush_para()
            items.append([])
            para.append(bullet.group(1))
            continue
        if items and not para and not raw.startswith("  "):
            flush_list()                                    # un-indented line after a blank ends the list
        para.append(stripped)
    flush_para()
    flush_list()
    return "\n".join(out)


_POLICY_CSS = (
    "body{max-width:44rem;margin:0 auto;padding:2rem 1.25rem 4rem;"
    "font:16px/1.65 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;color:#12151a;background:#fff}"
    "h1{font-size:1.9rem;line-height:1.25;margin:0 0 .25em}"
    "h2{font-size:1.3rem;margin:2em 0 .5em;padding-top:.6em;border-top:1px solid #e3e6ea}"
    "h3{font-size:1.05rem;margin:1.5em 0 .4em}"
    "ul{padding-left:1.3em}li{margin:.45em 0}"
    "p.cont{margin:.45em 0 .9em 1.3em;color:#3d454f}"
    "code{background:#f0f2f5;padding:.12em .35em;border-radius:4px;font-size:.9em}"
    "hr{border:0;border-top:1px solid #e3e6ea;margin:2.5em 0}"
    "a{color:#0b5cd5}"
    "@media(prefers-color-scheme:dark){body{background:#0f1216;color:#e6e9ee}"
    "h2,hr{border-color:#2a3038}p.cont{color:#a8b1bd}code{background:#1b2027}a{color:#7fb2ff}}"
)


@app.get("/privacy", response_class=HTMLResponse)
def privacy_policy():
    """The public privacy-policy URL for the Play Console listing.

    404s rather than inventing text if the file is missing — a privacy policy that
    silently degrades to something other than the committed one is worse than none.
    """
    try:
        md = _POLICY_FILE.read_text("utf-8")
    except OSError:
        raise HTTPException(status_code=404, detail="Privacy policy unavailable.")
    body = _render_policy(md)
    return HTMLResponse(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>FraudSafe — Privacy Policy</title><style>{_POLICY_CSS}</style>"
        f"</head><body>{body}</body></html>")


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


# ---- background threat-feed refresh (Phase 5, URL-01) — module-load side effect ----
# Start the refresh daemon once, the same way _load_dotenv() runs at import and
# security.LIMITER is built at module load. OPT-IN + GRACEFUL: with no
# FEED_SIGNING_KEY / URLHAUS_AUTH_KEY refresh_once() returns before any network I/O
# and keeps the last-good bundle, so the server ALWAYS boots (D-02). The thread is a
# daemon, so it never blocks process exit.
_feed_daemon_started = False


def _start_feeds() -> None:
    """Start the feed-refresh daemon once. If the verifier pin is still the shipped
    placeholder, warn loudly at startup (mirrors security.py's degraded reporting) —
    /api/health then reports feeds:"unconfigured" until the 05-07 re-pin installs the
    real public key. A start hiccup is swallowed so it can never stop the app booting."""
    global _feed_daemon_started
    if _feed_daemon_started:
        return
    _feed_daemon_started = True
    if not feed_bundle.is_pin_configured():
        _log.warning("feed bundle verifier pin is the shipped placeholder; /api/health "
                     "reports feeds:'unconfigured' until the 05-07 re-pin installs the real key")
    try:
        feed_refresh.start_refresh_daemon()
    except Exception:              # a daemon-start hiccup must never stop the app booting
        _log.exception("feed refresh daemon failed to start; continuing without live feeds")


_start_feeds()
