"""LLM governance layer — cache -> budget -> (breaker-wrapped) adjudicate -> honest metrics.

WHY THIS EXISTS
    The opt-in cloud adjudication tier (llm_intent.adjudicate) is a paid, network-bound second
    opinion. This module wraps it so the tier NEVER blocks the live verdict and NEVER runs away on
    cost. It is the Phase-6 centerpiece: every LLM-01..LLM-04 behavior lands here, around the Plan-02
    hardened llm_intent seam and the Plan-03 fail-fast Redis seam. The single public entry is
    governed_adjudicate(text, channel, engine_result, lang, device_id), called from the orchestrator
    escalation branch (Plan 05). Its flow (06-RESEARCH Patterns 2-5):

      0. IDENTITY (CR-02/D-08): a device_id of None is INERT — it returns {"used": False} BEFORE any
         Redis access (not even the free cache), so a caller with no billing identity truly stays on
         the offline engine (Pitfall 6: the eval harness + background review-suggestion calls).
      1. CACHE (D-04, free): a global, secret-salted, model+prompt-versioned key; a HIT serves ANY
         REAL device with no budget/cost. A Redis GET error is treated as a miss (cache unavailable).
      2. BUDGET (D-01/D-02): on a miss, a UTC-date-keyed per-device counter is RESERVED atomically via
         a single INCR *before* the call (so racers can't overshoot the cap, CR-01) and refunded on a
         non-used call. Redis None / a Redis error / over cap all FAIL CLOSED -> offline.
      3. CALL (D-05): under budget, llm_intent.adjudicate runs; its _raw_call is breaker-wrapped via
         _call_breakered (Task 3), so an open circuit or a ~3s timeout falls to offline.
      4. RECORD (only on a real used=true call): SETEX the 24h cache + INCR the budget. A failure is
         NEVER cached (Pitfall 4).
      5. METRICS (D-07/LLM-04): real per-model cost from usage + best-effort escalation counters +
         a structured per-call log line that carries NO raw message text (Task 3).

SECURITY / NEVER-BLOCK (D-08)
    The whole body is TOTAL: EVERY non-used exit (device_id None — checked FIRST, before the cache —
    Redis None, GET error, over budget, breaker OpenedState, APITimeoutError) returns the
    {"used": False} adjudicate contract so the orchestrator falls to the offline rules/ML engine. The
    governor never raises into the caller.

    Two load-bearing integration subtleties (06-RESEARCH Pitfall 3): the breaker wraps the RAISING
    llm_intent._raw_call, NOT adjudicate (which swallows exceptions to {"used": False}, so a breaker
    around it would never count a failure); and cache/budget/metrics wrap adjudicate. See Task 3's
    _call_breakered for the OpenedState translation that keeps the fallback engaging.

HONESTY / PRIVACY (D-07, LEARN-05, V7)
    The cache key is a FRAUDSAFE_SECRET-salted sha256 over de-obfuscated text + model + prompt
    version — no raw message text is stored, so a Redis dump can't confirm "message X was seen".
    Cost is real-from-usage or None (never a fabricated price); the structured metric log carries
    model/tokens/cost/device only — never the message content.

Run:  py tests/test_llm_governance.py   (FakeRedis + _raw_call mock; no real Redis, no network)
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from datetime import datetime, timezone

from . import llm_intent, normalize
from .. import redis_client, security

_LOG = logging.getLogger("fraudsafe.llm")

# ---- guarded optional runtime import: the purgatory circuit breaker (Task 3 uses these) ---------
# Mirrors the security.py / ml_signal.py / rdap_intel.py guarded-import idiom: if purgatory is not
# installed the module still imports and _call_breakered (Task 3) degrades to a direct _raw_call.
try:
    from purgatory import SyncCircuitBreakerFactory
    from purgatory.domain.model import OpenedState
except ImportError:  # pragma: no cover - exercised only where purgatory is absent; degrades to a direct call
    SyncCircuitBreakerFactory = None
    OpenedState = None

# ---- module constants (UPPER_CASE + justification, CLAUDE.md Module Style) ----------------------
# D-06: prompt_version is auto-derived from the SYSTEM prompt, NOT a hand-bumped constant — ANY edit
# to the prompt changes this hash and so invalidates the entire cache, guaranteeing a prompt change
# can never serve a stale adjudication. Zero-maintenance (nothing to forget to bump).
PROMPT_VERSION = hashlib.sha256(llm_intent.SYSTEM.encode()).hexdigest()[:12]

_CACHE_PREFIX = "llm:adj:v1:"      # versioned namespace so a future format change is a clean cut-over
_CACHE_TTL = 24 * 3600            # D-03: 24h request-cache TTL
# WR-02: a global cache omits device_id (D-04) so any successful adjudication is replayed to EVERY
# device whose text normalizes the same for up to 24h. An "overturn_false_positive" clear (the model
# saying "the engine over-flagged this; it's actually safe") is the single highest-blast-radius wrong
# answer if the LLM is ever prompt-injected into emitting one, so cap ITS global replay window at a few
# minutes, not a full day. The orchestrator's critical-signal floor (unchanged) already blocks a
# poisoned clear from ever clearing a critical scam; this just bounds the ambiguous-band amplification.
_OVERTURN_CACHE_TTL = 300        # 5 min — a poisoned false-clear can no longer be served for 24h
_BUDGET_TTL = 172800             # ~48h so a UTC-date-keyed budget counter self-evicts a day after it rolls

# ---- circuit breaker singleton (D-05, Claude's discretion) --------------------------------------
# The LLM tier is a BONUS second opinion, so bias toward opening FAST: 5 consecutive failures open the
# circuit for a 30s cooldown, then a half-open probe (a handful of timeouts in a row means the API is
# unhealthy — stop paying the ~3s tax on every worried user). Built once at import (the _client / MODEL
# singleton discipline) and IN-MEMORY on purpose (SyncInMemoryUnitOfWork) so the breaker stays
# independent of Redis health — it guards the ANTHROPIC API, not Redis. None when purgatory is absent.
_BREAKER = (
    SyncCircuitBreakerFactory(default_threshold=5, default_ttl=30)
    if SyncCircuitBreakerFactory is not None else None
)
_BREAKER_NAME = "llm-adjudicate"

# ---- per-model price table (LLM-04) -------------------------------------------------------------
# Per-token USD [CITED platform.claude.com pricing 2026-07]: Haiku 4.5 $1/$5, Sonnet 4.6 $3/$15 per
# MTok. An UNKNOWN model prices to None (honest — never a fabricated number). Cost is INFORMATIONAL
# (the budget is a call-count, D-02), so a stale price mis-reports cost but never mis-gates a call.
_PRICE = {
    "claude-haiku-4-5-20251001": (1.0 / 1e6, 5.0 / 1e6),
    "claude-sonnet-4-6":         (3.0 / 1e6, 15.0 / 1e6),
}


def _daily_cap() -> int:
    """Per-device daily LLM-call cap (D-02), read at CALL time so a test (or a Render env change) can
    flip it without a reload — the repo's test-flippable-gate idiom (ml_signal FRAUDSAFE_ML_DISABLED)."""
    try:
        return int(os.environ.get("FRAUDSAFE_LLM_DAILY_CAP", "50"))
    except ValueError:
        return 50                # a malformed override must not crash the verdict path — use the default


# ---- seams (mock THESE in tests) ----------------------------------------------------------------
def _redis():
    """The single Redis seam — the shared fail-fast client (or None). Tests inject a FakeRedis here so
    no real Redis/network runs (the sanctioned _raw_call/_lookup mock-seam idiom)."""
    return redis_client.get_redis()


def _loads(raw):
    """Defensive json.loads for a cached value — a corrupt entry is treated as a miss, never a crash."""
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


# ---- key derivation -----------------------------------------------------------------------------
def _cache_key(text: str, model: str) -> str:
    """Salted sha256 of (for_matching(text), model, PROMPT_VERSION) -> a GLOBAL cache key (D-03).

    normalize.for_matching folds homoglyph / zero-width / leetspeak / Hebrew-final-form so obfuscation
    variants collapse to ONE key. The salt comes from security.secret_salt() (LEARN-05) — FRAUDSAFE_SECRET
    if set, else the shared generated key file (IN-02: never a silently empty salt) — so a leaked Redis
    dump can't confirm which messages were adjudicated, and no raw text is stored, only this hash. The key
    omits device_id on purpose so a hit serves ANY device (D-04)."""
    norm = normalize.for_matching(text or "")
    salt = security.secret_salt()        # IN-02: env var OR key-file fallback, never a silently empty salt
    digest = hashlib.sha256(f"{salt}\x00{norm}\x00{model}\x00{PROMPT_VERSION}".encode()).hexdigest()
    return _CACHE_PREFIX + digest


def _budget_key(device_id: str) -> str:
    """Per-device daily budget key, keyed on the UTC date so it rolls over at midnight for free and is
    updated with an atomic INCR (Pitfall 7: UTC + atomic, never local-time GET+SET)."""
    return f"llm:budget:{device_id}:{datetime.now(timezone.utc):%Y%m%d}"


# ---- metrics (best-effort; never block) ---------------------------------------------------------
def _best_effort_escalated(r) -> None:
    """Count one escalation the LLM tier served (a cache hit OR a real call). Best-effort — a metrics
    write must NEVER block or break the verdict (D-07)."""
    try:
        r.incr("metrics:escalated")
    except Exception:
        pass


def _cost_usd(model: str, in_tok, out_tok):
    """Real per-call USD cost = tokens x per-model price, or None for an unknown model or missing token
    counts (the honesty gate — never fabricate a price for a model we hold no rate for)."""
    price = _PRICE.get(model)
    if price is None or in_tok is None or out_tok is None:
        return None
    return round(in_tok * price[0] + out_tok * price[1], 6)


# ---- circuit-broken call (D-05, Pitfall 3) ------------------------------------------------------
def _call_breakered(client, model: str, prompt: str):
    """Breaker-wrapped llm_intent._raw_call — the RAISING seam (Pitfall 3: NEVER wrap adjudicate,
    which swallows exceptions so the breaker would never count a failure). llm_intent.adjudicate calls
    THIS (its Plan-02 guarded hook) so the breaker engages automatically once this module exists.

      - purgatory absent -> a direct _raw_call (graceful degrade; no breaker available).
      - An OPEN circuit raises OpenedState on entry WITHOUT running _raw_call; we translate it into a
        plain RuntimeError so adjudicate's `except Exception` reliably engages the offline fallback.
        (OpenedState is an Exception subclass on purgatory 3.0.1 — introspected — so `except Exception`
        would already catch it; translating is version-robust belt-and-suspenders: were OpenedState ever
        a bare BaseException, an untranslated raise would escape adjudicate and break the never-block
        invariant D-08.)
      - An APITimeoutError / APIError raised INSIDE the block is COUNTED by the breaker and propagates
        UNCHANGED (adjudicate catches it) — we must NOT swallow it here, or the breaker learns nothing
        and never opens (Pitfall 3: the breaker must SEE _raw_call's failures).
    """
    if SyncCircuitBreakerFactory is None or _BREAKER is None:
        return llm_intent._raw_call(client, model, prompt)     # degrade: no breaker installed
    try:
        with _BREAKER.get_breaker(_BREAKER_NAME):
            return llm_intent._raw_call(client, model, prompt)
    except OpenedState as exc:
        raise RuntimeError("llm-adjudicate circuit open") from exc


# ---- shared atomic budget helpers (CR-01; reused by the text AND vision tiers) -------------------
# Factored out of governed_adjudicate so the vision tier (governed_vision, Plan 06-06) reserves and
# refunds the SAME llm:budget:{device}:{YYYYMMDD} key — one combined FRAUDSAFE_LLM_DAILY_CAP bounds TOTAL
# per-device cloud spend across BOTH paid doors (text adjudication + image analysis).
def _reserve_budget(r, device_id: str) -> bool:
    """Atomically RESERVE one daily budget slot *before* a ~3s live call (CR-01): a single INCR both takes
    and checks the slot, so racers for one device can't overshoot the cap. Returns True when the reservation
    is held (under cap), False when over cap (reservation released) OR on any Redis error (fail closed). The
    UTC-date key self-evicts a day after it rolls (TTL set on the first write of the day)."""
    bkey = _budget_key(device_id)
    try:
        used_today = r.incr(bkey)                         # atomic reserve: check-and-take in ONE op
        if used_today == 1:
            r.expire(bkey, _BUDGET_TTL)                   # first write of the UTC day -> self-evicting TTL
    except Exception:
        return False                                      # a Redis error is fail-closed, never a hang
    if used_today > _daily_cap():
        try:
            r.decr(bkey)                                  # release the over-cap reservation (also self-heals via TTL)
        except Exception:
            pass
        return False                                      # over budget -> caller degrades to rules/ML (D-02)
    return True


def _refund_budget(r, device_id: str) -> None:
    """Release a previously reserved slot: a non-used / failed call must NOT burn the daily budget (Pitfall
    4). Best-effort — a refund hiccup self-heals via the key's TTL, never blocks the verdict path."""
    try:
        r.decr(_budget_key(device_id))
    except Exception:
        pass


# ---- the governance entry point -----------------------------------------------------------------
def governed_adjudicate(text, channel, engine_result, lang: str = "en", device_id=None) -> dict:
    """Cache -> budget -> call -> record around llm_intent.adjudicate.

    Returns the adjudicate contract: {"used": True, ...} on a real/cached adjudication, else
    {"used": False}. TOTAL / never-block (D-08): every non-used exit returns {"used": False} so the
    orchestrator falls to the offline engine; the body never raises into the caller.
    """
    # (0) NO BILLING IDENTITY -> INERT (CR-02/D-08, Pitfall 6): a device_id of None must NEVER touch the
    #     LLM tier — not the budget, not the API, and NOT EVEN the free global cache. This runs BEFORE the
    #     cache lookup so a None caller (the eval harness + the background /api/report,/feedback,/contribute
    #     review-suggestion calls) can't be served a previously-cached cloud verdict (used=True) that would
    #     read as decision_locus="cloud_escalated"; it stays honestly on the offline engine.
    if device_id is None:
        return {"used": False}
    model = llm_intent._pick_model(engine_result)         # cheap, deterministic, no network
    r = _redis()
    key = _cache_key(text, model)

    # (1) CACHE (D-04, FREE): a hit serves ANY REAL device with no budget and no cost. A Redis GET error
    #     is treated as a miss (cache unavailable) — never a block.
    if r is not None:
        try:
            raw = r.get(key)
        except Exception:
            raw = None
        if raw:
            adj = _loads(raw)
            if adj is not None:
                adj["cache"] = "hit"
                _best_effort_escalated(r)                 # a cache hit is an escalation served at zero cost
                return adj

    # (2) BUDGET (D-01/D-02): RESERVE the slot ATOMICALLY *before* the call so at most `cap` concurrent
    #     requests for one device can ever pass (CR-01). The old GET-check-then-INCR-in-_record left a
    #     ~3s window in which N racers all read the same pre-increment counter, all passed the check, and
    #     all made a real billed call — an atomic INCR only prevents lost updates, not the raced check.
    #     _reserve_budget does the single check-and-take INCR; fail CLOSED on no store / any Redis error /
    #     over cap (a None device_id already returned inert at step (0) above). Shared with governed_vision
    #     so the cap bounds TOTAL per-device cloud spend (text + image) on one budget key.
    if r is None:
        return {"used": False}                            # fail closed -> offline (cost-safe, never block)
    if not _reserve_budget(r, device_id):
        return {"used": False}                            # over budget / store error -> degrade to rules/ML (D-01/D-02)

    # (3) CALL (D-05): adjudicate routes _raw_call through _call_breakered (the breaker wrap); an open
    #     circuit or a ~3s timeout is swallowed by adjudicate into {"used": False} -> offline.
    t0 = time.monotonic()
    adj = llm_intent.adjudicate(text, channel, engine_result, lang)
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    # (4) RECORD — only on a REAL used=true call. A non-used call (breaker open, timeout, unparseable)
    #     REFUNDS its reservation so a failed call never permanently consumes budget (Pitfall 4) and is
    #     NEVER cached; a successful call keeps its reservation and is recorded/cached.
    if not adj.get("used"):
        _refund_budget(r, device_id)                      # refund: a failed call must not burn the daily budget
        return adj
    _record(r, key, adj, device_id, elapsed_ms)
    return adj


def _record(r, key: str, adj: dict, device_id: str, elapsed_ms: int) -> None:
    """Persist a successful adjudication and emit honest metrics: SETEX the 24h cache (successes ONLY —
    Pitfall 4), compute the REAL per-model cost from usage, and log a structured per-call line. The
    per-device daily budget is NO LONGER incremented here — it is reserved ATOMICALLY up front in
    governed_adjudicate (CR-01) and refunded there on a non-used call, so the counter can never be raced.
    All Redis writes are best-effort so a store hiccup can never block or break the verdict path
    (D-07/D-08)."""
    # WR-02: an overturn (a "this is actually safe" clear) gets a SHORT TTL so a single poisoned
    # false-clear can't be replayed globally for a full day; a normal verdict keeps the 24h TTL.
    ttl = _OVERTURN_CACHE_TTL if adj.get("overturn_false_positive") else _CACHE_TTL
    try:
        r.setex(key, ttl, json.dumps(adj))                # cache ONLY a real success (short TTL for overturns)
    except Exception:
        pass
    # Honest cost from REAL usage (LLM-04). The structured log is the greppable source of truth and
    # carries model/tokens/cost/device only — NEVER the raw message text (V7 PII scrub, D-07).
    usage = adj.get("usage") or {}
    in_tok, out_tok = usage.get("input_tokens"), usage.get("output_tokens")
    cost = _cost_usd(adj.get("model"), in_tok, out_tok)
    _LOG.info(
        "llm_adjudicate model=%s in_tok=%s out_tok=%s cost_usd=%s cache=miss device=%s ms=%s",
        adj.get("model"), in_tok, out_tok, cost, device_id, elapsed_ms,
    )
    _best_effort_escalated(r)                             # IN-03: escalation counter via the shared helper
    try:                                                  #        (the cache-hit path uses it too — no drift)
        r.incrbyfloat("metrics:cost_usd", cost or 0.0)    # cumulative real cost (0.0 for an unknown model)
    except Exception:
        pass


# =================================================================================================
# VISION TIER GOVERNANCE (Plan 06-06) — the SECOND paid Anthropic door under the SAME governance as
# the text tier: the SHARED per-device budget, its OWN 'llm-vision' circuit breaker, an image-content
# cache, and honest cost/escalation metrics. Closes 06-VERIFICATION human-item 5 (a cloud-on image
# flood could otherwise run away on cost through an ungoverned direct Anthropic call in vision.py).
# =================================================================================================
# vision is imported HERE, at module END, not at the top: vision imports llm_intent (never
# llm_governor at top level), so binding it after every text-tier definition is in place cannot form
# an import cycle, while still exposing vision.SYSTEM / vision.MODEL / vision._raw_vision_call to the
# functions below (their names resolve at call time, after this module has fully loaded).
from . import vision                                       # noqa: E402  (deliberately module-end — see above)

# Auto-derived from the vision SYSTEM prompt (mirrors PROMPT_VERSION, D-06): ANY edit to the prompt
# changes this hash and so invalidates the entire image cache — zero-maintenance, never serves a stale
# assessment after a prompt change.
VISION_PROMPT_VERSION = hashlib.sha256(vision.SYSTEM.encode()).hexdigest()[:12]

_VISION_CACHE_PREFIX = "llm:vimg:v1:"       # versioned image-cache namespace (a future format change is a clean cut-over)
_BREAKER_VISION_NAME = "llm-vision"         # a circuit INDEPENDENT of 'llm-adjudicate' off the SHARED factory


def _vision_cache_key(image_b64: str, model: str) -> str:
    """Salted sha256 over (sha256(image_b64), model, VISION_PROMPT_VERSION) -> a GLOBAL image-content cache
    key (LLM-01 parity). Only a HASH of the image is used — never the bytes — salted via
    security.secret_salt() (IN-02: env var OR key-file fallback, never a silently empty salt) so a leaked
    Redis dump can't confirm which image was seen; the stored VALUE is ONLY the assessment JSON, never the
    image. A hit serves an identical resubmitted image free to ANY real device (device_id omitted, D-04)."""
    img_hash = hashlib.sha256((image_b64 or "").encode()).hexdigest()
    salt = security.secret_salt()            # IN-02: env var OR key-file fallback, never a silently empty salt
    digest = hashlib.sha256(f"{salt}\x00{img_hash}\x00{model}\x00{VISION_PROMPT_VERSION}".encode()).hexdigest()
    return _VISION_CACHE_PREFIX + digest


def _call_vision_breakered(client, image_b64: str, media_type: str):
    """Breaker-wrapped vision._raw_vision_call — the RAISING vision seam (mirror of _call_breakered, Pitfall
    3: NEVER wrap the swallowing analyze_image, or the breaker would never count a failure). Uses a SEPARATE
    'llm-vision' circuit off the shared factory so a vision-API outage never opens the text circuit.

      - purgatory absent -> a direct _raw_vision_call (graceful degrade; no breaker available).
      - An OPEN circuit raises OpenedState on entry WITHOUT running _raw_vision_call; we translate it into a
        plain RuntimeError so governed_vision's `except Exception` reliably engages the offline fallback.
      - An APITimeoutError / APIError raised INSIDE the block is COUNTED by the breaker and propagates
        UNCHANGED (governed_vision catches it) — we must NOT swallow it here, or the breaker never opens.
    """
    if SyncCircuitBreakerFactory is None or _BREAKER is None:
        return vision._raw_vision_call(client, image_b64, media_type)   # degrade: no breaker installed
    try:
        with _BREAKER.get_breaker(_BREAKER_VISION_NAME):
            return vision._raw_vision_call(client, image_b64, media_type)
    except OpenedState as exc:
        raise RuntimeError("llm-vision circuit open") from exc


def governed_vision(image_b64: str, media_type: str, device_id) -> dict | None:
    """Cache -> shared budget -> (breaker-wrapped) call -> honest metrics around the vision tier.

    Returns the parsed assessment dict on a real/cached call, else None on EVERY fail-closed exit
    (device_id None, Redis None/error, over budget, breaker open, timeout, any error). TOTAL / never-block:
    the body NEVER raises into vision.analyze_image, which maps a None to the neutral offline signal
    (used_llm=False). This mirrors governed_adjudicate; the two share _reserve_budget/_refund_budget (one
    combined per-device cap) and the _BREAKER factory (a SEPARATE 'llm-vision' circuit)."""
    # (0) NO BILLING IDENTITY -> INERT: a None device_id must NEVER touch the tier — not the budget, not the
    #     API, and not even Redis (mirrors governed_adjudicate step 0). Runs BEFORE any store access.
    if device_id is None:
        return None
    model = vision.MODEL
    r = _redis()
    if r is None:
        return None                                       # fail closed -> offline neutral (cost-safe, never block)
    # (denominator, best-effort) every cloud-eligible, identified image analysis — the vision analog of the
    # text tier's orchestrator-level metrics:analyzed escalation-rate denominator (kept honest: it counts a
    # cache hit, a real call, an over-budget degrade and a failure alike, so escalation_rate stays in [0,1]).
    try:
        r.incr("metrics:analyzed")
    except Exception:
        pass
    key = _vision_cache_key(image_b64, model)

    # (1) CACHE (FREE): an identical resubmitted image is served with no budget and no cost. A Redis GET
    #     error is treated as a miss (cache unavailable) — never a block.
    try:
        raw = r.get(key)
    except Exception:
        raw = None
    if raw:
        data = _loads(raw)
        if data is not None:
            _best_effort_escalated(r)                     # a cache hit is an escalation served at zero cost
            return data

    # (2) BUDGET: reserve one SHARED slot atomically (combined text+vision cap); over cap / any Redis error
    #     -> None (offline neutral). No None device_id can reach here (step 0).
    if not _reserve_budget(r, device_id):
        return None

    # (3) CALL: the breaker wraps the RAISING vision seam; an open circuit / ~3s timeout / any error REFUNDS
    #     the reservation and returns None (fail closed, never raise) — a failed call never burns budget and
    #     is NEVER cached (Pitfall 4). The client is llm_intent._client() (the same singleton vision uses).
    client = llm_intent._client()
    t0 = time.monotonic()
    try:
        data, in_tok, out_tok = _call_vision_breakered(client, image_b64, media_type)
    except Exception:
        _refund_budget(r, device_id)
        return None
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if not data:
        _refund_budget(r, device_id)                      # an empty/degenerate assessment burns no budget, is not cached
        return None

    # (4) RECORD (success only): SETEX the ASSESSMENT JSON (never the image), honest cost from real usage,
    #     and a structured log carrying model/tokens/cost/device but NO image bytes and NO raw text.
    try:
        r.setex(key, _CACHE_TTL, json.dumps(data))
    except Exception:
        pass
    cost = _cost_usd(model, in_tok, out_tok)
    _LOG.info(
        "llm_vision model=%s in_tok=%s out_tok=%s cost_usd=%s cache=miss device=%s ms=%s",
        model, in_tok, out_tok, cost, device_id, elapsed_ms,
    )
    _best_effort_escalated(r)                             # numerator: a real vision escalation served
    try:
        r.incrbyfloat("metrics:cost_usd", cost or 0.0)    # cumulative real cost (0.0 for an unknown model)
    except Exception:
        pass
    return data
