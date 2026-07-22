"""LLM governance layer — cache -> budget -> (breaker-wrapped) adjudicate -> honest metrics.

WHY THIS EXISTS
    The opt-in cloud adjudication tier (llm_intent.adjudicate) is a paid, network-bound second
    opinion. This module wraps it so the tier NEVER blocks the live verdict and NEVER runs away on
    cost. It is the Phase-6 centerpiece: every LLM-01..LLM-04 behavior lands here, around the Plan-02
    hardened llm_intent seam and the Plan-03 fail-fast Redis seam. The single public entry is
    governed_adjudicate(text, channel, engine_result, lang, device_id), called from the orchestrator
    escalation branch (Plan 05). Its flow (06-RESEARCH Patterns 2-5):

      1. CACHE (D-04, free): a global, secret-salted, model+prompt-versioned key; a HIT serves ANY
         device with no budget/cost. A Redis GET error is treated as a miss (cache unavailable).
      2. BUDGET (D-01/D-02): on a miss, a UTC-date-keyed per-device INCR counter gates the call.
         Redis None / a Redis error / a missing device_id / over cap all FAIL CLOSED -> offline.
      3. CALL (D-05): under budget, llm_intent.adjudicate runs; its _raw_call is breaker-wrapped via
         _call_breakered (Task 3), so an open circuit or a ~3s timeout falls to offline.
      4. RECORD (only on a real used=true call): SETEX the 24h cache + INCR the budget. A failure is
         NEVER cached (Pitfall 4).
      5. METRICS (D-07/LLM-04): real per-model cost from usage + best-effort escalation counters +
         a structured per-call log line that carries NO raw message text (Task 3).

SECURITY / NEVER-BLOCK (D-08)
    The whole body is TOTAL: EVERY non-used exit (Redis None, GET error, over budget, device_id None,
    breaker OpenedState, APITimeoutError) returns the {"used": False} adjudicate contract so the
    orchestrator falls to the offline rules/ML engine. The governor never raises into the caller.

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
import os
from datetime import datetime, timezone

from . import llm_intent, normalize
from .. import redis_client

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
_BUDGET_TTL = 172800             # ~48h so a UTC-date-keyed budget counter self-evicts a day after it rolls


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
    variants collapse to ONE key. The FRAUDSAFE_SECRET salt (LEARN-05) means a leaked Redis dump can't
    confirm which messages were adjudicated, and no raw text is stored — only this hash. The key omits
    device_id on purpose so a hit serves ANY device (D-04)."""
    norm = normalize.for_matching(text or "")
    salt = os.environ.get("FRAUDSAFE_SECRET", "")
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


# ---- the governance entry point -----------------------------------------------------------------
def governed_adjudicate(text, channel, engine_result, lang: str = "en", device_id=None) -> dict:
    """Cache -> budget -> call -> record around llm_intent.adjudicate.

    Returns the adjudicate contract: {"used": True, ...} on a real/cached adjudication, else
    {"used": False}. TOTAL / never-block (D-08): every non-used exit returns {"used": False} so the
    orchestrator falls to the offline engine; the body never raises into the caller.
    """
    model = llm_intent._pick_model(engine_result)         # cheap, deterministic, no network
    r = _redis()
    key = _cache_key(text, model)

    # (1) CACHE (D-04, FREE): a hit serves ANY device with no budget and no cost. A Redis GET error is
    #     treated as a miss (cache unavailable) — never a block.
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

    # (2) BUDGET (D-01/D-02): fail CLOSED on no store / no billing identity / any Redis error / over cap.
    if r is None or device_id is None:
        return {"used": False}                            # fail closed -> offline (cost-safe, never block)
    try:
        used_today = int(r.get(_budget_key(device_id)) or 0)
    except Exception:
        return {"used": False}                            # a Redis error is fail-closed, never a hang
    if used_today >= _daily_cap():
        return {"used": False}                            # over budget -> degrade to rules/ML (D-02)

    # (3) CALL (D-05): adjudicate routes _raw_call through _call_breakered (Task 3 wires the breaker);
    #     an open circuit / timeout is swallowed by adjudicate into {"used": False}.
    adj = llm_intent.adjudicate(text, channel, engine_result, lang)

    # (4) RECORD — only on a REAL used=true call; a failure is NEVER cached (Pitfall 4).
    if adj.get("used"):
        _record(r, key, adj, device_id)
    return adj


def _record(r, key: str, adj: dict, device_id: str) -> None:
    """Persist a successful adjudication: SETEX the 24h cache (successes ONLY — Pitfall 4) and INCR the
    per-device daily budget (only a real call decrements it; ~48h TTL on first write). All Redis writes
    are best-effort so a store hiccup can never block or break the verdict path."""
    bkey = _budget_key(device_id)
    try:
        r.setex(key, _CACHE_TTL, json.dumps(adj))         # cache ONLY a real success
    except Exception:
        pass
    try:
        n = r.incr(bkey)                                  # atomic; only real used=true calls count
        if n == 1:
            r.expire(bkey, _BUDGET_TTL)                   # first write of the UTC day -> self-evicting TTL
    except Exception:
        pass
    # TODO(Task 3): compute _cost_usd(adj) from usage, emit the structured per-call log (no raw text),
    # and INCRBYFLOAT metrics:cost_usd. For now record the escalation (a real call IS an escalation).
    _best_effort_escalated(r)
