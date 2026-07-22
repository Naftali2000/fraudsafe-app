"""RDAP domain-age signal — the off-critical-path `rdap:young_domain` corroborator (Phase 5, URL-04).

A domain registered only days ago corroborates a phishing tell: real banks, couriers and
government bodies do not send you a link on a website that was born last week. This module turns a
host's RDAP registration date into a single, bounded, SUB-CRITICAL `Signal` — a corroborator that
can lift a suspicious message to CAUTION but, by construction, can NEVER floor DANGER on its own
(URL-03/D-05; `rdap_weight < critical_weight` asserted AT IMPORT, mirroring ml_signal.py:87-90).

OFF THE CRITICAL PATH — the verdict never waits on the network (URL-02, the latency promise). The
hot `/api/analyze` seam calls `cached_signal(host)` ONLY: a pure, side-effect-free read of an
in-process TTL cache — no whodap, no httpx, no thread, no blocking. The actual RDAP lookup happens
off-path in `warm(host)` (hard-timed via a private `_lookup` seam) and is scheduled fire-and-forget
by `maybe_warm(host)`. So a host contributes a signal on the SECOND time it is seen (once the warm
has populated the cache) and never delays the first verdict. This is the same shape as
`llm_intent.py` (off-path, network-degrades-gracefully) with `ml_signal.py`'s weight discipline.

`.il` HAS NO RDAP SERVER — and that is the COMMON case, not an edge case (05-RESEARCH Pitfall 2).
`.il`, `.io` and `.de` are absent from the IANA RDAP bootstrap, so whodap raises `NotFoundError`
(a `WhodapError`) for them. For the Israeli audience this module is written for, "no signal, no
raise" is the norm: `_lookup` catches `whodap.errors.WhodapError` → `None`, and `warm` is TOTAL on
top of that, so a `.il` host — or a rate limit, a timeout, or malformed RDAP JSON — degrades to `[]`
without ever raising. The phishing-relevant suspicious TLDs (`xyz`/`top`/`click`/`link`/`live`) DO
have RDAP, so the young-domain signal still fires exactly where it matters most.

LIVE BY DEFAULT — suppressed only for the offline harness. `maybe_warm` warms in production by
default so URL-04 actually contributes; it is a no-op ONLY when `FRAUDSAFE_RDAP_DISABLED == "1"`,
read at CALL time exactly like `ml_signal.py:121`'s `FRAUDSAFE_ML_DISABLED` gate. The deterministic
eval harness SETS that flag so it stays byte-identical (cache-only `[]`, no warm, no thread) without
killing the feature in the shipped product.

GRACEFUL DEGRADATION (D-02) — `import whodap` is GUARDED behind an availability sentinel (mirrors
security.py's cryptography guard and ml_signal.py's onnxruntime guard): if whodap is absent the
module still imports and every entry point returns `[]`/`None`. engine wiring (05-07) does a plain
`from . import rdap_intel`, so this can never crash the verdict path.

Run:  py tests/test_rdap_intel.py   (the isolated `_lookup`/`_spawn` seams are mocked there — no real
network, no real threads).
"""
from __future__ import annotations

import os
import threading
import time
from datetime import datetime, timezone

from ..schema import Signal
from . import url_intel
from ._generated.calibration import CALIBRATION

# ---- guarded optional runtime import (D-02 — degrade, never crash the verdict path) ----
# Mirrors ml_signal.py:55-65 / security.py:27-32. RDAP domain-age is a bonus corroborator; if
# whodap is not installed the app still runs and every entry point short-circuits to []/None.
try:
    import whodap
    from whodap.errors import WhodapError
except ImportError:  # pragma: no cover - exercised only where whodap is absent; degrades to no signal
    whodap = None
    WhodapError = None

# ---- fitted, bounded, sub-critical fusion parameters (from the drift-gated SSOT) ----
# rdap_weight / rdap_young_days live under `fitted:` in detection-data/calibration.yaml (05-01), NOT
# as literals here (D-06). The import-time assert is the load-bearing URL-03 guarantee.
_RDAP_WEIGHT = CALIBRATION["rdap_weight"]        # sub-critical corroborator weight
_YOUNG_DAYS = CALIBRATION["rdap_young_days"]      # "young" = registered within this many days
assert _RDAP_WEIGHT < CALIBRATION["critical_weight"], \
    "rdap:young_domain must stay below the critical floor (URL-03/D-05: never DANGER alone)"

# ---- operational tunables (NOT fusion weights — a module constant is the right home) ----
RDAP_TIMEOUT = 4.0        # seconds; a hard per-lookup cap so a slow RDAP server can't tie up a warm
                          # thread (matches the CallScreener 4 s off-path budget). Off-path, but bounded.
_CACHE_TTL = 24 * 3600    # a registration date is effectively static; re-checking once a day is plenty
                          # and keeps one bad/slow host from being re-warmed on every request.

# Plain-language, bilingual reason (GATE-03) — never a raw score, never "rdap:" jargon, no digits.
_RDAP_REASON_EN = ("This website was registered only very recently — brand-new addresses like this "
                   "are a common sign of a scam.")
_RDAP_REASON_HE = ("האתר הזה נרשם רק לאחרונה — כתובות חדשות לגמרי כאלה הן סימן נפוץ להונאה.")

# ---- in-process state: a TTL cache + an in-flight dedup set (never per-request network) ----
_CACHE: dict[str, tuple[datetime | None, float]] = {}   # host -> (created_utc | None, cached_at_epoch)
_INFLIGHT: set[str] = set()                              # hosts with a warm in progress (thread-storm guard)


# ---- RDAP response traversal (isolated; only ever reached off-path via _lookup) ------------

def _parse_date(value: object) -> datetime | None:
    """Normalize an RDAP eventDate (a datetime or an ISO-ish string) to a tz-aware UTC datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        s = str(value).strip().replace(" ", "T", 1).replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _first_registration_event(resp: object) -> datetime | None:
    """The domain's registration date from the RDAP events array (eventAction == "registration")."""
    for ev in getattr(resp, "events", None) or []:
        if getattr(ev, "eventAction", "") == "registration":
            return _parse_date(getattr(ev, "eventDate", None))
    return None


def _split(host: str) -> tuple[str, str]:
    """('foo.xyz') -> ('foo', 'xyz'): the registrable second-level name and its TLD for whodap."""
    labels = url_intel._registrable(host.split(".")).split(".")
    if len(labels) < 2:
        return "", ""
    return ".".join(labels[:-1]), labels[-1]


# ---- the isolated network seam (mock THIS in tests — the _raw_call idiom) -------------------

def _lookup(host: str) -> datetime | None:
    """ISOLATED, hard-timed RDAP lookup — the single seam tests monkeypatch so no real network or
    threads run. whodap absent → None; a `.il`/`.io`/`.de` host, a rate limit, or malformed RDAP →
    `WhodapError` → None (the graceful "no signal" path). Never called on the hot path."""
    if whodap is None:
        return None
    import httpx  # lazy: the HTTP client is only ever needed here, off the critical path
    domain, tld = _split(host)
    if not domain or not tld:
        return None
    client = httpx.Client(timeout=RDAP_TIMEOUT)
    try:
        resp = whodap.lookup_domain(domain, tld, httpx_client=client)
        return _first_registration_event(resp)
    except WhodapError:                      # NotFoundError (.il/.io/.de), RateLimitError, bad status…
        return None
    finally:
        client.close()


# ---- off-path warm + scheduler + the CACHE-ONLY hot read -----------------------------------

def warm(host: str) -> None:
    """OFF-PATH: resolve a host's registration date via `_lookup` and populate the cache. TOTAL — a
    lookup failure (including a raised, non-WhodapError error) must never surface; the hot path just
    stays at `[]`. Frees the in-flight slot when done (success or failure)."""
    h = ""
    try:
        h = url_intel._host(host)
        if not h:
            return
        created = _lookup(h)                 # None for .il / no-RDAP / any WhodapError
        _CACHE[h] = (created, time.time())   # cache the answer, including a negative, for the TTL
    except Exception:
        pass                                 # off-path: degrade silently, never raise into a thread
    finally:
        _INFLIGHT.discard(host)
        if h and h != host:
            _INFLIGHT.discard(h)


def _spawn(host: str) -> None:
    """ISOLATED scheduler seam (mock THIS in tests): run `warm` in a daemon thread so it can never
    block, delay, or crash the request. Kept separate so tests assert scheduling without a real
    thread or network (the sanctioned `_raw_call` mock-seam idiom)."""
    threading.Thread(target=warm, args=(host,), daemon=True).start()


def _fresh(entry: tuple[datetime | None, float] | None) -> bool:
    return entry is not None and (time.time() - entry[1]) <= _CACHE_TTL


def maybe_warm(host: str) -> None:
    """DEFAULT-ON fire-and-forget scheduler. Warms in production so URL-04 actually contributes; a
    no-op ONLY when `FRAUDSAFE_RDAP_DISABLED == "1"` (read at CALL time, mirroring ml_signal.py:121).
    Dedups via the cache + an in-flight set so a host is warmed at most once at a time (thread-storm
    guard, T-05-06). Never awaited, never blocks — scheduling goes through the isolated `_spawn`."""
    if os.environ.get("FRAUDSAFE_RDAP_DISABLED") == "1":
        return                               # offline harness / rules-only pass: no warm, no thread
    try:
        h = url_intel._host(host)
    except Exception:
        return
    if not h or _fresh(_CACHE.get(h)) or h in _INFLIGHT:
        return                               # invalid, already fresh, or already being warmed
    _INFLIGHT.add(h)
    _spawn(h)


def cached_signal(host: str) -> list[Signal]:
    """CACHE-ONLY hot read: the one entry the verdict path calls. No network, no side effect, no
    thread — a pure read of the in-process cache. Returns a single sub-critical `rdap:young_domain`
    Signal iff the host is cached fresh with a registration date within `_YOUNG_DAYS`, else `[]`.
    TOTAL — any failure returns `[]`, so the hot path can never be broken by this layer."""
    try:
        h = url_intel._host(host)
        if not h:
            return []
        entry = _CACHE.get(h)
        if not _fresh(entry):
            return []                        # uncached or stale — nothing to say (warm will refresh)
        created, _cached_at = entry
        if created is None:
            return []                        # cached negative (.il / no-RDAP / lookup failed)
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - created).days
        if age_days > _YOUNG_DAYS:
            return []                        # old, established domain — no corroboration
        return [Signal(detector="rdap:young_domain", weight=round(_RDAP_WEIGHT, 3),
                       text_en=_RDAP_REASON_EN, text_he=_RDAP_REASON_HE)]
    except Exception:
        return []
