"""Feed-hit signal tests — the URL-02 never-block + URL-03 sub-critical contract (Phase 5).

Proves the load-bearing properties of backend/detection/feed_intel.py directly, so a regression is a
red build independent of the eval harness. The twin of tests/test_ml_signal.py — a feed hit is the
same shape of object as ml:scam_prob (a bounded, sub-critical, CALIBRATION-fitted Signal):

  (1) SUB-CRITICAL (URL-03/D-05) — _FEED_WEIGHT < critical_weight (import assert) AND a lone fresh
                                   feed hit fuses through the SHARED orchestrator.score seam to at
                                   most CAUTION (never DANGER, never critical).
  (2) DECAY (D-06)               — exponential half-life off dateadded: full when fresh, half at the
                                   half-life, a quarter at twice it, zero past max-age.
  (3) SHARED-HOST CAP + ALLOWLIST (D-07) — a hit on a shortener/CDN/shared host is capped below
                                   caution (SAFE alone); a hit on a high-trust allowlisted host is
                                   suppressed entirely (signal() returns []).
  (4) CORROBORATION             — a feed hit PLUS a corroborating critical rule signal still floors
                                   DANGER (the intended escalation is not blunted).
  (5) NEVER-BLOCK (URL-02)      — with builtins.open and httpx.get forced to raise, a cached-URL
                                   lookup still returns the Signal: signal() reads the in-memory
                                   FEEDS singleton ONLY — no file read, no network on the verdict path.

All fusion assertions go through orchestrator.score (the public fit/serve seam) — never a local
re-implementation of the noisy-OR. Test state is injected by assigning FEEDS.cache and restored in a
finally (the test_ml_signal _SESS snapshot idiom).

Run:  py tests/test_feed_intel.py   (or via pytest)
"""
from __future__ import annotations

import builtins
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Throwaway data dir + no cloud key — the sanctioned test-isolation seam (analyze() writes the
# adaptive model). The real orchestrator is imported so fusion goes through the live score() seam.
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-feed-"))
os.environ.pop("ANTHROPIC_API_KEY", None)

from backend.feeds import FEEDS                                       # noqa: E402
from backend.detection import feed_intel                             # noqa: E402
from backend.detection.orchestrator import score                     # noqa: E402
from backend.detection._generated.calibration import CALIBRATION     # noqa: E402
from backend.schema import Signal                                    # noqa: E402

# A plain host that is neither a shortener/CDN/shared host nor allowlisted (.example is RFC-2606
# reserved). Used wherever the test needs a full-weight (uncapped, unsuppressed) feed hit.
_BAD_URL = "http://malware-drop.example/landing"


def test_sub_critical():
    """(URL-03/D-05) The import assert holds AND a lone fresh feed hit fuses to at most CAUTION —
    feed-alone DANGER is impossible by construction (feed_weight < critical_weight)."""
    assert feed_intel._FEED_WEIGHT < CALIBRATION["critical_weight"], \
        "feed_weight must stay below the critical floor (URL-03: never DANGER alone)"
    snap = FEEDS.cache
    try:
        FEEDS.cache = {feed_intel._url_hash(_BAD_URL): time.time()}
        sigs = feed_intel.signal(f"urgent, confirm your account here {_BAD_URL}")
        assert len(sigs) == 1, f"a fresh cache hit should emit exactly one Signal, got {sigs!r}"
        assert sigs[0].detector == "feed:urlhaus", f"unexpected detector {sigs[0].detector!r}"
        conf, critical = score(sigs)
        assert not critical, "a lone feed hit must never count as a critical (>= critical_weight) signal"
        assert conf < CALIBRATION["danger_t"], \
            f"a lone feed hit fused to {conf} >= danger_t — it could floor DANGER alone"
    finally:
        FEEDS.cache = snap


def test_decay():
    """(D-06) Exponential half-life decay: 1.0 fresh, 0.5 at the half-life, 0.25 at twice it,
    0.0 once at/past max-age."""
    hl = CALIBRATION["feed_half_life_days"]
    mx = CALIBRATION["feed_max_age_days"]
    assert feed_intel._decay(0.0) == 1.0
    assert abs(feed_intel._decay(hl) - 0.5) <= 0.01, "weight must halve at the half-life"
    assert abs(feed_intel._decay(2 * hl) - 0.25) <= 0.01, "weight must quarter at twice the half-life"
    assert feed_intel._decay(mx) == 0.0, "weight must be zero at/past max-age"


def test_sharedhost_and_allowlist():
    """(D-07) A shortener/CDN/shared-host hit is capped below caution (SAFE alone); a hit on a
    high-trust allowlisted host is suppressed entirely."""
    snap = FEEDS.cache
    try:
        # Shared host (bit.ly) — discounted by feed_sharedhost_cap, SAFE alone.
        shared_url = "http://bit.ly/abc123"
        FEEDS.cache = {feed_intel._url_hash(shared_url): time.time()}
        sigs = feed_intel.signal(f"see {shared_url}")
        assert len(sigs) == 1, "a shared-host hit still emits a (capped) signal"
        conf, critical = score(sigs)
        assert not critical
        assert conf < CALIBRATION["caution_t"], \
            f"a shared-host hit fused to {conf} >= caution_t — the cap did not hold it SAFE alone"

        # Allowlisted host (google.com) — suppressed entirely, even though it is in the cache.
        allow_url = "http://google.com/search?q=x"
        FEEDS.cache = {feed_intel._url_hash(allow_url): time.time()}
        assert feed_intel.signal(f"visit {allow_url}") == [], \
            "a cached hit on a high-trust allowlisted host must be suppressed entirely"
    finally:
        FEEDS.cache = snap


def test_corroborated_escalates():
    """A feed hit PLUS a corroborating critical rule signal still floors DANGER — the sub-critical
    bound holds the feed hit alone, but it never blunts a genuine critical escalation."""
    snap = FEEDS.cache
    try:
        FEEDS.cache = {feed_intel._url_hash(_BAD_URL): time.time()}
        feed_sigs = feed_intel.signal(f"click {_BAD_URL} to keep your account")
        assert feed_sigs, "the fresh cache hit should fire"
        otp = Signal(detector="payment:otp", weight=0.5,
                     text_en="asks you to share a one-time security code",
                     text_he="מבקש ממך לשתף קוד אימות חד-פעמי")
        conf, critical = score(feed_sigs + [otp])
        assert critical, "a corroborating critical rule signal must still floor DANGER"
    finally:
        FEEDS.cache = snap


def test_never_block():
    """(URL-02) signal() reads the in-memory FEEDS singleton ONLY. With builtins.open and (if
    importable) httpx.get forced to raise, a cached-URL lookup still returns the Signal — proving no
    file read and no network call sits on the verdict path."""
    try:
        import httpx
    except Exception:
        httpx = None
    snap = FEEDS.cache
    orig_open = builtins.open
    orig_httpx_get = httpx.get if httpx is not None else None
    try:
        FEEDS.cache = {feed_intel._url_hash(_BAD_URL): time.time()}

        def _boom(*a, **k):
            raise RuntimeError("no file read / no network on the verdict path")

        builtins.open = _boom
        if httpx is not None:
            httpx.get = _boom
        sigs = feed_intel.signal(f"tap {_BAD_URL} now")
        assert sigs and sigs[0].detector == "feed:urlhaus", \
            "signal() must still read the in-memory cache with I/O blocked (URL-02 never-block)"
    finally:
        builtins.open = orig_open
        if httpx is not None and orig_httpx_get is not None:
            httpx.get = orig_httpx_get
        FEEDS.cache = snap


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    failed = 0
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    for name, fn in tests:
        try:
            fn()
            print(f"  ok    {name}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL  {name}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
