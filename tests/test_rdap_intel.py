"""RDAP domain-age signal tests — the URL-04 behaviors (Phase 5).

Proves the load-bearing properties of backend/detection/rdap_intel.py directly, so a regression is a
red build independent of the eval harness. Every test mocks the ISOLATED seams — `_lookup` (the
whodap network call) and `_spawn` (the daemon-thread scheduler) — so NO real network and NO real
threads ever run (the sanctioned `_raw_call` mock-seam idiom, CLAUDE.md Naming):

  (1) YOUNG gTLD FIRES        — a recently-registered .xyz host yields one sub-critical
                                rdap:young_domain Signal on the cache-only hot read.
  (2) OLD DOMAIN SILENT       — a 5-year-old registration date yields [].
  (3) .il NO-SIGNAL-NO-RAISE  — a WhodapError (no RDAP for .il/.io/.de) neither fires nor raises
                                (05-RESEARCH Pitfall 2 — the COMMON case for the Israeli audience).
  (4) TIMEOUT -> []           — any raised lookup (timeout) degrades to [] without raising.
  (5) SUB-CRITICAL            — rdap_weight < critical_weight AND the emitted signal fuses below
                                DANGER through the SHARED orchestrator.score seam (URL-03/D-05).
  (6) WARM ON BY DEFAULT      — maybe_warm schedules _spawn once for an uncached host by default.
  (7) SUPPRESSED WHEN DISABLED — FRAUDSAFE_RDAP_DISABLED=1 makes maybe_warm inert (no _spawn, no
                                cache change, no thread) — the offline-harness gate.

Run:  py tests/test_rdap_intel.py   (or via pytest)
"""
from __future__ import annotations

import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Throwaway data dir + no cloud key — the sanctioned test-isolation seam (importing orchestrator
# loads the adaptive model). rdap_intel itself never writes, but score() pulls in the full engine.
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-rdap-"))
os.environ.pop("ANTHROPIC_API_KEY", None)

from backend.detection import rdap_intel                        # noqa: E402
from backend.detection.orchestrator import score                # noqa: E402
from backend.detection._generated.calibration import CALIBRATION  # noqa: E402

# A real WhodapError subclass for the .il case (whodap is a pinned runtime dep, so it is present);
# stay robust if it is ever absent so the test file still imports.
try:
    from whodap.errors import NotFoundError as _NotFound       # noqa: E402  (a WhodapError subclass)
except Exception:  # pragma: no cover - whodap is pinned; this only guards a stripped env
    class _NotFound(Exception):
        pass


def _reset() -> None:
    """Clear the module's in-process cache + in-flight set so tests never contaminate each other."""
    rdap_intel._CACHE.clear()
    rdap_intel._INFLIGHT.clear()


def _recent(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


def test_young_gtld_fires():
    """(1) A young .xyz domain: warm() populates the cache, cached_signal() returns one signal."""
    _reset()
    host = "brand-new-login.xyz"
    orig = rdap_intel._lookup
    try:
        rdap_intel._lookup = lambda h: _recent(5)              # registered 5 days ago
        rdap_intel.warm(host)
        sigs = rdap_intel.cached_signal(host)
        assert len(sigs) == 1, f"a young gTLD must fire exactly one signal, got {sigs!r}"
        assert sigs[0].detector == "rdap:young_domain", f"wrong detector id: {sigs[0].detector!r}"
        assert sigs[0].weight == round(rdap_intel._RDAP_WEIGHT, 3), "weight must be the CALIBRATION rdap_weight"
        assert sigs[0].text_en and sigs[0].text_he, "must carry a bilingual plain-language reason"
        for t in (sigs[0].text_en, sigs[0].text_he):
            assert "rdap" not in t.lower() and not any(c.isdigit() for c in t), "no jargon / raw score in the reason"
    finally:
        rdap_intel._lookup = orig


def test_old_domain_no_signal():
    """(2) A 5-year-old registration date is not "young" -> cached_signal() returns []."""
    _reset()
    host = "established-bank.xyz"
    orig = rdap_intel._lookup
    try:
        rdap_intel._lookup = lambda h: _recent(5 * 365)
        rdap_intel.warm(host)
        assert rdap_intel.cached_signal(host) == [], "an old, established domain must not fire"
    finally:
        rdap_intel._lookup = orig


def test_il_no_signal_no_raise():
    """(3) A .il host has NO RDAP server -> _lookup raises WhodapError; warm() must NOT raise and
    cached_signal() must return [] (05-RESEARCH Pitfall 2 — the common Israeli case)."""
    _reset()
    host = "some-agency.co.il"
    orig = rdap_intel._lookup

    def _raise_not_found(h):
        raise _NotFound("no RDAP server in the IANA bootstrap for .il")

    try:
        rdap_intel._lookup = _raise_not_found
        rdap_intel.warm(host)                                  # MUST NOT raise (total off-path wrapper)
        assert rdap_intel.cached_signal(host) == [], "a .il host must yield no signal"
    finally:
        rdap_intel._lookup = orig


def test_timeout_returns_empty():
    """(4) A lookup timeout (any raised error) degrades to [] without raising."""
    _reset()
    host = "slow-rdap-server.xyz"
    orig = rdap_intel._lookup

    def _timeout(h):
        raise TimeoutError("RDAP lookup exceeded the hard timeout")

    try:
        rdap_intel._lookup = _timeout
        rdap_intel.warm(host)                                  # MUST NOT raise
        assert rdap_intel.cached_signal(host) == [], "a timeout must degrade to []"
    finally:
        rdap_intel._lookup = orig


def test_sub_critical():
    """(5) rdap_weight < critical_weight AND the emitted signal fuses below DANGER and is never
    critical, proven through the SHARED orchestrator.score seam (never a re-implemented noisy-OR)."""
    assert rdap_intel._RDAP_WEIGHT < CALIBRATION["critical_weight"], \
        "rdap:young_domain must stay below the critical floor (URL-03/D-05)"
    _reset()
    host = "young-but-bounded.xyz"
    orig = rdap_intel._lookup
    try:
        rdap_intel._lookup = lambda h: _recent(3)
        rdap_intel.warm(host)
        sigs = rdap_intel.cached_signal(host)
        assert len(sigs) == 1, "the young domain should fire so there is a signal to fuse"
        conf, critical = score(sigs)
        assert not critical, "rdap:young_domain must never count as a critical (>= critical_weight) signal"
        assert conf < CALIBRATION["danger_t"], \
            f"a lone rdap:young_domain fused to {conf} >= danger_t — it could floor DANGER alone"
    finally:
        rdap_intel._lookup = orig


def test_maybe_warm_on_by_default():
    """(6) With FRAUDSAFE_RDAP_DISABLED unset, maybe_warm schedules _spawn(host) exactly once for an
    uncached host — the live-by-default warm (URL-04 actually fires in prod). No real thread/network."""
    _reset()
    host = "fresh-default-on.xyz"
    calls: list[str] = []
    orig_spawn = rdap_intel._spawn
    orig_env = os.environ.get("FRAUDSAFE_RDAP_DISABLED")
    try:
        os.environ.pop("FRAUDSAFE_RDAP_DISABLED", None)        # default-ON: flag unset
        rdap_intel._spawn = lambda h: calls.append(h)          # record scheduling, spawn no thread
        rdap_intel.maybe_warm(host)
        assert calls == [host], f"maybe_warm must schedule _spawn once by default, got {calls!r}"
    finally:
        rdap_intel._spawn = orig_spawn
        if orig_env is None:
            os.environ.pop("FRAUDSAFE_RDAP_DISABLED", None)
        else:
            os.environ["FRAUDSAFE_RDAP_DISABLED"] = orig_env


def test_maybe_warm_suppressed_when_disabled():
    """(7) With FRAUDSAFE_RDAP_DISABLED=1, maybe_warm is fully inert: no _spawn, no cache change, no
    thread — the offline-harness gate (mirrors ml_signal.py:121's FRAUDSAFE_ML_DISABLED)."""
    _reset()
    host = "suppressed-when-disabled.xyz"
    calls: list[str] = []
    orig_spawn = rdap_intel._spawn
    orig_env = os.environ.get("FRAUDSAFE_RDAP_DISABLED")
    try:
        rdap_intel._spawn = lambda h: calls.append(h)
        os.environ["FRAUDSAFE_RDAP_DISABLED"] = "1"
        rdap_intel.maybe_warm(host)
        assert calls == [], "maybe_warm must be inert (no _spawn) when FRAUDSAFE_RDAP_DISABLED=1"
        assert host not in rdap_intel._CACHE, "disabled maybe_warm must not touch the cache"
        assert host not in rdap_intel._INFLIGHT, "disabled maybe_warm must not mark the host in-flight"
    finally:
        rdap_intel._spawn = orig_spawn
        if orig_env is None:
            os.environ.pop("FRAUDSAFE_RDAP_DISABLED", None)
        else:
            os.environ["FRAUDSAFE_RDAP_DISABLED"] = orig_env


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
