"""LEARN-03 device-keyed corroboration gate — the k=5 distinct-DEVICE spec.

This is the Wave-0 (RED-first) executable specification for Phase 7's re-key of
`adaptive.ingest_report` corroboration from "2 distinct MESSAGE hashes, specific
indicators bypass entirely" to "5 distinct salted DEVICE pseudonyms, ALL
indicator types gated, deduped per (device, indicator)" (D-04 / D-05).

Why a device-keyed gate (07-RESEARCH Pitfalls 1-3): the adaptive layer is LIVE
in production but runs on a PRISTINE model inside `tests/eval_harness.py`, so a
live weight move is NEVER checked against the FPR budget. k=5 + the existing
weight caps (MAX_WEIGHT / LEARN_RATE) are therefore the adaptive layer's ENTIRE
safety budget. These behaviors make that budget real:

  • 4 distinct devices reporting one generic indicator move NO weight; the 5th
    distinct device moves it (Pitfall 1 — corroboration is per DEVICE, not
    per message).
  • 5 reports of the same indicator from ONE device move NO weight — dedup by
    (device, indicator) collapses them to a single salted pseudonym (D-05).
  • A single report carrying a u:/w:/h:/p: SPECIFIC indicator moves NO weight —
    the single-report fast-path is closed; all types flow through the same gate
    (Pitfall 2).
  • The s: template/structure indicator (D-09 4th type) is emitted by
    `_indicators` and gated the same way — the same TEMPLATE from 5 distinct
    devices (each swapping the specific URL/number) moves the s: weight.
  • The confirmed-scam `/api/feedback` path threads the SAME device_id: one
    device's repeated feedback adds only ONE pseudonym and cannot fabricate the
    5th distinct reporter (T-07-18).

RED-first contract: against the current (un-rekeyed) engine every case here
FAILS — `ingest_report`/`ingest_feedback` do not accept the `device_id=` kwarg
yet and no `s:` indicator exists. Task 2 (salt + s:) and Task 3 (re-key +
device threading + RLock) turn it GREEN.

Isolation + dual-entry mirror `tests/test_review_export.py`: DATA_DIR set BEFORE
importing backend, ANTHROPIC_API_KEY popped (no live LLM), pristine per test via
the `eval_harness._reset_adaptive` idiom.

Run standalone:   py tests/test_corroboration.py
Or with pytest:   py -m pytest tests/test_corroboration.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

# Isolation seam — MUST run before importing the backend package (DATA_DIR is
# read at import time), and no stray API key can turn an analyze into a live LLM
# call. Mirrors tests/test_review_export.py:39-43 verbatim.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-corroboration-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import backend.detection.adaptive as adaptive           # noqa: E402


# ---- pristine-model helper (mirror eval_harness._reset_adaptive:62-74) -------
def _pristine() -> "adaptive.AdaptiveModel":
    """A fresh AdaptiveModel on an empty temp dir so each test starts with zero
    weights and an empty pending ledger. Rebinds the import-time-captured module
    globals (_DATA_DIR / _MODEL_FILE) exactly like eval_harness does, then
    constructs a new model (its _load finds no file → pristine)."""
    d = Path(tempfile.mkdtemp(prefix="fraudsafe-corroboration-model-"))
    adaptive._DATA_DIR = d
    adaptive._MODEL_FILE = d / "adaptive_model.json"
    return adaptive.AdaptiveModel()


# ---- indicators derived the SAME way production does (via _indicators) -------
# A distinctive, rare GENERIC token (t:) that a pristine model has never seen in
# benign traffic, so it is a clean corroboration target.
GEN_TEXT = "flumberzax reward voucher claim inside"
# A message whose only strong artifact is a SPECIFIC URL host (u:) — the
# single-report fast-path used to promote this at once (the poisoning gap).
SPEC_TEXT = "urgent pay now at http://evil-flimscam.top to avoid penalty"
# A campaign TEMPLATE whose specifics (the URL) vary per report but whose
# structure is stable — the s: indicator must be identical across the variants.
TPL = "your parcel is held pending a customs fee, settle it at {url} to release"


def _generic_ind() -> str:
    for i in adaptive._indicators(GEN_TEXT):
        if i == "t:flumberzax":
            return i
    raise AssertionError("expected a t:flumberzax generic indicator from _indicators")


def _specific_ind() -> str:
    for i in adaptive._indicators(SPEC_TEXT):
        if i.startswith("u:"):
            return i
    raise AssertionError("expected a u: specific indicator from _indicators")


def _template_ind(url: str) -> str:
    for i in adaptive._indicators(TPL.format(url=url)):
        if i.startswith("s:"):
            return i
    raise AssertionError("expected an s: template/structure indicator from _indicators")


# ---- the k=5 distinct-device behaviors --------------------------------------
def test_five_distinct_devices_move():
    """4 distinct devices → no move; the 5th distinct device → move (D-04)."""
    m = _pristine()
    ind = _generic_ind()
    # Non-vacuity guard: a pristine model has this weight at exactly 0.0.
    assert m.weights.get(ind, 0.0) == 0.0, "pristine model must start with the target weight at 0.0"
    for i in range(4):
        m.ingest_report(GEN_TEXT, device_id="dev-%d" % i)
    assert m.weights.get(ind, 0.0) == 0.0, "4 distinct devices must NOT move a generic weight"
    m.ingest_report(GEN_TEXT, device_id="dev-4")          # the 5th DISTINCT device
    assert m.weights.get(ind, 0.0) > 0.0, "the 5th distinct device must move the weight"


def test_one_device_no_move():
    """5 reports from ONE device → no move; dedup by (device, indicator) (D-05)."""
    m = _pristine()
    ind = _generic_ind()
    for _ in range(5):
        m.ingest_report(GEN_TEXT, device_id="the-only-device")
    assert m.weights.get(ind, 0.0) == 0.0, \
        "5 reports from one device must NOT move a weight — one device is one pseudonym"


def test_specific_indicator_gated():
    """A single u:/w:/h:/p: report → no move (fast-path closed); 5 distinct → move."""
    m = _pristine()
    ind = _specific_ind()
    assert m.weights.get(ind, 0.0) == 0.0, "pristine model must start with the specific weight at 0.0"
    m.ingest_report(SPEC_TEXT, device_id="solo-device")   # one report of a specific indicator
    assert m.weights.get(ind, 0.0) == 0.0, \
        "a single report of a u: indicator must NOT move a weight (the fast-path is gone)"
    for i in range(5):                                    # 5 distinct devices of the SAME url
        m.ingest_report(SPEC_TEXT, device_id="specdev-%d" % i)
    assert m.weights.get(ind, 0.0) > 0.0, \
        "5 distinct devices reporting a specific indicator must promote it (gated, not disabled)"


def test_template_indicator_gated():
    """The s: template/structure indicator is emitted AND gated at k=5."""
    m = _pristine()
    # The s: hash is stable when only the specifics change (URL host here).
    seed = _template_ind("http://seed-a.example")
    assert seed == _template_ind("http://other-b.example"), \
        "the s: template hash must be identical when only the URL varies"
    assert m.weights.get(seed, 0.0) == 0.0, "pristine model must start with the s: weight at 0.0"
    urls = ["http://a.co", "http://b.co", "http://c.co", "http://d.co", "http://e.co"]
    for i, url in enumerate(urls):                        # same TEMPLATE, 5 distinct devices
        m.ingest_report(TPL.format(url=url), device_id="tpldev-%d" % i)
    assert m.weights.get(seed, 0.0) > 0.0, \
        "the same template from 5 distinct devices must move the s: weight"


def test_feedback_path_one_pseudonym():
    """The confirmed-scam /api/feedback path threads the SAME device_id: one
    device's repeated feedback cannot fabricate the 5th distinct pseudonym."""
    m = _pristine()
    ind = _generic_ind()
    for i in range(4):                                    # 4 distinct devices report
        m.ingest_report(GEN_TEXT, device_id="dev-%d" % i)
    assert m.weights.get(ind, 0.0) == 0.0, "4 distinct report devices must not promote"
    for _ in range(5):                                    # one already-counted device spams feedback
        m.ingest_feedback(GEN_TEXT, was_fine=False, device_id="dev-0")
    assert m.weights.get(ind, 0.0) == 0.0, \
        "repeated confirmed-scam feedback from an already-counted device cannot fabricate a 5th pseudonym"
    m.ingest_feedback(GEN_TEXT, was_fine=False, device_id="dev-4")   # a genuinely distinct 5th device
    assert m.weights.get(ind, 0.0) > 0.0, \
        "a genuinely distinct 5th device's confirmed-scam feedback reaches k=5 and promotes"


def test_legacy_pending_discarded_on_load():
    """M-01: legacy pre-LEARN-03 `pending` entries (12-hex message hashes) are dropped
    on load, so a stale message-hash can never count as a distinct DEVICE pseudonym and
    silently lower the effective k=5 bar. Well-formed 16-hex device pseudonyms survive."""
    import json
    from backend import security
    d = Path(tempfile.mkdtemp(prefix="fraudsafe-legacy-pending-"))
    adaptive._DATA_DIR = d
    adaptive._MODEL_FILE = d / "adaptive_model.json"
    legacy = "0123456789ab"           # 12-hex — an old sha256(text)[:12] MESSAGE hash
    valid = "0123456789abcdef"        # 16-hex — a real salted DEVICE pseudonym
    payload = json.dumps({"pending": {
        "t:zephyrquux": [legacy],     # ONLY a legacy vote — must be dropped whole
        "t:keepme": [valid],          # a valid in-flight device vote — must survive
    }}).encode("utf-8")
    adaptive._MODEL_FILE.write_bytes(security.encrypt(payload))

    m = adaptive.AdaptiveModel()      # _load runs the shape-based migration filter
    assert "t:zephyrquux" not in m.pending, \
        "an indicator whose only pending vote is a legacy message-hash must be dropped"
    assert m.pending.get("t:keepme") == [valid], \
        "a well-formed 16-hex device pseudonym must survive load (filter is shape-based, not a wipe)"

    # Behavioral: the discarded legacy vote gives NO head-start. Were it still counted,
    # 4 fresh distinct devices + the legacy hash would reach k=5 and promote; with the
    # legacy vote dropped, a full 5 genuinely-distinct devices is required.
    txt = "zephyrquux discount voucher claim inside"
    for i in range(4):
        m.ingest_report(txt, device_id="post-load-dev-%d" % i)
    assert "t:zephyrquux" not in m.weights, \
        "4 distinct devices after dropping the legacy vote must NOT promote (bar not lowered)"
    m.ingest_report(txt, device_id="post-load-dev-4")
    assert "t:zephyrquux" in m.weights, "the 5th genuinely-distinct device promotes (non-vacuity)"


# ---- dual entry (run() for standalone, def test_* for pytest) ---------------
def run() -> int:
    tests = [
        test_five_distinct_devices_move,
        test_one_device_no_move,
        test_specific_indicator_gated,
        test_template_indicator_gated,
        test_feedback_path_one_pseudonym,
        test_legacy_pending_discarded_on_load,
    ]
    failures = 0
    for t in tests:
        try:
            t()
            print("  ok    %s" % t.__name__)
        except Exception as e:                            # RED-state: kwarg/s: absent → error → fail
            failures += 1
            print("  FAIL  %s -> %r" % (t.__name__, e))
    print("%d/%d passed" % (len(tests) - failures, len(tests)))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(run())
