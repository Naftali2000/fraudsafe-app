"""FEEDBACK-01 alert-feedback invariants — the D-14 no-auto-learn proof.

Run standalone (no pytest needed):   py tests/test_alert_feedback.py
Or with pytest:                      py -m pytest tests/test_alert_feedback.py

Per-alert feedback (03.1-08) is the ingress that lets real beta corrections grow
the corpus WITHOUT ever auto-moving the shipping model. `POST /api/alert-feedback`
is deliberately DISTINCT from `/api/feedback` (which drives the active-learning
path that moves adaptive weights). This suite holds the boundary with tests, not
promises:

  • ADAPTIVE-UNTOUCHED — driving the REAL endpoint (which fuses a suggestion via
    orchestrator.analyze — the path whose ambient observe() would otherwise move a
    weight and rewrite adaptive_model.json) leaves the adaptive model byte-for-byte
    identical (in-memory state AND the on-disk file). A bare analyze() is shown to
    move that state, so the byte-identical result is the snapshot/restore working,
    not a vacuous no-op (the 03-02 pattern);
  • ENQUEUE-ONLY — the correction lands in the ENCRYPTED review queue as
    review_status="pending" carrying the user_assertion, and never in the eval
    corpus (the human-confirm gate is the poisoning defense — CALIB-05);
  • PER-ITEM CONSENT (D-14) — the explicit submit tap IS the consent: a device
    with has_training_consent OFF still enqueues when a user_assertion is present,
    while a PASSIVE capture without it stays refused and the CAPTURE_LIMITER DoS cap
    is kept even under per-item consent;
  • PII-SCRUB — a recipient greeting name is scrubbed on the stored record while
    the scammer's URL artifact survives (D-05.4);
  • NO AUTO-LEARN — the endpoint + the review_capture substrate never call an
    adaptive learning method (ingest_feedback / ingest_report).

Plain-assert, dual-entry (run() + def test_*) following the test_capture_queue.py idiom.
"""
from __future__ import annotations

import copy
import inspect
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

# Isolation seam — MUST run before importing backend.* (FRAUDSAFE_DATA_DIR is read
# at import time, incl. adaptive._MODEL_FILE), and no stray API key can turn an
# analyze into a live LLM call.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-alertfb-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import store                                # noqa: E402
from backend.detection import review_capture             # noqa: E402
from backend.detection import adaptive                   # noqa: E402
from backend.detection import orchestrator               # noqa: E402
from backend.schema import AnalyzeRequest, AlertFeedbackRequest  # noqa: E402
from backend.main import alert_feedback                  # noqa: E402
from tests.corpus import all_cases                       # noqa: E402

_SUGGEST = {"fraud_family": "advance_fee_419", "risk_level": "danger"}
# A fake FastAPI Request — _auth only reads request.client when x_device_id is
# falsy (it isn't here), but give it a client so nothing can NPE.
_REQ = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))

# The persisted adaptive fields (mirrors AdaptiveModel._save/_load) — the whole
# learned state a stray ingest_*/observe would show up in.
_FIELDS = ("weights", "pending", "vocab", "benign_vocab", "campaigns",
           "reports_seen", "false_positives", "messages_observed")


def _snap(m) -> dict:
    return {f: copy.deepcopy(getattr(m, f)) for f in _FIELDS}


def _model_bytes():
    return adaptive._MODEL_FILE.read_bytes() if adaptive._MODEL_FILE.exists() else None


def _endpoint(dev: dict, correction: str, content: str,
              note: str | None = None, verdict_id: str = "vtest") -> dict:
    """Drive the real POST /api/alert-feedback handler for a registered device."""
    req = AlertFeedbackRequest(verdict_id=verdict_id, correction=correction,
                               content=content, note=note)
    return alert_feedback(req, _REQ, dev["device_id"], dev["token"])


def _last_for(device_id: str) -> dict:
    return [r for r in store.read_review_queue() if r.get("device_id") == device_id][-1]


# ---- the invariants --------------------------------------------------------
def check_adaptive_untouched_via_endpoint(fails: list[str]) -> None:
    # D-14 hard boundary: submitting a correction must NOT move the shipping model.
    m = adaptive.MODEL
    dev = store.register_device("fb-adaptive")
    content = ("Claim your PRIZE! You have WON a cash award. Pay the release fee "
               "now at http://prize-fee-claim.example or call 0906 111 2222 to claim.")
    # Non-vacuity guard: a BARE analyze() DOES move observe state (messages_observed),
    # so a byte-identical result after the endpoint proves the restore, not a no-op.
    before_mo = m.messages_observed
    orchestrator.analyze(AnalyzeRequest(channel="text", content=content))
    if m.messages_observed == before_mo:
        fails.append("bare analyze did not move observe state — the untouched proof would be vacuous")
    # The REAL endpoint (which fuses a suggestion via orchestrator.analyze) must
    # leave the adaptive model byte-identical: in-memory state AND the on-disk file.
    snap, fbytes = _snap(m), _model_bytes()
    _endpoint(dev, "scam", content, note="it really looked like a prize")
    if _snap(m) != snap:
        fails.append("POST /api/alert-feedback moved adaptive in-memory state (D-14 violated)")
    if _model_bytes() != fbytes:
        fails.append("POST /api/alert-feedback rewrote adaptive_model.json (D-14 violated)")


def check_enqueue_only_carries_user_assertion(fails: list[str]) -> None:
    dev = store.register_device("fb-enqueue")
    canary = "alertfb-canary-not-in-corpus-9x7z"
    before = len(store.read_review_queue())
    _endpoint(dev, "scam", f"Urgent: verify your account at http://{canary}.example now",
              note="disagreeing with the verdict")
    q = store.read_review_queue()
    if len(q) != before + 1:
        fails.append("alert-feedback did not enqueue exactly one review record")
        return
    rec = q[-1]
    if rec.get("review_status") != "pending":
        fails.append("alert-feedback record is not review_status=pending")
    ua = rec.get("user_assertion") or {}
    if ua.get("correction") != "scam" or ua.get("note") != "disagreeing with the verdict":
        fails.append("alert-feedback record does not carry the user_assertion (correction + note)")
    if "engine_suggestion" not in rec:
        fails.append("alert-feedback record dropped the engine_suggestion (reviewer context)")
    # The poisoning boundary: a crafted correction must NEVER appear in the eval corpus.
    corpus_text = " ".join(c["text"] for c in all_cases())
    if canary in corpus_text:
        fails.append("alert-feedback content leaked into tests/corpus.all_cases() (corpus poisoned)")


def check_per_item_consent(fails: list[str]) -> None:
    # The submit tap IS the consent (D-14): a user_assertion enqueues even with the
    # standing consent flag OFF, while a PASSIVE capture stays refused.
    if store.has_training_consent("dev_tap_consent"):
        fails.append("test setup error: dev_tap_consent should have NO standing consent")
    before = len(store.read_review_queue())
    ok = review_capture.enqueue("dev_tap_consent", "http://x.example claim your prize now",
                                _SUGGEST, "text", "en",
                                user_assertion={"correction": "scam", "note": None})
    if not (ok and len(store.read_review_queue()) == before + 1):
        fails.append("per-item consent (user_assertion) did not enqueue with standing consent OFF")
    before2 = len(store.read_review_queue())
    passive = review_capture.enqueue("dev_tap_consent", "http://y.example", _SUGGEST, "text", "en")
    if passive is not False or len(store.read_review_queue()) != before2:
        fails.append("a PASSIVE capture (no user_assertion) without consent was not refused")
    # The DoS cap is KEPT even under per-item consent: a flood still gets throttled.
    results = [review_capture.enqueue("dev_tap_flood", f"flood {i} http://f{i}.example",
                                      _SUGGEST, "text", "en",
                                      user_assertion={"correction": "scam", "note": None})
               for i in range(30)]
    trues = results.count(True)
    if trues != 6 or False not in results:
        fails.append(f"CAPTURE_LIMITER did not throttle a per-item-consent flood (accepted {trues}, expected 6)")


def check_pii_scrub(fails: list[str]) -> None:
    dev = store.register_device("fb-scrub")
    # PII in BOTH the message content AND the recipient-authored free-text note is
    # scrubbed before persist (D-05.4 / HI-02); the scammer's URL artifact survives.
    _endpoint(dev, "scam",
              "Hi Sarah Cohen, your parcel is held: pay the fee at http://scam-scrub.tld now",
              note="Hi David Levy, I recognise this sender")
    rec = _last_for(dev["device_id"])
    body = rec["content"]
    if "scam-scrub.tld" not in body:
        fails.append("PII scrub removed the scam URL artifact (scam-scrub.tld must survive)")
    if "Sarah Cohen" in body:
        fails.append("PII scrub left the recipient greeting name (Sarah Cohen) in the stored record")
    note = (rec.get("user_assertion") or {}).get("note") or ""
    if "David Levy" in note:
        fails.append("PII scrub left a recipient name in the stored user_assertion note (HI-02)")
    if "[name]" not in note:
        fails.append("PII scrub did not run over the user_assertion note (expected [name] placeholder)")


def check_no_adaptive_learning_calls(fails: list[str]) -> None:
    # Source-level proof of the D-14 boundary: neither the endpoint nor the
    # review_capture substrate ever drives the adaptive learning methods.
    endpoint_src = inspect.getsource(alert_feedback)
    if ".ingest_feedback(" in endpoint_src or ".ingest_report(" in endpoint_src or "ADAPTIVE" in endpoint_src:
        fails.append("the /api/alert-feedback handler drives the adaptive model (D-14 boundary)")
    rc_src = inspect.getsource(review_capture)
    if ".ingest_feedback(" in rc_src or ".ingest_report(" in rc_src:
        fails.append("review_capture calls an adaptive learning method (D-14 boundary)")


# ---- runner ----------------------------------------------------------------
CHECKS = [
    ("adaptive byte-identical after the endpoint (D-14)", check_adaptive_untouched_via_endpoint),
    ("enqueue-only, carries the user_assertion, not in corpus", check_enqueue_only_carries_user_assertion),
    ("per-item consent (tap) + DoS cap kept", check_per_item_consent),
    ("capture-time PII scrub (name out, url kept)", check_pii_scrub),
    ("endpoint/substrate never auto-learn", check_no_adaptive_learning_calls),
]


def run() -> int:
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        check(fails)
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print("  x " + f)
        return 1
    print(f"\nAlert-feedback invariants OK - {len(CHECKS)} checks (FEEDBACK-01 / D-14 no-auto-learn).")
    return 0


# pytest entry points
def test_adaptive_untouched_via_endpoint():
    f: list[str] = []
    check_adaptive_untouched_via_endpoint(f)
    assert f == []


def test_enqueue_only_carries_user_assertion():
    f: list[str] = []
    check_enqueue_only_carries_user_assertion(f)
    assert f == []


def test_per_item_consent():
    f: list[str] = []
    check_per_item_consent(f)
    assert f == []


def test_pii_scrub():
    f: list[str] = []
    check_pii_scrub(f)
    assert f == []


def test_no_adaptive_learning_calls():
    f: list[str] = []
    check_no_adaptive_learning_calls(f)
    assert f == []


if __name__ == "__main__":
    sys.exit(run())
