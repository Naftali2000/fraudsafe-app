"""LEARN-01 capture-substrate invariants — the anti-poisoning proof.

Run standalone (no pytest needed):   py tests/test_capture_queue.py
Or with pytest:                      py -m pytest tests/test_capture_queue.py

The capture path (03-02) grows the corpus from beta traffic, so its whole value
rests on a few invariants that a test — not a promise — must hold:

  • a consented, rate-limited capture lands in the ENCRYPTED review queue as
    review_status="pending" — never in the eval corpus, never in an adaptive
    weight (the human review gate is the poisoning defense, D-05/D-06);
  • consent is a real gate (off => nothing captured) and the flood cap is a real
    DoS defense (a tight loop starts getting refused);
  • the engine verdict rides along only as a SUGGESTION — a pending record carries
    no human-confirmed label (CALIB-05);
  • recipient-side PII is scrubbed at capture while the scam artifact survives
    (D-05.4).

Plain-assert, dual-entry (run() + def test_*) following the test_compiler.py idiom.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

# Isolation seam — MUST run before importing backend.store (DATA_DIR is read at
# import time), and no stray API key can turn an analyze into a live LLM call.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-capture-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Phase 8 (BACKEND-01): this suite exercises REAL store operations, which are now
# Postgres-backed. It skips loudly without FRAUDSAFE_DATABASE_URL; CI always sets one.
import dbtest  # noqa: E402

from backend import store                          # noqa: E402
from backend.detection import review_capture       # noqa: E402
from backend.detection import adaptive             # noqa: E402
from tests.corpus import all_cases                 # noqa: E402

_SUGGEST = {"fraud_family": "smishing_delivery", "risk_level": "caution"}


def _last_for(device_id: str) -> dict:
    return [r for r in store.read_review_queue() if r.get("device_id") == device_id][-1]


# ---- the invariants --------------------------------------------------------
def check_pending_lands_in_queue(fails: list[str]) -> None:
    store.set_training_consent("dev_pending", True)
    before = len(store.read_review_queue())
    ok = review_capture.enqueue(
        "dev_pending", "Track your parcel http://queue-canary-a1.example pay the fee",
        _SUGGEST, "text", "en")
    q = store.read_review_queue()
    if not (ok and len(q) == before + 1 and q[-1]["review_status"] == "pending"):
        fails.append("a consented capture did not land as a pending review-queue record")


def check_capture_is_not_corpus(fails: list[str]) -> None:
    # The poisoning boundary: a crafted capture must NEVER appear in the eval
    # corpus. Export to corpus is a deliberate, human-confirmed step (03-05).
    canary = "queue-canary-not-in-corpus-7q2z"
    store.set_training_consent("dev_corpus", True)
    review_capture.enqueue(
        "dev_corpus", f"Urgent: verify your account at http://{canary}.example now",
        _SUGGEST, "text", "en")
    corpus_text = " ".join(c["text"] for c in all_cases())
    if canary in corpus_text:
        fails.append("captured text leaked into tests/corpus.all_cases() (corpus poisoned)")
    if not any(canary in r.get("content", "") for r in store.read_review_queue()):
        fails.append("captured canary is not on the review queue (capture was a no-op)")


def check_no_adaptive_weight_moves(fails: list[str]) -> None:
    # No report auto-moves a weight (D-06): the runtime learner is left untouched.
    # Snapshot the whole learned state, capture a scam-shaped message, assert the
    # adaptive model is byte-for-byte identical (an errant ingest_* would show up
    # in reports_seen / pending / vocab / false_positives / messages_observed).
    store.set_training_consent("dev_weights", True)
    m = adaptive.MODEL
    snap = (dict(m.weights), dict(m.pending), dict(m.vocab),
            m.reports_seen, m.false_positives, m.messages_observed)
    review_capture.enqueue(
        "dev_weights",
        "Claim your airdrop, connect your wallet 0xdeadbeef1234 now: http://drainer-x.example",
        _SUGGEST, "social", "en")
    after = (dict(m.weights), dict(m.pending), dict(m.vocab),
             m.reports_seen, m.false_positives, m.messages_observed)
    if snap != after:
        fails.append("enqueue moved adaptive model state — a capture must not touch a weight (D-06)")


def check_consent_gate(fails: list[str]) -> None:
    before = len(store.read_review_queue())
    ok = review_capture.enqueue(
        "dev_noconsent", "no consent given http://x.example", _SUGGEST, "text", "en")
    if ok is not False or len(store.read_review_queue()) != before:
        fails.append("a capture without consent was not refused")


def check_rate_limit(fails: list[str]) -> None:
    store.set_training_consent("dev_flood", True)
    results = [review_capture.enqueue(
        "dev_flood", f"flood {i} http://f{i}.example", _SUGGEST, "text", "en")
        for i in range(30)]
    trues = results.count(True)
    if trues != 6 or False not in results:
        fails.append(f"CAPTURE_LIMITER did not throttle a flood (accepted {trues}, expected 6)")


def check_suggestion_only(fails: list[str]) -> None:
    store.set_training_consent("dev_suggest", True)
    review_capture.enqueue(
        "dev_suggest", "your parcel fee is due http://sugg.example",
        {"fraud_family": "smishing_delivery", "risk_level": "danger"}, "text", "en")
    rec = _last_for("dev_suggest")
    if rec.get("engine_suggestion", {}).get("family") != "smishing_delivery":
        fails.append("engine suggestion missing/incorrect on the pending record")
    if "label" in rec:
        fails.append("a pending record must carry NO human-confirmed label (suggestion-only, CALIB-05)")


def check_capture_time_pii_scrub(fails: list[str]) -> None:
    store.set_training_consent("dev_scrub", True)
    review_capture.enqueue(
        "dev_scrub",
        "Hi David Levy, your parcel is held: pay the fee at http://scam.tld now",
        _SUGGEST, "text", "en")
    body = _last_for("dev_scrub")["content"]
    if "scam.tld" not in body:
        fails.append("capture-time scrub removed the scam artifact (scam.tld must survive)")
    if "David Levy" in body:
        fails.append("capture-time scrub left recipient PII (David Levy) in the record")


def check_otp_scrub(fails: list[str]) -> None:
    # F4: a short OTP/2FA code is the recipient's own secret — the notification
    # listener forwards exactly these messages — and must be redacted from the
    # captured body, while the scammer's phone and URL (the detection signal)
    # survive the SAME scrub. A 6-digit code is below _LONGNUM_RE's 13-digit floor,
    # so before F4 it leaked into the review queue verbatim.
    store.set_training_consent("dev_otp", True)
    review_capture.enqueue(
        "dev_otp",
        "Your verification code is 483920. If this wasn't you, call 08-123-4567 "
        "or visit http://secure-bank-verify.tld to secure your account.",
        _SUGGEST, "text", "en")
    body = _last_for("dev_otp")["content"]
    if "483920" in body:
        fails.append("6-digit OTP (483920) survived the capture scrub (F4)")
    if "08-123-4567" not in body:
        fails.append("F4 scrub wrongly removed the scam phone number (must survive as artifact)")
    if "http://secure-bank-verify.tld" not in body:
        fails.append("F4 scrub wrongly removed the scam URL (must survive as artifact)")


# ---- runner ----------------------------------------------------------------
CHECKS = [
    ("consented capture lands as pending", check_pending_lands_in_queue),
    ("captured text is NOT in the corpus", check_capture_is_not_corpus),
    ("no adaptive weight moves (D-06)", check_no_adaptive_weight_moves),
    ("consent gate refuses capture", check_consent_gate),
    ("rate-limit throttles a flood", check_rate_limit),
    ("engine verdict is a suggestion only", check_suggestion_only),
    ("capture-time PII scrub", check_capture_time_pii_scrub),
    ("OTP/short-code scrub (F4)", check_otp_scrub),
]


def run() -> int:
    if not dbtest.available():
        return dbtest.skip("test_capture_queue")
    dbtest.reset_schema()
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
    print(f"\nCapture-queue invariants OK - {len(CHECKS)} checks (LEARN-01 anti-poisoning).")
    return 0


# pytest entry points
def test_pending_lands_in_queue():
    f: list[str] = []
    check_pending_lands_in_queue(f)
    assert f == []


def test_capture_is_not_corpus():
    f: list[str] = []
    check_capture_is_not_corpus(f)
    assert f == []


def test_no_adaptive_weight_moves():
    f: list[str] = []
    check_no_adaptive_weight_moves(f)
    assert f == []


def test_consent_gate():
    f: list[str] = []
    check_consent_gate(f)
    assert f == []


def test_rate_limit():
    f: list[str] = []
    check_rate_limit(f)
    assert f == []


def test_suggestion_only():
    f: list[str] = []
    check_suggestion_only(f)
    assert f == []


def test_capture_time_pii_scrub():
    f: list[str] = []
    check_capture_time_pii_scrub(f)
    assert f == []


def test_otp_scrub():
    f: list[str] = []
    check_otp_scrub(f)
    assert f == []


if __name__ == "__main__":
    sys.exit(run())
