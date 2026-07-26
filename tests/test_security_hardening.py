"""Defensive-security regression gate (03.1-SECURITY findings F2/F3/F5/F7).

Run standalone (no pytest needed):   py tests/test_security_hardening.py
Or with pytest:                      py -m pytest tests/test_security_hardening.py

Locks in the fixes from the 2026-07-21 defensive review so a later refactor can't
silently reopen them. The OTP scrub (F4) and the prompt-injection tag variants (F9)
are asserted in tests/test_capture_queue.py and tests/test_detection.py respectively;
this file covers the rest:

  F7 — HSTS is in the security-header set.
  F3 — the adaptive model is encrypted at rest, and /api/coverage's campaign
       read-out carries NO raw message-derived sample text.
  F2 — the engine bounds a huge adversarial input instead of scanning ~O(n^2).
  F5 — /api/report and /api/feedback only move the shared adaptive model for a
       verdict the calling device actually received.

Plain-assert, dual-entry (run() + def test_*) following the test_capture_queue idiom.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

# Isolation seam — MUST run before importing backend.* (data dir + secret are read
# at import time), and no stray API key can turn an analyze into a live LLM call.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-sec-test-")
os.environ["FRAUDSAFE_SECRET"] = "sec-test-secret"
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Phase 8 (BACKEND-01): the F5 checks drive REAL store operations (register_device, add_log),
# which are Postgres-backed now — without a database they raise DatabaseNotConfigured rather
# than testing anything. Skips loudly without FRAUDSAFE_DATABASE_URL; CI always sets one.
import dbtest  # noqa: E402

from backend import store, security               # noqa: E402
import backend.main as main                        # noqa: E402
from backend.detection import engine               # noqa: E402
from backend.detection.adaptive import MODEL as ADAPTIVE, _MODEL_FILE  # noqa: E402
from backend.schema import (                       # noqa: E402
    Verdict, ReportRequest, FeedbackRequest,
)


class _Req:
    """Minimal stand-in for a FastAPI Request (only .client.host is read)."""
    class client:
        host = "203.0.113.7"


# ---- F7: HSTS ---------------------------------------------------------------
def check_hsts_header(fails: list[str]) -> None:
    v = security.SECURITY_HEADERS.get("Strict-Transport-Security", "")
    if "max-age=" not in v or int(v.split("max-age=")[1].split(";")[0]) < 15_552_000:
        fails.append("Strict-Transport-Security header missing or max-age too short (F7)")


# ---- F3: coverage exposes no raw content + model encrypted at rest ----------
def check_coverage_has_no_raw_samples(fails: list[str]) -> None:
    # Seed a confident-danger observation so a campaign with a stored sample exists.
    ADAPTIVE.observe("Claim your prize! send gift card code to http://f3-canary.example now",
                     "danger", 0.9, "lottery_prize")
    for c in ADAPTIVE.active_campaigns():
        if "sample" in c:
            fails.append("active_campaigns() still returns a raw message `sample` (F3 leak)")
            break
    # stats() must be pure counts (no raw text values)
    if any(isinstance(x, str) for x in ADAPTIVE.stats().values()):
        fails.append("ADAPTIVE.stats() leaked a non-count (string) value (F3)")


def check_adaptive_model_encrypted_at_rest(fails: list[str]) -> None:
    """F3, across BOTH persistence paths.

    Phase 8/9 moved the adaptive model to Postgres: `_save()` returns as soon as
    `_shared_save()` succeeds, so on a configured deployment the encrypted FILE is never
    written. This check asserted only that file, so against a real database it died with
    FileNotFoundError — it had stopped covering the path production actually uses. F3 itself
    never regressed (repository._enc Fernet-encrypts the row), but nothing was proving it,
    because this suite does not run in CI.

    Both paths are asserted now: the shared Postgres row (live) and the encrypted-file
    fallback (offline, or a database outage).
    """
    ADAPTIVE.ingest_report("verify your wallet 0xf3aabbccddee at http://f3-drainer.example",
                           "wallet_drainer")

    # (a) The shared Postgres row — the live path on any configured deployment.
    from backend import db
    from backend import repository as repo

    async def _raw_blob():
        async with repo._session() as s:
            row = await s.get(repo.AdaptiveState, repo.ADAPTIVE_STATE_KEY)
            return row.payload if row else None

    if db.configured():
        blob = db.run_sync(_raw_blob)
        if blob is None:
            fails.append("adaptive state was never persisted to Postgres (F3)")
        else:
            if bytes(blob).lstrip().startswith(b"{"):
                fails.append("adaptive state is plaintext JSON in Postgres "
                             "(F3 — must be Fernet-encrypted)")
            try:
                security.decrypt(bytes(blob))
            except Exception:
                fails.append("adaptive state in Postgres did not decrypt through "
                             "security.decrypt (F3)")

    # (b) The encrypted-file fallback, forced by making the shared save decline — this is
    #     where a database outage lands, so its at-rest guarantee still has to hold.
    cls = type(ADAPTIVE)
    original = cls._shared_save
    try:
        cls._shared_save = lambda self, payload: False
        ADAPTIVE._save()
    finally:
        cls._shared_save = original
    try:
        raw = _MODEL_FILE.read_bytes()
    except FileNotFoundError:
        fails.append("the file fallback wrote no adaptive_model.json at all (F3)")
        return
    if raw.lstrip().startswith(b"{"):
        fails.append("adaptive_model.json is plaintext JSON on disk (F3 — must be Fernet-encrypted)")
    try:
        security.decrypt(raw)   # must round-trip through the same cipher as store.py
    except Exception:
        fails.append("adaptive_model.json did not decrypt through security.decrypt (F3)")


# ---- F2: huge adversarial input is bounded, not scanned in ~O(n^2) ----------
def check_dos_input_bounded(fails: list[str]) -> None:
    if getattr(engine, "ENGINE_MAX_CONTENT", 10 ** 9) > 8_000:
        fails.append("ENGINE_MAX_CONTENT is not a tight defensive cap (F2)")
    payload = ("раypal ѕеcure verify " * 900)[:20_000]   # 20 KB homoglyph worst case
    t0 = time.perf_counter()
    engine.analyze(payload, adaptive=ADAPTIVE)
    dt = time.perf_counter() - t0
    # Worst case measured ~0.4 s; a very generous 3 s budget still catches a
    # regression to the old ~9-13 s quadratic scan without being CI-flaky.
    if dt > 3.0:
        fails.append(f"20 KB analyze took {dt:.1f}s — DoS bound not effective (F2)")


# ---- F5: adaptive ingest requires a device-owned verdict --------------------
def _snapshot():
    return (dict(ADAPTIVE.weights), ADAPTIVE.reports_seen, ADAPTIVE.false_positives)


def check_report_requires_owned_verdict(fails: list[str]) -> None:
    dev = store.register_device("f5-report")
    before = _snapshot()
    main.report(ReportRequest(target="bank.example", verdict_id="NEVER-ISSUED-XYZ",
                              content="verify now at legit-bank.example", fraud_family=None),
                _Req(), dev["device_id"], dev["token"])
    if _snapshot() != before:
        fails.append("report with a NON-owned verdict_id moved the adaptive model (F5 poisoning)")
    # An owned verdict does still learn.
    v = Verdict(channel="text", risk_level="danger", confidence=0.9)
    store.add_log(v, dev["device_id"])
    before2 = _snapshot()
    main.report(ReportRequest(target="evil.example", verdict_id=v.id,
                              content="claim airdrop http://f5-evil-drainer.example now",
                              fraud_family=None),
                _Req(), dev["device_id"], dev["token"])
    if _snapshot() == before2:
        fails.append("report with an OWNED verdict did NOT learn (F5 over-blocked)")


def check_feedback_requires_owned_verdict(fails: list[str]) -> None:
    dev = store.register_device("f5-feedback")
    before = _snapshot()
    main.feedback(FeedbackRequest(verdict_id="NEVER-ISSUED-ABC", was_actually_fine=True,
                                  content="http://f5-evil-drainer.example"),
                  _Req(), dev["device_id"], dev["token"])
    if _snapshot() != before:
        fails.append("feedback with a NON-owned verdict_id moved the adaptive model (F5 poisoning)")


# ---- runner ----------------------------------------------------------------
CHECKS = [
    ("HSTS header present (F7)", check_hsts_header),
    ("/api/coverage has no raw samples (F3)", check_coverage_has_no_raw_samples),
    ("adaptive model encrypted at rest (F3)", check_adaptive_model_encrypted_at_rest),
    ("huge input is DoS-bounded (F2)", check_dos_input_bounded),
    ("report needs an owned verdict (F5)", check_report_requires_owned_verdict),
    ("feedback needs an owned verdict (F5)", check_feedback_requires_owned_verdict),
]


def run() -> int:
    if not dbtest.available():
        return dbtest.skip("test_security_hardening")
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
    print(f"\nSecurity-hardening regressions OK - {len(CHECKS)} checks (F2/F3/F5/F7).")
    return 0


# pytest entry points
def test_hsts_header():
    f: list[str] = []
    check_hsts_header(f)
    assert f == []


def test_coverage_has_no_raw_samples():
    f: list[str] = []
    check_coverage_has_no_raw_samples(f)
    assert f == []


def test_adaptive_model_encrypted_at_rest():
    f: list[str] = []
    check_adaptive_model_encrypted_at_rest(f)
    assert f == []


def test_dos_input_bounded():
    f: list[str] = []
    check_dos_input_bounded(f)
    assert f == []


def test_report_requires_owned_verdict():
    f: list[str] = []
    check_report_requires_owned_verdict(f)
    assert f == []


def test_feedback_requires_owned_verdict():
    f: list[str] = []
    check_feedback_requires_owned_verdict(f)
    assert f == []


if __name__ == "__main__":
    sys.exit(run())
