"""Registration proof-of-work invariants (M-02 — Sybil hardening).

Run standalone (no pytest needed):   py tests/test_register_pow.py
Or with pytest:                      py -m pytest tests/test_register_pow.py

The k=5 distinct-device corroboration gate and the community feed both ASSUME that
minting a device is expensive. /api/register was free and self-service, so ~5
scripted registrations could fabricate a "trending" scam family or move an adaptive
weight. M-02 adds a stateless, HMAC-signed challenge + client hash proof-of-work
that must be solved BEFORE a token is issued — a per-device compute cost the honest
one-time onboarding pays once, and a mass-registration bot must pay for every
fabricated device. This suite holds the boundary with tests, not promises:

  • HAPPY PATH — a real GET /api/register-challenge, solved, POSTed to /api/register
    returns 200 + a device token (the full HTTP path, via FastAPI TestClient);
  • FORGED — an edited `sig` is rejected 400 (the HMAC makes the challenge
    unforgeable — a client can't invent its own);
  • STALE — a challenge whose bucket is older than the ~20-min window is rejected
    400 even with a VALID sig and a VALID solution (freshness is enforced on its own);
  • WEAK — a solution with too few leading zero bits is rejected 400 (the work is
    actually checked, not just the challenge's authenticity);
  • REPLAY — re-POSTing an already-accepted (challenge, pow) is rejected 400 (each
    solution is single-use, so a captured proof can't mint a second device);
  • KILL-SWITCH — FRAUDSAFE_REGISTER_POW=0 bypasses the whole check (200 with no
    proof), so an operator can disable it cleanly;
  • FAIL-OPEN — when no server secret is configured, registration still succeeds
    with no proof (availability first for a guardian app — infra failure must never
    hard-break onboarding).

Plain-assert, dual-entry (run() + def test_*), DATA_DIR-isolated before importing
backend.* — mirrors tests/test_alert_feedback.py.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sys
import tempfile
import time
from pathlib import Path

# Isolation seam — MUST run before importing backend.* (FRAUDSAFE_DATA_DIR is read
# at import time). A FIXED secret makes secret_salt() deterministic so the test can
# compute the same HMAC the server does; no stray API key can turn anything into a
# live call. FRAUDSAFE_REGISTER_POW is left unset (defaults ENABLED) so the check is
# genuinely exercised.
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-regpow-test-")
os.environ["FRAUDSAFE_SECRET"] = "regpow-test-secret-fixed"
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.pop("FRAUDSAFE_REGISTER_POW", None)
os.environ.pop("FRAUDSAFE_REGISTER_POW_BITS", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Phase 8 (BACKEND-01): this suite exercises REAL store operations, which are now
# Postgres-backed. It skips loudly without FRAUDSAFE_DATABASE_URL; CI always sets one.
import dbtest  # noqa: E402

from fastapi.testclient import TestClient          # noqa: E402
from backend import security                        # noqa: E402
from backend.main import app                        # noqa: E402

# PoW is under test here, NOT the per-IP rate limiter (TestClient is a single fixed
# client host, so the tight 5-per-10-min caps would 429 midway). Swap in permissive
# limiters of the same class so every case's challenge GET + register POST land.
security.REGISTER_LIMITER = security.RateLimiter(limit=100_000, window=600)
security.REGISTER_CHALLENGE_LIMITER = security.RateLimiter(limit=100_000, window=600)

client = TestClient(app)
_SECRET = os.environ["FRAUDSAFE_SECRET"]
_BUCKET = security.REGISTER_POW_BUCKET_SECONDS


def _sig(challenge: str) -> str:
    """The server's expected HMAC over a challenge (same secret the server uses)."""
    return hmac.new(_SECRET.encode(), challenge.encode(), hashlib.sha256).hexdigest()


def _lz(digest: bytes) -> int:
    n = 0
    for b in digest:
        if b == 0:
            n += 8
            continue
        n += 8 - b.bit_length()
        break
    return n


def _solve(challenge: str, bits: int) -> str:
    """Find a counter whose sha256(challenge.counter) has >= bits leading zero bits
    — exactly what the shipped app.html worker does, and what the server verifies."""
    n = 0
    while True:
        if _lz(hashlib.sha256(f"{challenge}.{n}".encode()).digest()) >= bits:
            return str(n)
        n += 1


def _weak(challenge: str, bits: int) -> str:
    """A counter that is DELIBERATELY insufficient (< bits leading zero bits)."""
    n = 0
    while True:
        if _lz(hashlib.sha256(f"{challenge}.{n}".encode()).digest()) < bits:
            return str(n)
        n += 1


def _get_challenge() -> dict:
    r = client.get("/api/register-challenge")
    assert r.status_code == 200, f"challenge GET returned {r.status_code}"
    return r.json()


# ---- the invariants --------------------------------------------------------
def check_valid_registers(fails: list[str]) -> None:
    c = _get_challenge()
    if not (c.get("challenge") and c.get("sig") and c.get("bits")):
        fails.append("register-challenge did not return challenge/sig/bits with a secret set")
        return
    pow_v = _solve(c["challenge"], c["bits"])
    r = client.post("/api/register", json={"name": "pow-happy", "challenge": c["challenge"],
                                           "sig": c["sig"], "pow": pow_v})
    if r.status_code != 200:
        fails.append(f"valid proof was not accepted (got {r.status_code}: {r.text})")
        return
    body = r.json()
    if not (body.get("device_id") and body.get("token")):
        fails.append("valid registration did not return a device_id + token")


def check_forged_sig_rejected(fails: list[str]) -> None:
    c = _get_challenge()
    pow_v = _solve(c["challenge"], c["bits"])
    forged = ("0" if c["sig"][0] != "0" else "1") + c["sig"][1:]     # flip one hex char
    r = client.post("/api/register", json={"name": "pow-forged", "challenge": c["challenge"],
                                           "sig": forged, "pow": pow_v})
    if r.status_code != 400:
        fails.append(f"a forged sig was not rejected with 400 (got {r.status_code})")


def check_stale_bucket_rejected(fails: list[str]) -> None:
    # A challenge two buckets old, with a genuinely VALID sig and a VALID solution, so
    # the ONLY thing wrong is freshness — proves the freshness gate stands alone.
    old_bucket = int(time.time()) // _BUCKET - 2
    challenge = f"{old_bucket}.deadbeefdeadbeef"
    bits = security.register_pow_bits()
    r = client.post("/api/register", json={"name": "pow-stale", "challenge": challenge,
                                           "sig": _sig(challenge), "pow": _solve(challenge, bits)})
    if r.status_code != 400:
        fails.append(f"a stale challenge was not rejected with 400 (got {r.status_code})")


def check_weak_pow_rejected(fails: list[str]) -> None:
    c = _get_challenge()
    r = client.post("/api/register", json={"name": "pow-weak", "challenge": c["challenge"],
                                           "sig": c["sig"], "pow": _weak(c["challenge"], c["bits"])})
    if r.status_code != 400:
        fails.append(f"an insufficient-work solution was not rejected with 400 (got {r.status_code})")


def check_replay_rejected(fails: list[str]) -> None:
    c = _get_challenge()
    pow_v = _solve(c["challenge"], c["bits"])
    payload = {"name": "pow-replay", "challenge": c["challenge"], "sig": c["sig"], "pow": pow_v}
    first = client.post("/api/register", json=payload)
    if first.status_code != 200:
        fails.append(f"replay setup: first use of a valid proof failed (got {first.status_code})")
        return
    second = client.post("/api/register", json=payload)           # identical (challenge, pow)
    if second.status_code != 400:
        fails.append(f"a replayed (challenge, pow) was not rejected with 400 (got {second.status_code})")


def check_missing_proof_rejected(fails: list[str]) -> None:
    # With the check enabled + a secret present, a registration with NO proof is a 400
    # asking the client to update (the shipped app always sends one).
    r = client.post("/api/register", json={"name": "pow-missing"})
    if r.status_code != 400:
        fails.append(f"a missing proof (enabled + secret) was not rejected with 400 (got {r.status_code})")


def check_killswitch_bypasses(fails: list[str]) -> None:
    # FRAUDSAFE_REGISTER_POW=0 disables the whole check — read at call time.
    os.environ["FRAUDSAFE_REGISTER_POW"] = "0"
    try:
        if security.make_register_challenge() is not None:
            fails.append("register-challenge still minted a challenge while disabled")
        r = client.post("/api/register", json={"name": "pow-off"})   # no proof at all
        if r.status_code != 200 or not r.json().get("token"):
            fails.append(f"FRAUDSAFE_REGISTER_POW=0 did not bypass the check (got {r.status_code})")
    finally:
        os.environ.pop("FRAUDSAFE_REGISTER_POW", None)


def check_fail_open_without_secret(fails: list[str]) -> None:
    # Fail-open is INFRA-only: with no server secret, registration still succeeds with
    # no proof rather than hard-breaking. Simulate an empty secret_salt() (the crypto-
    # absent-and-no-key-file degraded state) by swapping the module global.
    original = security.secret_salt
    security.secret_salt = lambda: ""                # noqa: E731
    try:
        if security.make_register_challenge() is not None:
            fails.append("a challenge was minted despite an empty server secret")
        r = client.post("/api/register", json={"name": "pow-failopen"})   # no proof
        if r.status_code != 200 or not r.json().get("token"):
            fails.append(f"empty-secret fail-open did not allow registration (got {r.status_code})")
    finally:
        security.secret_salt = original


# ---- runner ----------------------------------------------------------------
CHECKS = [
    ("valid challenge + solved proof registers (200 + token)", check_valid_registers),
    ("forged sig rejected (400)", check_forged_sig_rejected),
    ("stale bucket rejected (400)", check_stale_bucket_rejected),
    ("insufficient leading-zero-bits rejected (400)", check_weak_pow_rejected),
    ("replayed (challenge, pow) rejected (400)", check_replay_rejected),
    ("missing proof (enabled + secret) rejected (400)", check_missing_proof_rejected),
    ("FRAUDSAFE_REGISTER_POW=0 bypasses (200)", check_killswitch_bypasses),
    ("empty-secret fail-open allows (200)", check_fail_open_without_secret),
]


def run() -> int:
    if not dbtest.available():
        return dbtest.skip("test_register_pow")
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
    print(f"\nRegistration proof-of-work invariants OK - {len(CHECKS)} checks (M-02 Sybil hardening).")
    return 0


# pytest entry points
def test_valid_registers():
    f: list[str] = []; check_valid_registers(f); assert f == []


def test_forged_sig_rejected():
    f: list[str] = []; check_forged_sig_rejected(f); assert f == []


def test_stale_bucket_rejected():
    f: list[str] = []; check_stale_bucket_rejected(f); assert f == []


def test_weak_pow_rejected():
    f: list[str] = []; check_weak_pow_rejected(f); assert f == []


def test_replay_rejected():
    f: list[str] = []; check_replay_rejected(f); assert f == []


def test_missing_proof_rejected():
    f: list[str] = []; check_missing_proof_rejected(f); assert f == []


def test_killswitch_bypasses():
    f: list[str] = []; check_killswitch_bypasses(f); assert f == []


def test_fail_open_without_secret():
    f: list[str] = []; check_fail_open_without_secret(f); assert f == []


if __name__ == "__main__":
    sys.exit(run())
