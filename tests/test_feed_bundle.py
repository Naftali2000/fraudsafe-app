"""Signed feed-bundle tests — the URL-02 integrity contract (Phase 5).

Proves the load-bearing properties of backend/feeds/bundle.py directly, so a regression is a red
build independent of the eval harness:

  (1) SIGN/VERIFY ROUND-TRIP  — a bundle signed with the private key verifies against the PINNED
                                public key and returns the SAME dict (url_hashes mapping intact).
  (2) TAMPER REJECTED (T-05-01)  — any byte flipped in the signed payload, OR a wrong-key signature,
                                fails verify (InvalidSignature -> None) and FEEDS is left untouched
                                (the last-good bundle is kept — a tampered bundle never swaps in).
  (3) DOWNGRADE REFUSED (T-05-02) — load_and_swap swaps a STRICTLY-greater version and REFUSES a
                                version <= FEEDS.version (rollback/replay refusal, version-monotonic).
  (4) SWAP SHAPE              — after a swap FEEDS.cache is a dict and the URL hash is a member; the
                                Web Risk prefixes decode into a frozenset (the verdict-path read model).
  (5) PIN UNCONFIGURED BY DEFAULT (T-05-10) — is_pin_configured() is False with the shipped placeholder
                                pin and True once PINNED_PUBKEY_B64 is re-pinned to a real public key
                                (the placeholder-detection seam 05-07 /api/health depends on).
  (6) WRITE ROUND-TRIP       — write_bundle publishes canonical JSON + detached sig atomically and the
                                on-disk bytes verify + swap in.

No key material is committed — the Ed25519 keypair is generated in-test.

Run:  py tests/test_feed_bundle.py   (or via pytest)
"""
from __future__ import annotations

import base64
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Throwaway data dir + no cloud key — the sanctioned test-isolation seam (mirrors test_ml_signal.py).
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-feed-"))
os.environ.pop("ANTHROPIC_API_KEY", None)

from cryptography.hazmat.primitives import serialization                     # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from backend.feeds import FEEDS                                              # noqa: E402
from backend.feeds import bundle                                            # noqa: E402


# ---- in-test keypair (NO key material committed — generated fresh) ----------
def _gen_keypair() -> tuple[str, str]:
    sk = Ed25519PrivateKey.generate()
    priv = base64.b64encode(sk.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())).decode()
    pub = base64.b64encode(sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    return priv, pub


_SK_B64, _PUB_B64 = _gen_keypair()
_HASH = "a" * 64                     # a stand-in URLhaus sha256-hex hash
_PREFIX = b"\x00\x01\x02\x03"        # a stand-in Web Risk 4-byte hash prefix


def _bundle(version: int = 1) -> dict:
    return {
        "version": version,
        "built_at": 1_700_000_000.0,
        "url_hashes": {_HASH: 1_699_000_000.0},
        "webrisk_prefixes": [base64.b64encode(_PREFIX).decode()],
    }


def _reset_feeds() -> None:
    FEEDS.cache = {}
    FEEDS.webrisk_prefixes = frozenset()
    FEEDS.version = 0
    FEEDS.built_at = 0.0


def _pin_test_key() -> None:
    """Re-pin the verifier to the in-test public key (what the 05-07 checkpoint does with the real key)."""
    bundle.PINNED_PUBKEY_B64 = _PUB_B64


def test_sign_verify_roundtrip():
    """A bundle signed with the private key verifies against the pinned public key and returns the
    SAME dict — the url_hashes mapping survives canonical-serialization + parse."""
    _pin_test_key()
    b = _bundle()
    sig = bundle.sign_bundle(b, _SK_B64)
    assert len(sig) == 64, "an Ed25519 detached signature is 64 bytes"
    loaded = bundle.verify_and_load(bundle.canonical(b), sig)
    assert loaded == b, "verify_and_load must return the same bundle dict on a valid signature"
    assert loaded["url_hashes"][_HASH] == 1_699_000_000.0


def test_tamper_rejected():
    """Any flipped byte OR a wrong-key signature fails verify (None) and the last-good FEEDS is kept."""
    _pin_test_key()
    _reset_feeds()
    b = _bundle(version=5)
    sig = bundle.sign_bundle(b, _SK_B64)
    raw = bundle.canonical(b)
    # (a) a single flipped byte in the signed payload
    tampered = bytearray(raw)
    tampered[10] ^= 0x01
    assert bundle.verify_and_load(bytes(tampered), sig) is None, "a tampered payload must not verify"
    # (b) a valid signature made with the WRONG key
    other_sk, _ = _gen_keypair()
    wrong_sig = bundle.sign_bundle(b, other_sk)
    assert bundle.verify_and_load(raw, wrong_sig) is None, "a wrong-key signature must not verify"
    # and neither swaps into FEEDS — the last-good is kept
    assert bundle.load_and_swap(bytes(tampered), sig) is False
    assert FEEDS.version == 0, "a tampered bundle must never swap into the verdict-path FEEDS"


def test_downgrade_refused():
    """load_and_swap accepts a strictly-greater version and refuses version <= FEEDS.version."""
    _pin_test_key()
    _reset_feeds()
    v1, v2 = _bundle(1), _bundle(2)
    assert bundle.load_and_swap(bundle.canonical(v1), bundle.sign_bundle(v1, _SK_B64)) is True
    assert FEEDS.version == 1
    assert bundle.load_and_swap(bundle.canonical(v2), bundle.sign_bundle(v2, _SK_B64)) is True
    assert FEEDS.version == 2
    # an equal version (replay) and a lower version (rollback) are BOTH refused
    assert bundle.load_and_swap(bundle.canonical(v2), bundle.sign_bundle(v2, _SK_B64)) is False, \
        "an equal-version replay must be refused"
    assert bundle.load_and_swap(bundle.canonical(v1), bundle.sign_bundle(v1, _SK_B64)) is False, \
        "a lower-version rollback must be refused"
    assert FEEDS.version == 2, "a downgrade/replay must not move FEEDS.version"


def test_swap_shape():
    """After a verified swap FEEDS is the read model the verdict path consumes: cache is a dict with the
    URL hash, and the Web Risk prefixes decode into a frozenset of raw bytes."""
    _pin_test_key()
    _reset_feeds()
    b = _bundle(version=3)
    assert bundle.load_and_swap(bundle.canonical(b), bundle.sign_bundle(b, _SK_B64)) is True
    assert isinstance(FEEDS.cache, dict), "the verdict path reads FEEDS.cache as a dict"
    assert _HASH in FEEDS.cache and FEEDS.cache[_HASH] == 1_699_000_000.0
    assert isinstance(FEEDS.webrisk_prefixes, frozenset)
    assert _PREFIX in FEEDS.webrisk_prefixes, "webrisk_prefixes must base64-decode to raw bytes"
    assert FEEDS.version == 3 and FEEDS.built_at == 1_700_000_000.0


def test_pin_unconfigured_by_default():
    """The shipped placeholder pin reports UNCONFIGURED (05-07 health -> feeds:'unconfigured'); once
    re-pinned to a real public key it reports CONFIGURED. This is the placeholder-detection seam."""
    bundle.PINNED_PUBKEY_B64 = bundle.PLACEHOLDER_PUBKEY_B64
    assert bundle.is_pin_configured() is False, "the shipped placeholder pin must read as unconfigured"
    bundle.PINNED_PUBKEY_B64 = _PUB_B64
    assert bundle.is_pin_configured() is True, "a re-pinned real public key must read as configured"


def test_write_bundle_roundtrip():
    """write_bundle atomically publishes canonical JSON + the detached sig; the on-disk bytes verify
    against the on-disk sig and swap in (the 05-05 refresh -> 05-07 verify disk contract)."""
    _pin_test_key()
    _reset_feeds()
    b = _bundle(version=7)
    sig = bundle.sign_bundle(b, _SK_B64)
    d = Path(tempfile.mkdtemp(prefix="fraudsafe-bundle-"))
    bundle.write_bundle(b, sig, d)
    raw = (d / "bundle.json").read_bytes()
    on_disk_sig = (d / "bundle.sig").read_bytes()
    assert bundle.verify_and_load(raw, on_disk_sig) == b, "on-disk bytes must verify against the on-disk sig"
    assert bundle.load_and_swap(raw, on_disk_sig) is True
    assert FEEDS.version == 7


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
