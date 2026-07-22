"""FraudSafe feed signing-key generator — the D-04 keypair ops generates once (Phase 5, URL-02).

The signed feed bundle (backend/feeds/bundle.py) is an asymmetric trust boundary: a PRIVATE key signs
the bundle server-side; the verdict host holds only the PINNED PUBLIC key and verifies before swap.
This CLI mints that Ed25519 keypair and prints both halves with clear labels:

  • the base64 PRIVATE key  -> paste into the FEED_SIGNING_KEY Render secret (mirrors FRAUDSAFE_SECRET;
                               the 05-05 refresh job signs the bundle with it). Keep it secret.
  • the base64 PUBLIC key   -> paste into backend/feeds/bundle.PINNED_PUBKEY_B64 (the 05-07 re-pin
                               checkpoint; the verifier verifies against it).

The private key NEVER touches the data disk — it is written only to stdout for the operator to copy
into the secret store by hand (a data-disk leak must not expose the signing key, T-05-03). Uses the
existing `cryptography` dep — no new crypto dependency (D-04); EdDSA is never hand-rolled.

Run:  py tools/feed_keys.py gen
"""
from __future__ import annotations

import argparse
import base64
import sys

# ---- guarded optional crypto import (mirrors backend/security.py) -----------
try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    serialization = Ed25519PrivateKey = None
    _HAVE_CRYPTO = False


# ---- keygen -----------------------------------------------------------------
def _gen() -> tuple[str, str]:
    """Generate an Ed25519 keypair; return (base64 raw-32-byte private, base64 raw-32-byte public)."""
    sk = Ed25519PrivateKey.generate()
    priv = base64.b64encode(sk.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption())).decode()
    pub = base64.b64encode(sk.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw)).decode()
    return priv, pub


def _cmd_gen(_args: argparse.Namespace) -> int:
    if not _HAVE_CRYPTO:
        print("cryptography is not installed — cannot generate a keypair "
              "(pip install -r requirements.txt).", file=sys.stderr)
        return 1
    priv, pub = _gen()
    print("# FraudSafe feed signing keypair (Ed25519) — GENERATED. Keep the PRIVATE key secret.")
    print("#")
    print("# 1) PRIVATE key -> the FEED_SIGNING_KEY Render secret (never commit; never on the data disk):")
    print(f"FEED_SIGNING_KEY={priv}")
    print("#")
    print("# 2) PUBLIC key  -> backend/feeds/bundle.PINNED_PUBKEY_B64 (the 05-07 re-pin checkpoint):")
    print(f"PINNED_PUBKEY_B64={pub}")
    return 0


# ---- CLI --------------------------------------------------------------------
def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="feed_keys",
        description="Generate an Ed25519 signing keypair for the FraudSafe signed feed bundle (D-04). "
                    "Private key -> FEED_SIGNING_KEY secret; public key -> bundle.PINNED_PUBKEY_B64.")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen", help="generate a keypair; print base64 private + public keys to stdout")
    g.set_defaults(func=_cmd_gen)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
