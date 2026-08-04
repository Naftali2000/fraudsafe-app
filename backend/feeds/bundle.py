"""FraudSafe signed feed bundle — the URL-02 integrity boundary (Phase 5).

The threat feeds (URLhaus hashes + Web Risk prefixes) reach the verdict host as a single JSON bundle
on disk. Anything on that disk is UNTRUSTED — it could be MITM'd in transit, tampered on the box, or
rolled back to a stale copy. This module is the trust boundary that lets only a genuine, current
bundle into the in-memory FEEDS read model:

  • DETACHED Ed25519 SIGNATURE over CANONICAL bytes. The signer (the 05-05 refresh job) serializes the
    bundle with sorted keys + tight separators (`canonical()`) and signs those exact bytes with the
    private key. The verifier holds only the PINNED public key (`PINNED_PUBKEY_B64`) and re-verifies
    the on-disk bytes before trusting them. Ed25519 comes from the existing `cryptography` dep — NO new
    crypto dependency (D-04). We never hand-roll EdDSA.

  • VERIFY-BEFORE-SWAP. `verify_and_load` verifies the signature and defensively parses; only on success
    does `load_and_swap` hand the parsed bundle to `FEEDS.swap`. An InvalidSignature, a parse failure,
    or an oversized blob returns None -> the last-good bundle is KEPT (a bad bundle is inert, T-05-01).

  • VERSION-MONOTONIC DOWNGRADE REFUSAL. `load_and_swap` swaps only a bundle whose `version` is STRICTLY
    greater than the loaded `FEEDS.version`; an equal (replay) or lower (rollback) version is refused
    even with a valid signature (T-05-02).

  • ATOMIC PUBLISH. `write_bundle` writes `bundle.json` + `bundle.sig` each via a temp file + os.replace,
    so a reader never sees a half-written file; verify-before-swap makes any json/sig skew inert anyway.

THE PLACEHOLDER PIN (T-05-10). `PINNED_PUBKEY_B64` ships as a clearly-marked NON-FUNCTIONAL placeholder
sentinel (`PLACEHOLDER_PUBKEY_B64`). While it is the placeholder, `verify_and_load` REJECTS every real
production bundle (InvalidSignature -> None) — this is NOT a silent empty-cache-forever no-op: it is
surfaced LOUDLY as feeds:"unconfigured" in /api/health (05-07) via `is_pin_configured()`, and the 05-07
blocking checkpoint re-pins it to the real public key (whose private half lives in the FEED_SIGNING_KEY
Render secret) before the phase completes. A forgotten re-pin is therefore a loud degraded status.

GRACEFUL DEGRADATION (D-04 — never crash the app). The `cryptography` import is GUARDED behind an
availability sentinel (mirrors backend/security.py): if it is absent the module still imports and
`verify_and_load` returns None (keep last-good) instead of raising, so a plain
`from backend.feeds import bundle` can never crash the app.

This module is BUILD/SWAP only. It NEVER reads the bundle file or verifies inside a per-request path —
that separation (the verdict path only reads the in-memory FEEDS) is 05-04's contract.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

# ---- guarded optional crypto import (D-04 — degrade, never crash the app) ----
try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover - exercised via the security.py guard idiom
    Ed25519PrivateKey = Ed25519PublicKey = None
    InvalidSignature = Exception            # so the except clause below is still well-formed
    _HAVE_CRYPTO = False

from . import FEEDS

# ---- pinned verifier key (D-04) ---------------------------------------------
# PLACEHOLDER — a clearly-marked, NON-FUNCTIONAL sentinel (32 zero bytes, base64). It is re-pinned to
# the REAL public key in the 05-07 blocking checkpoint (its private half lives in the FEED_SIGNING_KEY
# Render secret). Do NOT bake a real key in here. While the pin is this placeholder, verify_and_load
# rejects every real bundle and is_pin_configured() reports False -> feeds:"unconfigured" in /api/health.
PLACEHOLDER_PUBKEY_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="   # PLACEHOLDER — re-pinned in 05-07
PINNED_PUBKEY_B64 = "Vw9VzSrd/nQyRhMH+GpyiqJ7EcbCumJSepvgDBpHRi0="        # re-pinned 2026-08-04 (05-07 / URL-01)

# The on-disk file names the refresh job (05-05) publishes and the verifier (05-07) reads.
BUNDLE_FILE = "bundle.json"
SIG_FILE = "bundle.sig"

# Length-bound the untrusted bundle JSON before parsing (T-05-07 DoS): a hostile multi-GB blob is
# refused outright rather than parsed. 64 MiB is far above any real feed bundle.
_MAX_BUNDLE_BYTES = 64 * 1024 * 1024


# ---- pin status -------------------------------------------------------------
def is_pin_configured() -> bool:
    """True once PINNED_PUBKEY_B64 has been re-pinned away from the shipped placeholder sentinel.

    05-07 /api/health reports feeds:"unconfigured" while this is False, so a forgotten 05-07 re-pin is
    a loud degraded status rather than a silent empty-cache-forever no-op (T-05-10).
    """
    return PINNED_PUBKEY_B64 != PLACEHOLDER_PUBKEY_B64


# ---- canonical serialization ------------------------------------------------
def canonical(bundle: dict) -> bytes:
    """The one true byte representation that is signed and verified: sorted keys, tight separators.

    Signer and verifier MUST agree on these exact bytes or every signature fails, so this is the single
    place the serialization is defined (mirrors the calibration/parity canonical-bytes discipline).
    """
    return json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()


# ---- sign (server / ops side) -----------------------------------------------
def sign_bundle(bundle: dict, sk_b64: str) -> bytes:
    """Return the detached 64-byte Ed25519 signature over `canonical(bundle)`.

    `sk_b64` is the base64 raw-32-byte private key from the FEED_SIGNING_KEY secret (D-04). This runs on
    the signer only (the 05-05 refresh job / feed_keys.py); the verdict host never holds the private key.
    """
    sk = Ed25519PrivateKey.from_private_bytes(base64.b64decode(sk_b64))
    return sk.sign(canonical(bundle))


# ---- verify + load (verdict host side) --------------------------------------
def verify_and_load(bundle_json: bytes, sig: bytes) -> dict | None:
    """Verify the detached signature over the raw bundle bytes against the PINNED public key, then
    defensively parse. Returns the parsed dict on success, or None on ANY failure — it NEVER raises out.

    None is returned for: crypto absent, an oversized/empty blob (DoS bound, T-05-07), an
    InvalidSignature (tamper / wrong key / placeholder pin, T-05-01), a JSON parse failure, or a bundle
    that is not a dict / is missing its `version`. A None result means "keep the last-good bundle."
    """
    if not _HAVE_CRYPTO:
        return None
    if not bundle_json or len(bundle_json) > _MAX_BUNDLE_BYTES:
        return None
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(PINNED_PUBKEY_B64))
        pub.verify(sig, bundle_json)                 # InvalidSignature -> caught below -> None (keep last-good)
        parsed = json.loads(bundle_json)
    except (InvalidSignature, ValueError, TypeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, dict) or "version" not in parsed:
        return None
    return parsed


def load_and_swap(bundle_json: bytes, sig: bytes) -> bool:
    """Verify -> version-check -> swap. Returns True iff FEEDS was swapped to a newer verified bundle.

    Refuses (returns False, FEEDS untouched) when the signature fails (keep last-good) OR the verified
    bundle's version is <= the loaded FEEDS.version (version-monotonic downgrade/replay refusal, T-05-02).
    """
    parsed = verify_and_load(bundle_json, sig)
    if parsed is None:
        return False                                 # unverified -> keep last-good (T-05-01)
    if int(parsed["version"]) <= FEEDS.version:
        return False                                 # downgrade / replay refusal (T-05-02)
    FEEDS.swap(parsed)
    return True


# ---- atomic publish (server / refresh side) ---------------------------------
def _atomic_write(dest: Path, data: bytes) -> None:
    """Write `data` to a temp file in the same dir then os.replace it into `dest` (atomic on one FS)."""
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, dest)                            # atomic overwrite (also on Windows, unlike rename)


def write_bundle(bundle: dict, sig: bytes, data_dir) -> None:
    """Publish the signed bundle to `data_dir`: canonical `bundle.json` + detached `bundle.sig`, each
    written atomically via a temp file + os.replace so a reader never sees a half-written file. Any
    json/sig skew from a mid-write crash is made inert by verify-before-swap on the read side.
    """
    d = Path(data_dir)
    d.mkdir(parents=True, exist_ok=True)
    _atomic_write(d / BUNDLE_FILE, canonical(bundle))
    _atomic_write(d / SIG_FILE, sig)
