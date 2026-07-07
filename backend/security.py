"""FraudSafe security core.

Protects client data end to end within the app:
  • Encryption at rest — every data file (logs, devices, families, reports,
    learned model) is encrypted with Fernet (AES-128-CBC + HMAC). The key comes
    from the FRAUDSAFE_SECRET env var, or a key file generated on first run.
  • Device identity — each installed client registers once and receives a
    random bearer token; only a SHA-256 hash is stored server-side, so a leaked
    data file cannot be replayed as a credential.
  • Rate limiting — a small sliding-window limiter per device/IP.
  • Security headers — CSP, frame denial, MIME sniffing protection.

If the `cryptography` package is missing the app still runs (plaintext files,
flagged as "reduced" in /api/health) so a demo never hard-fails.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

try:
    from cryptography.fernet import Fernet, InvalidToken
    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    Fernet = InvalidToken = None
    _HAVE_CRYPTO = False

_DATA_DIR = Path(os.environ.get("FRAUDSAFE_DATA_DIR", Path(__file__).resolve().parent / "data"))
_KEY_FILE = _DATA_DIR / ".fraudsafe.key"

_fernet = None
_fernet_lock = threading.Lock()


def _get_fernet():
    """Build the Fernet cipher once. Key priority: env var, then key file,
    then generate-and-persist so data survives restarts."""
    global _fernet
    if _fernet is not None or not _HAVE_CRYPTO:
        return _fernet
    with _fernet_lock:
        if _fernet is not None:
            return _fernet
        env = os.environ.get("FRAUDSAFE_SECRET", "").strip()
        if env:
            # Accept any secret string: derive a stable urlsafe key from it.
            import base64
            key = base64.urlsafe_b64encode(hashlib.sha256(env.encode()).digest())
        elif _KEY_FILE.exists():
            key = _KEY_FILE.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            _DATA_DIR.mkdir(parents=True, exist_ok=True)
            _KEY_FILE.write_bytes(key)
        _fernet = Fernet(key)
        return _fernet


def encrypt(data: bytes) -> bytes:
    f = _get_fernet()
    return f.encrypt(data) if f else data


def decrypt(data: bytes) -> bytes:
    """Raises ValueError if the payload is not a valid encrypted blob."""
    f = _get_fernet()
    if not f:
        raise ValueError("encryption unavailable")
    try:
        return f.decrypt(data)
    except (InvalidToken, TypeError) as e:
        raise ValueError("not an encrypted payload") from e


def encryption_status() -> str:
    return "encrypted_at_rest" if _HAVE_CRYPTO else "reduced_plaintext"


# ---- device tokens ---------------------------------------------------------
def new_device_id() -> str:
    return secrets.token_hex(8)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256((token or "").encode()).hexdigest()


def token_matches(token: str, token_hash: str) -> bool:
    return hmac.compare_digest(hash_token(token), token_hash or "")


# ---- rate limiting ---------------------------------------------------------
class RateLimiter:
    """Sliding-window limiter. Small and in-memory — one process, demo scale."""

    def __init__(self, limit: int = 120, window: float = 60.0) -> None:
        self.limit, self.window = limit, window
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            hits = [t for t in self._hits.get(key, []) if now - t < self.window]
            if len(hits) >= self.limit:
                self._hits[key] = hits
                return False
            hits.append(now)
            self._hits[key] = hits
            if len(self._hits) > 5000:  # bound memory
                self._hits = {k: v for k, v in list(self._hits.items())[-2500:]}
            return True


LIMITER = RateLimiter(limit=120, window=60)
REGISTER_LIMITER = RateLimiter(limit=10, window=300)  # registration is rarer

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), geolocation=(), payment=()",
    # The PWA is a single inline-scripted file; everything else is same-origin.
    "Content-Security-Policy": ("default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                                "connect-src 'self'; frame-ancestors 'none'"),
}
