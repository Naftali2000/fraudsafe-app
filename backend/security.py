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
_key_source = "none"


def _restrict(path: Path) -> None:
    """Best-effort lock down the key file to the owner only (0600 / owner-ACL)."""
    try:
        if os.name == "posix":
            os.chmod(path, 0o600)
        else:  # Windows: reset ACLs to just the current user
            import getpass
            os.system(f'icacls "{path}" /inheritance:r /grant:r "{getpass.getuser()}:F" >nul 2>&1')
    except Exception:
        pass


def _get_fernet():
    """Build the Fernet cipher once. Key priority: env var (recommended — key
    lives outside the data disk), then a restricted-permission key file,
    generated on first run so data survives restarts."""
    global _fernet, _key_source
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
            _key_source = "env"
        elif _KEY_FILE.exists():
            key = _KEY_FILE.read_bytes().strip()
            _restrict(_KEY_FILE)
            _key_source = "file"
        else:
            key = Fernet.generate_key()
            _DATA_DIR.mkdir(parents=True, exist_ok=True)
            _KEY_FILE.write_bytes(key)
            _restrict(_KEY_FILE)
            _key_source = "file"
        _fernet = Fernet(key)
        return _fernet


def key_source() -> str:
    """Where the encryption key came from: 'env' (strongest — key not on the
    data disk), 'file' (local key file, owner-restricted), or 'none'."""
    _get_fernet()
    return _key_source


def secret_salt() -> str:
    """A stable secret string for salting non-Fernet derivations (e.g. the LLM cache-key hash).

    Same key priority as _get_fernet — FRAUDSAFE_SECRET env var first, else the generated,
    owner-restricted key file — so a real salt ALWAYS exists even when the env var is unset. This
    closes the gap where a bare os.environ.get("FRAUDSAFE_SECRET", "") silently degrades to an empty
    (effectively unsalted) value, weakening the "a leaked store dump can't confirm which messages were
    seen" promise. Resolving the cipher first materializes the key file (its documented
    env->file->generate fallback) so the file branch is populated; best-effort, never raises."""
    env = os.environ.get("FRAUDSAFE_SECRET", "").strip()
    if env:
        return env
    _get_fernet()                       # materialize the key file via the shared env->file->generate path
    try:
        if _KEY_FILE.exists():
            return _KEY_FILE.read_bytes().strip().decode("utf-8", "replace")
    except Exception:
        pass
    return ""                            # crypto absent AND no key file — degrade to unsalted (best-effort)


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
# Tokens expire so a leaked token can't grant access forever. The app refreshes
# silently while a token is still valid (see /api/refresh); an expired token is
# rejected and the device re-registers.
TOKEN_TTL_SECONDS = 90 * 24 * 3600          # 90 days
TOKEN_REFRESH_AFTER = 30 * 24 * 3600        # app should refresh once older than 30 days


def token_expired(issued_at: float | int | None) -> bool:
    if not issued_at:
        return False                        # legacy device with no timestamp — grandfathered
    return (time.time() - float(issued_at)) > TOKEN_TTL_SECONDS


def token_should_refresh(issued_at: float | int | None) -> bool:
    if not issued_at:
        return True
    return (time.time() - float(issued_at)) > TOKEN_REFRESH_AFTER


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
# Registration is once-per-install, so this is deliberately tight (F8): it caps the
# rate a single IP can MINT devices, which is the cheap "authenticated device" an
# attacker needs to reach the F2 (DoS) and F5 (adaptive-poisoning) surfaces. 5 per
# 10 min still lets a household / small office set up several phones in one session
# (cut from the old 120/hr/IP to 30/hr/IP). Deliberately per-IP and NOT a single
# global ceiling: a global cap would be a self-inflicted DoS — one botnet could
# exhaust it and block every legitimate new sign-up.
REGISTER_LIMITER = RateLimiter(limit=5, window=600)
# Family join codes are 6 chars (~2^28); a strict limiter makes brute force
# infeasible — a handful of tries per device per hour, well below any attack rate.
JOIN_LIMITER = RateLimiter(limit=8, window=3600)
# Training-capture is a deliberate "add to training" action, not hot-path traffic,
# so it gets a far tighter per-device cap than the general limiter (120/min): a
# handful of captures a minute is ample for a genuine beta tester, while a client
# flooding the human-review queue is throttled long before it can swamp it. The
# review-gate is the corpus-poisoning defense; THIS is the separate DoS defense
# (LEARN-01 / D-05.3 — two different controls, both required).
CAPTURE_LIMITER = RateLimiter(limit=6, window=60)
# Adaptive-ingest flood cap (F5): /api/report and /api/feedback move the SHARED
# learned model. Even gated on verdict-ownership (so an attacker must analyze
# their own crafted content first), an unbounded loop could still shove many
# indicators/campaigns toward their weight ceiling. A genuine user reporting a
# handful of scams in a session stays well under this; a poisoning bot is throttled
# to a trickle. This bounds VOLUME; cross-device corroboration for the specific
# (u:/w:/h:/p:) fast-path indicators — to stop targeted single-indicator promotion
# from a device's own content — is a learning-design change tracked for Phase 7.
INGEST_LIMITER = RateLimiter(limit=12, window=300)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), geolocation=(), payment=()",
    # HSTS (F7): once a browser has loaded the PWA over HTTPS, pin it to HTTPS for
    # two years so a later http:// attempt is upgraded before any request leaves —
    # closes the initial-downgrade window for the browser (PWA) path. Ignored over
    # plain HTTP and by the native Android client (which has no HSTS store), so it
    # is safe to send on every response; F1's client-side default protects the app.
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    # The PWA is a single inline-scripted file; everything else is same-origin.
    "Content-Security-Policy": ("default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                                "connect-src 'self'; frame-ancestors 'none'"),
}
