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


# ---- fail-closed encryption gate (BACKEND-06) -------------------------------
# The app has always been able to RUN without `cryptography` — storing plaintext and reporting
# "reduced" in /api/health — so a demo never hard-fails. That graceful degradation is right for a
# laptop demo and WRONG for production: a real deployment silently writing family messages and
# device records in plaintext is exactly the trust failure this product cannot afford, and the
# README promised encryption at rest regardless.
#
# So the degrade path is now GATED. In production the app REFUSES TO BOOT rather than serve
# reduced_plaintext; on a laptop or the loopback demo it still runs, because bricking `start.bat`
# would help nobody. This generalizes the discipline store.enqueue_review has always had (it
# refuses to write message content when encryption is unavailable) to the whole store.
class EncryptionRequiredError(RuntimeError):
    """Raised at startup when encryption is required but unavailable. Aborts the boot."""


def _looks_like_production() -> bool:
    """Best-effort production detection, used only as the DEFAULT for require_encryption().

    Explicit beats inferred: FRAUDSAFE_ENV is the documented control, and Render (the deployment
    target) sets RENDER=true in its runtime, so a real deployment is recognized without the operator
    having to remember a new variable. Anything else — a laptop, CI, the loopback demo — defaults to
    the permissive path.
    """
    if os.environ.get("FRAUDSAFE_ENV", "").strip().lower() in ("production", "prod"):
        return True
    return bool(os.environ.get("RENDER", "").strip())


def require_encryption() -> bool:
    """Whether at-rest encryption is MANDATORY for this process.

    Read at call time (like register_pow_enabled) so tests and operators can toggle it without a
    restart. Explicit `FRAUDSAFE_REQUIRE_ENCRYPTION` wins in both directions — "0"/"false"/"no"/"off"
    disables the gate even in production (a documented, deliberate override); anything else enables
    it. Unset defaults to ON in production and OFF elsewhere.
    """
    raw = os.environ.get("FRAUDSAFE_REQUIRE_ENCRYPTION")
    if raw is not None and raw.strip() != "":
        return raw.strip().lower() not in ("0", "false", "no", "off")
    return _looks_like_production()


def enforce_encryption_or_die() -> None:
    """Abort startup when encryption is required but unavailable.

    Called once at import from backend.main. Raising here means uvicorn fails fast and loudly
    instead of coming up healthy and quietly writing plaintext — a broken deployment must look
    broken.
    """
    if not require_encryption():
        return
    status = encryption_status()
    if status != "encrypted_at_rest":
        raise EncryptionRequiredError(
            "FraudSafe is configured to REQUIRE encryption at rest "
            "(FRAUDSAFE_REQUIRE_ENCRYPTION / production) but the `cryptography` package is not "
            "available, so data would be stored in PLAINTEXT. Refusing to start. "
            "Install the pinned `cryptography` from requirements.txt, or set "
            "FRAUDSAFE_REQUIRE_ENCRYPTION=0 to explicitly accept plaintext storage (never do this "
            "with real family data).")
    if not secret_salt():
        raise EncryptionRequiredError(
            "FraudSafe requires encryption at rest but no secret is available: FRAUDSAFE_SECRET is "
            "unset and no key file could be read or generated. Refusing to start rather than "
            "operate with an empty key basis. Set FRAUDSAFE_SECRET to a long random string.")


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


def fingerprint_hash(raw: str) -> str:
    """One-way, server-peppered hash of a client-supplied device fingerprint.

    The Android shell derives `raw` from Settings.Secure.ANDROID_ID (a stable per-device,
    per-signing-key id that survives reinstall / update / clear-data) and already one-way
    hashes it, so the raw OS id never reaches the server. We hash again with secret_salt()
    as pepper so a leaked store dump cannot be reversed to a device and two deployments never
    share fingerprint space. Empty in -> empty out: a missing/blank fingerprint means "cannot
    dedup", never a shared bucket that would collapse distinct devices into one."""
    raw = (raw or "").strip()
    if not raw:
        return ""
    return hashlib.sha256((secret_salt() + ":fp:" + raw).encode()).hexdigest()


def token_matches(token: str, token_hash: str) -> bool:
    return hmac.compare_digest(hash_token(token), token_hash or "")


# ---- rate limiting ---------------------------------------------------------
# Rate-limit backend status, read by /api/health (BACKEND-04 / D-03). "shared" once a Redis window
# has actually been used; "local_only" after any Redis failure, so a degraded fleet is VISIBLE
# rather than silently enforcing N× the intended limit across N instances.
_rate_limit_backend = "local_only"
_rate_limit_reason = "redis not contacted yet"


def rate_limit_backend() -> str:
    """'shared' (Redis enforcing across instances) or 'local_only' (per-process fallback)."""
    return _rate_limit_backend


def rate_limit_detail() -> str:
    return _rate_limit_reason


class RateLimiter:
    """Sliding-window limiter, shared across instances via Redis when available.

    Why shared: with N stateless API instances behind a load balancer, a per-process window lets an
    attacker get N× the intended limit, and every deploy hands out a fresh quota. The window
    therefore lives in Redis as a sorted set of hit timestamps per key, trimmed to the window on each
    check — one pipelined round trip per call.

    Why it still degrades: FraudSafe's job is to answer a frightened person quickly. A Redis outage
    must not become an outage of scam protection, so ANY Redis failure falls back to the original
    in-process window (limits still apply, per instance) and flips `/api/health` to
    `rate_limit: "local_only"`. Protection continues; the degradation is reported honestly rather
    than hidden (D-03). Fail-closed was rejected — a blip would block real users; fail-open was
    rejected — it hands an attacker an unlimited window.

    `allow(key)` keeps its exact signature, so no call site changed.
    """

    def __init__(self, limit: int = 120, window: float = 60.0, name: str = "gen") -> None:
        self.limit, self.window = limit, window
        self.name = name                       # namespaces the Redis key so limiters never collide
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    # ---- the shared (Redis) window ----
    def _allow_shared(self, key: str, now: float) -> bool | None:
        """True/False from the Redis window, or None when Redis is unusable (caller falls back)."""
        try:
            from . import redis_client
            r = redis_client.get_redis()
        except Exception:                      # noqa: BLE001 — import/config problems degrade too
            return None
        if r is None:
            return None
        rkey = f"fs:rl:{self.name}:{key}"
        try:
            pipe = r.pipeline()
            pipe.zremrangebyscore(rkey, 0, now - self.window)   # drop hits outside the window
            pipe.zcard(rkey)                                     # how many remain
            pipe.zadd(rkey, {f"{now}:{secrets.token_hex(4)}": now})  # record this attempt
            pipe.expire(rkey, int(self.window) + 1)              # let Redis reclaim idle keys
            _, count, _, _ = pipe.execute()
        except Exception as e:                 # noqa: BLE001 — any Redis error degrades, never raises
            _mark_rate_limit_degraded(f"{type(e).__name__}: {e}")
            return None
        _mark_rate_limit_shared()
        # `count` is the number of hits BEFORE this one was added.
        if count >= self.limit:
            # Over the limit: remove the attempt we just recorded so a client hammering a blocked
            # key cannot keep extending its own window forever.
            try:
                pipe = r.pipeline()
                pipe.zremrangebyscore(rkey, now, now)
                pipe.execute()
            except Exception:                  # noqa: BLE001 — best effort; the TTL still bounds it
                pass
            return False
        return True

    # ---- the in-process window (original behavior, now the fallback) ----
    def _allow_local(self, key: str, now: float) -> bool:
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

    def allow(self, key: str) -> bool:
        now = time.time()
        shared = self._allow_shared(key, now)
        if shared is not None:
            return shared
        return self._allow_local(key, now)


def _mark_rate_limit_shared() -> None:
    global _rate_limit_backend, _rate_limit_reason
    if _rate_limit_backend != "shared":
        _rate_limit_backend, _rate_limit_reason = "shared", "redis window active"


def _mark_rate_limit_degraded(reason: str) -> None:
    global _rate_limit_backend, _rate_limit_reason
    _rate_limit_backend, _rate_limit_reason = "local_only", reason


LIMITER = RateLimiter(limit=120, window=60, name="gen")
# Registration is once-per-install, so this is deliberately tight (F8): it caps the
# rate a single IP can MINT devices, which is the cheap "authenticated device" an
# attacker needs to reach the F2 (DoS) and F5 (adaptive-poisoning) surfaces. 5 per
# 10 min still lets a household / small office set up several phones in one session
# (cut from the old 120/hr/IP to 30/hr/IP). Deliberately per-IP and NOT a single
# global ceiling: a global cap would be a self-inflicted DoS — one botnet could
# exhaust it and block every legitimate new sign-up.
REGISTER_LIMITER = RateLimiter(limit=5, window=600, name="register")
# Family join codes are 6 chars (~2^28); a strict limiter makes brute force
# infeasible — a handful of tries per device per hour, well below any attack rate.
JOIN_LIMITER = RateLimiter(limit=8, window=3600, name="join")
# Training-capture is a deliberate "add to training" action, not hot-path traffic,
# so it gets a far tighter per-device cap than the general limiter (120/min): a
# handful of captures a minute is ample for a genuine beta tester, while a client
# flooding the human-review queue is throttled long before it can swamp it. The
# review-gate is the corpus-poisoning defense; THIS is the separate DoS defense
# (LEARN-01 / D-05.3 — two different controls, both required).
CAPTURE_LIMITER = RateLimiter(limit=6, window=60, name="capture")
# Adaptive-ingest flood cap (F5): /api/report and /api/feedback move the SHARED
# learned model. Even gated on verdict-ownership (so an attacker must analyze
# their own crafted content first), an unbounded loop could still shove many
# indicators/campaigns toward their weight ceiling. A genuine user reporting a
# handful of scams in a session stays well under this; a poisoning bot is throttled
# to a trickle. This bounds VOLUME; cross-device corroboration for the specific
# (u:/w:/h:/p:) fast-path indicators — to stop targeted single-indicator promotion
# from a device's own content — is a learning-design change tracked for Phase 7.
INGEST_LIMITER = RateLimiter(limit=12, window=300, name="ingest")
# Minting a signed PoW challenge (GET /api/register-challenge) is gated by its OWN
# limiter of the SAME class + config as REGISTER_LIMITER, keyed per IP — a separate
# instance ON PURPOSE. Sharing REGISTER_LIMITER's instance would spend the same
# 5-per-10-min budget across BOTH the challenge GET and the register POST, silently
# halving a household's real new-device throughput to ~2. Kept separate, the binding
# Sybil ceiling stays exactly today's 5 registrations/IP/window at the POST gate; the
# challenge cap only stops the HMAC endpoint being used as a free signing/DoS oracle.
REGISTER_CHALLENGE_LIMITER = RateLimiter(limit=5, window=600, name="regchal")


# ---- registration proof-of-work (Sybil hardening, M-02) --------------------
# The k=5 distinct-device corroboration gate (adaptive.CORROBORATION_K) and the
# community feed both ASSUME device registration is expensive. It isn't:
# /api/register is free, unauthenticated and self-service, so a scripted attacker
# can mint the ~5 "distinct devices" needed to fabricate a trending scam family or
# move an adaptive weight. This adds a privacy-preserving, STATELESS friction: the
# server hands out an HMAC-signed challenge and the client must return a hash
# proof-of-work over it BEFORE a token is issued. No CAPTCHA, no third party, no
# account — just a per-device compute cost the honest one-time onboarding pays once
# (sub-second) and a mass-registration bot must pay for EVERY fabricated device.
#
# The challenge is unforgeable (HMAC over secret_salt() — the same server secret
# that salts the k-anon ledger), short-lived (10-min buckets, accepted for ~20 min),
# and each accepted solution is single-use (bounded replay cache below). EXISTING
# device tokens are UNAFFECTED — this gates only NEW registrations.
REGISTER_POW_BUCKET_SECONDS = 600            # a challenge bucket is 10 minutes wide
# A hard ceiling on the difficulty so a mis-set FRAUDSAFE_REGISTER_POW_BITS (a typo
# like 200) can never wedge onboarding with an un-solvable challenge. 24 bits is
# already many seconds of pure-JS hashing on a phone — well past any sane setting.
REGISTER_POW_MAX_BITS = 24


def register_pow_enabled() -> bool:
    """Whether the registration PoW check is active. Read at call time so it can be
    toggled without a restart. Default ENABLED ("1"); "0"/"false"/"no"/"off" disable
    the whole check (challenge minting AND verification), a clean kill-switch."""
    return os.environ.get("FRAUDSAFE_REGISTER_POW", "1").strip().lower() not in (
        "0", "false", "no", "off")


def register_pow_bits() -> int:
    """Current PoW difficulty in required leading ZERO BITS. Read at call time (an
    operator can tune FRAUDSAFE_REGISTER_POW_BITS live). CONSERVATIVE default 16 —
    2**16 hashes is sub-second on any device yet a real per-registration cost — and
    clamped to [0, REGISTER_POW_MAX_BITS] so a typo can neither disable via a
    negative nor freeze clients via an enormous value."""
    try:
        bits = int(os.environ.get("FRAUDSAFE_REGISTER_POW_BITS", "16"))
    except ValueError:
        bits = 16
    return max(0, min(bits, REGISTER_POW_MAX_BITS))


def _leading_zero_bits(digest: bytes) -> int:
    """Count leading zero BITS of a big-endian digest (the PoW difficulty metric)."""
    n = 0
    for byte in digest:
        if byte == 0:
            n += 8
            continue
        n += 8 - byte.bit_length()          # zeros above the top set bit of this byte
        break
    return n


class _RegisterSolutionCache:
    """Bounded, TTL'd set of already-accepted (challenge, pow) solutions so a
    captured challenge+solution can't be replayed to mint a second device. Same
    in-memory, single-process, bounded-dict idiom as RateLimiter — demo scale. The
    TTL covers the full challenge-acceptance window (2 buckets + margin) so an entry
    always outlives the challenge that could reference it; the size cap keeps memory
    bounded by dropping the oldest half, mirroring RateLimiter's trim."""

    def __init__(self, ttl: float = REGISTER_POW_BUCKET_SECONDS * 2 + 120,
                 cap: int = 4096) -> None:
        self.ttl, self.cap = ttl, cap
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def check_and_add(self, key: str) -> bool:
        """True if `key` is FRESH (records it and returns True); False if it was
        already accepted within the TTL (a replay)."""
        now = time.time()
        with self._lock:
            if self._seen.get(key, 0.0) > now - self.ttl:
                return False                            # still-live entry → replay
            self._seen[key] = now
            if len(self._seen) > self.cap:              # bound memory: keep newest half
                newest = sorted(self._seen.items(), key=lambda kv: kv[1])[-self.cap // 2:]
                self._seen = dict(newest)
            return True


REGISTER_SOLUTIONS = _RegisterSolutionCache()


def make_register_challenge() -> dict | None:
    """Mint one stateless, HMAC-signed PoW challenge, or None when the check is
    disabled or no server secret is available (the caller then serves nothing and
    the register handler fail-opens). Shape: {challenge, sig, bits}."""
    if not register_pow_enabled():
        return None
    salt = secret_salt()
    if not salt:                                        # no server secret → fail-open
        return None
    bucket = int(time.time()) // REGISTER_POW_BUCKET_SECONDS
    challenge = f"{bucket}.{secrets.token_hex(8)}"
    sig = hmac.new(salt.encode(), challenge.encode(), hashlib.sha256).hexdigest()
    return {"challenge": challenge, "sig": sig, "bits": register_pow_bits()}


def check_register_proof(challenge: str | None, sig: str | None,
                         pow_solution: str | None) -> tuple[str, str]:
    """Gate a NEW registration behind the proof-of-work. Returns (status, reason):

      • 'ok'     — proof present and valid → issue the token.
      • 'skip'   — the check is disabled (reason 'disabled') or no server secret is
                   configured (reason 'no-secret') → issue the token anyway. Fail-open
                   is INFRA-ONLY: a guardian app must never refuse to onboard because
                   the operator hasn't set a secret. The caller logs the 'no-secret'
                   case so a mis-configuration is loud, not silent.
      • 'reject' — a proof is required but MISSING/forged/stale/too-weak/replayed →
                   the caller returns 400. Reasons: 'missing', 'bad-sig',
                   'bad-challenge', 'stale', 'weak', 'replay'.

    Verifies, in order: presence → constant-time HMAC over the exact challenge bytes
    → freshness (bucket within the last two 10-min windows) → the leading-zero-bits
    proof → single-use (replay cache). Only a server-signed challenge ever reaches
    the freshness/PoW steps, so those never run on attacker-chosen bytes."""
    if not register_pow_enabled():
        return ("skip", "disabled")
    salt = secret_salt()
    if not salt:
        return ("skip", "no-secret")
    if not challenge or not sig or not pow_solution:
        return ("reject", "missing")
    expected = hmac.new(salt.encode(), challenge.encode(), hashlib.sha256).hexdigest()
    # Compare BYTES (not str): hmac.compare_digest raises TypeError on a non-ASCII
    # str, so a crafted non-ASCII sig would otherwise 500 instead of a clean reject
    # (the CR-04 idiom from /api/metrics). Constant-time either way.
    if not hmac.compare_digest(sig.encode("utf-8"), expected.encode("utf-8")):
        return ("reject", "bad-sig")
    try:
        bucket = int(challenge.split(".", 1)[0])
    except (ValueError, IndexError):
        return ("reject", "bad-challenge")
    now_bucket = int(time.time()) // REGISTER_POW_BUCKET_SECONDS
    if bucket > now_bucket or bucket < now_bucket - 1:  # future, or older than ~20 min
        return ("reject", "stale")
    digest = hashlib.sha256(f"{challenge}.{pow_solution}".encode()).digest()
    if _leading_zero_bits(digest) < register_pow_bits():
        return ("reject", "weak")
    if not REGISTER_SOLUTIONS.check_and_add(f"{challenge}.{pow_solution}"):
        return ("reject", "replay")
    return ("ok", "")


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
