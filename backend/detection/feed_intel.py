"""Threat-feed hit signal — the live `feed:urlhaus` / `feed:webrisk` fusion input (Phase 5, URL-03).

This is the verdict-path half of the URL threat-intelligence layer: it takes the URLs in a message,
canonicalizes and hashes each one, looks it up in the in-memory FEEDS singleton (URLhaus SHA-256
hashes + Google Web Risk 4-byte prefixes), and turns a hit into a single bounded, sub-critical
`Signal` the fusion engine consumes. Its master analog is `ml_signal.py` — the same shape of object:
a bounded, sub-critical, CALIBRATION-fitted Signal from a guarded-optional source that degrades to [].

NEVER-BLOCK (URL-02, D-04). `signal()` reads the FEEDS singleton IN MEMORY only — it never reads a
file, never makes a network call, and never verifies a signature on the request path. A refresh job
(05-05) fetches, verifies (Ed25519, 05-02), and swaps the whole cache in wholesale AFTER the fact; the
verdict path sees either the whole old cache or the whole new one (an atomic reference swap in
CPython), never a half-built one. So a slow, absent, tampered, or rolled-back feed can never slow or
corrupt a verdict — the worst case is an empty/stale last-good cache, which yields no signal. The
whole body is wrapped so ANY failure returns [] (the classical analog of "the LLM must emit valid
JSON or we drop it"). The cache is EMPTY until the 05-05 refresh runs, so today `signal()` returns []
for every input and the eval harness is byte-identical (this layer is additive).

SUB-CRITICAL — feed-alone DANGER is structurally impossible (URL-03 / D-05). The emitted weight is at
most `_FEED_WEIGHT`, and `_FEED_WEIGHT < critical_weight` is ASSERTED AT IMPORT (mirroring
ml_signal.py's `_ML_CAP < critical_weight`). Because a single feed hit's weight stays below the
critical floor, `orchestrator._critical_present` never fires on it, so a lone (or even multiple) feed
hit fuses to at most CAUTION — never DANGER. A poisoned/false feed entry is therefore bounded to a
corroboration-needing CAUTION, not an unaided DANGER. A corroborating CRITICAL rule signal (an OTP
ask, a spoofed domain) still floors DANGER as intended.

DEFERRED — cache lookup is EXACT-URL-only. We hash the canonical URL (URLhaus lists full URLs) and do
one membership test. Registrable-host cache hashing — RESEARCH Q4's "hash both" campaign-catch, which
would also flag every URL under a domain seen once in the feed — is DEFERRED as a deliberate
simplification. Host/registrable are still computed here, but ONLY to drive the D-07 shared-host cap +
allowlist, never as a second cache key. When 05-05 builds the real bundle it MUST hash with `_url_hash`
below so the build key and the lookup key agree.

DIVERGENCE — Web Risk prefix hits are scored at age 0 / full weight BY DESIGN. URLhaus entries carry a
`dateadded` timestamp, so their weight decays exponentially off it (D-06). Web Risk's local prefix DB
carries NO per-entry timestamp: the `threatLists.computeDiff` protocol (05-05) maintains freshness by
issuing REMOVALS (Google expires stale entries out of the diff), so a prefix that is PRESENT in the
local set is fresh by construction. Scoring it at age 0 is the honest reading of that protocol, not an
oversight — a documented divergence from URLhaus dateadded-decay.

CAPPED / SUPPRESSED (D-07). A hit whose host is a shortener/CDN/shared host (many unrelated sites live
behind it) is discounted by `feed_sharedhost_cap`; a hit on a high-trust allowlisted host is
suppressed entirely. Both lists ship as DATA in the SSOT (detection-data/indicators.yaml → compiled
into _generated/taxonomy.py) so the on-device JS engine caps/suppresses identically (DATA-05).

Engine wiring is 05-07; here the tests drive `feed_intel.signal()` + `orchestrator.score()` directly
(the test_ml_signal pattern), so the contract is proven without touching engine.py / orchestrator.py.
"""
from __future__ import annotations

import hashlib
import time
from urllib.parse import urlparse

from ..schema import Signal
from ..feeds import FEEDS
from . import url_intel
from ._generated.calibration import CALIBRATION
from ._generated.taxonomy import SHARED_HOSTS, HIGH_TRUST_ALLOWLIST

# ---- fitted, bounded, versioned parameters (from the drift-gated calibration SSOT) ----
# Read from CALIBRATION — never a hard-coded literal (the SSOT + drift-gate discipline, D-06). The
# import-time assert is the URL-03 spine: it makes "a feed hit alone can never DANGER" true by
# construction, with no orchestrator change required (mirrors ml_signal.py:87-90).
_FEED_WEIGHT = CALIBRATION["feed_weight"]                # full weight of a fresh, uncapped feed hit
_HALF_LIFE = CALIBRATION["feed_half_life_days"]          # URLhaus dateadded decay half-life (D-06)
_MAX_AGE = CALIBRATION["feed_max_age_days"]              # past this age a URLhaus hit contributes 0
_SHAREDHOST_CAP = CALIBRATION["feed_sharedhost_cap"]     # extra discount for a shortener/CDN/shared host
_BARE_CAP = CALIBRATION["bare_host_cap"]                 # FIX-7: discount for a schemeless host in prose
assert _FEED_WEIGHT < CALIBRATION["critical_weight"], \
    "feed hit must stay below the critical floor (URL-03: never DANGER alone)"

# Plain-language, bilingual reason (never a raw score, never a detector id / jargon). Honest for both
# feeds — URLhaus and Web Risk are both public lists of reported malicious URLs.
_REASON_EN = "This link appears on a public list of reported scam and malware websites."
_REASON_HE = "הקישור מופיע ברשימה ציבורית של אתרי הונאה ותוכנות זדוניות שדווחו."


# ---- canonicalization + hashing (reuse url_intel — do not re-implement) ----
def _canonical(url: str) -> str:
    """The canonical URL string both hashers agree on: the validated, lowercased host + path + query,
    with the fragment and a bare trailing slash dropped. Reuses `url_intel._host` / `_normalize`
    (parity with the offline layer + the ccSLD/host-validation already solved there). Returns "" for
    anything that is not a plausible host, so junk text never produces a spurious cache key."""
    host = url_intel._host(url)
    if not host:
        return ""
    parts = urlparse(url_intel._normalize(url))
    path = (parts.path or "").rstrip("/")
    canon = host + path
    if parts.query:
        canon = canon + "?" + parts.query
    return canon


def _url_hash(url: str) -> str:
    """SHA-256 hex of the canonical URL — the EXACT-URL cache key (URLhaus lists full URLs). The 05-05
    bundle builder MUST hash with this same function so the build key and the lookup key agree."""
    canon = _canonical(url)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest() if canon else ""


def _webrisk_prefix(url: str) -> bytes:
    """The Web Risk local-DB lookup key: the first 4 bytes of SHA-256(canonical URL)."""
    canon = _canonical(url)
    return hashlib.sha256(canon.encode("utf-8")).digest()[:4] if canon else b""


# ---- freshness decay + shared-host cap + allowlist (D-06 / D-07) ----
def _decay(age_days: float) -> float:
    """Exponential freshness decay off the URLhaus dateadded timestamp (D-06): 1.0 when fresh, 0.5 at
    the half-life, 0.25 at twice it, and exactly 0.0 once at/past max-age. Web Risk hits bypass this
    (scored at age 0 — see `signal()`), because their prefix DB carries no per-entry timestamp."""
    if age_days >= _MAX_AGE:
        return 0.0
    return 0.5 ** (age_days / _HALF_LIFE)


def _under(host: str, domains: list[str]) -> bool:
    """True if `host` IS one of `domains` or a sub-host of one, label-boundary safe: 'evil-google.com'
    does NOT match 'google.com', but 'mail.google.com' does. Suffix-match (not bare registrable
    membership) so multi-label list entries (s3.amazonaws.com, sites.google.com) and the gov.il ccSLD
    subdomains are matched correctly."""
    return any(host == d or host.endswith("." + d) for d in domains)


def _is_shared_host(host: str) -> bool:
    """Host is a shortener / CDN / shared-hosting domain (D-07) — a hit here is discounted."""
    return _under(host, SHARED_HOSTS)


def _is_allowlisted(host: str) -> bool:
    """Host is a major high-trust domain (D-07) — a hit here is suppressed entirely."""
    return _under(host, HIGH_TRUST_ALLOWLIST)


def _effective_weight(age_days: float, host: str, bare: bool = False) -> float:
    """The bounded feed weight after freshness decay, the shared-host cap, the bare-host cap and
    allowlist suppression: `_FEED_WEIGHT * _decay(age)`, times `_SHAREDHOST_CAP` on a shared host,
    times `_BARE_CAP` when the URL was a SCHEMELESS host recovered from running text (FIX-7), and
    0.0 if allowlisted. The two caps compound deliberately — a bare host on a shortener is the
    weakest observation this layer can make."""
    if _is_allowlisted(host):
        return 0.0
    w = _FEED_WEIGHT * _decay(age_days)
    if _is_shared_host(host):
        w *= _SHAREDHOST_CAP
    if bare:
        w *= _BARE_CAP
    return w


# ---- the one public aggregator the engine calls (05-07 wires it) ----
def signal(text: str) -> list[Signal]:
    """A single bounded, sub-critical Signal for the highest-weight feed hit among the URLs in `text`,
    or [] when nothing hits (or on ANY failure). Reads the in-memory FEEDS singleton ONLY — no file
    read, no network, no signature check (URL-02 never-block; the whole body degrades to [] per D-04).

    For each URL: skip it if the host is allowlisted (D-07); otherwise take the EXACT-URL hash and, if
    present in the URLhaus cache, score it at its decayed-and-capped effective weight; and take the
    4-byte prefix and, if present in the Web Risk set, score it at age 0 (full weight, BY DESIGN — see
    the module docstring). Emit ONE Signal = the single highest-weight candidate."""
    try:
        cache = FEEDS.cache
        prefixes = FEEDS.webrisk_prefixes
        now = time.time()
        best_w = 0.0
        best_det = ""
        for url, bare in url_intel.find_urls_tagged(text):
            host = url_intel._host(url)
            if not host:
                continue
            if _is_allowlisted(host):
                continue                        # high-trust domain — suppressed entirely (D-07)
            # URLhaus: EXACT-URL hash, decayed off the stored dateadded timestamp (D-06).
            h = _url_hash(url)
            if h and h in cache:
                age_days = max(0.0, (now - cache[h]) / 86400.0)
                w = _effective_weight(age_days, host, bare)
                if w > best_w:
                    best_w, best_det = w, "feed:urlhaus"
            # Web Risk: a local 4-byte prefix match is scored at age 0 / full weight BY DESIGN — the
            # computeDiff protocol (05-05) maintains freshness via removals, so a present prefix is
            # fresh by construction (a documented divergence from URLhaus dateadded-decay, not a bug).
            pfx = _webrisk_prefix(url)
            if pfx and pfx in prefixes:
                w = _effective_weight(0.0, host, bare)
                if w > best_w:
                    best_w, best_det = w, "feed:webrisk"
        if best_w <= 0.0 or not best_det:
            return []
        return [Signal(detector=best_det, weight=round(best_w, 3),
                       text_en=_REASON_EN, text_he=_REASON_HE)]
    except Exception:
        return []                               # D-04: never block the verdict — degrade to no signal
