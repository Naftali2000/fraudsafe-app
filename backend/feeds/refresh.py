"""FraudSafe background feed-refresh job — the URL-01 fetch/normalize/sign/swap loop (Phase 5).

This is the ONLY place threat feeds are fetched, and it runs entirely OFF the verdict path. A daemon
thread wakes on a fixed cadence, pulls the two obtainable feeds, normalizes them into a hashed cache,
builds an Ed25519-signed versioned bundle, verifies it, and atomically swaps it into the in-memory
`FEEDS` singleton that the verdict path reads (D-03, RESEARCH Pattern 3). A verdict NEVER triggers a
fetch, reads a file, or verifies a signature — the worst case a slow/absent/rate-limited feed can
cause is a stale last-good cache, never a slow or broken verdict.

THE TWO FEEDS (D-01):
  • URLhaus (abuse.ch, CC0 — the bundled feed). We fetch the Auth-Key-gated CSV export, canonicalize
    each URL with `feed_intel._url_hash` (the SAME hasher the verdict path looks up with, so the build
    key == the lookup key — the load-bearing 05-04 contract), map hash -> `dateadded` unix ts, prune
    entries older than the fitted `feed_max_age_days`, and put the result in the signed bundle.
  • Google Web Risk (the cached live-query signal, NOT redistributed). We maintain a LOCAL 4-byte
    hash-prefix DB via the free `threatLists.computeDiff` Update API (`_update_webrisk`) and carry the
    prefixes in the bundle. A full-hash `hashes.search` confirmation is NEVER on any hot path (a local
    prefix match is a sub-critical signal — feed_intel — so a rare 4-byte collision costs at most a
    corroboration-needing CAUTION, Pitfall 6).

OPT-IN + GRACEFUL DEGRADATION (D-02, Pitfall 5). Every external dependency is opt-in via an env secret
and degrades to "no update, keep last-good", mirroring the cloud-AI tier (`llm_intent._client()` -> None):
  • FEED_SIGNING_KEY absent  -> we cannot sign, so refresh_once() returns without swapping.
  • URLHAUS_AUTH_KEY absent / rate-limited -> skip the URLhaus fetch; keep the last-good bundle.
  • WEBRISK_API_KEY absent    -> skip the Web Risk update; keep the current prefix set.
A malformed key, a network error, or a hostile/oversized response is caught and turns into the same
"keep last-good" outcome — the daemon loop is wrapped so it can never crash (T-05-06/07).

SSRF + DoS BOUNDS (T-05-04 / T-05-06). `_get` fetches ONLY the fixed, allow-listed hosts in
`ALLOWED_FETCH_HOSTS`, is HTTPS-only, disables redirects (so a response cannot bounce us off-allowlist),
enforces a hard timeout, and streams with a `MAX_DOWNLOAD_BYTES` cap. The URLhaus parse is bounded by
`MAX_ENTRIES`, the Web Risk diff by `maxDatabaseEntries`/`maxDiffEntries`. A user-supplied URL is NEVER
fetched server-side. Secrets are never logged and never touch the data disk.

SECRETS IN URLs — an honest correction. This used to claim secrets travel "as headers / query params",
implying they stay out of request paths. They cannot: abuse.ch's v2 export takes the Auth-Key as a PATH
SEGMENT (`/v2/files/exports/<AUTH-KEY>/recent.csv`), and there is no header form of that endpoint. The
claim is corrected rather than left as a comforting fiction. What holds instead: no code path prints a
fetch URL — `_get` swallows exceptions without echoing the request, the /api/health status phrases are
fixed strings that never interpolate a URL, and the key is `quote()`d so it cannot reshape the path.
See the SECRET-IN-URL note on `_URLHAUS_EXPORT_TEMPLATE` before adding any logging here.

NOT STARTED AT IMPORT. Importing this module starts nothing — `start_refresh_daemon()` is called by the
server startup wiring in 05-07, and the eval harness never imports it. Importing with no env keys does
no network at all.
"""
from __future__ import annotations

import base64
import csv
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

# ---- guarded optional HTTP client (degrade, never crash the app) ------------
# httpx is present via `anthropic`, but guard the import like security.py's crypto guard so a stripped
# environment still imports this module and simply does no fetching (opt-in skip).
try:
    import httpx
    _HAVE_HTTPX = True
except ImportError:  # pragma: no cover - exercised only where httpx is absent
    httpx = None
    _HAVE_HTTPX = False

from . import FEEDS
from . import bundle
from ..detection import feed_intel                       # reuse _url_hash: build key == verdict lookup key
from ..detection._generated.calibration import CALIBRATION

# ---- data dir (the FRAUDSAFE_DATA_DIR seam, mirrors store.py) ----------------
# Same env var store.py uses (Render mounts a persistent disk at /var/data). The signed bundle and the
# small Web Risk state file live here. Read as a module global so tests can point it at a tempdir.
DATA_DIR = Path(os.environ.get("FRAUDSAFE_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))

# ---- fetch allow-list + transport bounds (SSRF / DoS — T-05-04 / T-05-06) ----
# The ONLY hosts this job may ever contact. A host outside this set is refused before any request is
# issued (SSRF guard); a user-supplied URL is never fetched server-side.
# Keep this set MINIMAL: an entry no code fetches is not free, it is trust granted for nothing.
# `datalake.abuse.ch` was removed 2026-08-04 — it was allow-listed for a bulk export this module
# never requested, so it only ever widened the SSRF boundary.
ALLOWED_FETCH_HOSTS = frozenset({
    "urlhaus-api.abuse.ch",     # URLhaus API / exports (_URLHAUS_EXPORT_URL)
    "webrisk.googleapis.com",   # Google Web Risk Update API (_WEBRISK_DIFF_URL)
})
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024   # 64 MiB hard stream cap — refuse a giant/looping download (DoS)
MAX_ENTRIES = 500_000                   # URLhaus cache entry cap — bound memory even on a hostile dump
HTTP_TIMEOUT = 30.0                     # hard per-request timeout (s); a hung feed never blocks the loop
REFRESH_SECONDS = 6 * 3600             # daemon cadence — 6 h; the store.py time.sleep idiom, no scheduler

# ---- URLhaus export (A5 — endpoint + CSV columns VERIFIED against the live service 2026-08-04) ----
# CSV cols, confirmed against the live dump:
#   id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
#
# THE AUTH-KEY GOES IN THE PATH, NOT IN A HEADER. That is abuse.ch's design, not a choice here — the
# v2 export endpoint is literally /v2/files/exports/<AUTH-KEY>/recent.csv. Probed against the live
# service, which distinguishes the two failure modes precisely:
#
#   404 {"status":404,"message":"page not found"}      /v2/files/exports/recent.csv   <- no key segment
#   401 {"status":401,"message":"Invalid auth token"}  /v2/files/exports/<bogus>/…    <- shape is right
#   404                                                /v2/urls/exports/<bogus>/…     <- "files", not "urls"
#
# ("files" here is abuse.ch's own naming for this export; it is the URL list, despite the word.)
#
# HISTORY, because this cost a phase. The constant shipped as /v2/files/exports/recent.csv — the right
# endpoint family with the key segment simply missing — and the key was sent as an `Auth-Key` header
# instead. That 404s. `_get` turns any 4xx into None (correctly — the keep-last-good contract),
# `_fetch_urlhaus` turns None into a skip, `refresh_once` returns False, so production reported
# feeds:"loading" version 0 forever with entirely valid secrets. A first fix on 2026-08-04 moved it to
# /downloads/csv_recent/ with the header retained; that endpoint exists but answers a header-based key
# with 401 {"error":"Unauthorized"}, so it merely swapped one silent failure for another. Only the
# path-embedded form works. No test can catch any of this: every case monkeypatches `_get`, so nothing
# ever dereferences this constant.
#
# If you change it again, curl it FIRST with a bogus key — 404 means the shape is wrong, 401 means the
# shape is right. That one check is the whole difference between a working feed and a silent no-op.
#
# SECRET-IN-URL. The key is now inside the request URL, so the T-05-08 "secrets never in URLs" property
# no longer holds for this one request and cannot be made to hold — the API requires it. Nothing here
# logs a URL: `_get` swallows exceptions without echoing the request, `_set_status` never interpolates
# a URL, and `/api/health` serves only those fixed phrases. KEEP IT THAT WAY — any future logging,
# tracing or error-reporting that prints the fetch URL leaks the Auth-Key.
_URLHAUS_EXPORT_TEMPLATE = "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
_MAX_AGE_DAYS = CALIBRATION["feed_max_age_days"]         # prune URLhaus entries older than this (D-06 bound)

# ---- Web Risk Update API (opt-in; local hash-prefix DB) ----------------------
_WEBRISK_DIFF_URL = "https://webrisk.googleapis.com/v1/threatLists:computeDiff"
_WEBRISK_THREAT_TYPE = "SOCIAL_ENGINEERING"              # the phishing list; MALWARE/UNWANTED are separate
_WEBRISK_PREFIX_LEN = 4                                  # 4-byte prefixes — matches feed_intel._webrisk_prefix
WEBRISK_MAX_DIFF_ENTRIES = 1 << 20                      # 1,048,576 — bound a single diff (DoS)
WEBRISK_MAX_DB_ENTRIES = 1 << 20                        # 1,048,576 — bound the whole local DB (DoS)
_WEBRISK_STATE_FILE = "webrisk_state.json"              # persists versionToken + prefixes across cycles


# ---- last-cycle status (honest diagnosability, surfaced by /api/health) ------
# Why this exists: every failure mode in this module degrades to the SAME observable — FEEDS stays
# empty, so /api/health reports feeds:"loading" version 0. That is correct behaviour and a terrible
# diagnostic: a missing signing key, a missing URLhaus key, a rejected key, a dead URL and a
# signature/pin mismatch are externally identical. Distinguishing them cost a full source trace once
# (the wrong-URL bug above); this makes it a glance instead. Mirrors security.rate_limit_detail().
#
# NEVER put a secret, a key fragment, or a fetched URL in here — it is served unauthenticated.
_last_status = "not run yet"


def _set_status(status: str) -> None:
    global _last_status
    _last_status = status


def last_refresh_status() -> str:
    """The outcome of the most recent refresh_once() — a short, secret-free phrase for /api/health."""
    return _last_status


# ---- published bundle, held in MEMORY (what /api/feed-bundle serves) ---------
# The exact canonical bytes + detached signature of the last bundle that PASSED verify-before-swap.
#
# This used to be served off the data disk, and on the free Render plan that silently never worked:
# there is no mounted disk, so `write_bundle` raised on /var/data and `refresh_once`'s best-effort
# `except Exception: pass` swallowed it. The in-memory swap still succeeded, so /api/health said
# feeds:"ok" with 14,697 entries live on the verdict path while /api/feed-bundle returned 404 —
# server-side detection fine, device distribution dead, and nothing anywhere said so. URL-02 and
# OFFLINE-03 both hang off that endpoint.
#
# Memory is the honest source here: the server already holds everything the endpoint needs, and it
# removes a disk dependency that a diskless plan cannot satisfy. Set ONLY after load_and_swap returns
# True, so the bytes served are exactly the bytes that verified against the pinned key — an
# unverified or rolled-back bundle can never reach a device through this path.
_published: tuple[bytes, bytes] | None = None


def _set_published(bundle_json: bytes, sig: bytes) -> None:
    global _published
    _published = (bundle_json, sig)


def published_bundle() -> tuple[bytes, bytes] | None:
    """(canonical_json, detached_sig) of the last VERIFIED bundle, or None before one exists.

    Public feed data, already signed — safe to serve unauthenticated (T-05-01: a consumer re-checks
    the detached signature over these exact bytes before swapping it in)."""
    return _published


# ---- SSRF/DoS-bounded HTTPS GET ---------------------------------------------
def _get(url: str, *, params: dict | None = None, headers: dict | None = None) -> str | None:
    """Fetch `url` as text, or return None on ANY refusal/failure (keep last-good). The trust boundary
    for every outbound request: HTTPS-only, host must be in ALLOWED_FETCH_HOSTS (SSRF), redirects off,
    a hard timeout, and a MAX_DOWNLOAD_BYTES stream cap (DoS). Refused requests never touch the wire."""
    if not _HAVE_HTTPX:
        return None
    parts = urlsplit(url)
    if parts.scheme != "https":                          # HTTPS-only — no cleartext feed fetch (V9)
        return None
    if (parts.hostname or "") not in ALLOWED_FETCH_HOSTS:  # SSRF guard (T-05-04) — refuse before any I/O
        return None
    try:
        with httpx.stream("GET", url, params=params, headers=headers,
                          timeout=HTTP_TIMEOUT, follow_redirects=False) as r:
            r.raise_for_status()                         # 4xx/5xx (e.g. a 429 throttle) -> keep last-good
            total = 0
            chunks: list[bytes] = []
            for chunk in r.iter_bytes():
                total += len(chunk)
                if total > MAX_DOWNLOAD_BYTES:            # DoS stream cap — abort a runaway download
                    return None
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
    except Exception:
        return None                                      # network/timeout/parse error -> keep last-good


# ---- URLhaus fetch + defensive CSV parse + prune ----------------------------
def _parse_dateadded(s: str) -> float | None:
    """Parse a URLhaus `dateadded` (UTC) to a unix ts, or None if unparseable (row is then skipped)."""
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(s.strip(), fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def _parse_urlhaus_csv(text: str) -> dict[str, float]:
    """Parse the URLhaus CSV into {feed_intel._url_hash(url): dateadded_ts}, DEFENSIVELY: comment (`#`),
    blank, short, and junk-URL rows are skipped and never raise; the result is bounded by MAX_ENTRIES.

    The hash is `feed_intel._url_hash` (NOT a re-implementation) so the build key equals the verdict-path
    lookup key — the load-bearing 05-04 contract. A non-host / junk URL hashes to "" and is dropped."""
    out: dict[str, float] = {}
    if not text:
        return out
    rows = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    for row in csv.reader(rows):
        if len(out) >= MAX_ENTRIES:                      # entry cap read at call time (DoS bound)
            break
        if len(row) < 3:                                 # need at least id,dateadded,url
            continue
        ts = _parse_dateadded(row[1])
        if ts is None:
            continue
        h = feed_intel._url_hash(row[2].strip())
        if not h:                                        # junk / non-host URL -> skip
            continue
        out[h] = ts
    return out


def _prune_stale(entries: dict[str, float]) -> dict[str, float]:
    """Drop URLhaus entries older than `feed_max_age_days` — bounds the cache size and matches the
    verdict-path decay (past max-age a hit already contributes 0, so a stale entry is dead weight)."""
    cutoff = time.time() - _MAX_AGE_DAYS * 86400.0
    return {h: ts for h, ts in entries.items() if ts >= cutoff}


def _fetch_urlhaus() -> dict[str, float] | None:
    """Fetch + parse + prune the URLhaus export, or None to SKIP (keep last-good). None is returned when
    the Auth-Key is absent (opt-in), the fetch fails/throttles, or the parse yields nothing (never wipe
    the cache with an empty bundle) — the Pitfall-5 graceful-degradation contract."""
    key = (os.environ.get("URLHAUS_AUTH_KEY") or "").strip()
    if not key:
        return None                                      # opt-in: no Auth-Key -> skip (keep last-good)
    # quote() so a key containing a URL-special character cannot alter the path shape; safe="" so even
    # a "/" is escaped rather than silently redirecting the request at a different endpoint.
    text = _get(_URLHAUS_EXPORT_TEMPLATE.format(auth_key=quote(key, safe="")))
    if text is None:
        return None                                      # fetch failed / rate-limited -> keep last-good
    pruned = _prune_stale(_parse_urlhaus_csv(text))
    return pruned or None                                # empty parse -> skip (do not wipe last-good)


# ---- Web Risk local hash-prefix DB via computeDiff (opt-in, off every hot path) ----
def _webrisk_state_path() -> Path:
    return DATA_DIR / _WEBRISK_STATE_FILE


def _read_webrisk_state() -> dict:
    """Load the persisted {versionToken, recommendedNextDiff, prefixes:[b64]} or {} — defensive read."""
    p = _webrisk_state_path()
    try:
        if not p.exists():
            return {}
        data = json.loads(p.read_text("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_webrisk_state(token: str, next_diff: str, prefixes) -> None:
    """Persist the versionToken + recommendedNextDiff + prefixes atomically (best-effort). Plain JSON —
    these are public threat-list prefixes, not user data, so no Fernet-at-rest is needed."""
    payload = {
        "versionToken": token,
        "recommendedNextDiff": next_diff,
        "prefixes": sorted(base64.b64encode(p).decode() for p in prefixes),
    }
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        p = _webrisk_state_path()
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(json.dumps(payload), "utf-8")
        os.replace(tmp, p)                               # atomic (mirrors bundle._atomic_write)
    except Exception:
        pass                                             # best-effort — a failed persist just re-fetches


def _decode_raw_hashes(additions: dict | None) -> set[bytes]:
    """Decode a computeDiff `additions` block into a set of 4-byte prefixes. Only prefixSize == 4 is
    kept (matches feed_intel._webrisk_prefix); any other size is ignored defensively."""
    out: set[bytes] = set()
    if not isinstance(additions, dict):
        return out
    for rh in additions.get("rawHashes", []) or []:
        try:
            if int(rh.get("prefixSize", 0)) != _WEBRISK_PREFIX_LEN:
                continue
            blob = base64.b64decode(rh.get("rawHashes", "") or "")
        except Exception:
            continue                                     # a malformed additions block -> skip, never raise
        for i in range(0, len(blob) - _WEBRISK_PREFIX_LEN + 1, _WEBRISK_PREFIX_LEN):
            out.add(blob[i:i + _WEBRISK_PREFIX_LEN])
    return out


def _apply_webrisk_diff(resp: dict, prev_prefixes: frozenset) -> frozenset:
    """Apply a computeDiff response to the previous prefix set. RESET replaces the set with its
    additions; DIFF removes the entries at `removals.rawIndices.indices` (indices into the SORTED prefix
    list — Web Risk's on-the-wire ordering) then adds the additions. Applying removals FAITHFULLY is the
    freshness mechanism (Google expires stale entries via removals, which is why feed_intel scores a
    PRESENT Web Risk prefix at age 0 / full weight — the documented D-06 divergence). Bounded by
    WEBRISK_MAX_DB_ENTRIES (DoS)."""
    additions = _decode_raw_hashes(resp.get("additions"))
    if str(resp.get("responseType", "")).upper() == "RESET":
        new_set = additions                              # RESET -> the additions ARE the whole new DB
    else:                                                # DIFF (the default) — remove-by-index, then add
        cur = sorted(prev_prefixes)                      # lexicographic byte order == Web Risk's ordering
        drop = set(resp.get("removals", {}).get("rawIndices", {}).get("indices", []) or [])
        kept = [p for i, p in enumerate(cur) if i not in drop]
        new_set = set(kept) | additions
    if len(new_set) > WEBRISK_MAX_DB_ENTRIES:            # DoS bound — refuse an over-large local DB
        return prev_prefixes
    return frozenset(new_set)


def _update_webrisk(prev_token: str, prev_prefixes: frozenset) -> tuple[frozenset, str]:
    """Maintain the local Web Risk 4-byte prefix DB via the free `threatLists.computeDiff` Update API
    (opt-in, D-02). Returns (new_prefixes, new_token); on a missing key or ANY error returns
    (prev_prefixes, prev_token) unchanged (graceful). A RESET replaces the set, a DIFF applies
    additions/removals; the newVersionToken + recommendedNextDiff + prefixes are persisted under DATA_DIR
    so the next cycle resumes the diff. NEVER calls `hashes.search` — a full-hash confirmation stays off
    every hot path (a local 4-byte prefix match is a sub-critical feed_intel signal — Pitfall 6)."""
    key = os.environ.get("WEBRISK_API_KEY")
    if not key:
        return prev_prefixes, prev_token                 # opt-in: no key -> keep current set (D-02)
    params = {
        "threatType": _WEBRISK_THREAT_TYPE,
        "constraints.maxDiffEntries": WEBRISK_MAX_DIFF_ENTRIES,     # DoS: bound a single diff
        "constraints.maxDatabaseEntries": WEBRISK_MAX_DB_ENTRIES,   # DoS: bound the whole local DB
        "key": key,
    }
    if prev_token:
        params["versionToken"] = prev_token              # resume from the saved token (freshness via removals)
    raw = _get(_WEBRISK_DIFF_URL, params=params)
    if raw is None:
        return prev_prefixes, prev_token                 # fetch failed / throttled -> keep current set
    try:
        resp = json.loads(raw)
        if not isinstance(resp, dict):
            return prev_prefixes, prev_token
        new_prefixes = _apply_webrisk_diff(resp, prev_prefixes)
        new_token = str(resp.get("newVersionToken", prev_token) or prev_token)
        next_diff = str(resp.get("recommendedNextDiff", "") or "")
        _write_webrisk_state(new_token, next_diff, new_prefixes)
        return new_prefixes, new_token
    except Exception:
        return prev_prefixes, prev_token                 # any parse error -> keep current set (graceful)


# ---- build + sign + verify-swap ---------------------------------------------
def _build_bundle(url_hashes: dict[str, float], webrisk_prefixes: list[str]) -> dict:
    """Assemble the versioned bundle dict. The version must be monotonic ACROSS RESTARTS, not just
    within a process.

    It used to be `FEEDS.version + 1`, which is monotonic only while the process lives. FEEDS starts
    empty at version 0 on every boot, nothing reloads bundle.json at startup, and the free Render
    plan has no disk and sleeps after ~15 min idle — so in production every cold start republished
    **version 1**, forever. Inert while nothing consumes the bundle, but OFFLINE-03 specifies a
    client that REFUSES DOWNGRADES: it would accept version 1 once and then reject every later
    bundle, silently, with fresher content each time. Refusing a downgrade is correct behaviour, so
    nothing would look broken.

    A unix timestamp is monotonic across restarts with no persistence at all, which is why it beats
    a stored counter here (there is nowhere durable to store one on this plan). The max() keeps the
    sequence strictly increasing even if the wall clock steps backwards (NTP), since load_and_swap
    requires STRICTLY greater and an equal-or-lower version is refused as a replay/rollback."""
    return {
        "version": max(FEEDS.version + 1, int(time.time())),
        "built_at": time.time(),
        "url_hashes": url_hashes,
        "webrisk_prefixes": webrisk_prefixes,
    }


def refresh_once() -> bool:
    """One refresh cycle: fetch URLhaus + update Web Risk -> build -> sign -> atomic write -> verify-swap.
    Returns True iff a newer verified bundle was swapped into FEEDS. Returns False (FEEDS untouched) on
    any missing key / fetch failure / signing error — the whole thing degrades, never raises."""
    sk_b64 = os.environ.get("FEED_SIGNING_KEY")
    if not sk_b64:
        _set_status("FEED_SIGNING_KEY not set — cannot sign a bundle")
        return False                                     # no signing key -> keep last-good (T-05-08)
    url_hashes = _fetch_urlhaus()
    if url_hashes is None:
        # Split the two causes: an unset Auth-Key is an ops omission, a failed fetch is a live problem
        # (bad key -> 401, throttled -> 429, wrong path -> 404). Both look identical without this.
        _set_status("URLHAUS_AUTH_KEY not set — urlhaus fetch skipped"
                    if not os.environ.get("URLHAUS_AUTH_KEY")
                    else "urlhaus fetch failed or returned no usable rows")
        return False                                     # URLhaus unavailable -> keep last-good (never wipe)
    state = _read_webrisk_state()
    prev_prefixes = frozenset(base64.b64decode(p) for p in state.get("prefixes", []))
    prefixes, _token = _update_webrisk(state.get("versionToken", ""), prev_prefixes)
    webrisk_b64 = sorted(base64.b64encode(p).decode() for p in prefixes)
    new_bundle = _build_bundle(url_hashes, webrisk_b64)
    try:
        sig = bundle.sign_bundle(new_bundle, sk_b64)
    except Exception:
        _set_status("FEED_SIGNING_KEY is not a valid base64 Ed25519 private key")
        return False                                     # malformed signing key -> keep last-good (no crash)
    # Best-effort disk copy. NO LONGER LOAD-BEARING: /api/feed-bundle serves from memory (see
    # `published_bundle`), because on a diskless plan this raises every cycle and the swallow below
    # made that invisible. Kept because an operator with a disk mounted can inspect the published
    # bytes, and it costs two lines — but nothing reads it back, including at startup.
    try:
        bundle.write_bundle(new_bundle, sig, DATA_DIR)
    except Exception:
        pass                                             # no disk / read-only FS -> memory still serves
    # verify-before-swap. In production the pin is a placeholder until the 05-07 re-pin, so this returns
    # False (keep last-good) BY DESIGN; a matching pin (tests / post-re-pin) swaps the newer bundle in.
    canonical_bytes = bundle.canonical(new_bundle)
    swapped = bundle.load_and_swap(canonical_bytes, sig)
    if swapped:
        # Only AFTER a verified swap. These exact bytes are what the pinned key validated, so a
        # device re-checking the detached signature over them gets the same answer this server did.
        _set_published(canonical_bytes, sig)
    # A False here means the freshly-signed bundle did not verify against PINNED_PUBKEY_B64 — i.e. the
    # FEED_SIGNING_KEY secret and the committed pin are halves of DIFFERENT keypairs. That is the one
    # failure the operator cannot diagnose from outside, so name it explicitly.
    _set_status(f"ok — swapped bundle version {FEEDS.version} ({len(url_hashes)} urlhaus entries)"
                if swapped
                else "bundle signed but REJECTED by the pinned public key — "
                     "FEED_SIGNING_KEY does not match PINNED_PUBKEY_B64")
    return swapped


# ---- daemon (NOT started at import — 05-07 wires startup) -------------------
def _loop() -> None:
    while True:
        try:
            refresh_once()
        except Exception:
            pass                                         # never crash the loop (T-05-06/07); retry next cycle
        time.sleep(REFRESH_SECONDS)


def start_refresh_daemon() -> threading.Thread:
    """Start the background refresh loop as a daemon thread and return it. Called by the 05-07 server
    startup wiring — NEVER at import, and never on a request path."""
    t = threading.Thread(target=_loop, name="fraudsafe-feed-refresh", daemon=True)
    t.start()
    return t
