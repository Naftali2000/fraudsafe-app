"""Background feed-refresh tests — the URL-01 fetch/normalize/bound/graceful contract (Phase 5).

Proves the load-bearing properties of backend/feeds/refresh.py directly, so a regression is a red
build independent of the eval harness. The refresh job is the ONLY place feeds are fetched (never on
the verdict path); this suite pins down its safety envelope:

  (1) URLhaus CSV PARSE      — a fixture of a few rows -> the expected {feed_intel._url_hash: dateadded}
                               entries; comment / blank / malformed / junk-URL rows are SKIPPED, not
                               raised. The hash IS feed_intel._url_hash so the build key == the
                               verdict-path lookup key (the 05-04 contract).
  (2) ENTRY-CAP BOUND (DoS)  — an input exceeding MAX_ENTRIES is truncated to the cap (bounded memory).
  (3) HOST ALLOWLIST (SSRF)  — _get refuses any host outside ALLOWED_FETCH_HOSTS and any non-HTTPS
                               scheme WITHOUT issuing the request; an allowed HTTPS host is let through.
  (4) MISSING-KEY GRACEFUL   — with URLHAUS_AUTH_KEY / WEBRISK_API_KEY / FEED_SIGNING_KEY unset,
                               refresh_once() returns without swapping and FEEDS is unchanged (no raise).
  (5) SUCCESSFUL REFRESH     — a mocked URLhaus fetch + a real in-test Ed25519 signing key (with the
                               verifier re-pinned to the matching public key) builds/signs/verifies/
                               swaps a versioned bundle: FEEDS.version increments, FEEDS.cache is
                               populated with the dateadded timestamps.
  (6/7) WEB RISK DIFF/RESET  — a monkeypatched computeDiff RESET replaces the local prefix set; a DIFF
                               applies additions + index removals; the maxDatabaseEntries/maxDiffEntries
                               caps and the saved versionToken are sent on the request.
  (8) WEB RISK MISSING KEY   — with WEBRISK_API_KEY unset the prefix set is left unchanged (no fetch).
  (9) WEB RISK TOKEN PERSIST — the newVersionToken + prefixes persist to DATA_DIR across calls.
  (10) NO NETWORK AT IMPORT  — importing refresh starts no daemon thread (opt-in; 05-07 wires startup).

All network is mocked (the module's `_get` httpx helper is monkeypatched) — no real HTTP ever runs.
No key material is committed — the Ed25519 keypair is generated fresh in-test (the test_feed_bundle idiom).

Run:  py tests/test_feed_refresh.py   (or via pytest)
"""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Throwaway data dir — the sanctioned test-isolation seam (refresh writes bundle.json + webrisk state).
# Set BEFORE importing refresh so its module-level DATA_DIR resolves here.
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-refresh-"))
os.environ.pop("ANTHROPIC_API_KEY", None)

from cryptography.hazmat.primitives import serialization                        # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from backend.feeds import FEEDS                                                 # noqa: E402
from backend.feeds import bundle                                               # noqa: E402
from backend.feeds import refresh                                             # noqa: E402
from backend.detection import feed_intel                                       # noqa: E402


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
_KEYS = ("URLHAUS_AUTH_KEY", "WEBRISK_API_KEY", "FEED_SIGNING_KEY")


# ---- FEEDS snapshot / restore (the test_ml_signal _SESS idiom) --------------
def _snapshot_feeds():
    return (dict(FEEDS.cache), frozenset(FEEDS.webrisk_prefixes), FEEDS.version, FEEDS.built_at)


def _restore_feeds(s) -> None:
    FEEDS.cache, FEEDS.webrisk_prefixes, FEEDS.version, FEEDS.built_at = \
        dict(s[0]), frozenset(s[1]), s[2], s[3]


def _reset_feeds() -> None:
    FEEDS.cache, FEEDS.webrisk_prefixes, FEEDS.version, FEEDS.built_at = {}, frozenset(), 0, 0.0


def _save_keys() -> dict:
    return {k: os.environ.get(k) for k in _KEYS}


def _restore_keys(saved: dict) -> None:
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def _pin_test_key() -> None:
    bundle.PINNED_PUBKEY_B64 = _PUB_B64


def _unpin() -> None:
    bundle.PINNED_PUBKEY_B64 = bundle.PLACEHOLDER_PUBKEY_B64


def _fresh_data_dir() -> Path:
    d = Path(tempfile.mkdtemp(prefix="fraudsafe-refresh-t-"))
    refresh.DATA_DIR = d
    return d


# ---- URLhaus CSV fixture ----------------------------------------------------
def _csv_fixture(url_rows: list[tuple[str, str]]) -> str:
    """Build a URLhaus-shaped CSV: a comment header block, blank lines, then quoted data rows
    (id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter) plus junk rows."""
    lines = [
        "###########################################################",
        "# abuse.ch URLhaus Database Dump (CSV - recent URLs only) #",
        "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter",
        "###########################################################",
        "",
    ]
    for i, (url, da) in enumerate(url_rows, 1):
        lines.append(f'"{i}","{da}","{url}","online","{da}","malware_download",'
                     f'"elf,mirai","https://urlhaus.abuse.ch/url/{i}/","reporter{i}"')
    # a malformed row (bad date + non-URL) and a short junk row — both must be skipped, never raised
    lines.append('"98","not-a-date","this is not a url"')
    lines.append("garbage,,,")
    return "\n".join(lines)


def _da(days_ago: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")


def _expected_ts(da: str) -> float:
    return datetime.strptime(da, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


# ---- Web Risk computeDiff response fixtures ---------------------------------
def _raw_hashes_b64(prefixes: list[bytes]) -> str:
    return base64.b64encode(b"".join(prefixes)).decode()


def _reset_response(prefixes: list[bytes], token: str = "v1") -> str:
    return json.dumps({
        "responseType": "RESET",
        "additions": {"rawHashes": [{"prefixSize": 4, "rawHashes": _raw_hashes_b64(prefixes)}]},
        "newVersionToken": token,
        "recommendedNextDiff": "2026-07-23T00:00:00Z",
    })


def _diff_response(additions: list[bytes], remove_indices: list[int], token: str = "v2") -> str:
    return json.dumps({
        "responseType": "DIFF",
        "additions": {"rawHashes": [{"prefixSize": 4, "rawHashes": _raw_hashes_b64(additions)}]},
        "removals": {"rawIndices": {"indices": remove_indices}},
        "newVersionToken": token,
        "recommendedNextDiff": "2026-07-23T00:00:00Z",
    })


# =============================================================================
# (1) URLhaus CSV parse
# =============================================================================
def test_urlhaus_csv_parse():
    """A fixture of a few rows -> the expected {feed_intel._url_hash: dateadded_ts}; comment / blank /
    malformed / junk-URL rows are skipped, not raised. The hash is feed_intel._url_hash (build==lookup)."""
    da = _da(2)
    url1 = "https://evil-a.example/login"
    url2 = "https://evil-b.example/pay?x=1"
    parsed = refresh._parse_urlhaus_csv(_csv_fixture([(url1, da), (url2, da)]))
    assert parsed.get(feed_intel._url_hash(url1)) == _expected_ts(da), "url1 must hash to its dateadded ts"
    assert parsed.get(feed_intel._url_hash(url2)) == _expected_ts(da), "url2 must hash to its dateadded ts"
    assert len(parsed) == 2, f"comment/blank/malformed/junk rows must be skipped, got {parsed!r}"


# =============================================================================
# (2) entry-cap bound (DoS)
# =============================================================================
def test_entry_cap_truncates():
    """An input exceeding MAX_ENTRIES is truncated to the cap (no unbounded memory)."""
    da = _da(1)
    rows = [(f"https://evil-{i}.example/p", da) for i in range(6)]
    orig = refresh.MAX_ENTRIES
    try:
        refresh.MAX_ENTRIES = 2
        parsed = refresh._parse_urlhaus_csv(_csv_fixture(rows))
        assert len(parsed) == 2, f"parse must truncate to MAX_ENTRIES=2, got {len(parsed)}"
    finally:
        refresh.MAX_ENTRIES = orig


# =============================================================================
# (3) host allowlist + HTTPS-only (SSRF) — never issues the request
# =============================================================================
def test_host_allowlist_and_https_only():
    """_get refuses any host outside ALLOWED_FETCH_HOSTS and any non-HTTPS scheme WITHOUT issuing the
    request; an allowed HTTPS host is let through to the transport (proven by a recording bomb)."""
    calls: list[str] = []

    class _FakeHttpx:
        def stream(self, method, url, **kw):
            calls.append(url)
            raise RuntimeError("network attempted")

    orig_httpx = refresh.httpx
    try:
        refresh.httpx = _FakeHttpx()
        # disallowed host — refused before any request
        assert refresh._get("https://evil.example/x") is None, "a non-allowlisted host must be refused"
        # SSRF classic (link-local metadata) — refused
        assert refresh._get("https://169.254.169.254/latest/meta-data") is None, "link-local must be refused"
        # allowed host but plain HTTP — refused (HTTPS-only)
        assert refresh._get("http://urlhaus-api.abuse.ch/x") is None, "non-HTTPS must be refused"
        assert calls == [], "a refused fetch must NEVER touch the transport (SSRF short-circuit)"
        # allowed HTTPS host — passes the guard, reaches the transport (which bombs -> None)
        assert refresh._get("https://urlhaus-api.abuse.ch/ok") is None
        assert calls == ["https://urlhaus-api.abuse.ch/ok"], "an allowed HTTPS host must reach the transport"
    finally:
        refresh.httpx = orig_httpx


# =============================================================================
# (4) missing-key graceful — refresh_once leaves FEEDS untouched, no raise
# =============================================================================
def test_missing_keys_graceful():
    """With no env keys, refresh_once() returns falsy, FEEDS is unchanged, and no network is attempted."""
    saved = _save_keys()
    snap = _snapshot_feeds()
    orig_get = refresh._get
    try:
        for k in _KEYS:
            os.environ.pop(k, None)

        def _boom_get(*a, **k):
            raise AssertionError("refresh_once must not fetch when keys are absent")

        refresh._get = _boom_get
        swapped = refresh.refresh_once()
        assert not swapped, "refresh_once must not swap without a signing key"
        assert _snapshot_feeds() == snap, "FEEDS must be untouched when keys are absent"
    finally:
        refresh._get = orig_get
        _restore_feeds(snap)
        _restore_keys(saved)


# =============================================================================
# (5) successful refresh — build/sign/verify/swap increments version + fills cache
# =============================================================================
def test_refresh_once_success():
    """A mocked URLhaus fetch + a real in-test signing key (verifier re-pinned to the match) builds,
    signs, verifies and swaps a versioned bundle: FEEDS.version increments, FEEDS.cache is populated."""
    saved = _save_keys()
    snap = _snapshot_feeds()
    orig_get = refresh._get
    orig_dir = refresh.DATA_DIR
    da = _da(3)
    url = "https://evil-drop.example/landing"
    try:
        _fresh_data_dir()
        _reset_feeds()
        _pin_test_key()
        os.environ["FEED_SIGNING_KEY"] = _SK_B64
        os.environ["URLHAUS_AUTH_KEY"] = "test-auth-key"
        os.environ.pop("WEBRISK_API_KEY", None)   # Web Risk optional — off for this URLhaus-only case

        csv_text = _csv_fixture([(url, da)])

        def _mock_get(u, **kw):
            host = u.split("/")[2] if "//" in u else ""
            if host == "urlhaus-api.abuse.ch":
                return csv_text
            return None

        refresh._get = _mock_get
        before = FEEDS.version
        swapped = refresh.refresh_once()
        assert swapped is True, "a fully-mocked refresh with a matching pin must swap"
        # Strictly-greater, NOT before+1: the version is a unix timestamp so it stays monotonic
        # across process restarts (FEEDS resets to 0 every boot; a +1 counter republished version 1
        # forever, which a downgrade-refusing OFFLINE-03 client would reject after the first one).
        assert FEEDS.version > before, "a successful refresh must bump the bundle version"
        h = feed_intel._url_hash(url)
        assert h in FEEDS.cache, "the fetched URL hash must be in the verdict-path cache"
        assert FEEDS.cache[h] == _expected_ts(da), "the cache must carry the dateadded timestamp"
    finally:
        refresh._get = orig_get
        refresh.DATA_DIR = orig_dir
        _unpin()
        _restore_feeds(snap)
        _restore_keys(saved)


# =============================================================================
# (5b) end-to-end: Web Risk prefixes swap all the way into FEEDS.webrisk_prefixes
# =============================================================================
def test_refresh_once_populates_webrisk_into_feeds():
    """A full refresh_once with URLhaus + a Web Risk RESET mocked swaps the prefixes all the way into
    FEEDS.webrisk_prefixes (build -> sign -> verify -> swap) alongside the URLhaus cache — one bundle."""
    saved = _save_keys()
    snap = _snapshot_feeds()
    orig_get = refresh._get
    orig_dir = refresh.DATA_DIR
    da = _da(1)
    url = "https://evil-wr.example/x"
    pa, pb = b"\x10\x20\x30\x40", b"\x50\x60\x70\x80"
    try:
        _fresh_data_dir()
        _reset_feeds()
        _pin_test_key()
        os.environ["FEED_SIGNING_KEY"] = _SK_B64
        os.environ["URLHAUS_AUTH_KEY"] = "test-auth-key"
        os.environ["WEBRISK_API_KEY"] = "test-webrisk-key"
        csv_text = _csv_fixture([(url, da)])

        def _mock_get(u, **kw):
            host = u.split("/")[2] if "//" in u else ""
            if host == "webrisk.googleapis.com":
                return _reset_response([pa, pb], token="wr-1")
            if host == "urlhaus-api.abuse.ch":
                return csv_text
            return None

        refresh._get = _mock_get
        assert refresh.refresh_once() is True, "a fully-mocked refresh with a matching pin must swap"
        assert pa in FEEDS.webrisk_prefixes and pb in FEEDS.webrisk_prefixes, \
            "the Web Risk RESET prefixes must swap into the verdict-path FEEDS.webrisk_prefixes"
        assert feed_intel._url_hash(url) in FEEDS.cache, "URLhaus + Web Risk co-populate one signed bundle"
    finally:
        refresh._get = orig_get
        refresh.DATA_DIR = orig_dir
        _unpin()
        _restore_feeds(snap)
        _restore_keys(saved)


# =============================================================================
# (6) Web Risk RESET replaces the local prefix set
# =============================================================================
def test_webrisk_reset_replaces():
    """A monkeypatched computeDiff RESET replaces the local prefix set with its additions."""
    saved = _save_keys()
    orig_get = refresh._get
    orig_dir = refresh.DATA_DIR
    pa, pb = b"\xaa\xaa\xaa\xaa", b"\xbb\xbb\xbb\xbb"
    try:
        _fresh_data_dir()
        os.environ["WEBRISK_API_KEY"] = "test-webrisk-key"
        refresh._get = lambda u, **kw: _reset_response([pa, pb], token="v1")
        prefixes, token = refresh._update_webrisk("", frozenset({b"\x00\x00\x00\x00"}))
        assert prefixes == frozenset({pa, pb}), f"RESET must replace the whole set, got {prefixes!r}"
        assert token == "v1", "RESET must adopt the newVersionToken"
    finally:
        refresh._get = orig_get
        refresh.DATA_DIR = orig_dir
        _restore_keys(saved)


# =============================================================================
# (7) Web Risk DIFF applies additions + index removals; sends caps + saved token
# =============================================================================
def test_webrisk_diff_applies_and_sends_caps():
    """A DIFF removes the entries at removals.rawIndices.indices (into the sorted set) and adds the
    additions; the request carries the maxDatabaseEntries/maxDiffEntries caps and the saved token."""
    saved = _save_keys()
    orig_get = refresh._get
    orig_dir = refresh.DATA_DIR
    p0, p1, p2, p3 = b"\x00\x00\x00\x00", b"\x11\x11\x11\x11", b"\x22\x22\x22\x22", b"\x33\x33\x33\x33"
    seen: dict = {}
    try:
        _fresh_data_dir()
        os.environ["WEBRISK_API_KEY"] = "test-webrisk-key"

        def _capture_get(u, *, params=None, headers=None):
            seen["params"] = params or {}
            return _diff_response([p3], remove_indices=[1], token="v2")   # remove sorted-index 1 == p1

        refresh._get = _capture_get
        prefixes, token = refresh._update_webrisk("tok-prev", frozenset({p0, p1, p2}))
        assert prefixes == frozenset({p0, p2, p3}), f"DIFF must drop p1 and add p3, got {prefixes!r}"
        assert token == "v2"
        assert seen["params"].get("versionToken") == "tok-prev", "the saved versionToken must be sent"
        assert "constraints.maxDatabaseEntries" in seen["params"], "a maxDatabaseEntries DoS cap must be sent"
        assert "constraints.maxDiffEntries" in seen["params"], "a maxDiffEntries DoS cap must be sent"
    finally:
        refresh._get = orig_get
        refresh.DATA_DIR = orig_dir
        _restore_keys(saved)


# =============================================================================
# (8) Web Risk missing key — prefix set unchanged, no fetch
# =============================================================================
def test_webrisk_missing_key_unchanged():
    """With WEBRISK_API_KEY unset, _update_webrisk returns the previous set unchanged and never fetches."""
    saved = _save_keys()
    orig_get = refresh._get
    prev = frozenset({b"\x01\x02\x03\x04"})
    try:
        os.environ.pop("WEBRISK_API_KEY", None)

        def _boom_get(*a, **k):
            raise AssertionError("Web Risk must not fetch without a key")

        refresh._get = _boom_get
        prefixes, token = refresh._update_webrisk("tok", prev)
        assert prefixes == prev, "a missing Web Risk key must leave the prefix set unchanged"
        assert token == "tok", "a missing Web Risk key must leave the versionToken unchanged"
    finally:
        refresh._get = orig_get
        _restore_keys(saved)


# =============================================================================
# (9) Web Risk versionToken + prefixes persist across calls
# =============================================================================
def test_webrisk_state_persists():
    """The newVersionToken + prefixes persist to DATA_DIR so the next diff resumes from them."""
    saved = _save_keys()
    orig_get = refresh._get
    orig_dir = refresh.DATA_DIR
    pa = b"\xca\xfe\xba\xbe"
    try:
        _fresh_data_dir()
        os.environ["WEBRISK_API_KEY"] = "test-webrisk-key"
        refresh._get = lambda u, **kw: _reset_response([pa], token="tok-1")
        refresh._update_webrisk("", frozenset())
        st = refresh._read_webrisk_state()
        assert st.get("versionToken") == "tok-1", "the versionToken must persist to DATA_DIR"
        assert base64.b64encode(pa).decode() in st.get("prefixes", []), "the prefixes must persist to DATA_DIR"
    finally:
        refresh._get = orig_get
        refresh.DATA_DIR = orig_dir
        _restore_keys(saved)


# =============================================================================
# (10) importing refresh starts no daemon (opt-in; 05-07 wires startup)
# =============================================================================
def test_import_does_not_start_daemon():
    """refresh must NOT auto-start the background thread at import — startup wiring is 05-07 and the
    verdict path must never be coupled to a live fetch. No fraudsafe-feed-refresh thread should exist."""
    names = [t.name for t in threading.enumerate()]
    assert "fraudsafe-feed-refresh" not in names, \
        "the refresh daemon must not be started at import time (opt-in only)"


# =============================================================================
# (15) the served bundle lives in MEMORY and never needs a writable disk
# =============================================================================
def test_published_bundle_survives_an_unwritable_data_dir():
    """/api/feed-bundle serves refresh.published_bundle(), not a file.

    It used to serve off DATA_DIR, and on the free Render plan (no mounted disk) write_bundle raised
    on /var/data every cycle while refresh_once's best-effort `except` swallowed it. The in-memory
    swap still succeeded, so /api/health said feeds:"ok" with a full cache while the bundle endpoints
    404'd - server-side detection healthy, device distribution dead, nothing reporting the split.
    URL-02 and OFFLINE-03 both hang off those endpoints.

    So: point DATA_DIR at an unwritable path and prove the bundle is STILL published."""
    saved = _save_keys()
    snap = _snapshot_feeds()
    orig_get = refresh._get
    orig_dir = refresh.DATA_DIR
    orig_pub = refresh._published
    try:
        _reset_feeds()
        refresh._published = None
        _pin_test_key()
        os.environ["FEED_SIGNING_KEY"] = _SK_B64
        os.environ["URLHAUS_AUTH_KEY"] = "test-auth-key"
        os.environ.pop("WEBRISK_API_KEY", None)

        # A path whose PARENT is a regular file — mkdir(parents=True) cannot succeed here on any OS.
        blocker = Path(tempfile.mkdtemp(prefix="fraudsafe-nodisk-")) / "not-a-dir"
        blocker.write_text("this is a file, not a directory", encoding="utf-8")
        refresh.DATA_DIR = blocker / "bundle-would-go-here"

        csv_text = _csv_fixture([("https://evil-drop.example/x", _da(1))])
        refresh._get = lambda u, **kw: csv_text if "abuse.ch" in u else None

        assert refresh.refresh_once() is True, "an unwritable DATA_DIR must not stop the in-memory swap"
        assert not (refresh.DATA_DIR / bundle.BUNDLE_FILE).exists(), \
            "sanity: this test is meaningless if the disk write actually succeeded"

        pub = refresh.published_bundle()
        assert pub is not None, "the bundle must be published to memory even with no writable disk"
        served_json, served_sig = pub
        # The served bytes must be exactly what the pinned key validated - a device re-checking the
        # detached signature over them must reach the same verdict this server did.
        assert bundle.verify_and_load(served_json, served_sig) is not None, \
            "the served bytes must verify against the pinned public key"
        assert json.loads(served_json)["version"] == FEEDS.version, \
            "the served bundle must be the one actually swapped in"
    finally:
        refresh._get = orig_get
        refresh.DATA_DIR = orig_dir
        refresh._published = orig_pub
        _restore_feeds(snap)
        _restore_keys(saved)


def test_published_bundle_not_set_when_swap_is_refused():
    """A bundle that FAILS verify-before-swap must never become servable. The endpoint is
    unauthenticated, so anything reachable through it is effectively published to every device."""
    saved = _save_keys()
    snap = _snapshot_feeds()
    orig_get = refresh._get
    orig_dir = refresh.DATA_DIR
    orig_pin = bundle.PINNED_PUBKEY_B64
    orig_pub = refresh._published
    try:
        _fresh_data_dir()
        _reset_feeds()
        refresh._published = None
        os.environ["FEED_SIGNING_KEY"] = _SK_B64
        os.environ["URLHAUS_AUTH_KEY"] = "test-auth-key"
        os.environ.pop("WEBRISK_API_KEY", None)
        _other_priv, other_pub = _gen_keypair()
        bundle.PINNED_PUBKEY_B64 = other_pub          # sign with one key, pin a DIFFERENT one

        csv_text = _csv_fixture([("https://evil-drop.example/y", _da(1))])
        refresh._get = lambda u, **kw: csv_text if "abuse.ch" in u else None

        assert refresh.refresh_once() is False, "a bundle signed by the wrong key must not swap"
        assert refresh.published_bundle() is None, \
            "a REFUSED bundle must never be servable from /api/feed-bundle"
    finally:
        refresh._get = orig_get
        refresh.DATA_DIR = orig_dir
        bundle.PINNED_PUBKEY_B64 = orig_pin
        refresh._published = orig_pub
        _restore_feeds(snap)
        _restore_keys(saved)


# =============================================================================
# (14) the URLhaus request URL carries the Auth-Key as a PATH SEGMENT
# =============================================================================
def test_urlhaus_url_embeds_auth_key_in_path():
    """abuse.ch's v2 export takes the Auth-Key as a path segment, not a header:
    /v2/files/exports/<AUTH-KEY>/recent.csv. This constant has now been wrong TWICE - first
    /v2/files/exports/recent.csv with the key in an Auth-Key header (404 "page not found"), then
    /downloads/csv_recent/ with the same header (401 "Unauthorized"). Both failed silently, because
    _get turns every 4xx into None and the whole module degrades to "keep last-good".

    No test can catch a bad endpoint by mocking _get - so pin the SHAPE of the URL instead. A wrong
    path 404s with a bogus key while a right one 401s; that live check is in the constant's comment."""
    saved = _save_keys()
    orig_get = refresh._get
    seen: list[str] = []
    try:
        os.environ["URLHAUS_AUTH_KEY"] = "test-key-123"

        def _capture(u, **kw):
            seen.append(u)
            assert "headers" not in kw or not (kw.get("headers") or {}), \
                "the key belongs in the path; a header form of this endpoint does not exist"
            return None

        refresh._get = _capture
        refresh._fetch_urlhaus()
        assert len(seen) == 1, f"expected exactly one urlhaus fetch, got {seen}"
        url = seen[0]
        assert url.startswith("https://urlhaus-api.abuse.ch/"), f"wrong host: {url}"
        assert "/v2/files/exports/test-key-123/recent.csv" in url, \
            f"the Auth-Key must be a PATH SEGMENT before recent.csv, got: {url}"

        # A key containing URL-special characters must not be able to reshape the path.
        seen.clear()
        os.environ["URLHAUS_AUTH_KEY"] = "a/b?c#d"
        refresh._fetch_urlhaus()
        assert "a/b?c#d" not in seen[0], f"the key must be percent-encoded, got: {seen[0]}"
        assert seen[0].endswith("/recent.csv"), \
            f"an escaped key must leave recent.csv as the final segment, got: {seen[0]}"
    finally:
        refresh._get = orig_get
        _restore_keys(saved)


# =============================================================================
# (13) the bundle version survives a RESTART (OFFLINE-03 downgrade refusal)
# =============================================================================
def test_bundle_version_monotonic_across_restart():
    """FEEDS resets to version 0 on every boot and nothing reloads bundle.json at startup, so a
    `FEEDS.version + 1` counter republished version 1 after every restart — and on free Render the
    process dies every ~15 min, so that was ALWAYS. OFFLINE-03 specifies a downgrade-refusing
    client, which would accept v1 once and then silently reject every fresher bundle forever.

    Simulate the restart (reset FEEDS to 0, as a boot does) and assert the SECOND bundle still
    outranks the first."""
    saved = _save_keys()
    snap = _snapshot_feeds()
    orig_get = refresh._get
    orig_dir = refresh.DATA_DIR
    try:
        _fresh_data_dir()
        _reset_feeds()
        _pin_test_key()
        os.environ["FEED_SIGNING_KEY"] = _SK_B64
        os.environ["URLHAUS_AUTH_KEY"] = "test-auth-key"
        os.environ.pop("WEBRISK_API_KEY", None)
        csv_text = _csv_fixture([("https://evil-drop.example/a", _da(2))])
        refresh._get = lambda u, **kw: csv_text if "abuse.ch" in u else None

        assert refresh.refresh_once() is True, "sanity: first refresh must swap"
        first = FEEDS.version
        assert first > 1, f"the version must not be a from-zero counter, got {first}"

        _reset_feeds()                      # <- this is what a process restart does
        assert FEEDS.version == 0, "sanity: a restart drops the in-memory version to 0"
        assert refresh.refresh_once() is True, "the post-restart refresh must swap"
        assert FEEDS.version >= first, \
            f"a restart must not roll the published version backwards ({FEEDS.version} < {first})"
    finally:
        refresh._get = orig_get
        refresh.DATA_DIR = orig_dir
        _restore_feeds(snap)
        _restore_keys(saved)


# =============================================================================
# (11) last_refresh_status names the ACTUAL blocker, not just "it didn't work"
# =============================================================================
def test_last_refresh_status_distinguishes_failure_modes():
    """Every failure in refresh_once() leaves FEEDS empty, so /api/health shows feeds:"loading" for all
    of them. That ambiguity is how a 404ing URLhaus URL survived a whole phase in production with
    perfectly valid secrets. last_refresh_status() must name WHICH blocker is in force — in particular
    the signing-key/pin mismatch, which is otherwise undiagnosable from outside the process."""
    saved = _save_keys()
    snap = _snapshot_feeds()
    orig_get = refresh._get
    orig_dir = refresh.DATA_DIR
    orig_pin = bundle.PINNED_PUBKEY_B64
    url = "https://evil-drop.example/landing"
    try:
        # (a) no signing key -> names FEED_SIGNING_KEY
        for k in _KEYS:
            os.environ.pop(k, None)
        refresh.refresh_once()
        assert "FEED_SIGNING_KEY" in refresh.last_refresh_status(), \
            f"a missing signing key must be named, got: {refresh.last_refresh_status()}"

        # (b) signing key present but no URLhaus key -> names URLHAUS_AUTH_KEY, not the signing key
        os.environ["FEED_SIGNING_KEY"] = _SK_B64
        refresh.refresh_once()
        status_b = refresh.last_refresh_status()
        assert "URLHAUS_AUTH_KEY" in status_b, \
            f"a missing urlhaus key must be named, got: {status_b}"

        # (c) both keys + a matching pin -> reports success and the entry count
        _fresh_data_dir()
        _reset_feeds()
        _pin_test_key()
        os.environ["URLHAUS_AUTH_KEY"] = "test-auth-key"
        os.environ.pop("WEBRISK_API_KEY", None)
        csv_text = _csv_fixture([(url, _da(3))])
        refresh._get = lambda u, **kw: csv_text if "abuse.ch" in u else None
        assert refresh.refresh_once() is True, "sanity: the mocked refresh must swap"
        assert refresh.last_refresh_status().startswith("ok"), \
            f"a successful swap must report ok, got: {refresh.last_refresh_status()}"

        # (d) the undiagnosable one: a VALID signature against the WRONG pin. The bundle signs fine and
        #     is published, but load_and_swap refuses it — externally identical to every other failure.
        _fresh_data_dir()
        _reset_feeds()
        _other_priv, other_pub = _gen_keypair()
        bundle.PINNED_PUBKEY_B64 = other_pub          # pin a DIFFERENT keypair's public half
        assert refresh.refresh_once() is False, "a bundle signed by the wrong key must not swap"
        status_d = refresh.last_refresh_status()
        assert "FEED_SIGNING_KEY" in status_d and "PINNED_PUBKEY_B64" in status_d, \
            f"a key/pin mismatch must name both halves, got: {status_d}"
        assert FEEDS.version == 0, "a refused bundle must leave FEEDS untouched"
    finally:
        refresh._get = orig_get
        refresh.DATA_DIR = orig_dir
        bundle.PINNED_PUBKEY_B64 = orig_pin
        _restore_feeds(snap)
        _restore_keys(saved)


# =============================================================================
# (12) the status line must never carry secret material
# =============================================================================
def test_last_refresh_status_leaks_no_secrets():
    """/api/health is unauthenticated, so the status phrase is public. It may name WHICH env var is the
    blocker; it must never echo a key's VALUE."""
    saved = _save_keys()
    snap = _snapshot_feeds()
    orig_get = refresh._get
    secret_auth = "SUPER-SECRET-URLHAUS-VALUE"
    try:
        _reset_feeds()
        os.environ["FEED_SIGNING_KEY"] = _SK_B64
        os.environ["URLHAUS_AUTH_KEY"] = secret_auth
        refresh._get = lambda u, **kw: None            # fetch fails -> the "failed" branch
        refresh.refresh_once()
        status = refresh.last_refresh_status()
        assert secret_auth not in status, f"the Auth-Key value must never appear in /api/health: {status}"
        assert _SK_B64 not in status, f"the signing key must never appear in /api/health: {status}"
        assert "urlhaus fetch failed" in status, f"a live fetch failure must be named, got: {status}"
    finally:
        refresh._get = orig_get
        _restore_feeds(snap)
        _restore_keys(saved)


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
        except Exception as e:               # a non-assertion error is also a failure (clearer than a crash)
            failed += 1
            print(f"  ERROR {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
