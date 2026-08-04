"""On-device signed-feed client behaviour (Phase 10, OFFLINE-03).

OFFLINE-03 says: "Feeds and rulesets sync to devices as signed, version-pinned bundles; unsigned or
downgrade bundles are refused, and an on-device bundle older than N days surfaces an honest
staleness note." Each clause is a check here, driven through the REAL frontend/detection/feed_client.js
under node with real Ed25519 — no reimplementation, no mocked crypto.

Why every refusal path is tested rather than just the happy one: on a phone, "refused" and "offline"
look identical, and both leave the device scoring with the rules-only engine. A verification bug
would therefore not surface as breakage — it would surface as a device that quietly trusts whatever
it was handed, or quietly trusts nothing, for as long as nobody checks. The negative cases ARE the
requirement.

  (1) ACCEPT        — a genuinely signed bundle is adopted and its entries become lookupable.
  (2) LOOKUP        — a URL in the bundle hits; one that is not, misses. Uses the server's own hash.
  (3) DOWNGRADE     — a VALIDLY SIGNED older version is refused (T-05-02). A signed rollback is an
                      attack: it returns the device to before a scam URL was known.
  (4) TAMPER        — one flipped byte in the payload is refused.
  (5) WRONG KEY     — a bundle signed by a different keypair is refused, however well-formed.
  (6) OVERSIZE      — refused before it can blow the localStorage quota.
  (7) STALENESS     — an old built_at reports "stale" with an honest age, not silent confidence.
  (8) RESTORE       — the persisted copy is RE-VERIFIED on load, and a corrupted one is discarded.
                      localStorage is not a trust boundary.

Run standalone:   py tests/test_feed_client.py   (needs node on PATH)
"""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.detection import feed_intel                                   # noqa: E402
from backend.feeds import bundle as bundle_mod                             # noqa: E402
from cryptography.hazmat.primitives import serialization                   # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FEED_CLIENT_JS = ROOT / "frontend" / "detection" / "feed_client.js"

KNOWN_URL = "https://evil-drop.example/landing"
UNKNOWN_URL = "https://ordinary-site.example/news"

_DRIVER = r"""
const fs = require("fs");
const feed = require(process.argv[2]);
const fx = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));

// --- shims: node has no localStorage, and we drive fetch ourselves ---
const store = new Map();
globalThis.localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => void store.set(k, String(v)),
  removeItem: (k) => void store.delete(k),
};
const bytes = (b64) => Uint8Array.from(Buffer.from(b64, "base64"));
function fetcher(bundleB64, sigB64) {
  return async (url) => ({
    ok: true,
    arrayBuffer: async () => bytes(url.endsWith(".sig") ? sigB64 : bundleB64).buffer,
  });
}

feed.PINNED_PUBKEY_B64 = fx.pub;          // in-test keypair, mirroring the Python suite's idiom
const R = {};

(async () => {
  // (1) accept a genuinely signed bundle
  feed._reset();
  R.accept = await feed.sync("http://x", fetcher(fx.v10, fx.v10sig));
  R.stateAfterAccept = feed.state();

  // (2) lookup hits and misses
  R.lookupKnown = await feed.lookup(fx.knownUrl);
  R.lookupUnknown = await feed.lookup(fx.unknownUrl);

  // (3) a validly signed OLDER version must be refused
  R.downgrade = await feed.sync("http://x", fetcher(fx.v5, fx.v5sig));
  R.versionAfterDowngrade = feed.state().version;

  // (4) tampered payload
  feed._reset();
  R.tampered = await feed.sync("http://x", fetcher(fx.v10tampered, fx.v10sig));

  // (5) signed by a different keypair
  feed._reset();
  R.wrongKey = await feed.sync("http://x", fetcher(fx.v11, fx.v11sigOther));

  // (6) oversized
  feed._reset();
  const huge = Buffer.alloc(feed.MAX_BUNDLE_BYTES + 1024, 0x41).toString("base64");
  R.oversize = await feed.sync("http://x", fetcher(huge, fx.v10sig));

  // (7) staleness
  feed._reset();
  R.stale = await feed.sync("http://x", fetcher(fx.old, fx.oldsig));
  R.staleState = feed.state();

  // (8) restore re-verifies; a corrupted stored copy is discarded
  feed._reset();
  await feed.sync("http://x", fetcher(fx.v10, fx.v10sig));   // populates storage
  feed._reset();
  R.restoreGood = await feed.restore();
  const rec = JSON.parse(store.get("fs_feed_bundle_v1"));
  const raw = Buffer.from(rec.bundle_b64, "base64"); raw[20] ^= 1;   // corrupt it in place
  rec.bundle_b64 = raw.toString("base64");
  store.set("fs_feed_bundle_v1", JSON.stringify(rec));
  feed._reset();
  R.restoreCorrupted = await feed.restore();
  R.storageClearedAfterBadRestore = !store.has("fs_feed_bundle_v1");

  fs.writeFileSync(process.argv[4], JSON.stringify(R), "utf8");
})().catch((e) => { process.stderr.write(String((e && e.stack) || e)); process.exit(1); });
"""


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _fixtures() -> dict:
    sk = Ed25519PrivateKey.generate()
    priv = _b64(sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption()))
    pub = _b64(sk.public_key().public_bytes(serialization.Encoding.Raw,
                                            serialization.PublicFormat.Raw))
    other = Ed25519PrivateKey.generate()
    other_priv = _b64(other.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                          serialization.NoEncryption()))

    import time
    now = time.time()
    known_hash = feed_intel._url_hash(KNOWN_URL)

    def mk(version: int, built_at: float) -> dict:
        return {"version": version, "built_at": built_at,
                "url_hashes": {known_hash: now - 86400}, "webrisk_prefixes": []}

    v10, v5, v11 = mk(10, now), mk(5, now), mk(11, now)
    old = mk(9, now - 30 * 86400)                      # 30 days old -> well past STALE_AFTER_DAYS

    v10_canon = bundle_mod.canonical(v10)
    tampered = bytearray(v10_canon)
    tampered[15] ^= 0x01

    return {
        "pub": pub,
        "knownUrl": KNOWN_URL,
        "unknownUrl": UNKNOWN_URL,
        "knownHash": known_hash,
        "v10": _b64(v10_canon),
        "v10sig": _b64(bundle_mod.sign_bundle(v10, priv)),
        "v10tampered": _b64(bytes(tampered)),
        "v5": _b64(bundle_mod.canonical(v5)),
        "v5sig": _b64(bundle_mod.sign_bundle(v5, priv)),
        "v11": _b64(bundle_mod.canonical(v11)),
        "v11sigOther": _b64(bundle_mod.sign_bundle(v11, other_priv)),   # valid sig, WRONG key
        "old": _b64(bundle_mod.canonical(old)),
        "oldsig": _b64(bundle_mod.sign_bundle(old, priv)),
    }


_RESULT: dict | None = None


def _results() -> dict:
    global _RESULT
    if _RESULT is not None:
        return _RESULT
    tmp = Path(tempfile.mkdtemp(prefix="fraudsafe-feedclient-"))
    try:
        driver = tmp / "driver.js"
        driver.write_text(_DRIVER, "utf-8")
        fx = tmp / "fx.json"
        fx.write_text(json.dumps(_fixtures()), "utf-8")
        out = tmp / "out.json"
        proc = subprocess.run([shutil.which("node"), str(driver), str(FEED_CLIENT_JS), str(fx), str(out)],
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=120)
        if proc.returncode != 0 or not out.exists():
            raise AssertionError(f"node driver failed: {(proc.stderr or '').strip()[:500]}")
        _RESULT = json.loads(out.read_text("utf-8"))
        return _RESULT
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_all(fails: list[str]) -> None:
    if not shutil.which("node"):
        print("    (node not on PATH — feed-client behaviour SKIPPED; CI always has node)")
        return
    r = _results()

    if not r["accept"].get("ok"):
        fails.append(f"a genuinely signed bundle was refused: {r['accept'].get('reason')}")
    if r["stateAfterAccept"]["version"] != 10:
        fails.append(f"adopted version {r['stateAfterAccept']['version']}, expected 10")
    if r["stateAfterAccept"]["status"] != "ok":
        fails.append(f"a fresh bundle reported status {r['stateAfterAccept']['status']!r}")

    if not isinstance(r["lookupKnown"], (int, float)):
        fails.append("a URL present in the bundle did not hit — the device would score as if the "
                     "feed were empty while reporting it healthy")
    if r["lookupUnknown"] is not None:
        fails.append("a URL absent from the bundle produced a hit")

    if r["downgrade"].get("ok"):
        fails.append("a validly-signed OLDER bundle was accepted — a signed rollback returns the "
                     "device to before a scam URL was known")
    if r["versionAfterDowngrade"] != 10:
        fails.append("a refused downgrade still moved the loaded version")

    if r["tampered"].get("ok"):
        fails.append("a tampered bundle was accepted")
    if r["wrongKey"].get("ok"):
        fails.append("a bundle signed by a DIFFERENT keypair was accepted — the pin is not enforced")
    if r["oversize"].get("ok"):
        fails.append("an oversized bundle was accepted")

    if not r["stale"].get("ok"):
        fails.append(f"a valid but old bundle was refused outright: {r['stale'].get('reason')}")
    if r["staleState"]["status"] != "stale":
        fails.append(f"a 30-day-old bundle reported {r['staleState']['status']!r}, not 'stale' — "
                     "the device would present old data with full confidence")
    if "days old" not in (r["staleState"]["detail"] or ""):
        fails.append(f"the staleness note is not honest about age: {r['staleState']['detail']!r}")

    if not r["restoreGood"].get("ok"):
        fails.append(f"a good persisted bundle did not restore: {r['restoreGood'].get('reason')}")
    if r["restoreCorrupted"].get("ok"):
        fails.append("a CORRUPTED persisted bundle restored — localStorage is not a trust boundary")
    if not r["storageClearedAfterBadRestore"]:
        fails.append("a failed restore left the bad bundle in storage to be retried forever")


CHECKS = (("feed client: accept, lookup, refuse, stale, restore", check_all),)


def run() -> int:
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
    print("\nFeed-client OK - 8 OFFLINE-03 behaviours (signed sync, downgrade refusal, "
          "tamper/wrong-key refusal, honest staleness, re-verified restore).")
    return 0


def test_feed_client_behaviour():
    f: list[str] = []
    check_all(f)
    assert f == []


if __name__ == "__main__":
    sys.exit(run())
