"""Python <-> JS parity for the on-device signed-feed client (Phase 10, OFFLINE-03).

TWO CONTRACTS, both silent when broken, which is why they are gated rather than trusted.

(1) THE PIN. `frontend/detection/feed_client.js` carries the public half of the key that signs
    bundles server-side. If someone re-pins `backend/feeds/bundle.py` and forgets this one, every
    device refuses every bundle FOREVER — correctly, and invisibly, because refusing is also what a
    device does when it is merely offline. Nothing in production would report it.

(2) THE URL HASH. `feed_client.urlHash` must be byte-identical to `feed_intel._url_hash`. If it
    drifts, every lookup misses: the device downloads a verified bundle, reports a healthy feed,
    and scores exactly as if the feed were empty. A partially-wrong hasher is worse than none,
    because the status line says everything is fine.

    The JS deliberately does NOT use `new URL()`. It percent-encodes path characters and resolves
    dot segments where Python's urlparse leaves them raw, so the two runtimes would disagree on
    precisely the evasive URLs that matter most. The corpus below includes those cases, so if
    someone "simplifies" the parser to `new URL`, this fails.

Run standalone:   py tests/test_feed_client_parity.py   (needs node on PATH)
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.detection import feed_intel              # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FEED_CLIENT_JS = ROOT / "frontend" / "detection" / "feed_client.js"
BUNDLE_PY = ROOT / "backend" / "feeds" / "bundle.py"

# Chosen so a failure names its own cause. Each group is a way the two runtimes could disagree.
URLS = [
    # ordinary
    "https://example.com/path",
    "http://example.com",
    "https://example.com/",
    "https://example.com//",                       # multiple trailing slashes -> rstrip("/")
    "www.example.com/a",                           # no scheme -> _normalize prepends http://
    "example.com/a/b/",
    # case + authority forms
    "https://EXAMPLE.COM/Path",                    # host lowercases, PATH DOES NOT
    "https://user:pw@example.com/p",               # userinfo stripped
    "https://example.com:8443/p",                  # port stripped
    "https://user@example.com:8443/p?q=1",
    # query and fragment
    "https://example.com/p?q=1&r=2",
    "https://example.com/p#frag",                  # fragment dropped
    "https://example.com/p?q=1#frag",
    "https://example.com/?q=1",                    # empty path + query
    # the cases where `new URL()` would diverge from urlparse
    "https://example.com/a/../b",                  # dot segments NOT resolved
    "https://example.com/a/./b",
    "https://example.com/p%2Fq",                   # percent-escapes left exactly as written
    "https://example.com/p%2fq",                   # ...including their case
    "https://example.com/a|b",                     # chars `new URL` would encode
    "https://example.com/a^b",
    "https://example.com/שלום",  # non-ASCII path, left raw
    # IPv4 / IPv6 literals
    "http://192.0.2.10/x",
    "http://[2001:db8::1]/x",
    "http://[2001:db8::1]:8080/x",
    # things that are NOT hosts -> "" on both sides
    "not a url at all",
    "https:// spaced.example.com/x",
    "https://exa mple.com/x",
    "https://exa$mple.com/x",
    "",
    "http://",
    # real-shaped hostile examples
    "http://196.251.107.186/4.exe",
    "https://deliozmabrano.site.je/img_082432.png",
    "http://31.57.219.56/GENERAL/BIND.ps1",
]

# The corpus goes in and the result comes out through UTF-8 FILES, never argv or stdout text.
# A Hebrew path in argv gets mangled by the Windows console codepage long before node sees it, and
# that failure looks exactly like a real parity break — a false alarm on the one gate whose whole
# job is to be trusted.
_JS_DRIVER = r"""
const fs = require("fs");
const feed = require(process.argv[2]);
const urls = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
(async () => {
  const out = {};
  for (const u of urls) out[u] = await feed.urlHash(u);
  fs.writeFileSync(process.argv[4], JSON.stringify({ pin: feed.PINNED_PUBKEY_B64, hashes: out }), "utf8");
})().catch((e) => { process.stderr.write(String(e && e.stack || e)); process.exit(1); });
"""


def _read_pinned_from_python() -> str:
    import re
    m = re.search(r'^PINNED_PUBKEY_B64\s*=\s*"([^"]+)"', BUNDLE_PY.read_text("utf-8"), re.M)
    return m.group(1) if m else ""


def _run_js() -> dict:
    node = shutil.which("node")
    if not node:
        return {}
    tmp = Path(tempfile.mkdtemp(prefix="fraudsafe-feedparity-"))
    try:
        driver = tmp / "driver.js"
        driver.write_text(_JS_DRIVER, "utf-8")
        urls_in = tmp / "urls.json"
        urls_in.write_text(json.dumps(URLS), "utf-8")
        result_out = tmp / "result.json"
        proc = subprocess.run(
            [node, str(driver), str(FEED_CLIENT_JS), str(urls_in), str(result_out)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
        )
        if proc.returncode != 0 or not result_out.exists():
            raise AssertionError(f"node driver failed: {(proc.stderr or '').strip()[:400]}")
        return json.loads(result_out.read_text("utf-8"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---- (1) the pin matches on both sides --------------------------------------
def check_pin_matches(fails: list[str]) -> None:
    py_pin = _read_pinned_from_python()
    if not py_pin:
        fails.append("could not read PINNED_PUBKEY_B64 from backend/feeds/bundle.py")
        return
    js = FEED_CLIENT_JS.read_text("utf-8")
    import re
    m = re.search(r'PINNED_PUBKEY_B64\s*=\s*"([^"]+)"', js)
    if not m:
        fails.append("could not read PINNED_PUBKEY_B64 from feed_client.js")
        return
    if m.group(1) != py_pin:
        fails.append("PIN MISMATCH — the device would refuse every bundle forever, silently. "
                     f"server={py_pin[:16]}… client={m.group(1)[:16]}…")


# ---- (2) every URL hashes identically in both runtimes ----------------------
def check_url_hash_parity(fails: list[str]) -> None:
    if not shutil.which("node"):
        print("    (node not on PATH — URL-hash parity SKIPPED; CI always has node)")
        return
    js = _run_js()
    if not js:
        fails.append("the node driver produced no output")
        return
    js_hashes = js.get("hashes", {})
    mismatches = []
    for url in URLS:
        py = feed_intel._url_hash(url)
        j = js_hashes.get(url, "<missing>")
        if py != j:
            mismatches.append(f"{url!r}: python={py[:16] or '(empty)'} js={j[:16] or '(empty)'}")
    if mismatches:
        fails.append("URL-hash parity broken — every feed lookup on the device would silently miss:\n"
                     + "\n".join("      " + m for m in mismatches[:12]))


# ---- (3) the non-host cases must be empty on BOTH sides ---------------------
def check_non_hosts_are_empty(fails: list[str]) -> None:
    """A junk string must hash to "" — not to some stable-but-meaningless key. Otherwise a whole
    pasted message could collide into one bucket and match a poisoned bundle entry."""
    for junk in ("not a url at all", "https://exa mple.com/x", "", "http://"):
        if feed_intel._url_hash(junk) != "":
            fails.append(f"python hashed a non-host {junk!r} to a real key")


CHECKS = (
    ("the signing pin matches server and client", check_pin_matches),
    ("URL hashes are identical in Python and JS", check_url_hash_parity),
    ("non-hosts hash to nothing", check_non_hosts_are_empty),
)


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
    print(f"\nFeed-client parity OK - {len(CHECKS)} checks over {len(URLS)} URLs "
          "(pin match + Python/JS hash equality).")
    return 0


# pytest entry points
def test_pin_matches():
    f: list[str] = []; check_pin_matches(f); assert f == []


def test_url_hash_parity():
    f: list[str] = []; check_url_hash_parity(f); assert f == []


def test_non_hosts_are_empty():
    f: list[str] = []; check_non_hosts_are_empty(f); assert f == []


if __name__ == "__main__":
    sys.exit(run())
