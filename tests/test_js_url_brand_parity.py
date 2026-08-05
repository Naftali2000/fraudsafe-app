"""Python <-> JS parity for the URL brand-impersonation layer (url_intel.analyze_url §5/§6).

WHY THIS SUITE EXISTS. `frontend/detection/engine.js` used to iterate `TAX.URL_BRANDS` as if
each entry were an OBJECT (`brand.name`, `brand.id`, `brand.domains`). It is a list of PLAIN
STRINGS, so the name computed as "" and the loop `continue`d on every brand: the phone's
offline brand-impersonation layer never fired once, on any message, for its entire shipped
life. `leumi-verify.click/il` — the very acceptance case FIX-7 was written for — scored SAFE
on a device with no network, while the server called it DANGER.

Nothing caught it. The risk-tier parity gate (tools/parity_eval.mjs) is one-sided BY DESIGN:
it fails when the device is MORE alarmed than the server and merely counts the reverse as
"server stronger", which is also what a missing ML head and absent live feeds look like. A
whole dead detector hides perfectly inside that expected gap. So the layer needs a gate that
looks at it directly, which is this one.

WHAT IS PINNED. The JS is a MIRROR of a hand-written Python rule — the weights (0.55 / 0.6 /
0.5), the evidence sentences, the ccSLD list, the homoglyph table and the short-brand cutoff
are hand-authored in `url_intel.py` and are NOT in the compiled SSOT, so no compiler gate can
prove they agree. Four contracts:

  (1) HOST PARSING  — `_urlHost` equals `url_intel._host` on every shape, userinfo/port/junk
                      included. `https://user@paypal.com/` must yield NO host on both sides:
                      read loosely its name-bearing label is `user@paypal`, which is not
                      `paypal`, so the brand fires and the device false-alarms on a real
                      PayPal link. That is the failure this parse guards.
  (2) CONSTANTS     — the ccSLD set, the homoglyph table (ORDER included — the replacements
                      are not independent) and _FUZZY_MIN_BRAND_LEN are equal in both files.
  (3) SIGNAL PARITY — over a corpus of hosts, the §5/§6 signals agree exactly: same rules
                      fire, same weights, same EN and HE sentences.
  (4) NEVER STRONGER— the device must never raise a §5/§6 signal the server does not. This
                      is the offline false-alarm contract, checked here per-host so a
                      violation names the host instead of surfacing as a corpus tier shift.

Run:  py tests/test_js_url_brand_parity.py   (needs node on PATH; CI always has it)
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from backend.detection import url_intel                              # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ENGINE_JS = ROOT / "frontend" / "detection" / "engine.js"
TAXONOMY_JS = ROOT / "frontend" / "detection" / "_generated" / "taxonomy.js"

# Every host is grouped by the way the two runtimes could disagree about it, so a failure
# names its own cause rather than just a count.
HOSTS = [
    # --- legitimate brand domains: the registrable domain IS the brand -> silent ----------
    "paypal.com", "www.paypal.com", "amazon.com", "google.com", "netflix.com",
    "leumi.co.il", "www.leumi.co.il", "hapoalim.co.il", "israelpost.co.il",
    "bituachleumi.gov.il", "hsbc.co.uk", "barclays.co.uk", "irs.gov", "ups.com",
    # ccSLD handling — without url_intel._CCSLD these compute their name as "co"/"gov" and
    # every legitimate Israeli/British brand domain reports itself as impersonating ITSELF.
    "mail.israelpost.co.il", "secure.hsbc.co.uk", "my.bituachleumi.gov.il",
    # --- long brands: substring of the FLATTENED host -------------------------------------
    "secure-paypal-login.top", "leumi-verify.click", "amazon-security-check.xyz",
    "my-israelpost-delivery.click", "netflix-billing-update.live",
    "bituachleumi-refund.top", "hapoalim.secure-login.xyz", "wellsfargo-alerts.click",
    "bankofamerica.account-review.top", "metamask-wallet-sync.live",
    # --- short brands (< _FUZZY_MIN_BRAND_LEN): EXACT subdomain label only -----------------
    "ups.deliveries.top",          # exact label -> fires
    "dhl.parcel-track.click",      # exact label -> fires
    "irs.refund-now.top",          # exact label -> fires
    "supsuper.com",                # "ups" only as a substring -> must stay SILENT
    "groupshop.com",               # ditto — the short-brand rule is what keeps this quiet
    "backups.example.com",         # "ups" inside a longer label -> silent
    # --- homoglyph / typosquat (§6) --------------------------------------------------------
    "paypa1.com",                  # 1 -> l
    "arnazon.com",                 # rn -> m
    "gooogle.com", "netflx.com", "micros0ft.com", "binancce.com",
    "leumit.co.il",                # a REAL Israeli health fund, one edit from "leumi"
    "chace.com", "faceboook.com", "whatsappp.com",
    # --- host shapes that must parse to NOTHING on both sides ------------------------------
    "user@paypal.com", "user:pw@paypal.com", "paypal.com:8443", "user@paypal.com:8443",
    "[2001:db8::1]", "192.0.2.10", "exa mple.com", "exa$mple.com", "", "localhost",
]

# Section 5/6 are the only rules the device mirrors; sections 1-4 and 7 (shorteners, IP
# literals, punycode, suspicious TLDs, subdomain depth) are server-only by design. Matching
# on the sentence TEMPLATE rather than the detector id is deliberate: every url_intel signal
# carries detector="url_intel", so the text is the only thing that identifies the rule — and
# pinning it here means a reworded sentence on either side is a red build, not a silent drift.
_SEC56 = (
    re.compile(r'^Address contains "'),
    re.compile(r'^Domain "[^"]*" uses look-alike characters'),
    re.compile(r'^Domain "[^"]*" is a misspelling of'),
)


def _python_sec56(host: str) -> list[tuple[float, str, str]]:
    sigs = url_intel.analyze_url("https://" + host, bare=False)
    return [(round(s.weight, 6), s.text_en, s.text_he)
            for s in sigs if any(rx.search(s.text_en) for rx in _SEC56)]


# The corpus goes in and the result comes out through UTF-8 FILES, never argv or stdout text
# (the test_feed_client_parity idiom): the evidence sentences are half Hebrew, and a Windows
# console codepage mangles them long before node sees them — a false alarm on a gate whose
# entire job is to be trusted.
_JS_DRIVER = r"""
const fs = require("fs");
const E = require(process.argv[2]);
const hosts = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const out = { signals: {}, hosts: {}, constants: null };
for (const h of hosts) {
  out.signals[h] = E._urlSignals("https://" + h).map((s) => [s.weight, s.en || "", s.he || ""]);
  out.hosts[h] = E._urlHost("https://" + h);
}
out.constants = E._brandConstants();
out.allowlist = require(process.argv[5]).HIGH_TRUST_ALLOWLIST || [];
fs.writeFileSync(process.argv[4], JSON.stringify(out), "utf8");
"""


def _run_js() -> dict:
    node = shutil.which("node")
    if not node:
        return {}
    tmp = Path(tempfile.mkdtemp(prefix="fraudsafe-urlbrand-"))
    try:
        driver = tmp / "driver.js"
        driver.write_text(_JS_DRIVER, "utf-8")
        hosts_in = tmp / "hosts.json"
        hosts_in.write_text(json.dumps(HOSTS), "utf-8")
        result_out = tmp / "result.json"
        proc = subprocess.run(
            [node, str(driver), str(ENGINE_JS), str(hosts_in), str(result_out), str(TAXONOMY_JS)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
        )
        if proc.returncode != 0 or not result_out.exists():
            raise AssertionError(f"node driver failed: {(proc.stderr or '').strip()[:400]}")
        return json.loads(result_out.read_text("utf-8"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


_JS_CACHE: dict = {}


def _js() -> dict:
    if not _JS_CACHE:
        _JS_CACHE.update(_run_js() or {"_absent": True})
    return _JS_CACHE


# ---- (1) host parsing -------------------------------------------------------
def check_host_parsing(fails: list[str]) -> None:
    js = _js()
    if js.get("_absent"):
        print("    (node not on PATH - host-parsing parity SKIPPED; CI always has node)")
        return
    got = js.get("hosts", {})
    bad = []
    for h in HOSTS:
        py = url_intel._host("https://" + h)
        j = got.get(h, "<missing>")
        if py != j:
            bad.append(f"{h!r}: python={py or '(empty)'!r} js={j or '(empty)'!r}")
    if bad:
        fails.append("_urlHost diverges from url_intel._host — the brand checks would run on a "
                     "different string than the server parsed:\n"
                     + "\n".join("      " + b for b in bad[:12]))


# ---- (2) the hand-copied constant tables ------------------------------------
def check_constants(fails: list[str]) -> None:
    js = _js()
    if js.get("_absent"):
        print("    (node not on PATH - constant parity SKIPPED; CI always has node)")
        return
    c = js.get("constants") or {}

    if c.get("fuzzyMinBrandLen") != url_intel._FUZZY_MIN_BRAND_LEN:
        fails.append(f"_FUZZY_MIN_BRAND_LEN differs: python="
                     f"{url_intel._FUZZY_MIN_BRAND_LEN} js={c.get('fuzzyMinBrandLen')}")

    if sorted(c.get("ccsld") or []) != sorted(url_intel._CCSLD):
        missing = sorted(set(url_intel._CCSLD) - set(c.get("ccsld") or []))
        extra = sorted(set(c.get("ccsld") or []) - set(url_intel._CCSLD))
        fails.append(f"_CCSLD differs — a legitimate brand domain under a missing ccSLD reports "
                     f"itself as impersonating itself. missing in js={missing} extra in js={extra}")

    # ORDER matters: _deglyph applies the replacements sequentially and they are not
    # independent, so an equal-but-reordered table is still a behavioural divergence.
    py_glyphs = [list(kv) for kv in url_intel.HOMOGLYPHS.items()]
    js_glyphs = [list(kv) for kv in (c.get("homoglyphs") or [])]
    if py_glyphs != js_glyphs:
        fails.append("HOMOGLYPHS differ (order is behaviour — the substitutions are applied "
                     f"in sequence):\n      python={py_glyphs}\n      js={js_glyphs}")


# ---- (3) signal parity ------------------------------------------------------
def _allowlisted(host: str, allowlist: list[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in allowlist)


def check_signal_parity(fails: list[str]) -> None:
    js = _js()
    if js.get("_absent"):
        print("    (node not on PATH - signal parity SKIPPED; CI always has node)")
        return
    got = js.get("signals", {})
    allowlist = js.get("allowlist") or []
    bad = []
    for h in HOSTS:
        if _allowlisted(url_intel._host("https://" + h), allowlist):
            continue                    # checked by check_allowlist_suppression instead
        py = _python_sec56(h)
        j = [(round(float(w), 6), en, he) for w, en, he in got.get(h, [])]
        if py != j:
            bad.append(f"{h!r}:\n        python={py}\n        js    ={j}")
    if bad:
        fails.append(f"§5/§6 signal parity broken on {len(bad)} host(s):\n"
                     + "\n".join("      " + b for b in bad[:8]))


# ---- (3b) the ONE intended asymmetry, pinned rather than papered over --------
def check_allowlist_suppression(fails: list[str]) -> None:
    """`engine.js` suppresses §5/§6 entirely on a HIGH_TRUST_ALLOWLIST domain; `url_intel.py`
    has no such exemption. That is a deliberate device-only quieting, and on `gov.il` it is
    also the more correct answer: Python raises 0.55 — above the 0.37 critical floor, so
    DANGER — on the genuine `bituachleumi.gov.il`, purely because "leumi" is a substring of
    "bituachleumi". Pinned here so the exemption cannot be deleted by accident, and so the
    reason the two engines differ stays written down instead of inferred."""
    js = _js()
    if js.get("_absent"):
        print("    (node not on PATH - allowlist suppression SKIPPED; CI always has node)")
        return
    got = js.get("signals", {})
    allowlist = js.get("allowlist") or []
    if not allowlist:
        fails.append("HIGH_TRUST_ALLOWLIST is empty — the device-side suppression is not "
                     "being exercised at all")
        return
    covered = [h for h in HOSTS if _allowlisted(url_intel._host("https://" + h), allowlist)]
    if not covered:
        fails.append("no corpus host is on HIGH_TRUST_ALLOWLIST — this check is vacuous")
        return
    noisy = [h for h in covered if got.get(h)]
    if noisy:
        fails.append("the device raised a brand signal on a HIGH_TRUST_ALLOWLIST domain: "
                     + ", ".join(noisy[:8]))


# ---- (4) the device is never MORE alarmed -----------------------------------
def check_device_never_stronger(fails: list[str]) -> None:
    """The offline false-alarm contract, stated per host. Weaker is allowed and expected;
    stronger is the failure the whole parity story exists to prevent."""
    js = _js()
    if js.get("_absent"):
        print("    (node not on PATH - never-stronger check SKIPPED; CI always has node)")
        return
    got = js.get("signals", {})
    bad = []
    for h in HOSTS:
        py_total = sum(w for w, _en, _he in _python_sec56(h))
        js_total = sum(float(w) for w, _en, _he in got.get(h, []))
        if js_total > py_total + 1e-9:
            bad.append(f"{h!r}: js={js_total} > python={py_total}")
    if bad:
        fails.append("the DEVICE is more alarmed than the server — an offline false alarm the "
                     "user cannot check:\n" + "\n".join("      " + b for b in bad[:12]))


# ---- (5) the corpus is not vacuous ------------------------------------------
def check_corpus_actually_fires(fails: list[str]) -> None:
    """Guards every check above from rotting into a tautology. If the layer went dead again,
    "python == js == nothing" would pass all four checks in perfect silence — which is
    precisely the shape of the bug this suite was written for."""
    firing = [h for h in HOSTS if _python_sec56(h)]
    if len(firing) < 15:
        fails.append(f"only {len(firing)} corpus hosts raise a §5/§6 signal at all — the parity "
                     "checks would pass vacuously. Fix the corpus or the rule.")
    silent = [h for h in HOSTS if not _python_sec56(h)]
    if len(silent) < 10:
        fails.append(f"only {len(silent)} corpus hosts stay silent — the corpus no longer tests "
                     "the legitimate-domain and short-brand exemptions.")


CHECKS = (
    ("_urlHost matches url_intel._host", check_host_parsing),
    ("the hand-copied constant tables agree", check_constants),
    ("§5/§6 signals agree exactly (weights + EN + HE)", check_signal_parity),
    ("the device stays silent on high-trust domains", check_allowlist_suppression),
    ("the device is never more alarmed than the server", check_device_never_stronger),
    ("the corpus really exercises both outcomes", check_corpus_actually_fires),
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
    print(f"\nJS URL brand parity OK - {len(CHECKS)} checks over {len(HOSTS)} hosts.")
    return 0


# pytest entry points
def test_host_parsing():
    f: list[str] = []; check_host_parsing(f); assert f == []


def test_constants():
    f: list[str] = []; check_constants(f); assert f == []


def test_signal_parity():
    f: list[str] = []; check_signal_parity(f); assert f == []


def test_allowlist_suppression():
    f: list[str] = []; check_allowlist_suppression(f); assert f == []


def test_device_never_stronger():
    f: list[str] = []; check_device_never_stronger(f); assert f == []


def test_corpus_actually_fires():
    f: list[str] = []; check_corpus_actually_fires(f); assert f == []


if __name__ == "__main__":
    sys.exit(run())
