"""Schemeless ("bare") host extraction — the FIX-7 contract.

`url_intel.URL_RE` used to demand `http://` or `www.`, so a bare `leumi-verify.click/il`
written into a message was INVISIBLE. Because `feed_intel.signal()` and the RDAP warm
loop both iterate the same `find_urls()`, one missing scheme blinded the ENTIRE URL
intelligence layer — the live URLhaus feed included — on any message whose author simply
omitted it, which scammers do routinely.

This suite pins the contract, because the naive widen (any dotted token is a host) is a
measurably WORSE bug than the one it fixes and must not creep back in. Measured on the
tuning corpus it took HE FPR 2.9% -> 5.7%, and on the held-out corpus 20% -> 30%, by
reading a currency amount ("23.50 shekels") and a Hebrew date ("collect by 25.8") as
hostnames. So the properties proven here are as much about what must NOT be extracted:

  (1) EXTRACTION   — a real bare host is found, tagged bare, path preserved.
  (2) NUMERIC       — amounts, dates and version strings are NEVER hosts (the measured
                      regression class; guard 1 (real TLD) + guard 3 (non-numeric label)).
  (3) ARTEFACT      — a missing space after a full stop ("Bituach Leumi.We", "thanks.it
                      was great") is NEVER a host (guards 1 + 2, the lowercase-TLD rule).
  (4) NO DOUBLE-READ— the host inside an explicit link is not ALSO reported as a bare hit.
  (5) EMAIL         — an e-mail address's domain is not harvested as a link.
  (6) DISCOUNT      — every signal from a bare host is scaled by calibration bare_host_cap,
                      so an inferred, untappable link weighs strictly less than a written
                      one; feed_intel applies the same cap, compounding with the shared-host
                      cap.
  (7) END-TO-END    — the acceptance case scores DANGER, and the benign brand messages that
                      contain a bare host (netflix/amazon/fedex/dhl/ups/coinbase/...) all
                      stay SAFE. Those brands are exactly what the trusted-sender and
                      confirmation dampers exist to protect, so this asserts the dampers
                      still reach a bare host.

Run:  py tests/test_bare_host_urls.py   (or via pytest)
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Throwaway data dir + no cloud key + no RDAP warm — the sanctioned isolation seam
# (analyze() teaches the adaptive model and would otherwise touch the real store).
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-barehost-")
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.setdefault("FRAUDSAFE_RDAP_DISABLED", "1")

from backend.detection import feed_intel, url_intel                  # noqa: E402
from backend.detection._generated.calibration import CALIBRATION      # noqa: E402
from backend.detection.orchestrator import analyze                    # noqa: E402
from backend.schema import AnalyzeRequest                             # noqa: E402


def _risk(text: str, channel: str = "text") -> str:
    return analyze(AnalyzeRequest(channel=channel, content=text)).risk_level


# ---- (1) extraction --------------------------------------------------------

def test_bare_host_is_found_and_tagged():
    got = url_intel.find_urls_tagged("Bank Leumi: verify at leumi-verify.click/il today")
    assert got == [("leumi-verify.click/il", True)], got
    assert url_intel.find_urls("verify at leumi-verify.click/il") == ["leumi-verify.click/il"]


def test_explicit_link_is_not_tagged_bare():
    for link in ("https://evil.example.com/x", "http://evil.example.com", "www.evil.example.com"):
        got = url_intel.find_urls_tagged(f"go to {link} now")
        assert got and got[0][1] is False, (link, got)


def test_unlisted_tld_is_skipped_not_guessed():
    # Fails SAFE by construction: an unlisted TLD means the bare host is simply not
    # extracted, which is the pre-FIX-7 behaviour — never a false alarm.
    assert url_intel.find_urls_tagged("see evil.wibblefrotz for details") == []


# ---- (2) numeric class — the measured regression ---------------------------

def test_amounts_and_dates_are_never_hosts():
    for text in ("You were charged 23.50 for parking",
                 "החניה שלך הסתיימה. חויבת 23.50 ₪ עבור 3 שעות חניה",
                 "ניתן לאסוף עד 25.8.",
                 "Your direct deposit of $2,140.00 has been credited",
                 "We refunded $29.99 to your Visa",
                 "upgrade to version 3.45 today",
                 "I cud pick you up bout 7.30pm"):
        assert url_intel.find_urls_tagged(text) == [], text


def test_numeric_label_before_a_real_tld_is_rejected():
    # "8" is not a TLD, but even a numeric label in front of one must not pass (guard 3).
    assert url_intel.find_urls_tagged("collect by 25.co") == []


# ---- (3) sentence artefacts ------------------------------------------------

def test_missing_space_after_a_full_stop_is_not_a_host():
    for text in ("Bituach Leumi.We will call you back",
                 "thanks.it was great",
                 "I.ll send it over",
                 "Call me.Then we can talk"):
        assert url_intel.find_urls_tagged(text) == [], text


def test_uppercase_tld_is_rejected_for_bare_hosts_only():
    # A capital TLD is the tell of a sentence boundary, not a hostname...
    assert url_intel.find_urls_tagged("Pay now.COM is down") == []
    # ...but an explicit link said it was a URL, so it is exempt.
    got = url_intel.find_urls_tagged("visit WWW.Example.COM")
    assert got == [("WWW.Example.COM", False)], got


# ---- (4)/(5) no double-read, no e-mail harvesting --------------------------

def test_host_inside_an_explicit_link_is_not_reported_twice():
    got = url_intel.find_urls_tagged("https://a.example.com/x and evil.click/go")
    assert got == [("https://a.example.com/x", False), ("evil.click/go", True)], got


def test_email_domain_is_not_a_link():
    assert url_intel.find_urls_tagged("email me at bob@example.com please") == []


# ---- (6) the discount ------------------------------------------------------

def test_bare_host_signals_are_discounted_below_an_explicit_link():
    cap = float(CALIBRATION["bare_host_cap"])
    assert 0.0 < cap < 1.0, "bare_host_cap must discount, never veto or amplify"
    explicit = url_intel.analyze_url("http://secure-paypal-login.top", bare=False)
    inferred = url_intel.analyze_url("secure-paypal-login.top", bare=True)
    assert explicit and inferred, (explicit, inferred)
    assert len(explicit) == len(inferred), "the discount must not change WHICH rules fire"
    for e, b in zip(explicit, inferred):
        assert b.weight < e.weight, (e.weight, b.weight)
        assert abs(b.weight - round(e.weight * cap, 3)) < 1e-9, (e.weight, b.weight)


def test_feed_weight_is_capped_for_a_bare_host():
    cap = float(CALIBRATION["bare_host_cap"])
    explicit = feed_intel._effective_weight(0.0, "evil.example.com", False)
    inferred = feed_intel._effective_weight(0.0, "evil.example.com", True)
    assert inferred < explicit
    assert abs(inferred - explicit * cap) < 1e-9
    # ...and it compounds with the shared-host cap rather than replacing it.
    shared = feed_intel._effective_weight(0.0, "bit.ly", True)
    assert shared < feed_intel._effective_weight(0.0, "bit.ly", False)


def test_a_bare_host_feed_hit_still_cannot_danger_alone():
    # The URL-03 invariant must survive the widened extractor: capping DOWN can only
    # keep a feed hit further below the critical floor, never lift it over.
    assert feed_intel._effective_weight(0.0, "evil.example.com", True) < \
        float(CALIBRATION["critical_weight"])


# ---- (7) end to end --------------------------------------------------------

def test_acceptance_bare_hostname_scam_scores_danger():
    for channel, text in (
            ("url", "leumi-verify.click/il"),
            ("text", "Bank Leumi: your account will be frozen. Verify now at leumi-verify.click/il"),
            ("text", "בנק לאומי - חשבונך יוגבל. לאימות מיידי: leumi-verify.click/il")):
        assert _risk(text, channel) == "danger", (channel, text)


# The benign brand messages that carry a bare host. These are exactly the messages the
# naive widen was measured to break, and exactly what the trusted-sender / confirmation
# dampers exist to protect — so this doubles as proof the dampers reach a bare host.
BENIGN_WITH_BARE_HOST = [
    "Reminder: your Netflix plan renews on the 14th for $15.49. Manage your plan at netflix.com.",
    "Your Amazon Prime membership renews on the 20th for $14.99. Manage your membership at amazon.com.",
    "FedEx: your package is out for delivery and arrives today by 8pm. Track at fedex.com.",
    "DHL: your parcel has cleared customs and is on its way. No action needed. Track at dhl.com.",
    "DHL: your parcel is out for delivery and arrives today. Track it at dhl.com.",
    "UPS: your package is out for delivery today and arrives by 5pm. Track it at ups.com.",
    "Your Coinbase withdrawal of 0.25 ETH has completed. View it at coinbase.com.",
    "Your withdrawal of 0.25 ETH has completed. View it at coinbase.com.",
    "IRS: we received your 2025 tax return. No action is needed. Track your refund at IRS.gov.",
    "Your vehicle registration renewal is due this month. Renew online at dmv.ca.gov when convenient.",
    "Your car insurance renews next week. Log in at geico.com to review your policy.",
    "Flash sale! 40% off everything ends at midnight. Shop now at nike.com.",
    "Last chance: your 20% birthday discount expires tomorrow. Treat yourself at sephora.com.",
    "The discount code for discount-shoes.com is SPRING20 if you still want those trainers.",
]


def test_benign_messages_carrying_a_bare_host_stay_safe():
    bad = [t for t in BENIGN_WITH_BARE_HOST if _risk(t) != "safe"]
    assert not bad, "bare-host extraction raised a false alarm on: " + "; ".join(bad)


def test_those_benign_messages_really_do_contain_a_bare_host():
    # Guards the test above from rotting into a tautology: if the extractor silently
    # stopped finding these hosts, the "stays safe" assertion would pass for the wrong
    # reason and FIX-7 would be dead without a red build.
    missing = [t for t in BENIGN_WITH_BARE_HOST
               if not any(bare for _u, bare in url_intel.find_urls_tagged(t))]
    assert not missing, "no bare host extracted from: " + "; ".join(missing)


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
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
