"""Regression: adaptive URL indicators use REAL hosts, never scheme junk (P0-5 / D7-DEFER-1).

`adaptive._indicators()` used to build its `u:` URL fingerprints as
`re.sub(r"^https?://", "", u.split("/")[0])` — but splitting on "/" FIRST yields
`"https:"` for any `https://…` URL, so the subsequent scheme-strip missed and the
indicator became the literal junk `u:https:`. Every https link collapsed to that
one bucket: per-host learning was dead, and a single spammed link could push the
shared `u:https:` weight so that it matched EVERY later URL-bearing message.

The fix routes the raw URL through `url_intel._host` (urlparse-based, validated,
lowercased) so the indicator carries the real host and non-host junk yields no
indicator at all. These behaviors pin that:

  • `https://goodfamily.example/path?x=1` → `u:goodfamily.example` (no path, no query, no scheme)
  • a bare `www.` host keeps its host label
  • a Hebrew-adjacent message still extracts the Latin host correctly
  • DISTINCT https hosts produce DISTINCT indicators (the collapse is gone)
  • NO indicator is ever `u:https:` / `u:http:` or carries a scheme or a slash

Isolation seam mirrors tests/test_corroboration.py:48-53 — DATA_DIR set BEFORE
importing the backend package (adaptive reads it at import time to build MODEL),
and any stray API key popped so nothing can turn into a live call.

Run standalone:   py tests/test_adaptive_url_indicator.py
Or with pytest:   py -m pytest tests/test_adaptive_url_indicator.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-url-indicator-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import backend.detection.adaptive as adaptive           # noqa: E402


def _url_inds(text: str) -> set[str]:
    """Just the u: (URL host) indicators produced for `text`."""
    return {i for i in adaptive._indicators(text) if i.startswith("u:")}


# ---- the fix: real hosts, never scheme junk ---------------------------------
def test_https_url_yields_real_host_not_scheme_junk():
    """`https://goodfamily.example/path?x=1` → exactly `u:goodfamily.example`."""
    inds = _url_inds("please confirm at https://goodfamily.example/path?x=1 today")
    assert inds == {"u:goodfamily.example"}, \
        "an https URL must fingerprint its host, not path/query/scheme: %r" % inds


def test_never_emits_scheme_only_indicator():
    """The exact old bug: no `u:https:` / `u:http:` for any http(s) URL."""
    for text in ("go to https://alpha.example/a",
                 "http://beta.example/b now",
                 "HTTPS://Gamma.Example/C mixed case"):
        inds = _url_inds(text)
        assert "u:https:" not in inds and "u:http:" not in inds, \
            "scheme-only junk indicator emitted for %r: %r" % (text, inds)


def test_bare_www_host_preserved():
    """A bare `www.`-prefixed host (matched without a scheme) keeps its host."""
    inds = _url_inds("visit www.example.com/deals for more")
    assert inds == {"u:www.example.com"}, \
        "a bare www host must fingerprint as its host: %r" % inds


def test_hebrew_adjacent_url_extracts_latin_host():
    """A Hebrew message with a Latin URL still extracts the real host."""
    inds = _url_inds("לחצו כאן https://paybit.co.il/verify כדי לאמת עכשיו")
    assert inds == {"u:paybit.co.il"}, \
        "Hebrew-adjacent URL must still yield its Latin host: %r" % inds


def test_distinct_https_hosts_do_not_collapse():
    """The core regression: two different https hosts → two different indicators.
    Under the old bug both collapsed to the single `u:https:` bucket."""
    a = _url_inds("pay at https://bank-one.example/login")
    b = _url_inds("pay at https://bank-two.example/login")
    assert a == {"u:bank-one.example"} and b == {"u:bank-two.example"}, \
        "distinct hosts must not collapse: %r vs %r" % (a, b)
    assert a != b, "distinct https hosts collapsed to the same indicator (the P0-5 bug)"


def test_no_url_indicator_carries_scheme_or_slash():
    """Defense-in-depth over the whole indicator set: no `u:` indicator may carry
    a URL scheme or a path separator, whatever the input."""
    text = ("multi https://one.example/x www.two.example/y "
            "http://three.example?q=1 and לאמת https://four.co.il/z")
    for ind in _url_inds(text):
        host = ind[2:]
        assert "/" not in host and ":" not in host and "?" not in host, \
            "u: indicator carries scheme/slash/query: %r" % ind


# ---- dual entry (run() for standalone, def test_* for pytest) ---------------
def run() -> int:
    tests = [
        test_https_url_yields_real_host_not_scheme_junk,
        test_never_emits_scheme_only_indicator,
        test_bare_www_host_preserved,
        test_hebrew_adjacent_url_extracts_latin_host,
        test_distinct_https_hosts_do_not_collapse,
        test_no_url_indicator_carries_scheme_or_slash,
    ]
    failures = 0
    for t in tests:
        try:
            t()
            print("  ok    %s" % t.__name__)
        except Exception as e:
            failures += 1
            print("  FAIL  %s -> %r" % (t.__name__, e))
    print("%d/%d passed" % (len(tests) - failures, len(tests)))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(run())
