"""The public privacy-policy page (`GET /privacy`) — the URL the Play Console listing points at.

WHY THIS SUITE EXISTS. Google Play requires a publicly reachable privacy-policy URL. Hosting that
text somewhere separate (a Doc, a Pages site) is precisely how a published policy drifts away from
the app that is actually running — and it already did here: PRIVACY-POLICY.md claimed data went only
to your own server while the RDAP domain lookup was live. Serving the committed file from the
deployed tree makes that drift impossible, so the thing this suite defends is the LINK between the
route and the file, plus the small markdown renderer in between.

What is checked:
  (1) ROUTE LIVE          — /privacy is 200 HTML, unauthenticated (a reviewer has no account).
  (2) FILE IS THE SOURCE  — the served page reflects PRIVACY-POLICY.md, not a copy in the handler.
  (3) LOAD-BEARING CLAIMS — the RDAP disclosure and the cloud-AI-off statement both reach the page.
                            These are the two sentences that were wrong before; if an edit drops
                            them the page stops being an honest policy and this fails.
  (4) STRUCTURE VALID     — every <ul> closes. An unclosed list makes the browser swallow the rest
                            of the document into it (observed 2026-08-04) — the page still looks
                            plausible at a glance, which is what makes it dangerous.
  (5) SOFT WRAPS JOIN     — the .md is hard-wrapped at ~75 cols; markdown joins those lines into one
                            paragraph. Rendering each source line as its own <p> turns a legal
                            document into a column of orphaned half-sentences.
  (6) NO INJECTION        — markup in the source file is escaped, not executed.
  (7) ENV VARS INTACT     — the _emphasis_ rule must not eat the underscores in FRAUDSAFE_CLOUD_AI.

Run standalone:   py tests/test_privacy_page.py
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-privacy-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient          # noqa: E402

from backend import main                            # noqa: E402

client = TestClient(main.app)
POLICY_MD = Path(__file__).resolve().parent.parent / "PRIVACY-POLICY.md"


# ---- (1) the route is live, public, and HTML ---------------------------------
def check_route_live(fails: list[str]) -> None:
    r = client.get("/privacy")
    if r.status_code != 200:
        fails.append(f"/privacy returned {r.status_code}, not 200 — the Play listing URL is dead")
        return
    ctype = r.headers.get("content-type", "")
    if "text/html" not in ctype:
        fails.append(f"/privacy served {ctype!r}, not text/html")
    if "<h2>" not in r.text or "</body>" not in r.text:
        fails.append("/privacy did not render a complete HTML document")


# ---- (2) the served page comes from the committed file -----------------------
def check_file_is_the_source(fails: list[str]) -> None:
    """Renders a sentinel through the real renderer path: if the handler ever stops reading
    PRIVACY-POLICY.md and serves its own copy, this fails."""
    sentinel = "Zx9-policy-sentinel-Qk4"
    original = POLICY_MD.read_text("utf-8")
    try:
        POLICY_MD.write_text(original + f"\n\n## {sentinel}\n\nbody text\n", "utf-8")
        if sentinel not in client.get("/privacy").text:
            fails.append("/privacy does not reflect PRIVACY-POLICY.md — the page is a detached copy")
    finally:
        POLICY_MD.write_text(original, "utf-8")
    if sentinel in client.get("/privacy").text:
        fails.append("the sentinel survived restore — the page is caching stale policy text")


# ---- (3) the claims that were wrong before must be present -------------------
def check_load_bearing_claims(fails: list[str]) -> None:
    text = re.sub(r"<[^>]+>", " ", client.get("/privacy").text)
    text = re.sub(r"\s+", " ", text)
    for needle, why in (
        ("public domain registry", "the RDAP disclosure — the policy claimed no third party while it was live"),
        ("FRAUDSAFE_RDAP_DISABLED", "the RDAP kill switch a reader needs in order to act"),
        ("off by default", "the cloud-AI-off statement"),
    ):
        if needle not in text:
            fails.append(f"/privacy is missing {needle!r} — {why}")


# ---- (4) every list closes ---------------------------------------------------
def check_lists_close(fails: list[str]) -> None:
    html = client.get("/privacy").text
    opens, closes = html.count("<ul>"), html.count("</ul>")
    if opens != closes:
        fails.append(f"unbalanced lists: {opens} <ul> vs {closes} </ul> — the browser will swallow "
                     "the rest of the page into the list")
    if re.search(r"<ul>\s*<p", html):
        fails.append("a <p> is a direct child of <ul> (invalid; browsers reflow it out of the list)")


# ---- (5) soft-wrapped source lines join into one paragraph -------------------
def check_soft_wraps_join(fails: list[str]) -> None:
    md = "This sentence is hard-wrapped in the\nsource file across two lines.\n"
    out = main._render_policy(md)
    if out.count("<p>") != 1:
        fails.append(f"soft-wrapped lines produced {out.count('<p>')} paragraphs, expected 1 — a legal "
                     "document would render as orphaned half-sentences")
    if "the source file" not in out:
        fails.append("soft-wrapped lines were not joined with a space")


# ---- (6) markup in the source file is escaped, never executed ----------------
def check_no_injection(fails: list[str]) -> None:
    out = main._render_policy("A <script>alert(1)</script> line & an <img src=x onerror=y> tag.\n")
    if "<script>" in out or "<img" in out:
        fails.append("raw markup from the policy file reached the page unescaped")
    if "&lt;script&gt;" not in out:
        fails.append("policy markup was not HTML-escaped")


# ---- (7) the _emphasis_ rule must not eat snake_case env vars ----------------
def check_env_vars_intact(fails: list[str]) -> None:
    out = main._render_policy("Set `FRAUDSAFE_CLOUD_AI=1` and `FRAUDSAFE_RDAP_DISABLED=1` to change it.\n")
    for var in ("FRAUDSAFE_CLOUD_AI=1", "FRAUDSAFE_RDAP_DISABLED=1"):
        if var not in out:
            fails.append(f"{var} was mangled by the emphasis rules — a reader cannot act on it")
    if "<em>" in out:
        fails.append("underscores inside an env var were treated as emphasis")


CHECKS = (
    ("route is live, public, HTML", check_route_live),
    ("page is rendered from PRIVACY-POLICY.md", check_file_is_the_source),
    ("load-bearing claims present", check_load_bearing_claims),
    ("every <ul> closes", check_lists_close),
    ("soft-wrapped lines join", check_soft_wraps_join),
    ("policy markup is escaped", check_no_injection),
    ("env vars survive emphasis rules", check_env_vars_intact),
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
    print(f"\nPrivacy page OK - {len(CHECKS)} checks (the Play Console privacy-policy URL).")
    return 0


# pytest entry points
def test_route_live():
    f: list[str] = []; check_route_live(f); assert f == []


def test_file_is_the_source():
    f: list[str] = []; check_file_is_the_source(f); assert f == []


def test_load_bearing_claims():
    f: list[str] = []; check_load_bearing_claims(f); assert f == []


def test_lists_close():
    f: list[str] = []; check_lists_close(f); assert f == []


def test_soft_wraps_join():
    f: list[str] = []; check_soft_wraps_join(f); assert f == []


def test_no_injection():
    f: list[str] = []; check_no_injection(f); assert f == []


def test_env_vars_intact():
    f: list[str] = []; check_env_vars_intact(f); assert f == []


if __name__ == "__main__":
    sys.exit(run())
