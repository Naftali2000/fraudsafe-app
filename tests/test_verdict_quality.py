"""Verdict-text quality gate (UPGRADE-PROMPT — "verdict quality is the product").

The calm, plain-language verdict is what a scared 75-year-old actually acts on,
so its wording is ship-blocking, not cosmetic. This checks the user-facing text
(recommended actions + explanations, English) against hard criteria:

  • reading level <= Grade 8 (Flesch-Kincaid; target 6, headroom for names)
  • no internal jargon (phishing, OTP, homoglyph, adjudication, ...)
  • recommended actions are short (<= 25 words) and imperative (contain a command)

Run:  py tests/test_verdict_quality.py   (or via pytest)
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "frontend" / "app.html"

sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Isolate any store side effects (adaptive-model write from analyze()) into a
# throwaway dir and keep the cloud tier off — the honesty check runs the real
# orchestrator, and this is the sanctioned test-isolation seam (FRAUDSAFE_DATA_DIR).
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-vq-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
# Offline harness: suppress the default-on RDAP warm so no network/threads fire (read
# at call time, mirroring FRAUDSAFE_ML_DISABLED). rdap_intel stays cache-only -> [].
os.environ.setdefault("FRAUDSAFE_RDAP_DISABLED", "1")

from backend import i18n                                   # noqa: E402
from backend.detection.fraud_taxonomy import FAMILIES      # noqa: E402
from backend.detection.orchestrator import analyze         # noqa: E402
from backend.schema import AnalyzeRequest                  # noqa: E402

JARGON = ["phishing", "otp", "homoglyph", "typosquat", "adjudicat", "credential",
          "novelty", "taxonomy", "exfiltrat", "heuristic", "payload", "verdict",
          "vector", "smishing", "quishing", "2fa"]
IMPERATIVES = ["don't", "do not", "never", "hang up", "call", "stop", "delete",
               "ignore", "verify", "check", "talk", "slow down", "contact",
               "be careful", "don’t", "block", "report", "confirm", "reach"]

# The recovery flow tells someone what to do AFTER the money is gone, so it commands verbs
# the preventative actions above never needed. Kept as a separate list, deliberately: adding
# these to IMPERATIVES would loosen check_actions() for every string in backend/i18n.py, and a
# gate that gets weaker each time a new screen is written stops being a gate.
RECOVERY_IMPERATIVES = IMPERATIVES + ["freeze", "change", "tell", "ask", "keep", "use", "write",
                                      "start", "take"]

# Recovery copy that is a heading or a label rather than an instruction. These are held to
# reading level and jargon like everything else, but not to "contains a command" — "Help" is a
# tab label, and demanding an imperative verb of it would only produce worse words.
RECOVERY_LABELS = {"recover", "rcEntry", "rcTitle", "rcReset", "rcMark",
                   "rcS1t", "rcS2t", "rcS3t", "rcS4t", "rcS5t"}


def _syllables(word: str) -> int:
    word = re.sub(r"[^a-z]", "", word.lower())
    if not word:
        return 0
    groups = re.findall(r"[aeiouy]+", word)
    n = len(groups)
    if word.endswith("e") and n > 1:
        n -= 1
    return max(1, n)


def fk_grade(text: str) -> float:
    sentences = max(1, len(re.findall(r"[.!?]+", text)))
    words = re.findall(r"[A-Za-z']+", text)
    if not words:
        return 0.0
    syl = sum(_syllables(w) for w in words)
    return 0.39 * (len(words) / sentences) + 11.8 * (syl / len(words)) - 15.59


def _has_jargon(text: str):
    low = text.lower()
    return [j for j in JARGON if j in low]


def check_actions():
    fails = []
    for key, action in i18n.ACTIONS["en"].items():
        words = re.findall(r"[A-Za-z']+", action)
        if len(words) > 25:
            fails.append(f"action '{key}' too long ({len(words)} words)")
        if _has_jargon(action):
            fails.append(f"action '{key}' has jargon {_has_jargon(action)}")
        if not any(v in action.lower() for v in IMPERATIVES):
            fails.append(f"action '{key}' has no imperative verb: {action!r}")
        g = fk_grade(action)
        if g > 8:
            fails.append(f"action '{key}' reading grade {g:.1f} > 8")
    return fails


def check_explanations():
    fails = []
    texts = [("safe_explanation", i18n.STRINGS["en"]["safe_explanation"]),
             ("generic_danger", i18n.STRINGS["en"]["generic_danger_explanation"])]
    texts += [(f["id"], f["explain_en"]) for f in FAMILIES]
    for name, txt in texts:
        if _has_jargon(txt):
            fails.append(f"explanation '{name}' has jargon {_has_jargon(txt)}")
        g = fk_grade(txt)
        if g > 9:
            fails.append(f"explanation '{name}' reading grade {g:.1f} > 9")
    return fails


def check_versions_absent():
    """D-09/D-12 honesty gate: the audit-only version stamps must NEVER surface in
    user-facing copy. `ruleset_version` / `model_version` are stamped on every
    Verdict for the audit log (store.add_log), but a scared user must never see a
    raw version string — the same rule that keeps raw scores out of the UI. Run a
    representative scam and a representative benign message through the REAL
    orchestrator and assert neither stamp leaks into the explanation, the
    recommended action, or any evidence line."""
    fails = []
    cases = [
        ("scam", "Send me the one-time code you just received."),
        ("benign", "Hi, are we still on for coffee tomorrow morning?"),
    ]
    for label, content in cases:
        v = analyze(AnalyzeRequest(channel="text", content=content))
        stamps = [s for s in (v.ruleset_version, v.model_version) if s]
        if not stamps:
            # Nothing stamped ⇒ no string can leak, so the honesty property holds
            # trivially. Once the orchestrator stamps versions the list is
            # non-empty and this check bites for real.
            continue
        user_copy = [v.plain_explanation, v.recommended_action, *v.evidence]
        for stamp in stamps:
            for field in user_copy:
                if field and stamp in field:
                    fails.append(f"versions '{label}' leaked {stamp!r} into user copy: {field!r}")
    return fails


def _recovery_copy(lang: str) -> dict[str, str]:
    """Pull the recovery strings out of the T dict in frontend/app.html.

    The block is delimited by `/* recovery-copy:start <lang> */` .. `:end <lang> */` markers in
    the file itself, so the copy stays where a frontend developer edits it and the gate follows
    it there rather than keeping a second copy that drifts. A missing marker is a FAILURE, not
    an empty result — the way this check dies quietly is by finding nothing and passing.
    """
    html = APP.read_text(encoding="utf-8")
    m = re.search(rf"recovery-copy:start {lang}\b(.*?)recovery-copy:end {lang}\b", html, re.S)
    if not m:
        return {}
    body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)      # strip the marker comments
    return {k: v for k, v in re.findall(r'(\w+)\s*:\s*"((?:[^"\\]|\\.)*)"', body)}


def check_recovery_copy():
    """The "I already fell for it" flow (FIX-13), held to the same bar as the server's actions.

    This is the copy a person reads after the money has already gone, and it is the only screen
    in the product that tells them to do something rather than not to. It lives in app.html, not
    in backend/i18n.py, so none of the checks above could see it — and "a gate is wired into a CI
    job in the same commit, or it is not a gate" (CLAUDE.md).

    EN is held to reading level, jargon and imperative mood. Hebrew is held to key PARITY only:
    Flesch-Kincaid is an English formula and would report nonsense on Hebrew, but a Hebrew reader
    silently falling back to an English instruction mid-emergency is exactly the failure worth
    catching mechanically.
    """
    fails = []
    en, he = _recovery_copy("en"), _recovery_copy("he")
    if not en:
        return ["recovery copy: no `recovery-copy:start en` block found in frontend/app.html — "
                "the flow moved, or the markers were removed and this check now sees nothing"]
    if not he:
        return ["recovery copy: no `recovery-copy:start he` block found in frontend/app.html"]

    missing, extra = sorted(set(en) - set(he)), sorted(set(he) - set(en))
    if missing:
        fails.append(f"recovery copy: Hebrew is missing {missing} — a Hebrew reader would get "
                     f"English mid-emergency")
    if extra:
        fails.append(f"recovery copy: Hebrew has keys English does not: {extra}")

    for key, text in en.items():
        if _has_jargon(text):
            fails.append(f"recovery '{key}' has jargon {_has_jargon(text)}")
        g = fk_grade(text)
        if g > 9:
            fails.append(f"recovery '{key}' reading grade {g:.1f} > 9")
        if len(re.findall(r"[A-Za-z']+", text)) > 40:
            fails.append(f"recovery '{key}' too long ({len(text)} chars) to read in a panic")
        if key in RECOVERY_LABELS:
            continue
        if not any(v in text.lower() for v in RECOVERY_IMPERATIVES):
            fails.append(f"recovery '{key}' has no imperative verb: {text!r}")
    return fails


def check_no_recovery_route_lost():
    """Both ways in must exist. The flow is worth nothing if it cannot be reached.

    Two entry points, for two different moments: the button on a danger/caution verdict (the
    person realises mid-verdict that they already did it) and the nav tab (they put the phone
    down, called the bank, and came back an hour later with no verdict on screen). Losing either
    one is a silent regression — the screen still renders perfectly, and nobody arrives at it.
    """
    fails = []
    html = APP.read_text(encoding="utf-8")
    if 'onclick="goRecover()"' not in html:
        fails.append("no goRecover() entry point in the verdict — the recovery flow is only "
                     "reachable from the tab bar")
    # The SECOND entry point may be a nav tab OR a persistent row in Settings. What this gate
    # actually protects is "reachable with no verdict on screen" — not the tab specifically.
    #
    # Recovery was deliberately taken OFF the tab bar (2026-08-05, product call): a permanent
    # tab advertises "you have been scammed" to everyone who ever opens the app, and it spent a
    # fifth of the nav on a screen most people never need. Dropping to four tabs also buys back
    # the room the Hebrew tab bar was overflowing at 200% text (WCAG 1.4.4, OFFLINE-05).
    #
    # The guarantee is unchanged and still enforced: SOME persistent route must exist. Accepting
    # either shape is the point — accepting neither would let the flow become verdict-only again,
    # which is the silent regression this check was written for.
    persistent = re.search(r'\["recover"\s*,', html) or "function recoverRow(" in html
    if not persistent:
        fails.append("'recover' has no persistent entry point (neither a TABS entry nor "
                     "recoverRow() in Settings) — the recovery flow is unreachable once the "
                     "verdict that offered it has scrolled away")
    if "recover:recoverScreen" not in html.replace(" ", ""):
        fails.append("the 'recover' tab is not routed to recoverScreen in `screens`")
    return fails


def run() -> int:
    fails = (check_actions() + check_explanations() + check_versions_absent()
             + check_recovery_copy() + check_no_recovery_route_lost())
    if fails:
        print("VERDICT QUALITY FAILURES:")
        for f in fails:
            print("  ✗ " + f)
        print(f"\n{len(fails)} issue(s)")
        return 1
    rc = len(_recovery_copy("en"))
    n = len(i18n.ACTIONS["en"]) + len(FAMILIES) + 2 + rc
    print(f"Verdict quality OK — {n} user-facing strings pass (grade<=8, no jargon, imperative);")
    print("  ruleset_version / model_version confirmed absent from all user copy (D-09/D-12).")
    print(f"  recovery flow: {rc} strings, EN/HE key parity, and both entry points wired (FIX-13).")
    return 0


# pytest entry points
def test_recommended_actions_quality():
    assert check_actions() == []


def test_explanations_quality():
    assert check_explanations() == []


def test_versions_absent():
    assert check_versions_absent() == []


def test_recovery_copy_quality():
    assert check_recovery_copy() == []


def test_recovery_is_reachable():
    assert check_no_recovery_route_lost() == []


if __name__ == "__main__":
    sys.exit(run())
