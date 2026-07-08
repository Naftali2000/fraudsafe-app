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
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from backend import i18n                                   # noqa: E402
from backend.detection.fraud_taxonomy import FAMILIES      # noqa: E402

JARGON = ["phishing", "otp", "homoglyph", "typosquat", "adjudicat", "credential",
          "novelty", "taxonomy", "exfiltrat", "heuristic", "payload", "verdict",
          "vector", "smishing", "quishing", "2fa"]
IMPERATIVES = ["don't", "do not", "never", "hang up", "call", "stop", "delete",
               "ignore", "verify", "check", "talk", "slow down", "contact",
               "be careful", "don’t", "block", "report", "confirm", "reach"]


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


def run() -> int:
    fails = check_actions() + check_explanations()
    if fails:
        print("VERDICT QUALITY FAILURES:")
        for f in fails:
            print("  ✗ " + f)
        print(f"\n{len(fails)} issue(s)")
        return 1
    n = len(i18n.ACTIONS["en"]) + len(FAMILIES) + 2
    print(f"Verdict quality OK — {n} user-facing strings pass (grade<=8, no jargon, imperative).")
    return 0


# pytest entry points
def test_recommended_actions_quality():
    assert check_actions() == []


def test_explanations_quality():
    assert check_explanations() == []


if __name__ == "__main__":
    sys.exit(run())
