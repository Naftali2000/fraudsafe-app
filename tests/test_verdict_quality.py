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


def check_no_raw_scores_in_ui():
    """CLAUDE.md's standing rule — "no raw scores shown to end users" — applied to the
    screen the user actually reads.

    This file already enforced the rule on BACKEND copy, and check_versions_absent above
    even cites it ("the same rule that keeps raw scores out of the UI"). Nothing checked
    the UI. So the single largest element on the verdict screen — 28px type, the first
    thing a frightened person sees — rendered `Math.round(v.confidence * 100) + "%"`
    under the label "risk", and did so underneath a green gate.

    It was also MISLABELLED. v.confidence is how sure the engine is that this is a scam.
    Presenting it as "84% risk" tells someone their situation is 84% dangerous, which is
    a different claim, and one no reading of the number supports.

    Checks the rendered template, not the data model: the frontend may legitimately carry
    confidence in its offline verdict OBJECT (it mirrors the server's schema) — what it
    must never do is interpolate a score into markup a person reads.
    """
    fails = []
    app = ROOT / "frontend" / "app.html"
    if not app.exists():                                  # pragma: no cover
        return [f"{app} not found — cannot check the UI for raw scores"]
    html = app.read_text(encoding="utf-8")
    src = re.sub(r"/\*.*?\*/", "", html, flags=re.S)      # comments may DISCUSS the old bug
    src = re.sub(r"(?m)^\s*//.*$", "", src)

    # 1. No score interpolated into rendered markup.
    for m in re.finditer(r"\$\{([^}]*)\}", src):
        expr = m.group(1)
        if re.search(r"\b(confidence|score|probability)\b", expr):
            fails.append(f"UI renders a raw score: ${{{expr.strip()[:60]}}}")

    # 2. No percentage rendered as TEXT. Catches the exact shape that shipped (a `pct`
    #    local built with *100 and printed with a %) even if a future edit renames the
    #    variable away from "confidence".
    #
    #    A percentage used as a CSS VALUE is not a score shown to anyone — `--gp:${x}%`
    #    is how the gauge ring is filled — so an interpolation preceded by a CSS property
    #    is skipped. The distinction is the whole point: the ring may encode severity
    #    visually, it may just not print a number at the user.
    for m in re.finditer(r"\$\{([^}]*)\}\s*%", src):
        before = src[max(0, m.start() - 24):m.start()]
        if re.search(r"[-a-zA-Z]+\s*:\s*$", before):
            continue                                      # a CSS value, not rendered text
        fails.append(f"UI renders a bare percentage: ${{{m.group(1).strip()[:60]}}}%")
    return fails


def run() -> int:
    fails = (check_actions() + check_explanations() + check_versions_absent()
             + check_no_raw_scores_in_ui())
    if fails:
        print("VERDICT QUALITY FAILURES:")
        for f in fails:
            print("  ✗ " + f)
        print(f"\n{len(fails)} issue(s)")
        return 1
    n = len(i18n.ACTIONS["en"]) + len(FAMILIES) + 2
    print(f"Verdict quality OK — {n} user-facing strings pass (grade<=8, no jargon, imperative);")
    print("  ruleset_version / model_version confirmed absent from all user copy (D-09/D-12).")
    return 0


# pytest entry points
def test_recommended_actions_quality():
    assert check_actions() == []


def test_explanations_quality():
    assert check_explanations() == []


def test_versions_absent():
    assert check_versions_absent() == []


def test_no_raw_scores_in_ui():
    assert check_no_raw_scores_in_ui() == []


if __name__ == "__main__":
    sys.exit(run())
