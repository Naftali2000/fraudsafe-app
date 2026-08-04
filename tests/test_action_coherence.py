"""The one action a user is given must fit the scam AND the channel they are on (FIX-3).

`test_verdict_quality.py` already checks that every user-facing string is short, imperative,
jargon-free and grade<=8. It has never checked whether the advice is *applicable*. Those are
different questions, and an audit found the gap costs real advice:

  • `deepfake_voice` is a phone CALL. It was told "Don't tap any link. Call your bank using
    the number on the back of your card." There is no link in a phone call, and no bank in
    the scam.
  • `fake_invoice_saas` is EMAIL-only. It was told "Hang up now and turn off your device."
    There is no call to hang up.
  • `family_emergency` — the grandparent scam, paid in gift cards — was also sent to the
    bank line.
  • `quishing_qr` and `ransomware_lure` fell through to the generic `_danger` string, so a QR
    scam never said "don't scan the code" and a malware lure never said "don't open the
    attachment".

For a product whose entire value is "one clear next action", advice the reader cannot act on
is the most expensive failure available. These three rules are mechanical, so they hold as the
taxonomy grows:

  1. No SSOT family falls through to the generic `_danger` / `_caution` text. Those remain in
     the table for a family the LLM names that the SSOT does not know — a real fallback — but
     a family we ship knowledge about should say something specific.
  2. An action that tells you to HANG UP must not be the advice for a family with no `call`
     channel, unless it also offers a non-call alternative ("delete", "ignore", "don't
     reply"). "Hang up or delete this" is fine and deliberate; "Hang up now" on an email is
     not.
  3. An action for a CALL-ONLY family must not talk about links, tapping or scanning.

Both languages are checked: advice that degrades in Hebrew is advice that degrades for the
launch market.

    py tests/test_action_coherence.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-actions-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.detection._generated.taxonomy import FAMILIES   # noqa: E402
from backend.i18n import ACTIONS                             # noqa: E402

# Phrases that only make sense on a voice call, and the alternatives that make a
# dual-channel instruction acceptable.
HANG_UP = {"en": ("hang up",), "he": ("נתק",)}
NON_CALL_ALT = {"en": ("delete", "ignore", "don't reply", "do not reply", "block"),
                "he": ("מחק", "התעלם", "אל תגיב", "חסום")}
# Phrases that only make sense when there is something on a screen to look at.
SCREEN_ONLY = {"en": ("link", "tap ", "click", "scan"), "he": ("קישור", "לחץ", "סרוק")}

GENERIC = ("_danger", "_caution")


def _fam_action(f):
    return f.get("action")


def test_no_family_falls_through_to_generic(fails: list[str]) -> None:
    for f in FAMILIES:
        if _fam_action(f) in GENERIC:
            fails.append(f"{f['id']}: points at the generic {_fam_action(f)!r} instead of "
                         f"advice specific to this scam")


def test_every_action_exists_in_both_languages(fails: list[str]) -> None:
    for f in FAMILIES:
        a = _fam_action(f)
        for lang in ("en", "he"):
            if a not in ACTIONS[lang]:
                fails.append(f"{f['id']}: action {a!r} missing from ACTIONS[{lang!r}]")


def test_hang_up_only_for_families_with_a_call_channel(fails: list[str]) -> None:
    """RULE 2. `fake_invoice_saas` (email-only) used to be told 'Hang up now'."""
    for f in FAMILIES:
        if "call" in (f.get("channels") or []):
            continue
        a = _fam_action(f)
        for lang in ("en", "he"):
            text = (ACTIONS[lang].get(a) or "").lower()
            if not any(p in text for p in HANG_UP[lang]):
                continue
            if any(alt in text for alt in NON_CALL_ALT[lang]):
                continue           # "hang up OR delete this" — covers both channels
            fails.append(f"{f['id']} (channels={f.get('channels')}, {lang}): action {a!r} says "
                         f"hang up but this family has no call channel and the text offers no "
                         f"alternative: {text!r}")


def test_call_only_families_are_not_told_about_links(fails: list[str]) -> None:
    """RULE 3. `deepfake_voice` (call-only) used to be told 'Don't tap any link'."""
    for f in FAMILIES:
        channels = set(f.get("channels") or [])
        if channels != {"call"}:
            continue
        a = _fam_action(f)
        for lang in ("en", "he"):
            text = (ACTIONS[lang].get(a) or "").lower()
            hits = [p for p in SCREEN_ONLY[lang] if p in text]
            if hits:
                fails.append(f"{f['id']} (call-only, {lang}): action {a!r} refers to {hits} — "
                             f"there is nothing to look at in a phone call: {text!r}")


def test_gift_card_families_say_not_to_buy_them(fails: list[str]) -> None:
    """The grandparent scam and virtual kidnapping are PAID in gift cards. Advice that never
    mentions them leaves the single most recoverable moment unaddressed."""
    for fid in ("family_emergency",):
        f = next((x for x in FAMILIES if x["id"] == fid), None)
        if f is None:
            fails.append(f"{fid}: family missing from the SSOT")
            continue
        text = (ACTIONS["en"].get(_fam_action(f)) or "").lower()
        if "gift card" not in text:
            fails.append(f"{fid}: its action should name gift cards, got {text!r}")


def test_action_table_has_no_orphans(fails: list[str]) -> None:
    """Every non-generic action key is reachable — an unreachable key is either a leftover or
    a family that was silently re-pointed away from it.

    THERE ARE TWO WAYS TO REACH ONE, and missing the second is an easy and expensive mistake.
    `action_for()` is called from `orchestrator.analyze` with a FAMILY's action, and again
    from the IMAGE path (`orchestrator.py:365`) with a TACTIC returned by the vision model —
    whose prompt explicitly offers `urgency` among its examples (`vision.py:37`). So a
    tactic-named key with no family pointing at it is NOT dead: deleting it would quietly
    downgrade vision verdicts to the generic line for a tactic the model is told it may
    return. Tactic names are therefore reachable by construction.
    """
    from backend.detection.fraud_taxonomy import TACTIC_SIGNALS
    reachable = {_fam_action(f) for f in FAMILIES} | set(TACTIC_SIGNALS)
    for key in ACTIONS["en"]:
        if key in GENERIC or key.startswith("safe"):
            continue
        if key not in reachable:
            fails.append(f"ACTIONS key {key!r} is reachable from no family and is not a "
                         f"tactic name — nothing can ever select it")


CHECKS = [
    ("no family falls through to generic", test_no_family_falls_through_to_generic),
    ("every action exists in EN and HE", test_every_action_exists_in_both_languages),
    ("hang-up advice only where there is a call", test_hang_up_only_for_families_with_a_call_channel),
    ("call-only families not told about links", test_call_only_families_are_not_told_about_links),
    ("gift-card families name gift cards", test_gift_card_families_say_not_to_buy_them),
    ("no orphan action keys", test_action_table_has_no_orphans),
]


def run() -> int:
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        try:
            check(fails)
        except Exception as e:                          # noqa: BLE001
            fails.append(f"{name}: {type(e).__name__}: {e}")
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print(f"  - {f}")
        return 1
    print(f"\nAction coherence OK - {len(CHECKS)} checks over {len(FAMILIES)} families "
          f"({len(ACTIONS['en'])} action strings, EN + HE)")
    return 0


def test_action_coherence_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
