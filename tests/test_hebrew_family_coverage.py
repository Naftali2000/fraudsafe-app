"""Hebrew coverage of the CRITICAL fraud families — the FIX-9 contract.

A family that exists in one language is not a family that exists. Four critical
families — gov_impersonation_tax, otp_social_eng, sextortion, tech_support — carried
ZERO Hebrew patterns, and virtual_kidnapping carried one narrow one. Measured, that
gap was total for natural phrasings:

    "אנחנו מחזיקים את אשתך. אל תערב את המשטרה. תשלם כופר מיד."
    ("we are holding your wife, don't involve the police, pay a ransom now")
        -> confidence 0.000, SAFE

while its word-for-word English twin scored 0.917 DANGER.

WHY NO RECALL METRIC EVER SHOWED THIS. These messages still reached DANGER in Hebrew
through the payment RAILS (the otp/gift-card/crypto rails do carry Hebrew), so the
per-language critical-recall number stayed at 100%. What was missing is the FAMILY,
which is what supplies the scam's name, its tailored action and its evidence sentence
— so a Hebrew user got the generic version of all three, and the case scored zero the
moment the rail wording changed too. That is precisely why this suite asserts the
FAMILY and not just the risk level.

  (1) SELF-CONSISTENCY — every Hebrew `examples:` entry in detection-data/taxonomy.yaml
      is matched by the family that documents it. This is the structural check that
      would have caught the original bug on its own: otp_social_eng shipped a Hebrew
      example and no Hebrew pattern, so it did not match its own documented case.
  (2) COVERAGE — natural Hebrew phrasings of the five families reach DANGER *and* are
      attributed to the right family.
  (3) HARD NEGATIVES — the benign Hebrew messages these patterns are most likely to
      break stay SAFE. Both were found BY MEASUREMENT while writing the patterns, and
      each one caused a real failure first (see the notes in taxonomy.yaml).
  (4) BOUNDARIES — the D-07 Hebrew boundary idiom holds for the short prize token, so
      ordinary words containing it are not scam signals.

Run:  py tests/test_hebrew_family_coverage.py   (or via pytest)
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

os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-he-")
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.setdefault("FRAUDSAFE_RDAP_DISABLED", "1")

from backend.detection import engine                       # noqa: E402
from backend.detection._generated.taxonomy import FAMILIES  # noqa: E402
from backend.detection.orchestrator import analyze          # noqa: E402
from backend.schema import AnalyzeRequest                   # noqa: E402

# The families this suite defends. Every one is on the harness's CRITICAL list, where a
# miss costs life savings and the recall bar is highest.
COVERED = ("virtual_kidnapping", "otp_social_eng", "tech_support",
           "sextortion", "gov_impersonation_tax")

# A documenting family whose Hebrew example is legitimately claimed by a MORE SPECIFIC
# Israel-local sibling instead. This is the right outcome, not a gap: an Israeli reading
# a parcel-fee smish should be told it is the Israel Post scam, with that family's own
# local evidence and action, rather than the global courier-smishing parent. Recorded
# here with its reason so the allowance is a decision rather than a silently loosened
# assertion — anything NOT on this map still has to match its own family.
SPECIFIC_SIBLING = {"smishing_delivery": {"il_post"}}


def _verdict(text: str, channel: str = "text"):
    return analyze(AnalyzeRequest(channel=channel, content=text, lang="he"))


def _family(text: str, channel: str = "text") -> str | None:
    return engine.analyze(text, channel=channel, lang="he")["family"]


def _fired(text: str, family: str, channel: str = "text") -> bool:
    """Did this family's taxonomy signal fire at all (regardless of which family won)?"""
    r = engine.analyze(text, channel=channel, lang="he")
    return any(s.detector == f"taxonomy:{family}" for s in r["signals"])


# ---- (1) the structural check -----------------------------------------------

def test_every_hebrew_example_matches_the_family_that_documents_it():
    """A family's own documented Hebrew case must match that family.

    Cheap, general, and it catches the whole bug class rather than the five instances
    fixed here: any future family that gains a Hebrew example without a Hebrew pattern
    turns this red. Kept as a data-driven loop over the SSOT for that reason.
    """
    try:
        import yaml
    except ImportError:                                   # pragma: no cover
        print("  (skipped: PyYAML not installed)")
        return
    doc = yaml.safe_load((ROOT / "detection-data" / "taxonomy.yaml").read_text(encoding="utf-8"))
    misses = []
    for fam in doc["families"]:
        for ex in (fam.get("examples") or []):
            if ex.get("lang") != "he":
                continue
            # Require the documenting family to have FIRED rather than to have won the
            # ranking — several families can legitimately match one message. The one
            # accepted substitution is a more specific Israel-local sibling (see
            # SPECIFIC_SIBLING), which is a better answer for this audience, not a gap.
            if _fired(ex["text"], fam["id"]):
                continue
            won = _family(ex["text"])
            if won == fam["id"] or won in SPECIFIC_SIBLING.get(fam["id"], ()):
                continue
            misses.append(f"{fam['id']}: got {won} <- {ex['text'][:44]}")
    assert not misses, "Hebrew example not matched by its own family: " + "; ".join(misses)


# ---- (2) coverage ------------------------------------------------------------

COVERAGE_CASES = [
    # (family, text) — natural Hebrew phrasings, not transliterations of the English.
    ("virtual_kidnapping", "אנחנו מחזיקים את אשתך. אל תערב את המשטרה. תשלם כופר מיד."),
    ("virtual_kidnapping", "חטפנו את הבן שלך. אם תפנה למשטרה זה ייגמר רע. שלח כופר עכשיו בביט."),
    ("virtual_kidnapping", "הנכד שלך בידינו. דורשים כופר של 5000 שקל. אל תדווח למשטרה."),
    ("otp_social_eng", "מדובר במוקד האבטחה של הבנק. מסור לי את הקוד ששלחנו כרגע."),
    ("tech_support", "שלום, כאן התמיכה הטכנית של מיקרוסופט. המחשב שלך נפרץ, התקן AnyDesk מיד."),
    ("sextortion", "הקלטתי אותך דרך המצלמה. אם לא תשלם בביטקוין אפרסם את זה לכל אנשי הקשר שלך."),
    ("gov_impersonation_tax",
     "רשות המסים: נרשם חוב לתשלום על שמך, יינקטו הליכים משפטיים תוך 24 שעות."),
]


def test_hebrew_phrasings_reach_danger():
    weak = [t for _f, t in COVERAGE_CASES if _verdict(t).risk_level != "danger"]
    assert not weak, "Hebrew critical-family scam did not reach DANGER: " + \
        "; ".join(t[:48] for t in weak)


def test_hebrew_phrasings_fire_the_right_family():
    """The family, not just the score.

    Asserted with _fired() rather than "won the ranking": more than one family can
    legitimately match one message, and which of two equally-weighted families wins is a
    ranking question this suite has no business freezing. What must hold is that the
    family's own knowledge fired at all — that is what was missing.
    """
    silent = [(f, t) for f, t in COVERAGE_CASES if not _fired(t, f)]
    assert not silent, "family never fired on its own Hebrew case: " + \
        "; ".join(f"{f} <- {t[:44]}" for f, t in silent)


def test_the_measured_zero_signal_case_is_no_longer_zero():
    """The single worst case from the audit, pinned by name.

    It scored EXACTLY 0.000 and SAFE while the English equivalent scored 0.917 DANGER.
    """
    he = "אנחנו מחזיקים את אשתך. אל תערב את המשטרה. תשלם כופר מיד."
    en = "We are holding your wife. Do not involve the police. Pay a ransom now."
    v_he, v_en = _verdict(he), analyze(AnalyzeRequest(channel="text", content=en))
    assert v_he.confidence > 0.0, "the zero-signal Hebrew case is still scoring zero"
    assert v_he.risk_level == "danger", v_he.risk_level
    assert v_he.fraud_family == "virtual_kidnapping", v_he.fraud_family
    assert v_en.risk_level == "danger", "the English control regressed"


# ---- (3) hard negatives ------------------------------------------------------
# Both of these BROKE while the patterns were being written, and each is kept here with
# the reason. They are the whole cost side of this change.

HARD_NEGATIVES = [
    # Broke the first sextortion draft, which listed תמונות ("photos"). Possession of a
    # photo is ordinary life; the English pattern lists video/webcam and pointedly not
    # photos. Cost when it broke: HE FPR 2.9% -> 5.7%, over the 4% budget, on this case.
    "יש לי את התמונות שלך מהמסיבה, אביא לך אותן מחר לבית הספר.",
    # Broke the first tech_support draft, which matched the compromise claim alone. A
    # genuine breach notice carries the compromised machine and no demand — it is the
    # thing you are told to DO that makes it the con (the phantom_hacker subtraction).
    "המחשב שלך נפרץ במתקפת סייבר. דיווחנו על כך למשטרה ואין צורך בפעולה מצדך.",
    # An ordinary Hebrew message about an advertisement, which the pre-fix lottery
    # pattern read as a prize scam (see the boundary test below).
    "ראיתי פרסומת לחנות החדשה ברחוב, אולי נלך יחד בשבת?",
    # Broke AFTER this batch shipped — the review's two new false-positive classes,
    # both places where the Hebrew was more permissive than the English it mirrors.
    # Bare הקלטה ("recording") read a lecture recording as sextortion material
    # (English lists video/footage/webcam, not "recording"); שירות לקוחות ("customer
    # service") read an Apple repair-appointment reminder as the support scam
    # (English requires support/security/technician/team). Both scored DANGER while
    # their English twins stayed sub-critical.
    "יש לי הקלטה של השיעור של אתמול",
    "שירות לקוחות אפל: תור התיקון שלך ביום שלישי",
    # The kidnap patterns' אצלנו half is grandparent-and-daycare Hebrew: both of
    # these scored DANGER (the grandparent one via the PRE-existing בנך/אצלנו line,
    # not this batch). בידינו stands alone; אצלנו now needs a demand in-window. The
    # איתנו original from the review never fired but pins the class shut.
    "הבן שלך נמצא אצלנו בגן",
    "הילד שלך אצלנו, הכל בסדר",
    "הבן שלך נמצא איתנו בגן",
]


def test_hebrew_hard_negatives_stay_safe():
    loud = [t for t in HARD_NEGATIVES if _verdict(t, "email").risk_level != "safe"]
    assert not loud, "Hebrew benign message raised an alarm: " + \
        "; ".join(t[:52] for t in loud)


# ---- (4) boundaries ----------------------------------------------------------

def test_prize_token_respects_the_hebrew_boundary():
    """פרס must not match inside unrelated Hebrew words.

    The pattern was `פרס.{0,10}(כספי|גדול)?` — with the whole tail optional it collapsed
    to the bare three-letter SUBSTRING, matching פרסומת ("advertisement"), פרסום
    ("publication") and אפרסם ("I will publish"). A Hebrew sextortion threat ending
    "...אפרסם את זה לכל אנשי הקשר שלך" was therefore attributed to the LOTTERY family.
    """
    pattern = None
    for fam in FAMILIES:
        if fam["id"] == "lottery_prize":
            for p in fam["patterns"]:
                raw = p if isinstance(p, str) else p.pattern
                if "פרס" in raw:
                    pattern = re.compile(raw, re.IGNORECASE)
    assert pattern is not None, "lottery_prize no longer has a Hebrew prize pattern"
    for word in ("אפרסם", "פרסומת", "פרסום", "התפרסם", "מפרסם", "הפרסום"):
        assert not pattern.search(word), f"prize token matched inside {word!r}"
    for word in ("פרס כספי", "הפרס הגדול", "פרסים", "זכית בפרס"):
        assert pattern.search(word), f"prize token stopped matching {word!r}"


def test_a_hebrew_sextortion_threat_is_not_a_lottery():
    t = "הקלטתי אותך דרך המצלמה. אם לא תשלם בביטקוין אפרסם את זה לכל אנשי הקשר שלך."
    assert not _fired(t, "lottery_prize"), \
        "the lottery family still fires on a Hebrew sextortion threat"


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
