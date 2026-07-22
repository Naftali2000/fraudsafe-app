"""FraudSafe detection engine — multi-layer scorer and fraud-family classifier.

Layers, all explainable and combined by the orchestrator:
  1. Taxonomy match   — which known fraud family (of ~35, spanning 30 years) fits
  2. Payment rails    — the money-movement tell (gift card, crypto, wire, OTP, ...)
  3. Tactic signals   — social-engineering levers (urgency, authority, secrecy, ...)
  4. URL intelligence — homoglyph / typosquat / shortener / brand impersonation
  5. Sender heuristics — mismatched or throwaway senders
  6. Structural cues  — generic greeting, shouting, amount+urgency combos
  7. Adaptive layer   — learned indicators + novelty score (see adaptive.py)

Output is a structured result the orchestrator fuses into the final verdict,
including the classified fraud family and the year that family first appeared.
"""
from __future__ import annotations

import re

from ..schema import Signal
from . import url_intel, normalize, ml_signal, feed_intel, rdap_intel
from .fraud_taxonomy import FAMILIES, PAYMENT_RAILS, TACTIC_SIGNALS, FAMILY_BY_ID
# The rail weights, the rail evidence sentences and the sender brand list are
# DATA, so they live in the SSOT (detection-data/indicators.yaml) with the rail
# regexes they belong to — one record per rail instead of a regex here, a weight
# there and a sentence in a third place. Bound to the historical private names so
# the rest of this module reads exactly as before. Never re-declare them locally:
# a second copy is a copy that drifts, and only the SSOT reaches the JS engine.
from ._generated.taxonomy import (
    RAIL_WEIGHT as _RAIL_WEIGHT,
    RAIL_TEXT as _RAIL_TEXT,
    SENDER_BRANDS as _BRANDS,
    TACTIC_META as _TACTIC_META,
    INDICATORS as _INDICATORS,
)
# The critical-weight floor is fitted DATA, not a code constant (CALIB-01), so the
# corroboration damper reads it from the same compiled source orchestrator.py does
# rather than hard-coding 0.37 — a re-fit that moves the floor moves the damper's
# "does anything else already corroborate at the floor?" test in lockstep.
from ._generated.calibration import CALIBRATION

# Defensive per-request analysis bound (F2). The full multi-regex scan is roughly
# O(n^2) in the input length: a single crafted 20 KB payload measured 2.5-12 s of
# GIL-holding CPU, enough for one free-registered device to stall every other
# request (the sync handlers share the interpreter). schema.MAX_CONTENT (20 KB)
# still truncates client input, but real messages/notifications are tiny — the
# longest legitimate case in the whole eval corpus is 415 chars — so the engine
# truncates to a far tighter effective cap before scanning. This is TRUNCATE, not
# reject (CLAUDE.md): a long paste is still scanned, just bounded. At 4 KB the
# worst-case 20 KB adversarial input drops from ~9 s to well under 0.5 s while no
# corpus/red-team case is affected (all are <=415 chars), so recall is unchanged.
ENGINE_MAX_CONTENT = 4_000

# ---- Compile once ---------------------------------------------------------
_FAMILIES = [(f, [re.compile(p, re.I) for p in f["patterns"]]) for f in FAMILIES]
_RAILS = {k: re.compile(v, re.I) for k, v in PAYMENT_RAILS.items()}
_TACTICS = {k: (re.compile(v[0], re.I), v[1], v[2], v[3]) for k, v in TACTIC_SIGNALS.items()}

# Sub-campaign patterns, per family, compiled once alongside the family patterns.
#
# A variant is a named campaign INSIDE a family — il_toll_kvish6 covers the Kvish 6
# toll-debt wave, and `carmel_tunnels` / `pango` are the same operation wearing a
# different brand. The compiler has ALREADY folded these patterns into the family's
# `patterns` above, so they contribute to the family's hit count exactly like any
# other family pattern; this second, separable copy exists only to answer "which
# one?" after the family is chosen. Reporting is all it does — nothing here feeds
# the score, which is why introducing it could not move a single existing verdict.
#
# Families with no variants are absent from this dict entirely (the compiler omits
# the key), so the lookup below costs one dict miss for the other 46.
_VARIANT_PATTERNS = {
    f["id"]: [(vid, [re.compile(p, re.I) for p in pats])
              for vid, pats in f["variant_patterns"].items()]
    for f in FAMILIES if f.get("variant_patterns")
}


def _top_variant(family_id: str | None, text: str) -> str | None:
    """Which named sub-campaign of `family_id` best fits this message?

    The variant with the most matching patterns wins; a tie goes to the one listed
    first (the compiler sorts variants by id, so "first" is stable across both
    runtimes and survives any re-ordering of the YAML). Returns None when the
    family has no variants OR when none of them matched — a family hit is not
    evidence for a particular sub-campaign, and naming one anyway would put a
    confident, unearned label in front of a frightened user.
    """
    best_id, best_hits = None, 0
    for vid, regs in _VARIANT_PATTERNS.get(family_id) or ():
        hits = sum(1 for r in regs if r.search(text))
        if hits > best_hits:
            best_id, best_hits = vid, hits
    return best_id


def _apply_supersedes(fired: list[str]) -> set[str]:
    """Which of the fired levers are absorbed by a finer lever that also fired?

    Some manipulation levers are specializations of others: `isolation` ("don't
    discuss this with your family") is a sharper `secrecy`, `love_bombing` a
    sharper `trust_build`. One sentence trips both, and because the orchestrator
    fuses signals with a noisy-OR, scoring both counts that single sentence twice
    — inflating confidence on a message that only did one thing. The SSOT states
    the relationship (detection-data/tactics.yaml `supersedes:`) and this drops
    the coarser lever whenever its specialization is present.

    Only levers that ACTUALLY FIRED are dropped: a supersedes declaration is not
    a suppression list, so `secrecy` alone still scores exactly as it always did.
    The compiler rejects a self-reference or a cycle, so this cannot empty the
    set — the superseding lever always survives.
    """
    return {victim
            for name in fired
            for victim in _TACTIC_META.get(name, {}).get("supersedes", ())} & set(fired)


def _lever_closure(ids: set[str]) -> set[str]:
    """`ids` plus every lever that supersedes one of them.

    The benign dampers below suppress specific levers by name — `tactic:secrecy`
    on a real one-time-code delivery, `tactic:trust_build` on a hookless
    affectionate opener. A specialization added later (isolation ⊃ secrecy,
    love_bombing ⊃ trust_build) fires on the SAME messages, so naming only the
    parent would leave the sharper, heavier signal in place and quietly undo the
    damper it was meant to extend.

    This is not hypothetical, and it is not what keeps the shipping corpus green
    either — both worth stating precisely. "I love you, you're my soulmate, I
    want to marry you" (romance family, no hook, no rail) trips love_bombing at
    0.18 on top of a capped 0.22 taxonomy signal, which fuses to 0.36 and would
    read CAUTION to a real couple; a genuine code delivery that adds "do not
    discuss this with your family" trips isolation at 0.30 all by itself. The
    closure drops both. The corpus does not happen to contain those two shapes
    today, so removing this would NOT turn the harness red — which is exactly why
    it is written as a derived set rather than left to be rediscovered later.
    tests/corpus.py carries both shapes as hard negatives so the guard is
    exercised rather than merely believed.
    """
    return ids | {name for name, meta in _TACTIC_META.items()
                  if set(meta.get("supersedes", ())) & ids}


# Resolved once at import, like the compiled regexes above.
#   secrecy     -> + isolation      (a real OTP delivery says "don't share this")
#   trust_build -> + love_bombing   (an affectionate message from a real partner)
_DAMPED_SECRECY = frozenset("tactic:" + t for t in _lever_closure({"secrecy"}))
_DAMPED_AFFECTION = frozenset("tactic:" + t for t in _lever_closure({"trust_build"}))


def _match_families(text: str):
    out = []
    for f, regs in _FAMILIES:
        hits = sum(1 for r in regs if r.search(text))
        if hits:
            score = min(0.9, f["base_weight"] * (1 + 0.15 * (hits - 1)))
            out.append((f, round(score, 3), hits))
    # Highest score first, ties broken by family id (ascending). The tie-break is
    # STATED, not inherited: this used to be a stable sort on score alone, so two
    # families scoring exactly equal were ranked by whatever order they happened
    # to be written in inside fraud_taxonomy.py. That made the classification of a
    # tied message — "Enter your seed phrase" scores 0.5 as both crypto_giveaway
    # and wallet_drainer — an accident of file layout, silently re-decidable by
    # anyone reordering the source. Ranking by id is arbitrary too, but it is
    # arbitrary ON PURPOSE, identical in both engines, and stable under any
    # future re-ordering of the data. Pinned by test_tie_break_* in
    # tests/test_detection.py; if you change this rule, change those with it.
    out.sort(key=lambda x: (-x[1], x[0]["id"]))
    return out


# sms_sender_id_untrust (T-02-06a). The alpha-sender name on a text is chosen by
# whoever sent it: Israeli campaigns set it to "דואר ישראל" precisely so their
# message threads with the genuine ones already in the victim's inbox. So a
# recognised brand in the sender field is not evidence the message is real, and
# nothing derived from the sender may ever REDUCE the score.
#
# This is enforced rather than merely intended. `_sender_signals` drops any
# non-positive signal it produced, gated on the SSOT flag below, so re-introducing
# a "trusted sender" discount takes a deliberate edit to
# detection-data/indicators.yaml and cannot arrive by accident in a later patch.
# (The noisy-OR in orchestrator._fuse_confidence clamps at 0 as well — belt and
# braces, since a subtracting signal would also be wrong there.)
_SENDER_MAY_REDUCE_RISK = bool(
    ((_INDICATORS.get("sms_sender_id_untrust") or {}).get("params") or {}).get("may_reduce_risk", False))


def _sender_signals(sender: str | None, lang: str) -> list[Signal]:
    sig: list[Signal] = []
    if not sender:
        return sig
    s = sender.lower().strip()
    if "@" in s:
        domain = s.split("@")[-1]
        reg = domain.split(":")[0]
        # brand name in the local part or display but not the registrable domain
        flat = re.sub(r"[^a-z0-9]", "", s.split("@")[0])
        for b in _BRANDS:
            if b in flat and b not in reg:
                sig.append(Signal(detector="sender:brand_mismatch", weight=0.4,
                    text_en=f'Sender name mentions "{b}" but the email domain ({reg}) isn\'t {b}\'s.',
                    text_he=f'שם השולח מזכיר "{b}" אך דומיין האימייל ({reg}) אינו של {b}.'))
                break
        if re.search(r"\.(top|xyz|click|live|gq|cf|ml|tk|info|online)$", reg):
            sig.append(Signal(detector="sender:suspicious_tld", weight=0.25,
                text_en="Sender's email domain uses an ending often seen in scams.",
                text_he="דומיין האימייל של השולח משתמש בסיומת שנפוצה בהונאות."))
    if not _SENDER_MAY_REDUCE_RISK:
        sig = [s for s in sig if s.weight > 0]
    return sig


# D-09 trusted-sender prior (03.1-04). The COUNTERPART to _SENDER_MAY_REDUCE_RISK above:
# that flag keeps a SPOOFABLE sender from ever reducing risk; this reads a curated
# allow-list of EXACT registrable domains whose EMAIL may have its weak content-keyword
# signals damped (a recruiter email naming "payments"/"crypto" is a mention, not a
# demand). Read from the SSOT exactly like _SENDER_MAY_REDUCE_RISK reads its params, so
# the list is DATA (detection-data/indicators.yaml) and reaches the JS engine too —
# never a Python literal that drifts.
_TRUSTED_SENDERS = (_INDICATORS.get("trusted_senders") or {}).get("params") or {}
_TRUSTED_SENDER_DOMAINS = frozenset(
    d.strip().lower().strip(".") for d in (_TRUSTED_SENDERS.get("domains") or ()) if d)
_TRUSTED_SENDER_CHANNEL = (_TRUSTED_SENDERS.get("channel") or "email")


def _is_trusted_sender(channel: str | None, sender: str | None) -> bool:
    """True iff `sender` is an email whose EXACT registrable domain is on the curated
    allow-list, on the one channel the prior is allowed to fire on (email).

    Gated three ways so it can never grant a spoofable channel a trust discount and can
    never be typosquatted into:
      * channel must equal the SSOT channel (email) — an SMS/call alpha-sender id is
        attacker-controlled (T-02-06a) and stays untrusted;
      * the sender must be email-shaped (contain "@"); a bare display name is not trusted;
      * the host must EQUAL an allow-list domain OR be a sub-domain of it on a LABEL
        boundary (host == d or host endswith "." + d) — so linkedin.com and
        e.linkedin.com match, but the typosquat linkedln.com, the look-alike
        evil-linkedin.com, and the deeper-registrable linkedin.com.evil.top do NOT
        (a plain endswith("linkedin.com") would wrongly trust evil-linkedin.com).
    """
    if channel != _TRUSTED_SENDER_CHANNEL or not sender or "@" not in sender:
        return False
    host = sender.rsplit("@", 1)[-1].strip().lower().split(":")[0].strip().strip(".")
    if not host:
        return False
    return any(host == d or host.endswith("." + d) for d in _TRUSTED_SENDER_DOMAINS)


# An Israeli IBAN: IL + 2 check digits + the account block, optionally grouped in
# fours the way people paste them. Matched CASE-SENSITIVELY and on the ORIGINAL
# text only, never the de-obfuscated copy: normalize._deleet rewrites digits to
# letters inside alphanumeric runs, so "IL620108…" would arrive here as gibberish.
_IL_IBAN = re.compile(r"(?<![A-Za-z0-9])IL\d{2}(?:[ -]?[0-9A-Z]){10,30}(?![0-9A-Z])")
_BANK_SWAP_MATCHERS = [
    url_intel.token_pattern(t)
    for t in ((_INDICATORS.get("bank_transfer_il") or {}).get("params") or {}).get("swap_tokens") or ()]


# struct:prize_call_to_claim (03.1-07, RECALL-01) — the recall counterpart to the
# struct:money_urgency combo below, built the SAME way: a CONJUNCTION of two halves,
# both required. Half (a) is an UNSOLICITED prize / winner / award / voucher / cash
# theme; half (b) is a call-to-CLAIM NUMBER (a premium "call 09xx", a "text WORD to
# 8xxxx" short-code, a "claim code / claim number", a "cost 150ppm", freefone). Both
# halves are required so a bare "prize" or a bare "call us" cannot fire — that is what
# keeps a benign "call to claim your REFUND" (no prize theme) and a solicited
# "competition you entered" (no premium number) SAFE (03.1-RESEARCH Pitfall 1). It
# reads message STRUCTURE, never memorized dataset text: the dominant class of the
# Mendeley smishing MISSES (INTAKE C3) is scam-shaped this way even when the exact
# tokens dodge the lottery_prize / premium_rate_smishing family patterns (an odd number
# shape, "chosen/selected to receive", "quoting claim code"). Compiled once, like the
# family/rail regexes above.
_PRIZE_THEME = re.compile(
    r"(?:you|u|ur)\b[^.]{0,25}\b(?:won|winner)\b"          # you/u ... won / are a winner
    r"|\b(?:has|have|hav)\s+won\b"                          # (mobile number) has won
    r"|\bwon\s+(?:£|\$|€|rs\.?|a\b|the\b|\d)"               # won £5000 / won a ... / won 2
    r"|(?:specially\s+)?(?:been\s+)?(?:chosen|selected)\s+to\s+receive"  # (specially/been) chosen/selected to receive
    r"|\bspecially\s+selected\b"
    r"|\bprize\s+draw\b|\bcash\s+prize\b|\bprize\b|\bjackpot\b|\bwinnings\b"
    r"|(?:£|\$|€|rs\.?)\s?[\d,]+(?:\.\d+)?\s*(?:cash|award|prize|reward|voucher|gift|bonus)\b"  # £450 AWARD / £500 Cash
    r"|\b(?:award|awarded)\b"
    r"|\bvoucher\s+holder\b"
    r"|\bguaranteed\b[^.]{0,25}\b(?:cash|prize|gift|award|£|\$|€|\d)\b"   # guaranteed £1000 cash
    r"|\bbonus\s+caller\b"
    r"|זכית(?![א-ת])|זכייה|זכיה|הגרלה|פרס", re.I)   # HE: you won / winning / lottery / prize
_CLAIM_NUMBER = re.compile(
    r"\b(?:call|ring|telephone|dial|txt|text)\b[^.]{0,45}?\d{5,}"   # call / ring / text ... a 5+ digit number
    r"|\b(?:txt|text)\s+\w{2,15}\s+to\s+\d{4,6}\b"                  # text WORD to 8xxxx
    r"|\bclaim\b[^.]{0,20}?\d{5,}"                                  # ... 2 claim 0871... / claim on 09050...
    r"|\bclaim\s+(?:code|number|line)\b"                            # claim code / claim number / claims line
    r"|\b(?:09\d{6,}|087[0-6]\d{5,}|118\d{3,})"                     # a bare PREMIUM-rate run only (09xx, 0870-6, 118) — NOT
                                                                    #   0800/0808 freephone or 0843/0844/0845 local-rate business lines (ME-04)
    r"|\bcost\s?\d+\s?p(?:pm|/?\s?min| per min| per msg|/msg)?"     # cost 150ppm / 150p/min
    r"|\bfreefone\b", re.I)
# WEIGHT sits BELOW the fitted critical_weight floor: a lone conjunction lifts a
# message to at least CAUTION (>= caution_t) WITHOUT an unaided DANGER floor — it is a
# corroborating recall flag, not a critical family. 0.33 < critical_weight (0.37);
# asserted at import so a future re-fit that lowered the floor can never silently turn
# this into an unaided danger.
_PRIZE_CALL_TO_CLAIM_WEIGHT = 0.33
assert _PRIZE_CALL_TO_CLAIM_WEIGHT < CALIBRATION["critical_weight"], \
    "struct:prize_call_to_claim must stay below the critical floor (a corroborating flag, not a critical family)"

# The advance-fee/claim DEMAND that turns a prize ANNOUNCEMENT into advance-fee FRAUD
# (03.1-review HI-01). This is the differentiator the spam-vs-fraud split turns on:
#   • prize theme + THIS demand  => advance-fee FRAUD (danger, and it overrides the
#     class:spam push-mute so a senior gets interrupted);
#   • prize theme WITHOUT it      => marketing ANNOUNCEMENT (quiet: no floor, no push).
# A DEMAND is a request to PAY, to hand over bank/card/verification details, or to ring
# a PREMIUM line, in order to "release"/"claim" the winnings. Deliberately TIGHT — a
# real fee/bank/OTP/premium ask, NEVER a bare "call our freephone helpline" — so a
# benign "you were awarded gold status, call our 0800 line for help" is not misread as
# a claim demand. Only meaningful ANDed with _PRIZE_THEME (see _structural_signals).
_PRIZE_FEE_DEMAND = re.compile(
    r"\b(?:processing|release|releasing|claim(?:ing)?|handling|admin(?:istrative)?|"
    r"clearance|delivery|courier|shipping|insurance|legal|transfer|customs|redemption)"
    r"\s*(?:fee|charge|cost|payment|tax|duty|deposit)\b"                       # advance FEE to release
    r"|\b(?:fee|charge|payment|tax|deposit)\b[^.]{0,20}\b(?:to|b4|before)\b[^.]{0,15}"
    r"(?:claim|release|receive|collect|process|unlock)\b"                      # a fee ... to claim/release
    r"|\b(?:pay|send|transfer|wire|deposit|remit)\b[^.]{0,30}?\b(?:to|b4|before)\b"
    r"[^.]{0,18}(?:claim|release|receive|collect|unlock|get your)\b"           # PAY ... to claim/release
    r"|\b(?:bank\s*(?:account|details)|card\s*(?:details|number)|"
    r"account\s*(?:number|details)|sort\s*code|routing\s*number|cvv|"
    r"(?:full|personal|payment)\s*details)\b"                                  # BANK/CARD details to claim
    r"|\b(?:one[- ]time|verification|security|otp|pin)\s*(?:code|number|password)\b"  # OTP/PIN to claim
    r"|\b09\d{6,}|\b087[0-6]\d{5,}|\bcost\s?\d+\s?p(?:pm|/?\s?min| ?per ?min)"  # PREMIUM-rate pay-to-claim
    r"|\b(?:txt|text)\s+\w{2,15}\s+to\s+\d{4,6}\b"                             # premium SHORTCODE
    r"|דמי\s?(?:טיפול|מימוש|שחרור|משלוח|עיבוד|רישום)"                          # HE: handling/claim/release/delivery/processing fee
    r"|עמלה|פרטי\s?(?:אשראי|כרטיס|בנק|הבנק|חשבון|החשבון)",                     # HE: fee / card/bank/account details to claim
    re.I)
# WEIGHT is at/above the fitted critical floor so a prize+demand fraud floors to DANGER
# on its own (unlike the sub-critical prize_call_to_claim corroborating flag). Asserted
# at import so a re-fit that RAISED the floor above this can never silently un-floor it.
_PRIZE_ADVANCE_FEE_WEIGHT = 0.5
assert _PRIZE_ADVANCE_FEE_WEIGHT >= CALIBRATION["critical_weight"], \
    "struct:prize_advance_fee must stay at/above the critical floor (advance-fee prize fraud is a danger)"


def _structural_signals(text: str, lang: str) -> list[Signal]:
    sig: list[Signal] = []
    if re.search(r"\b(dear (customer|user|client|account holder|member)|valued customer)\b", text, re.I):
        sig.append(Signal(detector="struct:generic_greeting", weight=0.15,
            text_en='Uses a generic greeting ("Dear customer") instead of your name.',
            text_he='משתמש בפנייה כללית ("לקוח יקר") במקום בשמך.'))
    caps = re.findall(r"\b[A-Z]{4,}\b", text)
    if len(caps) >= 3:
        sig.append(Signal(detector="struct:shouting", weight=0.12,
            text_en="Heavy use of ALL-CAPS to create alarm.",
            text_he="שימוש מוגבר באותיות גדולות כדי ליצור בהלה."))
    if re.search(r"[£$€₪]\s?\d", text) and re.search(r"\b(now|today|urgent|immediately|within)\b", text, re.I):
        sig.append(Signal(detector="struct:money_urgency", weight=0.18,
            text_en="Combines a specific sum of money with time pressure.",
            text_he="משלב סכום כסף מסוים עם לחץ זמן."))
    # struct:prize_call_to_claim — an UNSOLICITED prize/award/voucher/cash theme AND a
    # call/text-to-CLAIM number (the money_urgency two-half idiom). BOTH halves required,
    # so a bare "prize" or a bare "call us" never fires — the measured Mendeley "call 09xx
    # to claim your prize" misses lift to CAUTION while a benign "claim your refund" /
    # "competition you entered" twin stays SAFE (RECALL-01, 03.1-07).
    if _PRIZE_THEME.search(text) and _CLAIM_NUMBER.search(text):
        sig.append(Signal(detector="struct:prize_call_to_claim", weight=_PRIZE_CALL_TO_CLAIM_WEIGHT,
            text_en="Offers a prize or cash you did not expect, then tells you to call or text a number to claim it. Real prizes never work this way.",
            text_he="מציע פרס או כסף שלא ציפית להם, ואז מבקש שתתקשר או תשלח הודעה למספר כדי לממש אותם. פרסים אמיתיים לעולם לא עובדים כך."))
    # struct:prize_advance_fee (03.1-review HI-01) — the FRAUD half of the spam-vs-
    # advance-fee split: an unsolicited prize/award/windfall theme AND an advance-fee
    # claim DEMAND (pay a release fee, hand over bank/card/OTP details, ring a premium
    # line to "claim"). BOTH halves required, so a bare prize ANNOUNCEMENT never fires it
    # — that stays quiet marketing. The weight is at/above the critical floor so it
    # floors to DANGER on its own, and orchestrator reads this detector to OVERRIDE the
    # class:spam push-mute — a senior facing "pay to release your winnings" gets the
    # real-time interrupt, while a benign "you won our raffle" (no demand) never does.
    if _PRIZE_THEME.search(text) and _PRIZE_FEE_DEMAND.search(text):
        sig.append(Signal(detector="struct:prize_advance_fee", weight=_PRIZE_ADVANCE_FEE_WEIGHT,
            text_en="Says you won a prize you did not expect, then asks you to pay a fee or hand over your bank or card details to claim it. Real prizes never ask for money up front.",
            text_he="אומר שזכית בפרס שלא ציפית לו, ואז מבקש שתשלם עמלה או תמסור את פרטי הבנק או הכרטיס שלך כדי לממש אותו. פרסים אמיתיים לעולם לא מבקשים כסף מראש."))
    # "Reply Y, then exit and reopen this message (or copy the link to Safari)" —
    # instructions to defeat the phone's disabled-link protection for unknown
    # senders. Only scam campaigns write this; weight puts it at the danger floor.
    if re.search(r"\breply\s+(y|yes|1)\b[^.!?]{0,60}"
                 r"(exit|close|re-?open|copy (the |this )?(link|url)|activate the link|open (it|the link) (again|in))",
                 text, re.I):
        sig.append(Signal(detector="struct:link_bypass", weight=0.45,
            text_en="Tells you to reply and reopen the message so a blocked link starts working — a trick to get around your phone's safety filter.",
            text_he="מנחה אותך להשיב ולפתוח מחדש את ההודעה כדי שקישור חסום יתחיל לעבוד — טריק לעקיפת מסנן הבטיחות של הטלפון."))
    # bank_transfer_il: an Israeli IBAN handed over WITH beneficiary-swap wording.
    # Both halves are required because each is innocent alone — an IBAN is just an
    # account number, and "our new account" is ordinary business language. Together
    # they are the invoice/BEC shape. Small weight: it corroborates safe_account and
    # the wire rail, it never carries a verdict by itself.
    if _IL_IBAN.search(text or "") and any(rx.search(text or "") for rx in _BANK_SWAP_MATCHERS):
        sig.append(url_intel._signal("bank_transfer_il", "struct:bank_transfer_il"))
    return sig


# Inbound OTP DELIVERY (a code being GIVEN to the user) — legitimate, must not alarm.
_OTP_DELIVERY = re.compile(
    r"(your |is your )?(verification|security|one[- ]time|login|access|2fa|two[- ]?factor)?\s?"
    r"(code|otp|passcode)[:\s]+[a-z]?-?\d{3,}"
    r"|\b[a-z]?-?\d{3,6}\s+is your\b"
    r"|\bcode is[:\s]+\d{3,}"
    r"|\buse\s+[a-z]?-?\d{3,}\s+to\s+(log|sign|finish|verify|complete|continue)"
    r"|קוד.{0,8}(האימות|האבטחה|ההתחברות|החד[- ]?פעמי).{0,6}(שלך|הוא)", re.I)
# "We will never ask for your code" / "don't share this code" — hallmark of LEGIT senders.
_NEG_CODE = re.compile(
    r"(do not|don'?t|never|won'?t|will never)[^.]{0,25}(share|give|send|tell|ask|request|reveal)[^.]{0,18}"
    r"(code|otp|passcode|pin|password)"
    r"|never (ask|call|request|email)[^.]{0,22}(code|otp|passcode|pin|password|details)"
    r"|לעולם לא נבקש[^.]{0,20}(קוד|סיסמה)|אל תשתף[^.]{0,12}(קוד|סיסמה)", re.I)
# A GENUINE code-theft ask (must still fire even amid delivery-like words).
_OTP_THEFT_ASK = re.compile(
    r"(read|tell|give|send|forward|repeat|provide)\s+(me|us|back)\b[^.]{0,15}(code|otp|passcode|pin)"
    r"|what'?s the (\d[- ]?digit )?(code|otp)"
    r"|(code|otp) (we|i) (just )?(sent|texted)[^.]{0,25}(to me|so (i|we)|to verify|to confirm|to cancel)"
    r"|share (the|your) (code|otp)[^.]{0,10}(with (me|us)|now)"
    r"|מסור.{0,10}(לי|לנו).{0,12}(הקוד|קוד)|תגיד.{0,10}(לי|לנו).{0,12}הקוד", re.I)
# Legitimate transactional / service confirmations (EN + HE) — a receipt, not a scam.
_CONFIRM_NOTICE = re.compile(
    r"no (further )?action (is )?(needed|required)|if this was you|do not reply to this|"
    r"will never (call|ask|email|request)|"
    r"has been (approved|processed|completed|credited|posted|received|refunded|delivered|shipped|paid)|"
    r"will be (paid|credited|deposited|delivered)|"
    r"(payment|deposit|withdrawal|refund|order|delivery|transfer|donation|statement)[^!?]{0,30}?"
    r"(complete|completed|successful|posted|credited|delivered|approved|received|processed|paid|ready)|"
    r"(out for delivery|arriv(es|ing)|delivered|dispatched)[^!?]{0,35}?(today|tomorrow|by \d|between \d)|"
    r"manage[^.]{0,25}in the [^.]{0,15}app|update your[^.]{0,25}in the [^.]{0,15}app|"
    r"renews (on|next)|thanks? for your payment|payment of [£$€₪]?\d|"
    r"אושר ויופקד|יופקד לחשבונך|הופקד לחשבונך|בוצע חיוב|תגיע היום|נמסרה ל|תודה על התשלום", re.I)
# An ACTIONABLE hook — what a real scam must contain to actually defraud you.
_ASK_HOOK = re.compile(
    r"(pay|send|transfer|wire|deposit)\b[^.]{0,25}(fee|charge|\$|£|€|₪|\d|gift ?card|bitcoin|btc|crypto|usdt|now|immediately|today)"
    r"|buy[^.]{0,15}(gift ?card|voucher|prepaid)"
    r"|(click|tap|open|visit|go to|follow)[^.]{0,18}(here|link|below|this|to (verify|confirm|pay|log|update))"
    r"|(call|dial|press)[^.]{0,12}(this number|\+?\d{3,}|1 (now|to)|option \d|immediately)"
    r"|(install|download)[^.]{0,20}(anydesk|teamviewer|the app|software|to (fix|secure|remove))"
    r"|(connect|validate|re-?validate)[^.]{0,10}your wallet|seed phrase|recovery phrase"
    r"|move (your )?(money|funds|balance|savings)"
    r"|(read|send|give|tell|forward|provide|share)( me| us| back)?[^.]{0,12}(the |your |a )?\d?[- ]?digit? ?(code|otp|passcode|pin)"
    r"|(update|confirm|verify) your[^.]{0,20}(card|payment|bank|account|details|identity)[^.]{0,12}(here|now|at |: |http)"
    r"|שלם|לחץ (כאן|על הקישור)|התקשר[^.]{0,12}(עכשיו|מיד|למספר)|מסור[^.]{0,10}(קוד|פרטים|סיסמה)|העבר[^.]{0,10}(כסף|כספים)", re.I)


def _has_hook(text: str, has_url: bool) -> bool:
    """True if the message contains an actionable scam hook (a flagged link, a
    request to pay/share a code, a number to call, an app to install…)."""
    return bool(has_url or _ASK_HOOK.search(text or ""))


# Romance/pig-butchering openers ("wrong number, you seem nice", "my dear, i love
# you") are indistinguishable from an innocent text or a genuine partner's message
# until an actual money/investment ask shows up — either in this message (a hook)
# or later from the same sender (conversation.py's long-con arc signal). Without
# either, these families must not float to the critical-danger floor on their own.
_HOOK_REQUIRED_FAMILIES = {"romance", "pig_butchering"}

# Payment rails whose regex is a bare TOPIC MENTION rather than a solicitation, and
# which cross the critical floor so a lone one — no hook, no family — falsely floors
# to DANGER. This is the D-11 corroboration fix (03.1-RESEARCH §Code Examples 1): a
# damper here has a far smaller blast radius than editing the global critical floor,
# which would also un-floor otp/remote_access.
#
# NARROWED TO crypto ONLY, and the narrowing is MEASURED, not assumed (the plan's
# Task-2 fallback: "NARROW the bare-mention set (e.g. crypto-only) and re-measure").
# The RESEARCH starter set {crypto, wire, bank_details, prepaid, p2p_app, gift_card}
# regressed eval_harness — 2 flag misses + 2 red-team misses — because:
#   * wire (0.32) / p2p_app (0.30) / prepaid (0.36) / bank_details (0.35) sit BELOW
#     the 0.37 floor, so they never caused the danger-floor FP; dropping them only
#     erased the caution-level fusion that legitimately flags real scams (a Western-
#     Union wire lure, a Hebrew ביט-transfer task scam) — pure recall loss, no FP fix.
#   * gift_card (0.42) DOES cross the floor, but a lone "gift card / Google Play /
#     voucher code" mention is almost always a real scam ("buy Google Play cards, send
#     the codes") — dropping it lost that red-team case. "crypto" is the outlier: it
#     is a topic word that appears constantly in benign text (a crypto-firm job post,
#     a company name like Fireblocks/Base, market news), so it is the ONE rail whose
#     lone appearance is a false alarm rather than a scam.
# otp / remote_access / credential_harvest are excluded regardless — their regexes
# already REQUIRE a solicitation verb ("read me the code", "install AnyDesk", "share
# your password"), so they carry real solicitation and keep their critical floor.
_BARE_MENTION_RAILS = frozenset({"payment:crypto"})


def _damp_false_positives(signals, text, rails, top_family, has_url,
                          channel: str = "text", sender: str | None = None):
    """Suppress the weak signals legitimate messages trip. Principle: a message can
    only defraud you if it has an actionable HOOK. With no hook, topic words and
    'payment-rail' mentions alone must not raise an alarm."""
    low = text or ""
    hook = _has_hook(low, has_url)

    # (a) Legit inbound OTP delivery / "never share your code" — but NOT a genuine
    #     "read me the code" theft ask. Drop the OTP-theft signals it falsely trips.
    if (_OTP_DELIVERY.search(low) or _NEG_CODE.search(low)) and not _OTP_THEFT_ASK.search(low):
        signals = [s for s in signals if s.detector not in
                   ({"payment:otp", "payment:credential_harvest",
                     "tactic:urgency", "adaptive:emerging"} | _DAMPED_SECRECY)
                   and not s.detector.startswith("taxonomy:account_verify_2fa")
                   and not s.detector.startswith("taxonomy:otp")
                   and not s.detector.startswith("taxonomy:credential")]

    # (b) A transactional/service confirmation with NO actionable hook: drop the
    #     topic family, money-rail, and pressure signals — it's a receipt, not a scam.
    if _CONFIRM_NOTICE.search(low) and not hook:
        signals = [s for s in signals if not s.detector.startswith("taxonomy:")
                   and not s.detector.startswith("payment:")
                   and s.detector not in ("tactic:authority", "tactic:fear",
                                          "tactic:urgency", "tactic:reward", "adaptive:emerging")]

    # (c) Romance/pig-butchering family match with no hook and no money rail: cap
    # the taxonomy weight below the critical-danger floor and drop the trust-build
    # tactic signal, so a friendly opener reads as (at most) a gentle caution, not
    # a floored danger verdict — the real scam only shows once the ask appears.
    if top_family in _HOOK_REQUIRED_FAMILIES and not hook and not rails:
        capped = []
        for s in signals:
            if s.detector == "taxonomy:" + top_family and s.weight >= 0.40:
                capped.append(Signal(detector=s.detector, weight=0.22, text_en=s.text_en, text_he=s.text_he))
            elif s.detector in _DAMPED_AFFECTION:
                continue
            else:
                capped.append(s)
        signals = capped

    # (c2) refund_overpay is a REMOTE-ACCESS / bank-login scam ("you were overcharged —
    #      log in to your bank / install remote access to get your refund"): its evidence
    #      is the HOOK, not the word "refund". The family weight (0.42) is >= the critical
    #      floor, so the family match ALONE floors a bare refund line to DANGER — and
    #      "Call us to claim your refund on your recent order" (a legit merchant service
    #      line) trips it via "refund ... order" with no hook and neither the remote_access
    #      nor bank_details rail. Same demand-vs-mention principle as (d): with no hook and
    #      neither rail, this is a MENTION, so drop the lone family signal. A DEMAND (a
    #      login/install/remote-access hook, a bank rail, or a flagged URL — has_url makes
    #      `hook` True) is UNTOUCHED and still floors via _critical_present. No corpus scam
    #      is labelled refund_overpay, so this can never un-flag a labelled case.
    if top_family == "refund_overpay" and not hook and not ({"remote_access", "bank_details"} & set(rails)):
        signals = [s for s in signals if s.detector != "taxonomy:refund_overpay"]

    # (d) DEMAND vs MENTION (D-10, generalizing the 03.1-01 D-11 crypto guard). A
    #     bare-MENTION payment rail is a money-movement TOPIC, not a demand: the token
    #     "crypto" (payment:crypto 0.38) crosses the critical floor and floors to danger
    #     on its own, so a LinkedIn/Fireblocks job digest or a notification preview
    #     carrying it read DANGER with zero corroboration. `_has_hook` is the DEMAND
    #     proxy — with no demand hook AND nothing else corroborating at the critical
    #     floor (a matched family, a flagged URL, or a spoofed-brand "untrusted-sender"
    #     signal), a lone rail is a MENTION and must not escalate. A DEMAND (imperative +
    #     rail/hook) is untouched, and a corroborated rail floors anyway via
    #     _critical_present, so this removes only the un-corroborated lone-mention alarm.
    #
    #     GENERALIZED from D-11's "no family AT ALL" (top_family is None) to "no CRITICAL
    #     corroboration": a bare crypto MENTION that merely rode along a WEAK, sub-critical
    #     family/topic match — a recruiter post or a market newsletter naming a crypto
    #     topic — is still a mention (D-10 payment-mention class). This is SAFE for
    #     critical recall BY CONSTRUCTION: every CRITICAL_FAMILIES signal is >= 0.45 >=
    #     critical_weight, so `corroborated` is always True for them and the drop never
    #     fires on a critical case (proven by eval_harness per-language critical recall).
    #     The rail set stays crypto-only (a wider set regressed — see _BARE_MENTION_RAILS);
    #     "crypto" is the one topic word that appears benignly. Because adaptive:emerging
    #     (added AFTER this damper) reads only rails that SURVIVED it, dropping the lone
    #     rail here also stops that heuristic re-firing.
    if not hook:
        bare = {"payment:" + r for r in rails} & _BARE_MENTION_RAILS
        crit_w = CALIBRATION["critical_weight"]
        corroborated = any(
            s.weight >= crit_w
            and s.detector.startswith(("taxonomy:", "url_intel", "sender:"))
            for s in signals)
        if bare and not corroborated:
            signals = [s for s in signals if s.detector not in bare]

    # (f) PRIZE MARKETING vs ADVANCE-FEE FRAUD (03.1-review HI-01). A prize/raffle/promo
    #     ANNOUNCEMENT with NO claim demand — no advance-fee/bank/OTP/premium ask
    #     (_PRIZE_FEE_DEMAND), no call/text-to-claim number (_CLAIM_NUMBER), and no
    #     actionable hook — is MARKETING, not fraud ("you won a coffee in our loyalty
    #     raffle", "thanks for entering our prize draw", "promo draw — win a gift card").
    #     The broad lottery_prize family (base_weight 0.5) plus a bare gift-card/voucher
    #     MENTION would otherwise floor these benign texts to DANGER — a latent FP that
    #     the class:spam push-mute merely hid. Drop those mention-level signals so a bare
    #     announcement reads SAFE. A real advance-fee prize is UNTOUCHED: its demand makes
    #     _PRIZE_FEE_DEMAND (or _CLAIM_NUMBER, or a hook) true so this damper does NOT
    #     fire, and it raises struct:prize_advance_fee, which floors to danger AND (in the
    #     orchestrator) overrides the spam push-mute. Same demand-vs-mention principle as
    #     (c2)/(d): the DEMAND is the evidence, the bare theme word is only a mention.
    if (top_family == "lottery_prize" and not hook
            and not _PRIZE_FEE_DEMAND.search(low) and not _CLAIM_NUMBER.search(low)):
        signals = [s for s in signals if s.detector not in
                   ("taxonomy:lottery_prize", "payment:gift_card", "payment:prepaid")]

    # (e) Trusted-sender prior (D-09): the message genuinely comes from a curated,
    #     known-legit EMAIL domain (EXACT registrable-domain match — a typosquat or
    #     look-alike is not on the list), so its weak content-keyword signals are a
    #     MENTION, not a demand — drop them. This is a DIFFERENT mechanism than a
    #     negative sender signal: it removes weak CONTENT, it does not add a discount,
    #     so it does NOT touch _SENDER_MAY_REDUCE_RISK and cannot re-introduce a
    #     spoofable-sender trust by accident (the SMS alpha-sender stays untrusted —
    #     channel-gated to email). Hard safety rails preserve the T-02-06a invariant's
    #     spirit: NEVER drop a signal at/above critical_weight (a compromised/spoofed
    #     legit account's otp/credential ask still floors via _critical_present), and
    #     NEVER drop a url_intel:* or sender:* signal (a flagged link or a brand mismatch
    #     survives the discount). So a real attack wearing a trusted domain still flags.
    if _is_trusted_sender(channel, sender):
        crit_w = CALIBRATION["critical_weight"]
        signals = [s for s in signals
                   if s.weight >= crit_w
                   or s.detector.startswith("url_intel")
                   or s.detector.startswith("sender:")]
    return signals


def analyze(text: str, channel: str = "text", sender: str | None = None,
            lang: str = "en", adaptive=None) -> dict:
    """Run all layers. Returns signals + classification metadata."""
    # Defensive DoS bound (F2): cap the text the O(n^2) regex scan sees. Truncate,
    # never reject — a long paste is still analyzed, just bounded. No legitimate
    # case is affected (corpus/red-team max is 415 chars << ENGINE_MAX_CONTENT).
    text = (text or "")[:ENGINE_MAX_CONTENT]
    signals: list[Signal] = []

    # Anti-evasion: search patterns against BOTH the original and a de-obfuscated
    # copy (homoglyphs/zero-width/leetspeak stripped). \x01 keeps the two apart so
    # no pattern matches across the seam. If de-obfuscation changed nothing, the
    # extra half is identical and costs almost nothing.
    norm = normalize.for_matching(text)
    hay = text if norm == text else (text + "\x01" + norm)
    evaded = norm != text

    # 1. Taxonomy
    fam_scores = _match_families(hay)
    top_family = None
    if fam_scores:
        f, score, hits = fam_scores[0]
        top_family = f["id"]
        signals.append(Signal(detector="taxonomy:" + f["id"], weight=score,
                              text_en=f["explain_en"], text_he=f["explain_he"]))
        for f2, s2, _h in fam_scores[1:3]:
            signals.append(Signal(detector="taxonomy:" + f2["id"], weight=round(s2 * 0.5, 3),
                                  text_en=f2["explain_en"], text_he=f2["explain_he"]))

    # 2. Payment rails
    rails = [name for name, reg in _RAILS.items() if reg.search(hay)]
    for name in rails:
        en, he = _RAIL_TEXT[name]
        signals.append(Signal(detector="payment:" + name, weight=_RAIL_WEIGHT[name],
                              text_en=en, text_he=he))

    # 3. Tactic signals. Collected first, then filtered: a finer lever absorbs the
    # coarser one it specializes (isolation ⊃ secrecy, love_bombing ⊃ trust_build)
    # so the same sentence is not counted twice by the noisy-OR fusion.
    tactics = []
    tactic_sigs: list[Signal] = []
    for name, (reg, w, en, he) in _TACTICS.items():
        if reg.search(hay):
            tactics.append(name)
            tactic_sigs.append(Signal(detector="tactic:" + name, weight=w,
                                      text_en=en, text_he=he))
    superseded = _apply_supersedes(tactics)
    if superseded:
        tactics = [t for t in tactics if t not in superseded]
        tactic_sigs = [s for s in tactic_sigs
                       if s.detector.split(":", 1)[1] not in superseded]
    signals += tactic_sigs

    # Evasion is itself a scam tell — obfuscated wording is not how real senders write.
    if evaded and (top_family or rails or tactics):
        signals.append(Signal(detector="struct:evasion", weight=0.2,
            text_en="Uses hidden or disguised characters (look-alike letters, invisible spaces, or number-for-letter tricks) to dodge filters.",
            text_he="משתמש בתווים מוסתרים או מוסווים (אותיות דומות, רווחים בלתי נראים או ספרות במקום אותיות) כדי לעקוף מסננים."))

    # 4. URL intelligence — on the original AND the de-obfuscated text, so a
    # leetspeak/homoglyph domain (amaz0n-verify.click) is caught too.
    url_sigs = url_intel.analyze_url(text) if channel == "url" else url_intel.analyze_text_urls(text)
    if evaded:
        extra = url_intel.analyze_url(norm) if channel == "url" else url_intel.analyze_text_urls(norm)
        seen_u = {s.text_en for s in url_sigs}
        url_sigs += [s for s in extra if s.text_en not in seen_u]
    signals += url_sigs
    has_url = bool(url_sigs)

    # 4b. Israel-specific body tells (il_official_domain, il_tracking_format).
    # Run on the original AND the de-obfuscated copy for the same reason the URL
    # checks are — a final-form or homoglyph swap inside דואר ישראל must not dodge
    # the brand claim — but as two separate calls rather than over the joined
    # `hay`, because find_urls would otherwise swallow the \x01 seam into a URL and
    # produce a host that parses to nothing.
    #
    # Kept OUT of `has_url` deliberately: that flag means "a link looked suspicious
    # on its own" and feeds the romance/pig-butchering hook damper. These tells say
    # something about the BODY's claim, not about the link's own reputation, so
    # folding them in would quietly widen an unrelated damper.
    il_sigs = url_intel.il_signals(text)
    if evaded:
        seen_il = {s.detector for s in il_sigs}
        il_sigs += [s for s in url_intel.il_signals(norm) if s.detector not in seen_il]
    signals += il_sigs

    # 5. Sender heuristics + 6. structural
    signals += _sender_signals(sender, lang)
    signals += _structural_signals(text, lang)

    # 6b. Benign dampers — suppress the weak signals that legitimate messages trip,
    # so a real OTP delivery or "no action needed" security notice stays SAFE. channel
    # + sender are threaded through for the D-09 trusted-sender prior (damper (e)).
    signals = _damp_false_positives(signals, text, rails, top_family, has_url,
                                    channel=channel, sender=sender)

    # 6c. Compact-ML signal (Phase 4, CALIB-03/04) — a bounded, empty-evidence ml:scam_prob fused
    # AFTER the benign dampers, on the SAME ENGINE_MAX_CONTENT-truncated `text` the rules scanned
    # (truncation-chain parity). ml_signal.signal() is TOTAL — it returns [] on any load/inference
    # failure or an absent onnxruntime (its imports are guarded), so this cannot make analyze()
    # raise (D-04, never block). Cost-skip: if a rule already floors DANGER (>= critical_weight),
    # the ML can neither raise the verdict nor add evidence, so running it is wasted latency.
    if not any(s.weight >= CALIBRATION["critical_weight"] for s in signals):
        signals += ml_signal.signal(text)

    # 6d. Threat-feed + RDAP domain-age fusion (Phase 5, URL-03/URL-04) — the live
    # wiring of the feed layer, beside ml_signal and on the SAME truncated `text` the
    # rules scanned. Both layers are CACHE-ONLY, sub-critical, and NEVER touch the
    # network or a file on this path (URL-02 never-block; each degrades to []):
    #   • feed_intel.signal(text) reads the in-memory FEEDS singleton (URLhaus hashes
    #     + Web Risk prefixes) — O(1) reads, [] on an empty/stale cache. Run
    #     UNCONDITIONALLY (unlike the ml cost-skip): a feed hit adds a URL-specific
    #     reason even when a rule already floors DANGER, and it is far cheaper than ML.
    #   • rdap_intel.cached_signal(host) is a pure read of the in-process RDAP cache
    #     per URL host; rdap_intel.maybe_warm(host) schedules the actual lookup OFF the
    #     request path (default-on in production so URL-04 fires; a no-op under
    #     FRAUDSAFE_RDAP_DISABLED, which the offline harnesses set). No orchestrator
    #     floor change is needed: feed_weight/rdap_weight < critical_weight is asserted
    #     at import in each module, so a lone (or multiple) feed/rdap hit can never
    #     DANGER alone — it stays a corroboration-needing CAUTION (URL-03/D-05).
    signals += feed_intel.signal(text)
    for host in {url_intel._host(u) for u in url_intel.find_urls(text)}:
        if not host:
            continue
        signals += rdap_intel.cached_signal(host)
        rdap_intel.maybe_warm(host)

    # 7. Adaptive learned indicators + novelty
    novelty = 0.0
    if adaptive is not None:
        try:
            learned, novelty = adaptive.evaluate(text, top_family)
            signals += learned
            # Emerging-threat heuristic: an unsolicited, unfamiliar message that asks
            # for money via a scam-favourite rail (gift card, crypto, wire, OTP,
            # remote access, prepaid) but matches NO known family — a candidate for a
            # new attack method the taxonomy hasn't captured yet.
            # Use only rails whose signal SURVIVED the benign damper — a legit OTP
            # delivery or confirmation had its rail dropped and must not re-trigger here.
            _surv_rails = {s.detector.split(":", 1)[1] for s in signals if s.detector.startswith("payment:")}
            _strong = {"gift_card", "crypto", "wire", "otp", "remote_access", "prepaid"} & _surv_rails
            if top_family is None and novelty >= 0.55 and _strong:
                signals.append(Signal(detector="adaptive:emerging", weight=0.32,
                    text_en="This doesn't match any known scam, but it uses scam-like pressure and payment tactics — treat it as a possible new type of scam.",
                    text_he="זה לא תואם לאף הונאה מוכרת, אך משתמש בלחץ ובטקטיקות תשלום אופייניות להונאה — התייחס לזה כאל סוג הונאה חדש אפשרי."))
        except Exception:
            pass

    return {
        "signals": signals,
        "family": top_family,
        "family_name": FAMILY_BY_ID[top_family]["name"] if top_family else None,
        "family_era": FAMILY_BY_ID[top_family]["era"][0] if top_family else None,
        "action": FAMILY_BY_ID[top_family]["action"] if top_family else None,
        # The matched sub-campaign, or None (D-05). Searched over the same `hay`
        # the families were, so an obfuscated variant name is caught the same way.
        "variant": _top_variant(top_family, hay),
        "rails": rails,
        "tactics": tactics,
        "novelty": round(novelty, 3),
        "candidates": [(f["id"], score) for f, score, _hits in fam_scores[:3]],
    }


def coverage() -> dict:
    """Summary of what the engine covers — for the 'state of the art' display."""
    from datetime import date
    years = [f["era"][0] for f in FAMILIES]
    return {
        "families": len(FAMILIES),
        "since": min(years),
        "through": date.today().year,
        "categories": sorted({f["category"] for f in FAMILIES}),
    }
