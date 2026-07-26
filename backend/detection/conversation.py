"""Multi-message conversation analysis (UPGRADE-PROMPT — detection intelligence).

Some scams are invisible one message at a time. A pig-butchering con opens with
an innocent "wrong number", builds friendship over days, then pivots to a crypto
"opportunity" and finally a deposit. Each message alone may look mild; the ARC is
the scam.

This tracks, per sender, only the DETECTED SIGNALS of each message (tactics,
family, payment rails, risk) — never the message text — and raises a
"long-con escalation" signal when an earlier trust-building phase is followed by
a later money/investment ask from the same sender.

State is in-process with a TTL; it survives within a running server (resets on
restart, which is acceptable — a real deployment would back this with the store).
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time

from ..schema import Signal
from .. import security

_TTL = 14 * 24 * 3600        # forget a sender after two weeks of silence
_MAX_PER_SENDER = 25
_MAX_SENDERS = 5000

# Signals that indicate relationship/trust building (the "fattening" phase).
_TRUST = {"trust_build", "love_bombing", "romance", "platform_switch"}
_TRUST_FAMILIES = {"pig_butchering", "wrong_number_lure", "romance"}
# Signals that indicate the "ask" (the slaughter).
_MONEY_RAILS = {"crypto", "wire", "gift_card", "p2p_app", "prepaid"}
_MONEY_FAMILIES = {"pig_butchering", "investment_ponzi", "task_scam",
                   "wallet_drainer", "celeb_endorsement", "advance_fee_419"}

# The two levers whose real evidence is the ARC, not any one message (catalog
# §2-C N2). A single text saying "add a bit more to unlock your withdrawal" is
# suspicious; the same text from a sender who ALREADY took money is the documented
# core of pig-butchering, and that difference is only visible from here.
_REVERSE_FLOW = {"sunk_cost", "pay_to_withdraw"}
# Evidence that this sender has ALREADY steered the conversation to money.
# Deliberately NOT _MONEY_FAMILIES: that set contains pig_butchering, which is
# what the innocent "wrong number, you seem nice" opener classifies as. Counting
# the opener as a prior money ask would make this signal tell the user their
# money already moved when all that happened was a friendly hello — a claim the
# evidence text cannot honestly make. Only families that ARE the ask qualify.
_PRIOR_ASK_FAMILIES = {"investment_ponzi", "task_scam", "wallet_drainer",
                       "celeb_endorsement", "advance_fee_419", "lottery_prize"}

# ---- phantom hacker: the cross-institution hand-off (D-10) ------------------
# The three-phase scam whose harm is ENTIRELY in the arc (catalog §B1): a fake
# tech-support opener, then a fake officer of YOUR BANK, then a fake federal
# agent who vouches for both. Each stage is individually plausible — that is the
# design. What no single message can show is that the same contact ran all three,
# and that is precisely what this tracker sees.
#
# Stage-1 evidence: the sender has already been in "your device is compromised /
# let me connect to it" territory.
_TECH_STAGE_FAMILIES = {"tech_support", "phantom_hacker"}
_TECH_STAGE_RAILS = {"remote_access"}
# Stage-2/3 evidence: the message in hand is now an institution telling the user
# to move money.
_HANDOFF_FAMILIES = {"safe_account", "phantom_hacker", "gov_impersonation_tax"}
_HANDOFF_RAILS = {"wire", "bank_details", "crypto"}

# DEFERRED (D-10, and stated so the shortcut is not mistaken for the design):
# this is a first cut that looks only at "was there tech-support contact, is there
# a money-move ask now". The real article tracks DISTINCT CALLERS per stage — the
# "support desk", then a different number claiming to be the bank, then a third
# claiming to be the government — and the sequence of those identities is a far
# stronger signal than their union. Doing that needs the tracker to key on
# something other than a single sender, which is a change to its storage shape
# and its privacy story, so it belongs with the arc work rather than here.
# Consequence to be honest about: an arc split across three different phone
# numbers, which is the textbook presentation, is NOT joined up by this code.


def _key(sender: str) -> str:
    s = (sender or "").strip().lower()
    digits = re.sub(r"\D", "", s)
    return digits[-10:] if len(digits) >= 8 else s     # normalize phone formatting


class ConversationTracker:
    """Per-sender arc state, shared across instances via Redis when available (Phase 9, BACKEND-04).

    Why shared: a long-con arc (pig-butchering) is detected by comparing this message against the
    sender's earlier ones. On a stateless multi-instance tier, per-process memory means the second
    message can land on an instance that never saw the first — the arc is invisible and the escalation
    is missed. Redis gives every instance the same history, with the tracker's own TTL as the key
    expiry (arcs are inherently disposable, which is exactly Redis's shape — unlike the durable
    learned weights, which go to Postgres).

    Why it still degrades: this sits on the LIVE verdict path, and a verdict that arrives late is
    worthless. Any Redis problem falls back to the in-process history — arc detection narrows to a
    single instance, detection itself never stalls or fails (D-02).

    What is stored: only the non-content arc fields already kept in memory (timestamp, tactic ids,
    family id, rails, risk) — never message text. The sender key is hashed.
    """

    def __init__(self) -> None:
        self._threads: dict[str, list[dict]] = {}
        self._lock = threading.Lock()

    # ---- shared (Redis) arc state ----
    @staticmethod
    def _rkey(key: str) -> str:
        """Namespaced, HASHED sender key — a raw phone number never becomes a Redis key name."""
        return "fs:arc:" + hashlib.sha256(
            (security.secret_salt() + "arc:" + key).encode("utf-8")).hexdigest()[:24]

    def _shared_get(self, key: str) -> list[dict] | None:
        try:
            from .. import redis_client
            r = redis_client.get_redis()
            if r is None:
                return None
            raw = r.get(self._rkey(key))
            if raw is None:
                return []                       # shared store reachable, no history yet
            return json.loads(raw)
        except Exception:                       # noqa: BLE001 — degrade to local, never block a verdict
            return None

    def _shared_put(self, key: str, thread: list[dict]) -> bool:
        try:
            from .. import redis_client
            r = redis_client.get_redis()
            if r is None:
                return False
            r.setex(self._rkey(key), int(_TTL), json.dumps(thread, ensure_ascii=False))
            return True
        except Exception:                       # noqa: BLE001
            return False

    def _recent(self, key: str, now: float) -> list[dict]:
        """The sender's still-live history: shared when Redis answers, else this process's memory."""
        shared = self._shared_get(key)
        source = shared if shared is not None else self._threads.get(key, [])
        return [m for m in source if now - m["ts"] < _TTL]

    def assess(self, sender: str | None, tactics, family, rails) -> Signal | None:
        """Signal if the sender's history + this message forms a long-con arc."""
        if not sender:
            return None
        key = _key(sender)
        now = time.time()
        with self._lock:
            history = self._recent(key, now)
        if not history:
            return None

        earlier_trust = any(
            (set(m.get("tactics", [])) & _TRUST) or (m.get("family") in _TRUST_FAMILIES)
            for m in history)
        now_ask = bool(set(rails) & _MONEY_RAILS) or (family in _MONEY_FAMILIES) \
            or ("payment_redirection" in (tactics or []))

        # Phantom-hacker escalation, checked before everything else because it is
        # the highest-consequence arc this tracker can recognise — the documented
        # loss is an older adult's entire life savings — and because its
        # precondition (earlier tech-support/remote-access contact, now an
        # institution asking for a money move) is disjoint from the reverse-flow
        # one below, so the ordering costs the other signals nothing.
        #
        # The weight is deliberately 0.30, BELOW CRITICAL_WEIGHT (0.40), so this
        # corroborates and cannot floor a verdict to DANGER on its own. That is a
        # correctness choice, not timidity: the arc is inferred from stored
        # signals, and a user who genuinely called their bank after a genuine IT
        # incident would trip the same shape. It must never convict alone.
        #
        # WHAT THIS SIGNAL ACTUALLY BUYS, measured rather than assumed: it does
        # NOT change any verdict, and cannot. Every family in _HANDOFF_FAMILIES
        # (safe_account 0.55, phantom_hacker 0.50, gov_impersonation_tax 0.48)
        # already sits above CRITICAL_WEIGHT, so any message that classifies into
        # one is floored to DANGER by the single-message layer before this is ever
        # consulted. Probed across five phrasings: the arc raised confidence
        # (0.694 -> 0.786, 0.750 -> 0.825, 0.819 -> 0.874) and flipped nothing.
        #
        # It earns its place on EXPLANATION, which is the harm D-10 names — "the
        # harm is the arc". Without it the user is told "someone is posing as your
        # bank"; with it they are told that THIS sender walked them from a virus
        # warning to a money transfer, which is the sentence that actually breaks
        # the spell for the person being defrauded. The escalation-lift version of
        # this signal — firing on a money-move ask that classified into NO family,
        # which is where an arc would genuinely rescue a miss — is deferred with
        # the rest of the arc work (deferred-items D-ITEM-9); it widens a
        # false-alarm path the current corpus has almost no sender-threaded cases
        # to price.
        earlier_tech = any(
            (m.get("family") in _TECH_STAGE_FAMILIES)
            or (set(m.get("rails", [])) & _TECH_STAGE_RAILS)
            for m in history)
        handoff_now = (family in _HANDOFF_FAMILIES) and (
            bool(set(rails or []) & _HANDOFF_RAILS)
            or ("payment_redirection" in (tactics or [])))
        if earlier_tech and handoff_now:
            return Signal(detector="conversation:phantom_hacker", weight=0.3,
                text_en="This sender first told you your device or account was compromised, and is now telling you to move your money — that hand-off is how the phantom-hacker scam empties a savings account.",
                text_he="השולח הזה אמר קודם שהמכשיר או החשבון שלך נפרץ, וכעת מורה לך להעביר את הכסף — המעבר הזה בין ה'תמיכה' ל'בנק' הוא הדרך שבה הונאת ההאקר המדומה מרוקנת חשבון חיסכון.")

        # Reverse-flow escalation, checked FIRST among the money arcs because it
        # is the most specific thing this tracker can say: this sender ALREADY steered the conversation
        # to money, and is now saying more has to go in before anything comes out.
        # That is the sunk-cost trap at the centre of pig-butchering, and it is
        # the shape a single message cannot prove — which is why sunk_cost carries
        # only a weak 0.14 single-message fallback in the SSOT and earns its real
        # weight here.
        #
        # The evidence sentence says "earlier messages were already about moving
        # money" and nothing more, because that is all this tracker actually
        # observes. It stores detected signals, never text, so it cannot know
        # whether the user paid — and telling a frightened person their money is
        # already gone, on a guess, is its own harm.
        prior_money = any(
            (set(m.get("rails", [])) & _MONEY_RAILS) or (m.get("family") in _PRIOR_ASK_FAMILIES)
            for m in history)
        if prior_money and (set(tactics or []) & _REVERSE_FLOW):
            return Signal(detector="conversation:sunk_cost", weight=0.4,
                text_en="Earlier messages from this sender were already about moving money, and now they want more put in before anything can come out — that is how these scams keep taking.",
                text_he="הודעות קודמות מהשולח הזה כבר עסקו בהעברת כסף, וכעת הוא רוצה שתכניס עוד לפני שיצא משהו — כך ההונאות האלה ממשיכות לקחת.")

        if earlier_trust and now_ask:
            return Signal(detector="conversation:long_con", weight=0.35,
                text_en="This sender first built a friendly rapport and is now steering you toward money or an investment — the pattern of a long-con (pig-butchering) scam.",
                text_he="השולח הזה בנה קודם קרבה ידידותית וכעת מכוון אותך לכסף או להשקעה — הדפוס של הונאת אמון ממושכת.")
        # persistent pressure: several prior contacts, now a money ask
        if len(history) >= 3 and now_ask and any(m.get("tactics") for m in history):
            return Signal(detector="conversation:persistent_pressure", weight=0.25,
                text_en="Repeated messages from this sender are now leading to a money request — a common grooming pattern.",
                text_he="הודעות חוזרות מהשולח הזה מובילות כעת לבקשת כסף — דפוס טיפוח נפוץ.")
        return None

    def record(self, sender: str | None, tactics, family, rails, risk: str) -> None:
        if not sender:
            return
        key = _key(sender)
        now = time.time()
        with self._lock:
            thread = self._recent(key, now)
            thread.append({"ts": now, "tactics": list(tactics or []),
                           "family": family, "rails": list(rails or []), "risk": risk})
            thread = thread[-_MAX_PER_SENDER:]
            # Always keep the local copy: it is both the no-Redis path and the fallback if the
            # shared write fails, so an arc is never lost because the cache blinked.
            self._threads[key] = thread
            if len(self._threads) > _MAX_SENDERS:
                # drop the least recently active senders
                items = sorted(self._threads.items(),
                               key=lambda kv: kv[1][-1]["ts"], reverse=True)
                self._threads = dict(items[:_MAX_SENDERS // 2])
        # Publish outside the lock — a bounded Redis round trip must not serialize other requests.
        self._shared_put(key, thread)


TRACKER = ConversationTracker()
