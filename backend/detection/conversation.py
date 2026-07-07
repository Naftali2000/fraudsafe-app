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

import re
import threading
import time

from ..schema import Signal

_TTL = 14 * 24 * 3600        # forget a sender after two weeks of silence
_MAX_PER_SENDER = 25
_MAX_SENDERS = 5000

# Signals that indicate relationship/trust building (the "fattening" phase).
_TRUST = {"trust_build", "romance", "platform_switch"}
_TRUST_FAMILIES = {"pig_butchering", "wrong_number_lure", "romance"}
# Signals that indicate the "ask" (the slaughter).
_MONEY_RAILS = {"crypto", "wire", "gift_card", "p2p_app", "prepaid"}
_MONEY_FAMILIES = {"pig_butchering", "investment_ponzi", "task_scam",
                   "wallet_drainer", "celeb_endorsement", "advance_fee_419"}


def _key(sender: str) -> str:
    s = (sender or "").strip().lower()
    digits = re.sub(r"\D", "", s)
    return digits[-10:] if len(digits) >= 8 else s     # normalize phone formatting


class ConversationTracker:
    def __init__(self) -> None:
        self._threads: dict[str, list[dict]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[dict]:
        return [m for m in self._threads.get(key, []) if now - m["ts"] < _TTL]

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
            self._threads[key] = thread[-_MAX_PER_SENDER:]
            if len(self._threads) > _MAX_SENDERS:
                # drop the least recently active senders
                items = sorted(self._threads.items(),
                               key=lambda kv: kv[1][-1]["ts"], reverse=True)
                self._threads = dict(items[:_MAX_SENDERS // 2])


TRACKER = ConversationTracker()
