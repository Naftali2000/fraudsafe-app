"""FraudSafe adaptive learning layer.

The taxonomy (fraud_taxonomy.py) is the engine's long-term memory of known scams.
This module is its *short-term, self-updating* memory: it learns from the frauds
users actually report, dampens patterns that cause false alarms, groups related
reports into live "campaigns", and — crucially — flags messages that don't match
anything known but still smell like fraud, so the system can catch *emerging*
attack methods it was never programmed for.

How it stays state-of-the-art without retraining a model:
  • ingest_report()  — a confirmed scam raises the weight of its distinctive
    indicators (rare tokens, bigrams, URLs, wallet addresses, handles) and adds
    them to the known-scam vocabulary and to a campaign cluster.
  • ingest_feedback()— a "this was actually fine" lowers the weight of the
    indicators it contained, so false positives self-correct.
  • evaluate()       — scores new messages against learned indicators and returns
    a novelty score (how unfamiliar it is vs. everything scams have said before).
  • emerging/novel   — high novelty + scam-like structure but no known family =
    a candidate new campaign, surfaced for review.

Everything persists to a small JSON file, so learning survives restarts.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
from pathlib import Path

from ..schema import Signal
from .. import security
from . import normalize

_DATA_DIR = Path(os.environ.get("FRAUDSAFE_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))
_MODEL_FILE = _DATA_DIR / "adaptive_model.json"

_STOP = set("the a an and or but for to of in on at by is are was were be been this that "
            "you your with have has had will can could would should i we they he she it my me "
            "our us if not do does did so as from your please dear hi hello".split())

_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+", re.I)
_CRYPTO_RE = re.compile(r"\b(0x[a-fA-F0-9]{6,}|[13][a-km-zA-HJ-NP-Z1-9]{20,}|bc1[a-z0-9]{10,})\b")
_HANDLE_RE = re.compile(r"[@][A-Za-z0-9_]{3,}")
_PHONE_RE = re.compile(r"\+?\d[\d\s().-]{7,}\d")

LEARN_RATE = 0.18
MAX_WEIGHT = 0.6
DECAY = 0.9  # applied to false-positive indicators

# Corroboration threshold (LEARN-03 / D-04): a report-driven weight moves only
# after this many DISTINCT reporting devices (salted pseudonyms) confirm an
# indicator, deduped per (device, indicator). Deliberately strong (k=5) because
# the adaptive layer is LIVE in production but runs on a PRISTINE model inside
# tests/eval_harness.py (07-RESEARCH Pitfall 3) — so a live weight move is NEVER
# checked against the FPR budget. k=5 plus the MAX_WEIGHT / LEARN_RATE caps are
# this layer's ENTIRE safety budget; do not lower it "because eval is green".
CORROBORATION_K = 5

# Self-observation (learning from every scanned message, not just reports) uses
# a gentler rate and a lower ceiling so unconfirmed verdicts can never dominate
# what users explicitly confirmed.
OBSERVE_RATE = 0.06
OBSERVE_MAX = 0.35
OBSERVE_DANGER_CONF = 0.75   # only very confident danger verdicts teach scam indicators
OBSERVE_SAFE_CONF = 0.15     # only very clear safes teach the benign vocabulary


def _tokens(text: str) -> list[str]:
    words = re.findall(r"[a-zA-Z֐-׿]{4,}", (text or "").lower())
    return [w for w in words if w not in _STOP]


def _indicators(text: str) -> list[str]:
    """Distinctive fingerprints of a message: rare tokens, bigrams, urls, wallets…"""
    toks = _tokens(text)
    inds = set()
    for t in toks:
        inds.add("t:" + t)
    for a, b in zip(toks, toks[1:]):
        inds.add("b:" + a + "_" + b)
    for u in _URL_RE.findall(text or ""):
        host = re.sub(r"^https?://", "", u.split("/")[0], flags=re.I).lower()
        inds.add("u:" + host)
    for c in _CRYPTO_RE.findall(text or ""):
        inds.add("w:" + (c if isinstance(c, str) else c[0]).lower())
    for h in _HANDLE_RE.findall(text or ""):
        inds.add("h:" + h.lower())
    for p in _PHONE_RE.findall(text or ""):
        digits = re.sub(r"\D", "", p)
        if len(digits) >= 8:
            inds.add("p:" + digits[-10:])
    # s: template/structure hash (D-09 4th indicator type) — a campaign-stable
    # skeleton so a scammer swapping the specific URL / wallet / handle / number
    # still lands on ONE fingerprint, WITHOUT storing the message. Built from the
    # anti-evasion normalizer (for_matching), then every variable span is collapsed
    # to a fixed placeholder char:  "§" = a url/crypto/handle/phone span,
    # "#" = any remaining run of digits (amounts, reference numbers).
    skel = normalize.for_matching(text or "").lower()
    for rx in (_URL_RE, _CRYPTO_RE, _HANDLE_RE, _PHONE_RE):
        skel = rx.sub("§", skel)
    skel = re.sub(r"\d+", "#", skel)
    skel = re.sub(r"\s+", " ", skel).strip()
    if skel:
        inds.add("s:" + hashlib.sha256(skel.encode()).hexdigest()[:16])
    return list(inds)


class AdaptiveModel:
    def __init__(self) -> None:
        # RLock (not Lock): ingest_feedback holds this lock and, on a confirmed-scam
        # correction, calls ingest_report which re-acquires it — a plain Lock would
        # self-deadlock on that path. RLock is a drop-in that preserves every
        # single-acquire behavior.
        self._lock = threading.RLock()
        self.weights: dict[str, float] = {}      # indicator -> learned weight (promoted)
        self.pending: dict[str, list] = {}       # indicator -> distinct report hashes awaiting corroboration
        self.vocab: dict[str, int] = {}          # scam-token -> times seen
        self.benign_vocab: dict[str, int] = {}   # benign-token -> times seen
        self.campaigns: list[dict] = []          # active campaign clusters
        self.reports_seen = 0
        self.false_positives = 0
        self.messages_observed = 0
        self._load()

    # ---- persistence ----
    # Encrypted at rest via the SAME Fernet cipher path as backend.store (F3): the
    # model holds message-derived fragments (danger-scored samples, harvested
    # vocab), so it must not sit in plaintext on the Render persistent disk like it
    # used to. Mirrors store._read/_write exactly — a pre-existing plaintext
    # adaptive_model.json is still read (legacy migration) and re-encrypted on the
    # next _save, and if the `cryptography` package is unavailable the file degrades
    # to plaintext instead of hard-failing (the documented reduced mode).
    def _load(self) -> None:
        try:
            raw = _MODEL_FILE.read_bytes()
        except FileNotFoundError:
            return
        if not raw.strip():
            return
        d = None
        try:
            d = json.loads(security.decrypt(raw))       # encrypted (normal) path
        except ValueError:
            pass                                         # not encrypted (legacy) or crypto off
        if d is None:
            try:                                         # legacy plaintext — readable until next write
                d = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                return
        self.weights = d.get("weights", {})
        self.pending = d.get("pending", {})
        self.vocab = d.get("vocab", {})
        self.benign_vocab = d.get("benign_vocab", {})
        self.campaigns = d.get("campaigns", [])
        self.reports_seen = d.get("reports_seen", 0)
        self.false_positives = d.get("false_positives", 0)
        self.messages_observed = d.get("messages_observed", 0)

    def _save(self) -> None:
        _DATA_DIR.mkdir(parents=True, exist_ok=True)
        # keep the model bounded
        if len(self.weights) > 4000:
            top = sorted(self.weights.items(), key=lambda x: x[1], reverse=True)[:3000]
            self.weights = dict(top)
        if len(self.benign_vocab) > 8000:
            top = sorted(self.benign_vocab.items(), key=lambda x: x[1], reverse=True)[:6000]
            self.benign_vocab = dict(top)
        if len(self.pending) > 6000:
            self.pending = dict(list(self.pending.items())[-4000:])
        payload = json.dumps({
            "weights": self.weights, "pending": self.pending,
            "vocab": self.vocab, "benign_vocab": self.benign_vocab,
            "campaigns": self.campaigns[-100:],
            "reports_seen": self.reports_seen, "false_positives": self.false_positives,
            "messages_observed": self.messages_observed,
        }, ensure_ascii=False).encode("utf-8")
        _MODEL_FILE.write_bytes(security.encrypt(payload))   # Fernet at rest (F3); plaintext only in reduced mode

    # ---- learning ----
    def ingest_report(self, text: str, family: str | None = None,
                      device_id: str | None = None) -> dict:
        """A confirmed scam: strengthen its indicators and cluster it.

        Poisoning gate (LEARN-03 / D-04, D-05): a report-driven weight moves only
        after FIVE DISTINCT reporting DEVICES corroborate the indicator, for EVERY
        indicator type. Corroboration keys on a salted device pseudonym and dedups
        with a set, so one device — however many messages or repeats it sends —
        contributes exactly ONE distinct pseudonym and can never move a weight
        alone. There is NO specific-indicator fast-path: a reported bank domain /
        phone / wallet / handle is gated identically, closing the single-report
        promotion vector (07-RESEARCH Pitfall 2, security.py:210-218).
        """
        with self._lock:
            inds = _indicators(text)
            # The SAME salted identity the review queue writes as reporter_pseudonym
            # (review_capture.py:189). Call-time import: review_capture imports from
            # this module at its top, so a module-level import here would cycle.
            from . import review_capture
            pseudo = review_capture.salted("dev:" + (device_id or ""))
            for ind in inds:                                     # ALL types gated (D-04) — no fast-path
                seen = set(self.pending.get(ind, []))            # legacy 12-hex message hashes are tolerated:
                seen.add(pseudo)                                 # they never reach 5 DISTINCT device pseudonyms
                self.pending[ind] = list(seen)[-64:]             # and age out via the _save trim (no migration)
                if len(seen) >= CORROBORATION_K:                 # 5 DISTINCT DEVICES → promote (bounded)
                    self.weights[ind] = min(MAX_WEIGHT, self.weights.get(ind, 0.0) + LEARN_RATE)
                    self.pending.pop(ind, None)
            for t in _tokens(text):
                self.vocab[t] = self.vocab.get(t, 0) + 1
            self.reports_seen += 1
            campaign = self._cluster(text, inds, family)
            self._save()
            return campaign

    def ingest_feedback(self, text: str, was_fine: bool,
                        device_id: str | None = None) -> None:
        """'This was actually fine' → dampen the indicators it contained.

        A confirmed-scam correction (was_fine=False) is a report: it forwards the
        caller's device_id into ingest_report so it corroborates as exactly ONE
        distinct pseudonym (D-04/D-05). Without threading device_id every correction
        would collapse to the fixed salted('dev:') pseudonym, letting a feedback
        call donate a free 5th reporter (T-07-18). This method holds _lock and
        ingest_report re-acquires it, which is why _lock is an RLock (see __init__)."""
        with self._lock:
            if not was_fine:
                self.ingest_report(text, device_id=device_id)
                return
            for ind in _indicators(text):
                if ind in self.weights:
                    self.weights[ind] *= DECAY
                    if self.weights[ind] < 0.03:
                        del self.weights[ind]
            self.false_positives += 1
            self._save()

    def observe(self, text: str, risk_level: str, confidence: float,
                family: str | None = None) -> None:
        """Learn (cautiously) from EVERY message the system reviews, so the model
        evolves without waiting for explicit reports:

          • a very-confident danger verdict reinforces the message's distinctive
            indicators at a reduced rate, capped below report-confirmed weights,
            and joins campaign clustering — so a wave of similar scams is spotted
            after a handful of scans, not a handful of reports;
          • a very-clear safe verdict grows the benign vocabulary, which both
            sharpens the novelty score and slowly bleeds weight out of indicators
            that keep appearing in harmless mail (self-correcting false alarms).

        Middle-band verdicts teach nothing — uncertainty is not evidence.
        """
        if not (text or "").strip():
            return
        with self._lock:
            self.messages_observed += 1
            if risk_level == "danger" and confidence >= OBSERVE_DANGER_CONF:
                inds = _indicators(text)
                for ind in inds:
                    # Self-observation (unlike an explicit corroborated report) never
                    # teaches a bare single-word indicator ("t:account", "t:code") —
                    # ordinary vocabulary shared with legitimate mail. Only the more
                    # specific fingerprints (bigrams, URLs, wallets, handles, phones)
                    # are distinctive enough to self-teach from one confident message.
                    if ind.startswith("t:"):
                        continue
                    cur = self.weights.get(ind, 0.0)
                    if cur < OBSERVE_MAX:
                        self.weights[ind] = min(OBSERVE_MAX, cur + OBSERVE_RATE)
                for tok in _tokens(text):
                    self.vocab[tok] = self.vocab.get(tok, 0) + 1
                self._cluster(text, inds, family)
            elif risk_level == "safe" and confidence <= OBSERVE_SAFE_CONF:
                for tok in _tokens(text):
                    self.benign_vocab[tok] = self.benign_vocab.get(tok, 0) + 1
                # tokens common in benign traffic shouldn't stay scam indicators
                for ind in _indicators(text):
                    if ind.startswith("t:") and ind in self.weights:
                        self.weights[ind] *= DECAY
                        if self.weights[ind] < 0.03:
                            del self.weights[ind]
            # persist every ~10 observations to limit disk churn
            if self.messages_observed % 10 == 0:
                self._save()

    def _cluster(self, text: str, inds: list[str], family: str | None) -> dict:
        strong = [i for i in inds if i.startswith(("u:", "w:", "h:", "p:", "b:"))]
        best, best_overlap = None, 0
        for c in self.campaigns:
            overlap = len(set(strong) & set(c["indicators"]))
            if overlap > best_overlap:
                best, best_overlap = c, overlap
        now = time.time()
        if best and best_overlap >= 2:
            best["count"] += 1
            best["last_seen"] = now
            best["indicators"] = list(set(best["indicators"]) | set(strong))[:40]
            return best
        c = {"id": "camp_%x" % (int(now * 1000) % (1 << 32)),
             "family": family, "indicators": strong[:40], "count": 1,
             "first_seen": now, "last_seen": now, "sample": (text or "")[:120]}
        self.campaigns.append(c)
        return c

    def _too_common(self, ind: str) -> bool:
        """A word/bigram this model has ALSO seen often in confirmed-benign
        traffic carries no discriminative signal — shared vocabulary like
        "account", "verify", "your code" appears in real bank mail just as much
        as in scams. Excluding it here is a second, independent safety net on
        top of the "no bare single-word self-teaching" rule in observe()."""
        if ind.startswith("t:"):
            return self.benign_vocab.get(ind[2:], 0) >= 3
        if ind.startswith("b:"):
            parts = ind[2:].split("_", 1)
            return any(self.benign_vocab.get(p, 0) >= 3 for p in parts)
        return False

    # ---- scoring new messages ----
    def evaluate(self, text: str, top_family: str | None) -> tuple[list[Signal], float]:
        inds = _indicators(text)
        signals: list[Signal] = []
        matched = [(i, self.weights[i]) for i in inds
                   if self.weights.get(i, 0) >= 0.15 and not self._too_common(i)]
        matched.sort(key=lambda x: x[1], reverse=True)
        total = 0.0
        for ind, w in matched[:4]:
            total = 1 - (1 - total) * (1 - w)
        if matched:
            signals.append(Signal(detector="adaptive:learned", weight=round(min(0.55, total), 3),
                text_en="Matches wording or links seen in scams other people recently reported.",
                text_he="תואם ניסוח או קישורים שנראו בהונאות שאנשים אחרים דיווחו עליהן לאחרונה."))
        # novelty: how unfamiliar is this vs. everything the system has seen —
        # both scam wording and ordinary benign traffic.
        toks = _tokens(text)
        novelty = 1.0
        if toks:
            known = sum(1 for t in toks if t in self.vocab or t in self.benign_vocab)
            novelty = 1.0 - (known / len(toks))
        return signals, novelty

    # ---- read-outs ----
    def active_campaigns(self, limit: int = 5) -> list[dict]:
        # AGGREGATE-ONLY (F3): the raw 120-char message `sample` is deliberately NOT
        # returned. This read-out feeds the unauthenticated /api/coverage display, and
        # returning per-campaign message fragments there leaked (cross-device,
        # un-scrubbed) the text of danger-scored messages other people received. Only
        # non-content aggregates — id, family id, count, age — leave here.
        cs = sorted(self.campaigns, key=lambda c: (c["count"], c["last_seen"]), reverse=True)
        return [{"id": c["id"], "family": c.get("family"), "count": c["count"],
                 "age_hours": round((time.time() - c["first_seen"]) / 3600, 1)}
                for c in cs[:limit]]

    def stats(self) -> dict:
        return {"learned_indicators": len(self.weights), "scam_vocab": len(self.vocab),
                "benign_vocab": len(self.benign_vocab), "pending_review": len(self.pending),
                "reports_seen": self.reports_seen, "false_positives": self.false_positives,
                "messages_observed": self.messages_observed,
                "campaigns": len(self.campaigns)}


# Process-wide singleton
MODEL = AdaptiveModel()
