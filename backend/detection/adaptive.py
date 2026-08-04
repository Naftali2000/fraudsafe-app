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
import logging
import math
import os
import re
import threading
import time
from pathlib import Path

from ..schema import Signal
from .. import security
from . import normalize
from . import url_intel  # canonical scheme-stripping host parser (_host); leaf module, acyclic
from .fraud_taxonomy import TACTIC_SIGNALS, FAMILY_BY_ID  # leaf SSOT re-export (acyclic): feed-plane labels + spam class

_DATA_DIR = Path(os.environ.get("FRAUDSAFE_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))
_MODEL_FILE = _DATA_DIR / "adaptive_model.json"

# The PRODUCTION model path, captured once at import. Shared (Postgres) persistence is used ONLY
# when `_MODEL_FILE` still points here.
#
# This is what keeps the sacred eval harness honest. `tests/eval_harness._reset_adaptive()` isolates
# a pristine model by rebinding `_DATA_DIR`/`_MODEL_FILE` to a fresh temp dir and constructing a new
# AdaptiveModel — and that file must stay byte-identical, so it cannot pass a "don't use shared
# state" flag. Treating a rebound path as "this instance is deliberately isolated" preserves the
# existing seam exactly: an isolated model never reads or writes the shared row, so a configured
# database can never leak learned weights into an eval run and perturb the FPR budget.
_DEFAULT_MODEL_FILE = _MODEL_FILE


def _is_isolated() -> bool:
    """True when the model file was rebound (a test/eval instance), so shared state is bypassed."""
    return _MODEL_FILE != _DEFAULT_MODEL_FILE

_log = logging.getLogger(__name__)

_STOP = set("the a an and or but for to of in on at by is are was were be been this that "
            "you your with have has had will can could would should i we they he she it my me "
            "our us if not do does did so as from your please dear hi hello".split())

_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+", re.I)
_CRYPTO_RE = re.compile(r"\b(0x[a-fA-F0-9]{6,}|[13][a-km-zA-HJ-NP-Z1-9]{20,}|bc1[a-z0-9]{10,})\b")
_HANDLE_RE = re.compile(r"[@][A-Za-z0-9_]{3,}")
_PHONE_RE = re.compile(r"\+?\d[\d\s().-]{7,}\d")

# A salted DEVICE pseudonym is exactly 16 lowercase-hex chars (review_capture.salted ->
# sha256(...).hexdigest()[:16]). Legacy pre-LEARN-03 `pending` entries were 12-hex
# sha256(text)[:12] MESSAGE hashes; this shape check drops them on load so a stale
# message-hash can never count as a distinct DEVICE toward CORROBORATION_K (M-01).
_PSEUDO_RE = re.compile(r"^[0-9a-f]{16}$")

# FEED-plane tactic matcher (D-07): the SSOT social-engineering levers compiled
# once, mirroring engine.py's _TACTICS construction. Imported from the leaf
# taxonomy re-export (acyclic) — NEVER from engine, which would cycle back
# through adaptive. Only the regex (index 0 of the 4-tuple) is needed here; the
# public label (index 2) is read at read-out time in community_trends().
_TACTIC_RX = {name: re.compile(sig[0], re.I) for name, sig in TACTIC_SIGNALS.items()}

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

# SUPPRESSION threshold — the mirror image of CORROBORATION_K, and the reason this
# constant exists at all.
#
# Until this was added, raising a weight needed 5 distinct devices and LOWERING one
# needed a single device. LEARN-03 says corroboration is required "before ANY detection
# weight moves"; a decay moves a weight and a deletion moves it to zero, so the old
# suppression path did not meet the requirement it was marked complete against.
#
# The asymmetry mattered far more than the promotion side it mirrored, because
# suppression is the direction an ATTACKER wants: ~14 "this was fine" calls from one
# device erased indicators five separate devices had built, fleet-wide (MODEL is a
# process-global), irreversibly, and invisibly — eval_harness runs on a PRISTINE model
# by design, so no gate could ever see it.
#
# Held equal to CORROBORATION_K deliberately: it must cost at least as much to unteach
# something as it cost to teach it. Lowering this re-opens the hole.
SUPPRESSION_K = CORROBORATION_K

# Self-observation (learning from every scanned message, not just reports) uses
# a gentler rate and a lower ceiling so unconfirmed verdicts can never dominate
# what users explicitly confirmed.
OBSERVE_RATE = 0.06
OBSERVE_MAX = 0.35
OBSERVE_DANGER_CONF = 0.75   # only very confident danger verdicts teach scam indicators
OBSERVE_SAFE_CONF = 0.15     # only very clear safes teach the benign vocabulary

# FEED plane (LEARN-04/05, D-07): per-family / per-tactic ledgers store DISTINCT
# salted device pseudonyms so the served trend is a distinct-device count (never
# report volume, T-07-12). Bounded so a viral trend can't grow the on-disk set
# without limit — k=5 surfacing means a few hundred pseudonyms is already far
# past the honesty threshold, and the served count simply caps here.
COMMUNITY_MAX_REPORTERS = 512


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
        # Real registrable host via the SAME validated parser url_intel uses
        # (urlparse-based, scheme-stripped, lowercased). The old `u.split("/")[0]`
        # then strip-scheme order was inverted: for `https://x.com/p` it took
        # `"https:"` (the pre-slash chunk), the scheme-strip missed, and it emitted
        # the junk indicator `u:https:` — collapsing EVERY https link to one bucket
        # and breaking per-host learning. `_host` returns "" for non-host junk, so
        # scheme-only fragments now produce no indicator instead of `u:https:`.
        host = url_intel._host(u)
        if host:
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


def _coarse_age(last_seen: float, now: float | None = None) -> str:
    """Freshness as a COARSE bucket (T-07-14): the feed publishes only a
    today / this-week / this-month / older band, NEVER an exact per-reporter
    epoch — an exact timestamp on a small k-bucket could help de-anonymize who
    reported when. Mirrors the honest-unknown coarseness of the /api/metrics
    read-out."""
    days = ((now if now is not None else time.time()) - last_seen) / 86400.0
    if days < 1:
        return "today"
    if days < 7:
        return "this_week"
    if days < 31:
        return "this_month"
    return "older"


class AdaptiveModel:
    def __init__(self) -> None:
        # RLock (not Lock): ingest_feedback holds this lock and, on a confirmed-scam
        # correction, calls ingest_report which re-acquires it — a plain Lock would
        # self-deadlock on that path. RLock is a drop-in that preserves every
        # single-acquire behavior.
        self._lock = threading.RLock()
        self.weights: dict[str, float] = {}      # indicator -> learned weight (promoted)
        self.pending: dict[str, list] = {}       # indicator -> distinct report hashes awaiting corroboration
        # indicator -> distinct device pseudonyms asking to SUPPRESS it. Exactly the same
        # shape and gate as `pending` above, in the opposite direction (see SUPPRESSION_K).
        self.suppress_pending: dict[str, list] = {}
        self.vocab: dict[str, int] = {}          # scam-token -> times seen
        self.benign_vocab: dict[str, int] = {}   # benign-token -> times seen
        self.campaigns: list[dict] = []          # active campaign clusters
        # FEED plane (D-07): salted, aggregate-only reporter ledgers, kept fully
        # separate from the DETECTION-plane weights/pending above (those are never
        # served). family id / tactic name -> {"reporters": [salted dev pseudonyms],
        # "last_seen": epoch}. Holds ZERO message-derived text (canary-tested).
        self.community: dict[str, dict] = {}     # scam family id  -> distinct-reporter ledger
        self.community_tactics: dict[str, dict] = {}  # tactic name -> distinct-reporter ledger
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
    def _shared_load(self) -> dict | None:
        """The persisted model from Postgres, or None when there is no database / no row / an error.

        Fail-soft by design (D-02): a database problem must degrade LEARNING, never DETECTION. The
        caller falls back to the encrypted file, and the engine keeps scoring either way.
        """
        if _is_isolated():
            return None                                 # a rebound path = a deliberately isolated model
        try:
            from .. import db, repository
            if not db.configured():
                return None
            return db.run_sync(repository.load_adaptive_state)
        except Exception as e:                          # noqa: BLE001 — never break construction
            _log.warning("adaptive: shared load unavailable, using local state (%s: %s)",
                         type(e).__name__, e)
            return None

    def _shared_save(self, payload: dict) -> bool:
        """Persist to Postgres. Returns False (caller writes the file instead) on any problem."""
        if _is_isolated():
            return False                                # never write shared state from an isolated model
        try:
            from .. import db, repository
            if not db.configured():
                return False
            db.run_sync(lambda: repository.save_adaptive_state(payload))
            return True
        except Exception as e:                          # noqa: BLE001
            _log.warning("adaptive: shared save failed, falling back to file (%s: %s)",
                         type(e).__name__, e)
            return False

    def _load(self) -> None:
        # Prefer the SHARED durable state so every instance learns from the same model (D-01).
        # When no database is configured — the eval harness, tests, a laptop — this returns None and
        # the original encrypted-file path below runs unchanged, which is what keeps
        # tests/eval_harness.py fully offline and byte-identical.
        shared = self._shared_load()
        if shared is not None:
            self._apply(shared)
            return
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
        self._apply(d)

    def _apply(self, d: dict) -> None:
        """Load a persisted payload into this model. Shared by the Postgres and file paths so both
        get the SAME migration guards — a shared-state deploy must not skip them."""
        self.weights = d.get("weights", {})
        self.pending = d.get("pending", {})
        # Migration guard (M-01): discard legacy pre-LEARN-03 `pending` values (12-hex
        # message hashes) so a stale message-hash cannot masquerade as a distinct DEVICE
        # and silently lower the effective k=5 bar at deploy. Keep only well-formed 16-hex
        # device pseudonyms; drop any indicator left with no valid votes. Self-limiting
        # and one-time — every entry written after this load is a real device pseudonym.
        self.pending = {k: [v for v in vs if isinstance(v, str) and _PSEUDO_RE.match(v)]
                        for k, vs in self.pending.items() if isinstance(vs, list)}
        self.pending = {k: v for k, v in self.pending.items() if v}
        # Suppression votes get the SAME shape guard. New field, so there is no legacy to
        # migrate — the filter is here because a malformed or hostile payload must not be
        # able to inject votes that are not well-formed device pseudonyms, which is exactly
        # how the k-gate would be cheapened without anything looking wrong.
        sp = d.get("suppress_pending", {})
        self.suppress_pending = {k: [v for v in vs if isinstance(v, str) and _PSEUDO_RE.match(v)]
                                 for k, vs in sp.items() if isinstance(vs, list)}
        self.suppress_pending = {k: v for k, v in self.suppress_pending.items() if v}
        self.vocab = d.get("vocab", {})
        self.benign_vocab = d.get("benign_vocab", {})
        self.campaigns = d.get("campaigns", [])
        self.community = d.get("community", {})                  # FEED plane (additive; legacy files simply lack it)
        self.community_tactics = d.get("community_tactics", {})  # FEED plane, tactic axis (D-07)
        self.reports_seen = d.get("reports_seen", 0)
        self.false_positives = d.get("false_positives", 0)
        self.messages_observed = d.get("messages_observed", 0)

    def _save(self) -> None:
        # keep the model bounded
        if len(self.weights) > 4000:
            top = sorted(self.weights.items(), key=lambda x: x[1], reverse=True)[:3000]
            self.weights = dict(top)
        if len(self.benign_vocab) > 8000:
            top = sorted(self.benign_vocab.items(), key=lambda x: x[1], reverse=True)[:6000]
            self.benign_vocab = dict(top)
        if len(self.pending) > 6000:
            self.pending = dict(list(self.pending.items())[-4000:])
        if len(self.suppress_pending) > 6000:
            self.suppress_pending = dict(list(self.suppress_pending.items())[-4000:])
        state = {
            "weights": self.weights, "pending": self.pending,
            "suppress_pending": self.suppress_pending,
            "vocab": self.vocab, "benign_vocab": self.benign_vocab,
            "campaigns": self.campaigns[-100:],
            # FEED plane (D-07): both reporter ledgers. Keys are constrained to SSOT
            # family ids / tactic names at ingest time and the per-record reporter
            # list is capped at COMMUNITY_MAX_REPORTERS, so both dicts are already
            # bounded — no additional trim needed here (mirrors the weights idiom).
            "community": self.community, "community_tactics": self.community_tactics,
            "reports_seen": self.reports_seen, "false_positives": self.false_positives,
            "messages_observed": self.messages_observed,
        }
        # Durable shared state first (D-01) so every instance sees the same learned model; the
        # encrypted file remains the offline/no-database path and the fail-soft fallback.
        if self._shared_save(state):
            return
        _DATA_DIR.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(state, ensure_ascii=False).encode("utf-8")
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

        Feed-plane note (H-02): `family` is credited to the PUBLIC community ledger, so
        it MUST be server-derived (the engine's own classification of the owned verdict
        / reported content) — callers must never forward a raw client `fraud_family`
        tag here. A None `family` (the common live case) simply credits no family; the
        tactic axis below is text-derived and independent of `family` regardless.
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
            # ---- FEED plane (LEARN-04/05, D-07) — an aggregate-only ledger of the
            # DISTINCT salted device pseudonyms that reported each family AND each
            # tactic. Records ONLY the one-way `pseudo` (never a token or any
            # message-derived string), so a served trend can count reporters without
            # ever exposing who reported what or what they said (D-10, canary-tested).
            now = time.time()
            # H-02: `family` MUST be the SERVER-derived family (main.py resolves it via
            # store.verdict_family_for, else an offline re-derivation) — NEVER a raw client
            # tag. The SSOT-membership check below is only a SECOND guard (rejects junk
            # keys); it is NOT sufficient alone, because a client can name a REAL family its
            # content never exhibited. Mirrors the text-derived tactic axis just below.
            if family is not None and family in FAMILY_BY_ID:    # SSOT-known families only (rejects junk keys)
                self._record_reporter(self.community, family, pseudo, now)
            # Tactic extraction is INDEPENDENT of the family branch: `family` is
            # client-supplied and usually None in live traffic, so gating tactics on
            # it would silently under-populate the tactic axis. Match the raw text
            # against the SSOT levers directly (these are user-confirmed scams, so
            # raw tactic presence IS the trend signal — no engine damping needed).
            for name, rx in _TACTIC_RX.items():
                if rx.search(text or ""):
                    self._record_reporter(self.community_tactics, name, pseudo, now)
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
        ingest_report re-acquires it, which is why _lock is an RLock (see __init__).

        SUPPRESSION IS NOW GATED THE SAME WAY (SUPPRESSION_K). It previously was not:
        `device_id` arrived here and was simply unused on this branch, so one device
        could decay and delete indicators that five devices had built. Each decay step
        now costs SUPPRESSION_K distinct devices, so fully erasing a corroborated
        indicator costs repeated rounds of five — the same price it cost to teach.
        """
        with self._lock:
            if not was_fine:
                self.ingest_report(text, device_id=device_id)
                return
            # Same salted identity the promotion path uses, so one device is worth exactly
            # one vote here too, however many times it calls. Call-time import: review_capture
            # imports from this module at its top (see ingest_report).
            from . import review_capture
            pseudo = review_capture.salted("dev:" + (device_id or ""))
            for ind in _indicators(text):
                if ind not in self.weights:
                    continue
                if not self._suppression_corroborated(ind, pseudo):
                    continue                                  # vote recorded, weight untouched
                self.weights[ind] *= DECAY
                if self.weights[ind] < 0.03:
                    del self.weights[ind]
            # Counted even when no weight moved: this is a record of how often users said
            # "this was fine", which is a false-positive signal worth keeping regardless of
            # whether it reached the corroboration bar.
            self.false_positives += 1
            self._save()

    def _suppression_corroborated(self, ind: str, pseudo: str) -> bool:
        """Record one device's vote to suppress `ind`. True once SUPPRESSION_K distinct devices agree.

        Deliberately a mirror of the promotion gate in ingest_report, down to the dedup-by-set
        idiom and the [-64:] bound: membership in a set is what makes one device worth exactly
        one vote no matter how many messages or repeats it sends. On reaching the threshold the
        votes are CLEARED, so each further decay step must be corroborated afresh rather than
        leaving a spent quorum that lets a single later call finish the job.

        Caller must hold self._lock.
        """
        seen = set(self.suppress_pending.get(ind, []))
        seen.add(pseudo)
        self.suppress_pending[ind] = list(seen)[-64:]
        if len(seen) >= SUPPRESSION_K:
            self.suppress_pending.pop(ind, None)
            return True
        return False

    def observe(self, text: str, risk_level: str, confidence: float,
                family: str | None = None, device_id: str | None = None) -> None:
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
                # Tokens common in benign traffic shouldn't stay scam indicators — but this
                # is the CHEAPEST suppression vector in the whole model and it used to be
                # completely ungated: observe() had no device_id at all, so ordinary
                # /api/analyze traffic moved weights with no consent gate and no attribution.
                # Sending a few benign-looking messages was a quieter attack than the
                # feedback endpoint, because it needs no verdict to own and leaves no report.
                # It now takes the SAME corroboration as every other weight move.
                from . import review_capture
                pseudo = review_capture.salted("dev:" + (device_id or ""))
                for ind in _indicators(text):
                    if not (ind.startswith("t:") and ind in self.weights):
                        continue
                    if not self._suppression_corroborated(ind, pseudo):
                        continue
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

    @staticmethod
    def _record_reporter(ledger: dict, key: str, pseudo: str, now: float) -> None:
        """Add a salted device pseudonym to a FEED-plane ledger as a SET — one
        device counts once, however many times it reports (same D-05 dedup as the
        weights gate, T-07-12) — bounded at COMMUNITY_MAX_REPORTERS."""
        rec = ledger.get(key)
        if rec is None:
            rec = ledger[key] = {"reporters": [], "last_seen": now}
        reps = set(rec["reporters"])
        reps.add(pseudo)
        rec["reporters"] = list(reps)[:COMMUNITY_MAX_REPORTERS]
        rec["last_seen"] = now

    def community_trends(self, k: int = 5, window_days: int = 30, lang: str = "en") -> list[dict]:
        """The FEED-plane read-out (LEARN-04/05, D-07): DISTINCT-device counts per
        scam family AND per social-engineering tactic, surfaced ONLY at >= k
        distinct reporters seen within `window_days`. Mirrors active_campaigns'
        aggregate-only discipline — every emitted item carries ONLY an axis enum, a
        public SSOT key + SSOT label, a distinct-device count, and a COARSE age;
        never a message-derived string (D-10, canary-tested). Below k a family /
        tactic is simply absent — main.py turns an empty list into the honest
        `not_enough_data` status rather than fabricating a number (D-08).

        `lang` selects the SSOT label locale (M-04): "he" serves the Hebrew label that
        already sits in the SSOT (family `name_he`, tactic 4-tuple index 3), else the
        English one — so a Hebrew-reading user does not get English scam-family/tactic
        names beside otherwise-localized chrome ("Bilingual by design")."""
        with self._lock:
            # L-03 fail-closed: the served aggregate's k-anonymity rests entirely on the
            # salt in salted('dev:'+id). If no server secret is configured (cryptography
            # absent AND no key file -> security.secret_salt() == ""), the stored device
            # pseudonyms are unsalted and dictionary-guessable against low-entropy ids, so
            # publish NOTHING (the endpoint then reports the honest not_enough_data) rather
            # than serve a guessable-salt k-anon aggregate. The detection plane is unaffected.
            if not security.secret_salt():
                _log.warning("community feed suppressed: no server secret configured — the "
                             "k-anon salt is empty (unsalted), so trends are withheld (fail closed)")
                return []
            now = time.time()
            cutoff = window_days * 86400.0
            out: list[dict] = []
            # Family axis — suppress class:spam (mirror the should_alert spam mute, T-07-17).
            for fam, rec in self.community.items():
                if now - rec.get("last_seen", 0.0) > cutoff:
                    continue
                meta = FAMILY_BY_ID.get(fam)
                if meta is None or meta.get("class") == "spam":
                    continue
                n = len(set(rec.get("reporters", [])))
                if n >= k:
                    label = meta["name_he"] if lang == "he" and meta.get("name_he") else meta["name"]
                    out.append({"axis": "family", "key": fam, "label": label,
                                "count": n, "as_of": _coarse_age(rec["last_seen"], now)})
            # Tactic axis — same k gate; tactics carry no spam class (D-07).
            for name, rec in self.community_tactics.items():
                if now - rec.get("last_seen", 0.0) > cutoff:
                    continue
                sig = TACTIC_SIGNALS.get(name)
                if sig is None:
                    continue
                n = len(set(rec.get("reporters", [])))
                if n >= k:
                    label = sig[3] if lang == "he" and len(sig) > 3 and sig[3] else sig[2]
                    out.append({"axis": "tactic", "key": name, "label": label,
                                "count": n, "as_of": _coarse_age(rec["last_seen"], now)})
            return out

    def stats(self) -> dict:
        return {"learned_indicators": len(self.weights), "scam_vocab": len(self.vocab),
                "benign_vocab": len(self.benign_vocab), "pending_review": len(self.pending),
                "reports_seen": self.reports_seen, "false_positives": self.false_positives,
                "messages_observed": self.messages_observed,
                "campaigns": len(self.campaigns)}


# Process-wide singleton
MODEL = AdaptiveModel()
