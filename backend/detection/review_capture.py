"""FraudSafe training-capture — the consent-gated ingress to corpus growth.

This module is the ONE place a beta tester's message becomes a *candidate* for
the evaluation corpus (LEARN-01 / D-05). It is deliberately the ingress HALF of
the pipeline: it writes only to an encrypted `review_queue.json` as a PENDING
record. Nothing here ever:

  • enters `tests/corpus.py` (the eval ground truth), or
  • moves an `adaptive.py` weight (runtime learning stays untouched — D-06).

The only sanctioned path from the queue into the corpus is a human's per-case
confirmation, run offline (the operator tool, 03-05). That human gate is the
corpus-*poisoning* defense: a malicious tester can flood the queue but can never
reach the corpus. The `CAPTURE_LIMITER` is the separate *DoS* defense — two
different controls, both required (03-RESEARCH Pitfall 6).

Privacy model (a core product promise):
  • Consent is an explicit, revocable opt-in, SEPARATE from core-protection
    consent — no capture without it (checked before every enqueue).
  • Recipient-side PII is scrubbed AT CAPTURE, before the record is persisted, so
    the encrypted queue never holds the tester's own name or their contacts'
    details (D-05.4). The scammer's artifacts (URL / phone / wallet / handle) are
    the detection signal and are KEPT — `scrub_recipient_pii` guarantees every
    strong indicator survives, and prefers removal wherever it is ambiguous.
  • The engine verdict is stored only as a SUGGESTION to speed human review; it
    is never auto-accepted as a label (CALIB-05).
  • Indicators are persisted only as salted hashes (never raw text) and the record
    carries a salted device pseudonym + an empty cluster_id, so Phase 7's
    multi-reporter corroboration / burst-dedup / k-anon aggregates attach without
    a rewrite (D-05.6). The k-anon salt derives from the SAME FRAUDSAFE_SECRET the
    Fernet-at-rest cipher uses.

03-05's export CLI re-runs `scrub_recipient_pii` as defense-in-depth at the
git-committed corpus boundary.
"""
from __future__ import annotations

import hashlib
import re
import time

from .. import store, security
from .adaptive import _indicators, _URL_RE, _CRYPTO_RE, _HANDLE_RE, _PHONE_RE


# ---- capture-time PII scrub (D-05.4) ---------------------------------------
# The four regexes below are the SAME raw-span sources that back adaptive's
# strong (u:/w:/h:/p:) fingerprints — protecting their spans keeps exactly the
# scam artifacts 03-05 reuses. Recipient-side PII is everything else we can
# reliably catch; where a candidate removal would touch a kept artifact we skip
# it (the artifact always wins), and where a fragment is ambiguous we still
# remove it (fail safe toward privacy).
_NAME_TOK = r"(?:[A-Z][\w.'\-]*|[֐-׿]{2,})"
_GREETING_RE = re.compile(
    r"(?im)^([ \t]*(?:hi|hello|hey|dear|greetings|shalom|שלום|היי|הי)[ \t,:]+)"
    r"(" + _NAME_TOK + r"(?:[ \t]+" + _NAME_TOK + r"){0,3})"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# A long digit-ish run (card / national-ID). Phone-shaped runs are protected as
# artifacts above, so this only ever fires on genuinely non-artifact numbers.
_LONGNUM_RE = re.compile(r"\d[\d .\-]{9,}\d")

# OTP / one-time-code redaction (F4). A 4-8 digit run is too SHORT for _LONGNUM_RE
# (min_digits=13) so a bank/2FA code — the recipient's own secret, and exactly the
# kind of message the notification listener forwards — used to survive into the
# review queue verbatim. We redact a short standalone code ONLY when it sits next to
# code/OTP/verification/password wording, so scam AMOUNTS ("pay $5000"), years and
# reference numbers elsewhere keep their scam signal for the human reviewer, and the
# protected scam artifacts (phone / URL / wallet / handle spans) are untouched — the
# _redact overlap guard skips any digit run inside them.
_OTP_CTX = (r"(?:one[\s-]*time|verif\w*|passcode|pass[\s-]?word|\bpin\b|\botp\b|"
            r"2fa|two[\s-]*factor|authenticat\w*|security\s+code|access\s+code|"
            r"confirmation\s+code|login\s+code|\bcode\b|"
            r"קוד|סיסמ\w*|אימות|חד[\s-]*פעמי)")
_OTP_GAP = r"[^\d\n]{0,16}"                       # keep it local — hugs natural OTP phrasing
_OTP_CODE = r"(?<!\d)(\d{4,8})(?!\d)"             # a standalone 4-8 digit run (group 1)
_OTP_AFTER_CTX = re.compile(_OTP_CTX + _OTP_GAP + _OTP_CODE, re.I)    # "code is 483920"
_OTP_BEFORE_CTX = re.compile(_OTP_CODE + _OTP_GAP + _OTP_CTX, re.I)   # "483920 is your code"


def _protected_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for rx in (_URL_RE, _CRYPTO_RE, _HANDLE_RE, _PHONE_RE):
        spans.extend(m.span() for m in rx.finditer(text or ""))
    return spans


def _redact(text: str, pattern: re.Pattern, repl: str, group: int = 0,
            min_digits: int = 0) -> str:
    """Replace matches of `pattern` with `repl`, but never touch a span that
    overlaps a kept scam artifact. Protected spans are recomputed on the current
    text; matches are edited high-index-first so earlier spans stay valid."""
    protected = _protected_spans(text)
    for m in reversed(list(pattern.finditer(text))):
        s, e = m.span(group)
        if s < 0:
            continue
        if min_digits and sum(c.isdigit() for c in text[s:e]) < min_digits:
            continue
        if any(s < pe and ps < e for ps, pe in protected):
            continue                       # overlaps a kept artifact — leave it in place
        text = text[:s] + repl + text[e:]
    return text


def scrub_recipient_pii(content: str) -> str:
    """Strip recipient-side PII while guaranteeing every scam artifact survives.

    Removes: a leading greeting personal name (``Hi <Name>,`` / ``Dear <Name>,``),
    e-mail addresses, and long non-artifact ID/card digit runs. Keeps: the
    scammer's URL / phone / wallet / handle (the detection signal). Called BEFORE
    the record is persisted, so the encrypted queue never holds recipient PII."""
    text = content or ""
    text = _redact(text, _GREETING_RE, "[name]", group=2)
    text = _redact(text, _EMAIL_RE, "[email]")
    text = _redact(text, _LONGNUM_RE, "[number]", min_digits=13)
    # Short OTP/2FA codes next to code/verification wording (F4). Both directions,
    # code group only; _redact skips any run overlapping a kept scam artifact.
    text = _redact(text, _OTP_AFTER_CTX, "[code]", group=1)
    text = _redact(text, _OTP_BEFORE_CTX, "[code]", group=1)
    return text


# ---- salted, never-raw indicator hashing (Phase-7 readiness, LEARN-05) ------
def _salt() -> bytes:
    """k-anon salt for Phase 7 aggregates, derived from the SAME server secret
    that keys the Fernet-at-rest cipher (security._get_fernet). The distinct
    'kanon:' prefix keeps this salt separate from the encryption key itself.

    Basis reconciled to security.secret_salt() (D-10): its env->key-file->generate
    fallback means a key-file-only box (no FRAUDSAFE_SECRET env var) is still
    salted, closing the "empty env var silently degrades to unsalted" gap a bare
    os.environ.get() left open. State caveat: on Render (FRAUDSAFE_SECRET set) the
    two bases are IDENTICAL — a no-op; on a key-file-only box, pre-existing
    review_queue.json salted values become incomparable to values written after
    this change — harmless pre-k=5 in early beta (no trend has reached 5 distinct
    reporters yet), a conscious, documented trade."""
    return hashlib.sha256(("kanon:" + security.secret_salt()).encode()).digest()


def salted(indicator: str) -> str:
    """A short, salted, one-way fingerprint of an indicator — never the raw text
    (LEARN-05). 16 hex chars is ample to corroborate two reporters seeing the
    same artifact without storing what the artifact is."""
    return hashlib.sha256(_salt() + indicator.encode()).hexdigest()[:16]


# ---- the capture itself -----------------------------------------------------
def enqueue(device_id: str, content: str, engine_verdict: dict,
            channel: str, lang: str, user_assertion: dict | None = None,
            rate_limit: bool = True, origin: str | None = None) -> bool:
    """Capture one message into the encrypted review queue as a PENDING record.

    Returns False (captures nothing) when the device has not opted into
    training-capture (D-05.1) or is over the per-device flood cap (D-05.3). On
    success the message is PII-scrubbed, shaped into a Phase-7-ready record with
    the engine verdict kept DISTINCT as a suggestion, and appended to the queue —
    never to the corpus, never to an adaptive weight.

    `user_assertion` (FEEDBACK-01, D-14): when present it is a user-INITIATED
    verdict correction ({"correction": "safe"|"scam", "note": ...}) from the
    verdict-detail view. The explicit submit tap IS the per-item training consent,
    so a correction bypasses ONLY the standing has_training_consent gate — the DoS
    cap (CAPTURE_LIMITER), the capture-time PII scrub, and the human-review gate
    all still apply. It is stored beside (never merged into) engine_suggestion so
    the reviewer sees a strong-but-unconfirmed user assertion next to the engine's
    guess; it is still human-confirmed before anything reaches the corpus (CALIB-05)
    and still moves no adaptive weight."""
    # Standing consent is required for a passive capture; a user-initiated
    # correction carries its own per-item consent in the submit tap and skips it.
    if user_assertion is None and not store.has_training_consent(device_id):
        return False
    # DoS gate (kept even under per-item consent). rate_limit=False is passed by
    # callers that ALREADY consumed CAPTURE_LIMITER themselves and surfaced a 429
    # (/api/contribute, /api/alert-feedback); charging it again here would burn 2 of
    # the 6-per-60s budget per request, silently halving documented throughput
    # (ME-01). /api/report and /api/feedback do NOT pre-check and rely on THIS gate,
    # so the default stays True and their limiting is unchanged.
    if rate_limit and not security.CAPTURE_LIMITER.allow(device_id):
        return False

    scrubbed = scrub_recipient_pii(content)              # PII out BEFORE persist; artifacts kept
    indicators = _indicators(scrubbed)
    record = {
        "review_status": "pending",                      # Phase 7 adds auto-promotion states here
        # Retained ONLY inside the encrypted, human-review-only queue so consent
        # revocation can purge this device's pending captures (store.purge_pending_for).
        # The salted reporter_pseudonym below — not this — is the Phase-7 aggregate identity.
        "device_id": device_id,
        "content": scrubbed,                             # scrubbed text, encrypted at rest, for HUMAN review only
        "engine_suggestion": {                           # SUGGESTION ONLY (CALIB-05) — kept distinct from
            "family": engine_verdict.get("fraud_family"),  #   any future human-confirmed label
            "risk": engine_verdict.get("risk_level"),
        },
        "channel": channel,
        "lang": lang,
        "reporter_pseudonym": salted("dev:" + device_id),  # LEARN-03 multi-distinct-reporter corroboration
        "cluster_id": None,                              # filled by Phase 7 burst-dedup clustering
        "indicator_hashes": [salted(i) for i in indicators
                             if i[:2] in ("u:", "w:", "h:", "p:")],  # strong artifacts only, salted (LEARN-05)
        "capture_ts": time.time(),                       # time-based holdout + burst detection
        # WHICH ingress route captured this (report/feedback/contribute/alert-feedback) — lets
        # the review dashboard show the contribution-origin split. None for legacy rows.
        "origin": origin,
    }
    if user_assertion is not None:
        # The user's correction + optional note, kept DISTINCT from engine_suggestion
        # so the human reviewer weighs it as a strong (but still unconfirmed) signal.
        # The free-text `note` is recipient-authored ("this is actually my bank, it's
        # my niece Dana") — exactly the kind of sentence likely to carry a name, email
        # or ID — so it runs through the SAME capture-time PII scrub as `content`
        # BEFORE persist (HI-02, D-05.4). Without this the note lands verbatim in the
        # encrypted queue, contradicting the module's own privacy promise. The
        # scammer's artifacts (url/phone/wallet/handle) still survive the scrub.
        ua = dict(user_assertion)
        if ua.get("note"):
            ua["note"] = scrub_recipient_pii(ua["note"])
        record["user_assertion"] = ua
    return store.enqueue_review(record)


# ---- adaptive-neutral engine suggestion (D-14 hard boundary) ----------------
def suggest_readonly(channel: str, content: str, lang: str) -> dict:
    """Run the full orchestrator verdict as a REVIEW SUGGESTION while leaving the
    adaptive model byte-identical (FEEDBACK-01 / D-14 hard boundary).

    orchestrator.analyze() normally also calls ADAPTIVE.observe() — the ambient
    self-learning that increments messages_observed, rewrites adaptive_model.json,
    and (on a confident danger) reinforces the message's indicators. Letting that
    run off a user's *correction* would be the shipping model auto-updating from
    feedback — exactly the boundary D-14 forbids. So we pass observe=False, which
    makes analyze() skip that learning at the SOURCE: no adaptive state is ever
    written on this path, so the model stays byte-identical (adaptive.py untouched
    — proven in tests/test_alert_feedback.py) WITHOUT the previous snapshot/restore.
    That old snapshot/restore was not isolated from concurrent requests: it rolled
    the whole shared model (in-memory state AND adaptive_model.json) back to its
    pre-call value in a `finally`, so a parallel /api/analyze, /api/report or
    /api/feedback that legitimately mutated the model between snapshot and restore
    had its learning silently clobbered (CR-01, a lost-update race). Skipping
    observe() removes the write entirely, so there is nothing to restore and no
    race. Nothing here calls ingest_report / ingest_feedback."""
    from ..schema import AnalyzeRequest
    from . import orchestrator

    verdict = orchestrator.analyze(
        AnalyzeRequest(channel=channel, content=content, lang=lang), observe=False)
    return verdict.model_dump()
