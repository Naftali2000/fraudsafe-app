"""Canonical data contracts for FraudSafe.

The verdict contract is stable across every channel and client. Clients render
it; they never reinterpret raw scores. Mirrors the structure defined in the
Technical Architecture doc (section 3.3).
"""
from __future__ import annotations

import re
from enum import Enum
from typing import Literal, Optional
from datetime import datetime, timezone
import uuid

from pydantic import BaseModel, Field, field_validator

MAX_CONTENT = 20_000        # generous for a long email; rejects abuse payloads
MAX_SENDER = 128
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean(s: str | None, cap: int) -> str | None:
    """Strip control characters and cap length on free-text client input."""
    if s is None:
        return None
    s = _CONTROL.sub("", s).strip()
    return s[:cap]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id() -> str:
    return uuid.uuid4().hex[:12]


# dm/web/physical were added (D-04) so families migrated into the detection-data
# SSOT keep their native channel names instead of being remapped. Additive only —
# no existing value is removed or renamed. Any exhaustive match/switch on Channel
# must tolerate the three new values; frontend app.html already degrades unknown
# channels to the text chip (CH[ch]||CH.text) and Android passes channel through
# as an opaque string, so no client edit is required.
Channel = Literal["text", "email", "url", "call", "social", "image", "dm", "web", "physical"]
RiskLevel = Literal["safe", "caution", "danger"]
Lang = Literal["en", "he"]


class AnalyzeRequest(BaseModel):
    """Incoming content to be checked, plus context."""
    channel: Channel = "text"
    # Sanitized (control chars stripped) and capped by the validators below,
    # which truncate rather than reject so a long paste still gets scanned.
    content: str = Field(..., description="Raw message/email body, or a URL.")
    sender: Optional[str] = Field(None, description="Phone number, email, or handle.")
    lang: Lang = "en"
    panic: bool = Field(False, description="Set when triggered from the panic button.")
    # When the client re-scans an item to CORRECT its detected channel (unified-input flow), it
    # sends the original verdict id here so the server REPLACES that history row instead of adding
    # a second one (and does not re-page the guardian). Optional + default None → detection is
    # untouched and existing callers (eval harness, Android listener) are byte-identical.
    replaces_verdict_id: Optional[str] = Field(None, max_length=64,
        description="Verdict id this scan supersedes (category correction re-run).")

    @field_validator("content", mode="before")
    @classmethod
    def _clean_content(cls, v) -> str:
        return _clean(str(v) if v is not None else "", MAX_CONTENT) or ""

    @field_validator("sender", mode="before")
    @classmethod
    def _clean_sender(cls, v) -> str | None:
        return _clean(v if v is None else str(v), MAX_SENDER)


class Signal(BaseModel):
    """A single human-readable piece of evidence from one detector."""
    detector: str          # which layer produced it (e.g. "url_intel", "rules", "llm")
    weight: float          # contribution to risk, 0..1
    text_en: str           # human-readable evidence (English)
    text_he: str = ""      # human-readable evidence (Hebrew); falls back to EN if empty


class Verdict(BaseModel):
    id: str = Field(default_factory=_new_id)
    created_at: str = Field(default_factory=_now_iso)
    channel: Channel
    risk_level: RiskLevel
    confidence: float                       # 0.0 .. 1.0
    tactic: Optional[str] = None            # e.g. "impersonation:bank", "urgency"
    plain_explanation: str = ""             # one short, calm, plain-language sentence
    recommended_action: str = ""           # one clear next action
    evidence: list[str] = Field(default_factory=list)      # localized, human-readable
    signals: list[Signal] = Field(default_factory=list)    # structured, for "Tell me more"
    decision_locus: Literal["on_device", "cloud_escalated"] = "on_device"
    model_versions: dict[str, str] = Field(default_factory=dict)
    # Classification from the fraud-family engine:
    fraud_family: Optional[str] = None          # e.g. "pig_butchering"
    fraud_family_name: Optional[str] = None      # e.g. "Pig-butchering / crypto romance-investment"
    # Mirrors fraud_family for a matched sub-campaign / variant (D-05), e.g.
    # "kvish6_enforcement_pressure". Optional/nullable — no breaking change; it
    # simply rides along when the top-matching variant differs from the family.
    fraud_variant: Optional[str] = None
    # Version stamps of the pipeline that produced this verdict (D-09), stamped
    # from the compiled calibration source: ruleset_version tracks the
    # detection-data SSOT, model_version tracks the fitted calibration.yaml.
    # Additive/nullable like fraud_variant above — no breaking change; clients
    # render the Verdict, they never reinterpret these. Persisted to the audit
    # log ONLY; NEVER shown to end users (D-12, same rule as raw scores). These
    # are DISTINCT from the model_versions dict above (which names engine/LLM
    # builds) — the two scalars are the calibration/ruleset provenance stamp.
    ruleset_version: Optional[str] = None
    model_version: Optional[str] = None
    # Notification-alert decision (D-01/D-04): the SINGLE server-computed source of
    # "interrupt the human?" — TRUE only for a high-confidence, non-spam DANGER
    # (risk_level == "danger" AND the family's class != "spam" AND confidence >=
    # the fitted CALIBRATION alert_floor). Additive/nullable-safe with a False
    # default — same idiom as fraud_variant / ruleset_version above — so existing
    # serialization, tests, and already-persisted log entries keep loading. It is
    # SEPARATE from risk_level: a spam-tagged or sub-floor danger is still DETECTED
    # (risk_level stays "danger") but is logged quietly rather than pushed. Clients
    # (PWA / Android) and the guardian family-alert read THIS boolean instead of
    # re-deriving the decision from risk_level. It is a boolean DECISION, not a raw
    # score — an INTERNAL policy flag, never shown to end users (D-09 / D-12).
    should_alert: bool = False
    family_since: Optional[int] = None           # year this scam family first appeared
    novelty: float = 0.0                         # 0..1 how unfamiliar vs. known scams
    # Echoed context so the log is self-describing:
    sender: Optional[str] = None
    content_preview: str = ""
    # Request language, stamped from AnalyzeRequest.lang (L2). Additive/nullable —
    # same idiom as fraud_variant / ruleset_version above — so existing serialization,
    # tests, and already-persisted log entries keep loading (None on pre-existing rows).
    # Without it a live EN/HE split of verdict metrics is structurally impossible, and
    # the launch market's documented top risk is Hebrew false positives. The review
    # queue already carries lang per row; this mirrors it onto the verdict log.
    lang: Optional[Lang] = None


class LogEntry(BaseModel):
    verdict: Verdict
    user_action: Optional[str] = None       # "blocked" | "reported" | "marked_safe" | None


class BlockRequest(BaseModel):
    target: str = Field(..., max_length=MAX_SENDER)   # number / sender / url
    verdict_id: Optional[str] = Field(None, max_length=64)


class ReportRequest(BaseModel):
    target: str = Field(..., max_length=MAX_SENDER)
    verdict_id: Optional[str] = Field(None, max_length=64)
    to_authority: bool = False
    content: Optional[str] = Field(None, max_length=MAX_CONTENT)   # scam text, so the model can learn
    fraud_family: Optional[str] = Field(None, max_length=64)


class FeedbackRequest(BaseModel):
    verdict_id: str = Field(..., max_length=64)
    was_actually_fine: bool                  # the "this was fine" signal (active learning)
    content: Optional[str] = Field(None, max_length=MAX_CONTENT)   # message text, to update weights


class ConsentRequest(BaseModel):
    """Toggle training-capture consent — a SEPARATE, revocable opt-in from
    core-protection consent (D-05.1)."""
    training_capture: bool


class DeleteAccountRequest(BaseModel):
    """Erase this device and everything it owns. Irreversible.

    `confirm` must be explicitly true. A valid device token alone is NOT taken as intent to
    erase: the token rides on every request this app makes, so an accidental or replayed call
    would otherwise be indistinguishable from a deliberate one — and there is no undo."""
    confirm: bool = Field(..., description="Must be true. Guards an irreversible action.")


class ContributeRequest(BaseModel):
    """An explicit 'add this message to the training set' submission. Sanitized
    (control chars stripped) and capped by the validator below, which truncates
    rather than rejects so a long paste still gets captured."""
    content: str = Field(..., description="Message to enqueue for human review.")
    channel: Channel = "text"
    lang: Lang = "en"

    @field_validator("content", mode="before")
    @classmethod
    def _clean_content(cls, v) -> str:
        return _clean(str(v) if v is not None else "", MAX_CONTENT) or ""


class AlertFeedbackRequest(BaseModel):
    """A per-alert verdict CORRECTION submitted from the verdict-detail view
    (FEEDBACK-01). DISTINCT from FeedbackRequest: this never moves an adaptive
    weight — the explicit submit tap is the per-item training consent (D-14), and
    the correction is only enqueued into the human-gated review queue as a strong
    suggestion. Free-text (content + optional note) is sanitized (control chars
    stripped) and capped by the validators below, which truncate rather than reject
    so a long paste / note still gets captured."""
    verdict_id: str = Field(..., max_length=64)
    correction: Literal["safe", "scam"]                     # D-13 quick two-choice correction
    note: Optional[str] = Field(None, max_length=2000)      # optional free-text context (untrusted)
    content: str = Field(..., max_length=MAX_CONTENT)       # the message text under correction
    channel: Channel = "text"
    lang: Lang = "en"

    @field_validator("content", mode="before")
    @classmethod
    def _clean_content(cls, v) -> str:
        return _clean(str(v) if v is not None else "", MAX_CONTENT) or ""

    @field_validator("note", mode="before")
    @classmethod
    def _clean_note(cls, v) -> str | None:
        return _clean(v if v is None else str(v), 2000)


class RegisterRequest(BaseModel):
    name: str = Field("My device", max_length=40)
    # Optional Sybil-hardening proof-of-work (M-02). The updated app.html ALWAYS
    # sends these after solving a signed /api/register-challenge; an older or offline
    # client omits them and the server fail-opens (no secret configured) or returns a
    # clear 400 asking it to update. Each is length-bounded to its known format: the
    # challenge is "<bucket>.<16-hex>", sig a 64-char hex sha256-HMAC, pow a short
    # decimal counter. They are structurally validated by the HMAC/PoW check, not
    # rendered, so a length cap is the only sanitization needed here.
    challenge: Optional[str] = Field(None, max_length=64)
    sig: Optional[str] = Field(None, max_length=64)
    pow: Optional[str] = Field(None, max_length=32)
    # Optional stable device fingerprint (the Android shell's one-way hash of ANDROID_ID).
    # When present, the server reuses this phone's existing device row instead of creating a
    # duplicate on reinstall/update/clear-data. The PWA and older clients omit it. It is a
    # hex digest, never the raw OS id; length-capped and only ever hashed, never rendered.
    fingerprint: Optional[str] = Field(None, max_length=128)


class RenameRequest(BaseModel):
    name: str = Field(..., max_length=40)


class FamilyCreateRequest(BaseModel):
    family_name: str = Field(..., max_length=40)


class FamilyJoinRequest(BaseModel):
    code: str = Field(..., max_length=12)


class FamilyBlockRequest(BaseModel):
    target: str = Field(..., max_length=MAX_SENDER)
    alert_id: Optional[str] = Field(None, max_length=64)


class AlertActionRequest(BaseModel):
    alert_id: str = Field(..., max_length=64)
