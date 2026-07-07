"""Canonical data contracts for FraudSafe.

The verdict contract is stable across every channel and client. Clients render
it; they never reinterpret raw scores. Mirrors the structure defined in the
Technical Architecture doc (section 3.3).
"""
from __future__ import annotations

from enum import Enum
from typing import Literal, Optional
from datetime import datetime, timezone
import uuid

from pydantic import BaseModel, Field


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id() -> str:
    return uuid.uuid4().hex[:12]


Channel = Literal["text", "email", "url", "call", "social", "image"]
RiskLevel = Literal["safe", "caution", "danger"]
Lang = Literal["en", "he"]


class AnalyzeRequest(BaseModel):
    """Incoming content to be checked, plus context."""
    channel: Channel = "text"
    content: str = Field(..., description="Raw message/email body, or a URL.")
    sender: Optional[str] = Field(None, description="Phone number, email, or handle.")
    lang: Lang = "en"
    panic: bool = Field(False, description="Set when triggered from the panic button.")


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
    family_since: Optional[int] = None           # year this scam family first appeared
    novelty: float = 0.0                         # 0..1 how unfamiliar vs. known scams
    # Echoed context so the log is self-describing:
    sender: Optional[str] = None
    content_preview: str = ""


class LogEntry(BaseModel):
    verdict: Verdict
    user_action: Optional[str] = None       # "blocked" | "reported" | "marked_safe" | None


class BlockRequest(BaseModel):
    target: str                              # number / sender / url
    verdict_id: Optional[str] = None


class ReportRequest(BaseModel):
    target: str
    verdict_id: Optional[str] = None
    to_authority: bool = False
    content: Optional[str] = None             # the scam text, so the model can learn from it
    fraud_family: Optional[str] = None


class FeedbackRequest(BaseModel):
    verdict_id: str
    was_actually_fine: bool                  # the "this was fine" signal (active learning)
    content: Optional[str] = None            # the message text, to update learned weights


class RegisterRequest(BaseModel):
    name: str = "My device"


class RenameRequest(BaseModel):
    name: str


class FamilyCreateRequest(BaseModel):
    family_name: str


class FamilyJoinRequest(BaseModel):
    code: str


class FamilyBlockRequest(BaseModel):
    target: str
    alert_id: Optional[str] = None


class AlertActionRequest(BaseModel):
    alert_id: str
