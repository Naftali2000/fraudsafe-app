"""Risk-scoring orchestrator.

Fuses the outputs of every detector (URL intelligence, rule engine, LLM intent)
into one calibrated, explainable Verdict. Maps fused confidence + tactic to a
risk level, then selects a calm, localized plain-language explanation and a
single recommended action. Clients render this; they never see raw scores by
default.
"""
from __future__ import annotations

import os

from ..schema import AnalyzeRequest, Verdict, Signal
from . import llm_intent, vision, engine
from .adaptive import MODEL as ADAPTIVE
from .conversation import TRACKER as CONVO
from .. import i18n

# Confidence thresholds, tuned conservatively against a false-positive budget.
DANGER_T = 0.62
CAUTION_T = 0.30


def cloud_ai_enabled() -> bool:
    """Privacy gate for the LLM tier. Sending a message to the cloud model is the
    only path that lets content leave the device, so it is OFF by default and must
    be explicitly opted into (FRAUDSAFE_CLOUD_AI=1) even when an API key is present.
    Keeps the code honest with the privacy promise: content stays on-device unless
    the operator turns cloud analysis on."""
    import os as _os
    return _os.environ.get("FRAUDSAFE_CLOUD_AI") == "1"
# Any single signal at or above this weight is dangerous on its own (e.g. asking
# for a one-time code, a remote-access lure, extortion, or a spoofed domain), so
# the verdict is floored at "danger" regardless of how the scores fuse.
CRITICAL_WEIGHT = 0.40


def _fuse_confidence(signals: list[Signal]) -> float:
    """Probabilistic OR over weighted signals (noisy-or). One strong signal is
    enough to escalate; many weak signals accumulate but saturate."""
    product = 1.0
    for s in signals:
        w = max(0.0, min(0.99, s.weight))
        product *= (1.0 - w)
    return round(1.0 - product, 3)


def _risk_level(conf: float) -> str:
    if conf >= DANGER_T:
        return "danger"
    if conf >= CAUTION_T:
        return "caution"
    return "safe"


def _critical_present(signals: list[Signal]) -> bool:
    return any(s.weight >= CRITICAL_WEIGHT for s in signals)


def _should_escalate(engine_conf: float, result: dict) -> bool:
    """Hybrid policy: call the LLM only when the engine isn't confident enough on
    its own — the ambiguous middle band, novel wording, or an emerging-threat flag.
    Very-clear scams and very-clear benign messages skip the LLM to save cost/latency."""
    if os.environ.get("FRAUDSAFE_LLM_ALWAYS") == "1":
        return True
    if 0.22 <= engine_conf <= 0.80:
        return True
    if result.get("novelty", 0.0) >= 0.6 and (result.get("rails") or result.get("tactics")):
        return True
    if any(s.detector == "adaptive:emerging" for s in result.get("signals", [])):
        return True
    return False


def analyze(req: AnalyzeRequest) -> Verdict:
    text = req.content or ""

    # Layers 1–7: the state-of-the-art engine (taxonomy of ~35 fraud families
    # across 30 years, payment rails, social-engineering tactics, URL intel,
    # sender & structural cues, and the adaptive/learned + emerging-threat layer).
    result = engine.analyze(text, channel=req.channel, sender=req.sender,
                            lang=req.lang, adaptive=ADAPTIVE)
    signals: list[Signal] = list(result["signals"])

    # Multi-message layer: does this message + the sender's history form a
    # long-con arc (trust-building earlier, a money ask now)? Uses only detected
    # signals per message, never stored text.
    convo = CONVO.assess(req.sender, result.get("tactics"), result.get("family"),
                         result.get("rails"))
    if convo:
        signals.append(convo)
    CONVO.record(req.sender, result.get("tactics"), result.get("family"),
                 result.get("rails"), "pending")

    engine_conf = _fuse_confidence(signals)

    # Layer 8: LLM adjudication — only for the hard cases (hybrid escalation).
    adj = {"used": False}
    if cloud_ai_enabled() and _should_escalate(engine_conf, result):
        adj = llm_intent.adjudicate(text, req.channel, result, req.lang)
    used_llm = bool(adj.get("used"))
    if used_llm:
        signals += llm_intent.to_signals(adj, req.lang)

    confidence = _fuse_confidence(signals)
    critical = _critical_present(signals)

    # LLM fusion: it may raise the score (confirm) or lower it (clear a false
    # positive) — but it can NEVER clear a message carrying a critical signal
    # (one-time code, remote access, gift-card/crypto/wire, spoofed domain).
    if used_llm:
        like = float(adj.get("scam_likelihood", 0.0) or 0.0)
        if adj.get("is_scam") and like > confidence:
            confidence = like
        overturn = bool(adj.get("overturn_false_positive")) or (not adj.get("is_scam") and like <= 0.2)
        if overturn and not critical:
            confidence = min(confidence, 0.20)

    level = _risk_level(confidence)
    # Critical-signal danger floor: always wins, after every adjustment.
    if level != "danger" and critical:
        level = "danger"
        confidence = max(confidence, DANGER_T)

    # Family: prefer a concrete family the LLM named, else the engine's.
    llm_family = adj.get("verdict_family") if used_llm else None
    if llm_family in (None, "other", "legitimate"):
        llm_family = None
    family = (llm_family or result.get("family")) if level != "safe" else None
    action_key = result.get("action")

    evidence = []
    seen = set()
    for s in sorted(signals, key=lambda x: x.weight, reverse=True):
        line = s.text_he if req.lang == "he" and s.text_he else s.text_en
        if line and line not in seen:
            evidence.append(line)
            seen.add(line)

    if level == "safe":
        explanation = i18n.t("safe_explanation", req.lang)
        action = i18n.t("safe_action", req.lang)
    else:
        llm_reason = (adj.get("reason_he") if req.lang == "he" else adj.get("reason_en")) if used_llm else None
        explanation = llm_reason or (evidence[0] if evidence else i18n.t("generic_danger_explanation", req.lang))
        llm_action = (adj.get("action_he") if req.lang == "he" else adj.get("action_en")) if used_llm else None
        action = llm_action or i18n.action_for(action_key, level, req.lang)

    preview = (text[:140] + "…") if len(text) > 140 else text

    # Self-evolution: every reviewed message teaches the adaptive layer —
    # confident dangers reinforce indicators and campaign clusters, clear safes
    # grow the benign vocabulary. Guardrails live in AdaptiveModel.observe().
    try:
        ADAPTIVE.observe(text, level, confidence, family)
    except Exception:
        pass

    # Family metadata: the engine knows era/name for taxonomy families; an
    # LLM-named family outside the taxonomy gets a prettified label only.
    #
    # The variant (D-05) is gated on the SAME condition as the name and era, and
    # for a sharper reason: the engine's sub-campaign was matched against the
    # engine's family, so if the LLM overrode the family the variant now describes
    # something the verdict no longer claims. Reporting "kvish6_enforcement_pressure"
    # beside a family the LLM renamed would be a detail that reads as precision and
    # is simply stale.
    if family and family == result.get("family"):
        family_name, family_since = result.get("family_name"), result.get("family_era")
        family_variant = result.get("variant")
    elif family:
        family_name, family_since = family.replace("_", " ").title(), None
        family_variant = None
    else:
        family_name = family_since = family_variant = None

    return Verdict(
        channel=req.channel,
        risk_level=level,
        confidence=round(confidence, 3),
        tactic=family,
        plain_explanation=explanation,
        recommended_action=action,
        evidence=evidence if level != "safe" else [],
        signals=signals,
        decision_locus="cloud_escalated" if used_llm else "on_device",
        model_versions={
            "engine": "2.0.0",
            "taxonomy_families": str(engine.coverage()["families"]),
            **({"llm": adj.get("model", llm_intent.MODEL)} if used_llm else {}),
        },
        fraud_family=family,
        fraud_family_name=family_name,
        fraud_variant=family_variant,
        family_since=family_since,
        novelty=result.get("novelty", 0.0),
        sender=req.sender,
        content_preview=preview,
    )


def blocked_verdict(req: AnalyzeRequest, blocked_target: str) -> Verdict:
    """Instant danger verdict when the sender/link was already blocked by the
    user or their family guardian — no analysis needed, the attacker is known."""
    text = req.content or ""
    sig = Signal(detector="blocklist", weight=0.95,
                 text_en=f'Sender or link matches "{blocked_target}", blocked after a previous scam attempt.',
                 text_he=f'השולח או הקישור תואם ל-"{blocked_target}", שנחסם אחרי ניסיון הונאה קודם.')
    return Verdict(
        channel=req.channel, risk_level="danger", confidence=0.95,
        tactic="blocked_sender",
        plain_explanation=i18n.t("guardian_blocked_explanation", req.lang),
        recommended_action=i18n.t("guardian_blocked_action", req.lang),
        evidence=[sig.text_he if req.lang == "he" else sig.text_en],
        signals=[sig], decision_locus="on_device",
        model_versions={"engine": "2.0.0"},
        fraud_family="blocked_sender", fraud_family_name="Known blocked attacker",
        sender=req.sender,
        content_preview=(text[:140] + "…") if len(text) > 140 else text,
    )


def analyze_image(image_b64: str, media_type: str = "image/png", lang: str = "en") -> Verdict:
    """Build a verdict from a screenshot / QR / photo using the vision layer."""
    signals, v_tactic, reason_en, reason_he, used_llm, extra = vision.analyze_image(image_b64, media_type)

    confidence = _fuse_confidence(signals)
    level = _risk_level(confidence)
    if level != "danger" and any(s.weight >= CRITICAL_WEIGHT for s in signals):
        level = "danger"
        confidence = max(confidence, DANGER_T)

    evidence, seen = [], set()
    for s in sorted(signals, key=lambda x: x.weight, reverse=True):
        line = s.text_he if lang == "he" and s.text_he else s.text_en
        if line not in seen:
            evidence.append(line)
            seen.add(line)

    if level == "safe":
        explanation = i18n.t("safe_explanation", lang)
        action = i18n.t("safe_action", lang)
    else:
        explanation = (reason_he if lang == "he" else reason_en) or (evidence[0] if evidence else i18n.t("generic_danger_explanation", lang))
        action = i18n.action_for(v_tactic, level, lang)

    return Verdict(
        channel="image",
        risk_level=level,
        confidence=confidence,
        tactic=v_tactic or ("deepfake_media" if extra.get("deepfake_suspected") else None),
        plain_explanation=explanation,
        recommended_action=action,
        evidence=evidence if level != "safe" else [],
        signals=signals,
        decision_locus="cloud_escalated" if used_llm else "on_device",
        model_versions={"vision": vision.MODEL if used_llm else "basic"},
        content_preview=f"[image · {extra.get('kind') or 'unknown'}]",
    )
