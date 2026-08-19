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
# The fusion operating point + version stamps come from the compiled calibration
# source (same generated-import idiom as normalize.py's _generated.taxonomy).
from ._generated.calibration import CALIBRATION, RULESET_VERSION, MODEL_VERSION
# The fraud/spam family class (D-03) that gates should_alert comes from the same
# compiled SSOT the engine matches against (generated-import idiom, like above).
from ._generated.taxonomy import FAMILY_BY_ID
from .adaptive import MODEL as ADAPTIVE
from .conversation import TRACKER as CONVO
from .. import i18n

# The fusion operating point (danger_t / caution_t / critical_weight) is READ
# FROM the compiled calibration source above — no hand-tuned shadow constant
# lives in this module (Phase 2 D-03b, CALIB-01). Those three values were fitted
# against the labeled corpus and are versioned by RULESET_VERSION / MODEL_VERSION,
# which every Verdict is stamped with (CALIB-02, D-09). Re-fitting edits
# detection-data/calibration.yaml and recompiles; this module reads whatever the
# compiler emitted, so a fitted threshold means at serve time exactly what it
# meant when it was fit.


def cloud_ai_enabled() -> bool:
    """Privacy gate for the LLM tier. Sending a message to the cloud model is the
    only path that lets content leave the device, so it is OFF by default and must
    be explicitly opted into (FRAUDSAFE_CLOUD_AI=1) even when an API key is present.
    Keeps the code honest with the privacy promise: content stays on-device unless
    the operator turns cloud analysis on."""
    import os as _os
    return _os.environ.get("FRAUDSAFE_CLOUD_AI") == "1"


def _fuse_confidence(signals: list[Signal]) -> float:
    """Probabilistic OR over weighted signals (noisy-or). One strong signal is
    enough to escalate; many weak signals accumulate but saturate."""
    product = 1.0
    for s in signals:
        w = max(0.0, min(0.99, s.weight))
        product *= (1.0 - w)
    return round(1.0 - product, 3)


def _risk_level(conf: float) -> str:
    if conf >= CALIBRATION["danger_t"]:
        return "danger"
    if conf >= CALIBRATION["caution_t"]:
        return "caution"
    return "safe"


def _floor_ineligible_detectors() -> frozenset[str]:
    """Family detector ids whose lone hit must NOT floor the verdict (R3).

    Built from the compiled taxonomy so the rule is DATA, shared with the JS twin,
    and reviewable in one place. Derived once at import — the taxonomy is static.
    """
    from ._generated import taxonomy as _T
    fams = getattr(_T, "FAMILY_BY_ID", None) or {}
    return frozenset("taxonomy:" + fid for fid, f in fams.items()
                     if not f.get("floor_eligible", True))


_NO_FLOOR = _floor_ineligible_detectors()


def _critical_present(signals: list[Signal]) -> bool:
    """Is any single signal strong enough to floor the verdict at DANGER alone?

    Historically this was "any weight >= critical_weight", which read as a claim
    about STRENGTH but in practice granted the floor to 42 of 50 families — because
    base weights cluster above 0.37. That convicted on TOPIC: a legally-required
    debt-collector disclosure, an HMO's own name, a restaurant's "service charge".
    Four of the seven measured held-out false alarms were this, including both
    Hebrew ones.

    So strength is necessary and no longer sufficient: a family whose patterns match
    a subject rather than a demand is marked `floor_eligible: false` in the taxonomy
    and is skipped HERE ONLY. It keeps its weight, still fuses normally, and still
    reaches DANGER the moment a hook, rail or URL corroborates it. Non-family
    signals (rails, tactics, URL and sender heuristics) are unaffected — they are
    already evidence of an act rather than a topic.

    This changes eligibility for the floor, never the fitted operating point: the
    thresholds stay exactly where `tools/fit_calibration.py` put them (CALIB-01).
    """
    return max_floor_weight(signals) >= CALIBRATION["critical_weight"]


def max_floor_weight(signals: list[Signal]) -> float:
    """The strongest signal ELIGIBLE to floor the verdict, ignoring the rest.

    Public because it is a seam, for the same reason `score()` is: the offline
    calibration fitter and `tests/test_calibration.py` both have to reproduce the
    live risk level, and the moment they re-derive "is anything critical?" as a bare
    `max(weights) >= critical_weight` they are modelling an engine that no longer
    exists. That is fit/serve skew, and the drift gate caught exactly that when this
    rule was introduced. Returning a WEIGHT rather than a boolean keeps the threshold
    a free variable, so a caller can still ask the question at a different
    critical_weight than the fitted one.
    """
    return max((s.weight for s in signals if s.detector not in _NO_FLOOR), default=0.0)


def score(signals: list[Signal]) -> tuple[float, bool]:
    """The single fusion+critical-floor seam shared by the runtime verdict AND
    the offline fitter (tools/fit_calibration.py, 03-08). Returns the
    threshold-FREE pair (fused_confidence, critical_present): it applies NO
    danger/caution threshold, so a threshold fitted against this score means at
    serve time exactly what it meant when it was fit. Fit and serve MUST both
    call this rather than reimplement the noisy-OR fusion, or the two silently
    drift apart (fit/serve skew — 03-RESEARCH Pattern 1 / Pitfall 1). This is why
    _fuse_confidence stays private: score() is the public contract the fitter
    imports and calls."""
    return _fuse_confidence(signals), _critical_present(signals)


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


# Android 15+ hides sensitive notification content (verification codes especially) from the live
# listener, delivering only a placeholder string. Scoring that SAFE is dangerous — OTP social
# engineering is a top scam category — so return an honest caution instead of a false all-clear.
# Matched on the whitespace-normalized, lowercased content so it fires ONLY on the exact
# placeholder, never a real message that mentions "hidden". The eval harness never sends these
# strings, so the CI false-positive budget is untouched.
_REDACTED_PLACEHOLDERS = {
    "sensitive notification content hidden",
    "notification content hidden",
    "content hidden",
}


def _is_redacted_placeholder(text: str) -> bool:
    return " ".join((text or "").lower().split()) in _REDACTED_PLACEHOLDERS


def _redacted_verdict(req: AnalyzeRequest) -> Verdict:
    return Verdict(
        channel=req.channel, risk_level="caution", confidence=0.5,
        tactic="otp_redacted",
        plain_explanation=i18n.t("otp_redacted_explanation", req.lang),
        recommended_action=i18n.t("otp_redacted_action", req.lang),
        evidence=[i18n.t("otp_redacted_explanation", req.lang)],
        signals=[], decision_locus="on_device",
        model_versions={"engine": "2.0.0"},
        ruleset_version=RULESET_VERSION, model_version=MODEL_VERSION,
        should_alert=False,
        sender=req.sender, content_preview="",
        lang=req.lang,
    )


def analyze(req: AnalyzeRequest, observe: bool = True, device_id: str | None = None) -> Verdict:
    text = req.content or ""
    # Phone-redacted notification (Android 15+): never score a hidden message safe.
    if _is_redacted_placeholder(text):
        return _redacted_verdict(req)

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
    #
    # The whole cloud tier lives INSIDE cloud_ai_enabled() (D-08): the pure-offline
    # verdict path makes no Redis round-trip and never imports the governor/breaker
    # machinery. device_id is the SERVER-issued budget identity threaded from /api/analyze;
    # None (the eval harness + the review-suggestion analyze() calls) makes the governor
    # fail closed, so the tier stays inert and eval_harness stays byte-identical (Pitfall 6).
    adj = {"used": False}
    if cloud_ai_enabled():
        # metrics:analyzed is the escalation-rate DENOMINATOR (LLM-04, D-07): every
        # cloud-eligible analysis, best-effort INCR'd ONLY here. A call-time import + a
        # total try/except means a metrics write can NEVER raise or block the verdict
        # (D-08) — and there is no Redis touch at all when cloud is off.
        try:
            from .. import redis_client
            r = redis_client.get_redis()
            if r is not None:
                r.incr("metrics:analyzed")
        except Exception:
            pass
        if _should_escalate(engine_conf, result):
            # Swap the direct llm_intent.adjudicate for the governed wrapper (cache ->
            # budget -> breaker-wrapped call -> honest metrics, Plan 06-04). Everything
            # below the swap (fusion, the LLM-cannot-clear-a-critical floor, should_alert)
            # is UNCHANGED and also bounds a poisoned cache hit.
            from . import llm_governor
            adj = llm_governor.governed_adjudicate(text, req.channel, result, req.lang, device_id)
    used_llm = bool(adj.get("used"))
    if used_llm:
        signals += llm_intent.to_signals(adj, req.lang)

    confidence, critical = score(signals)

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
        confidence = max(confidence, CALIBRATION["danger_t"])

    # CALIB-04 structural guard (Phase 4 gap-closure): the compact-ML signal
    # `ml:scam_prob` may lift a message to CAUTION but must NEVER be the SOLE cause of a
    # DANGER verdict — a DANGER reason has to be rule-backed (evidence-grounding, GATE-03;
    # the ml signal carries empty evidence). If the verdict is DANGER, no critical rule
    # fired, and removing the ml signal drops the fused confidence below danger_t, then the
    # model alone tipped it — downgrade to CAUTION. This enforces the invariant
    # STRUCTURALLY for any model/input (stronger than the per-corpus cap fit, which a more
    # confident classifier can defeat on a single near-danger case), and it can only
    # DOWNGRADE severity, so it can never introduce a false positive. Skipped when the LLM
    # adjudicated (its confirmation governs that path; the ml-alone concern is moot).
    if level == "danger" and not critical and not used_llm:
        rules_conf, _ = score([s for s in signals if s.detector != "ml:scam_prob"])
        if rules_conf < CALIBRATION["danger_t"]:
            level = "caution"
            confidence = min(confidence, CALIBRATION["danger_t"] - 1e-6)  # strong CAUTION, not DANGER

    # Family: prefer a concrete family the LLM named, else the engine's.
    llm_family = adj.get("verdict_family") if used_llm else None
    if llm_family in (None, "other", "legitimate"):
        llm_family = None
    family = (llm_family or result.get("family")) if level != "safe" else None
    action_key = result.get("action")

    # Notification-alert decision (D-01/D-04): the SINGLE server-computed "interrupt
    # the human?" gate — SEPARATE from the safe/caution/danger risk_level. Push ONLY
    # a high-confidence, non-spam DANGER; a spam-tagged family (lottery_prize etc.)
    # or a caution/safe is still DETECTED but logged quietly. A None / LLM-named
    # family is not in the SSOT, so it defaults to "fraud" and CAN alert — only a
    # family explicitly tagged class: spam is silenced. The confidence clause reads
    # the fitted alert_floor from CALIBRATION (03.1-02); because every danger is
    # floored to >= danger_t and alert_floor <= danger_t, it is always true for a
    # danger, so the spam tag is the operative suppressor this milestone.
    fam_class = (FAMILY_BY_ID.get(family) or {}).get("class", "fraud")
    # 03.1-review HI-01 — spam-marketing vs advance-fee-fraud override: a spam-tagged
    # prize family (lottery_prize etc.) is normally push-muted, BUT an ADVANCE-FEE prize
    # DEMAND (pay a release fee, hand over bank/card/OTP details, ring a premium line to
    # "claim") is fraud a senior needs interrupted. The demand-gated engine signal
    # struct:prize_advance_fee (both a prize theme AND a claim demand present) overrides
    # the spam mute; a bare prize ANNOUNCEMENT never raises that signal, so genuine
    # marketing stays quiet. This is the whole spam-vs-fraud differentiation at the push.
    prize_advance_fee = any(s.detector == "struct:prize_advance_fee" for s in signals)
    should_alert = (level == "danger"
                    and (fam_class != "spam" or prize_advance_fee)
                    and confidence >= CALIBRATION["alert_floor"])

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
    #
    # observe=False is the read-only suggestion path (CR-01): the alert-feedback
    # review suggestion (D-14) must leave the shipping model untouched. Skipping
    # observe() at the SOURCE means no ambient learning runs, so there is nothing
    # to snapshot and restore — which eliminates the lost-update race the old
    # snapshot/restore had, where a concurrent request's legitimate observe()/
    # ingest() could be clobbered by this path's stale restore. The returned
    # Verdict is identical either way: observe() only mutates the model AFTER the
    # verdict is fully computed, never the verdict itself.
    if observe:
        try:
            ADAPTIVE.observe(text, level, confidence, family, device_id=device_id)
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
        # Calibration/ruleset provenance stamp (CALIB-02, D-09): deterministic for
        # identical input, rides into the audit log, never shown to users.
        ruleset_version=RULESET_VERSION,
        model_version=MODEL_VERSION,
        should_alert=should_alert,
        fraud_family=family,
        fraud_family_name=family_name,
        fraud_variant=family_variant,
        family_since=family_since,
        novelty=result.get("novelty", 0.0),
        sender=req.sender,
        content_preview=preview,
        lang=req.lang,           # persisted for a live EN/HE metric split (L2)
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
        # Blocklist path still carries the calibration/ruleset stamp (CALIB-02:
        # EVERY verdict is attributable), even though it applies no threshold.
        ruleset_version=RULESET_VERSION, model_version=MODEL_VERSION,
        # A known blocked attacker always alerts (D-04): the user/guardian already
        # decided this sender is a threat, so it is never quietly logged.
        should_alert=True,
        fraud_family="blocked_sender", fraud_family_name="Known blocked attacker",
        sender=req.sender,
        content_preview=(text[:140] + "…") if len(text) > 140 else text,
        lang=req.lang,           # persisted for a live EN/HE metric split (L2)
    )


def analyze_image(image_b64: str, media_type: str = "image/png", lang: str = "en",
                  device_id: str | None = None) -> Verdict:
    """Build a verdict from a screenshot / QR / photo using the vision layer.

    device_id is the SERVER-issued budget identity threaded from /api/analyze-image; it is passed straight
    into vision.analyze_image so the paid vision call is governed by the SAME per-device budget + circuit
    breaker + honest metrics as the text tier (Plan 06-06). None (the default) fails closed to offline. The
    vision critical-danger floor and scoring below are UNCHANGED."""
    signals, v_tactic, reason_en, reason_he, used_llm, extra = vision.analyze_image(image_b64, media_type, device_id=device_id)

    confidence, critical = score(signals)
    level = _risk_level(confidence)
    if level != "danger" and critical:
        level = "danger"
        confidence = max(confidence, CALIBRATION["danger_t"])

    # Same single-source alert rule as analyze() (D-04): a high-confidence,
    # non-spam DANGER pushes. The vision path resolves no SSOT fraud family
    # (v_tactic is a tactic, not a family id), so there is nothing to look up —
    # fam_class defaults to "fraud" and a high-confidence image DANGER alerts.
    fam_class = "fraud"
    should_alert = (level == "danger"
                    and fam_class != "spam"
                    and confidence >= CALIBRATION["alert_floor"])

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
        # Calibration/ruleset provenance stamp (CALIB-02, D-09) — the image path
        # is the third construction site; every verdict is attributable.
        ruleset_version=RULESET_VERSION, model_version=MODEL_VERSION,
        should_alert=should_alert,
        content_preview=f"[image · {extra.get('kind') or 'unknown'}]",
        lang=lang if lang in ("en", "he") else None,   # persisted for a live EN/HE metric split (L2)
    )
