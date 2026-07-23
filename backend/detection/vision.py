"""Image analysis via Claude vision (real AI) with a graceful fallback.

Handles the channels the rule/text engine can't: scam screenshots (a photo of a
text/email/website), QR codes, and AI-generated/deepfake imagery. When
ANTHROPIC_API_KEY is set the image is sent to a Claude vision model that returns
a structured scam assessment; otherwise we return a neutral "couldn't deep-scan"
signal so the product still responds.

GOVERNANCE (Plan 06-06): this is the SECOND paid Anthropic door. When cloud
analysis is on, the call is routed through llm_governor.governed_vision so it is
bounded by the SAME per-device daily budget (shared with the text tier), its own
'llm-vision' circuit breaker, an image-content cache, and honest cost/escalation
metrics — a cloud-on image flood can no longer run away on cost. The paid call is
isolated in the RAISING seam _raw_vision_call() so the breaker/governor SEE its
failures (mirrors llm_intent._raw_call); this module still never blocks or raises.
"""
from __future__ import annotations

import base64
import json
import os

from ..schema import Signal
from .llm_intent import _client

MODEL = os.environ.get("FRAUDSAFE_VISION_MODEL", os.environ.get("FRAUDSAFE_MODEL", "claude-haiku-4-5-20251001"))

SYSTEM = """You are the image-analysis layer of FraudSafe, an anti-scam guardian.
You are shown ONE image that a person received or screenshotted: it may be a screenshot
of a text/email/website, a QR code, or an AI-generated/deepfake photo. Judge how likely it
is part of a scam targeting an ordinary, possibly vulnerable person.

Return ONLY a compact JSON object, no prose:
{
  "scam_likelihood": 0.0,          // 0..1
  "kind": "screenshot|qr|photo|other",
  "tactic": "string|null",         // e.g. impersonation:bank, payment_redirection, deepfake_media, quishing, urgency, or null
  "reason_en": "one short, calm, plain-language sentence",
  "reason_he": "the same sentence in Hebrew",
  "evidence_en": ["short plain-language signal", "..."],   // 1-3 items
  "deepfake_suspected": false
}
Be calibrated: ordinary, benign images should score low. Never output anything except the JSON."""


def _raw_vision_call(client, image_b64: str, media_type: str = "image/png") -> tuple[dict, int | None, int | None]:
    """Isolated vision API call (mock THIS in tests). Returns (assessment_dict, input_tokens, output_tokens)
    so the governor can price the call (LLM-04). This is the single RAISING seam the 'llm-vision' circuit
    breaker wraps — it must surface API/JSON errors, never swallow them (mirrors llm_intent._raw_call), so
    the breaker learns of a failing API and the governor can fail closed."""
    msg = client.messages.create(
        model=MODEL,
        max_tokens=500,
        system=SYSTEM,
        messages=[{
            "role": "user",
            "content": [
                {"type": "image", "source": {"type": "base64", "media_type": media_type, "data": image_b64}},
                {"type": "text", "text": "Analyze this image for scam indicators."},
            ],
        }],
    )
    raw = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text").strip()
    if raw.startswith("```"):
        raw = raw.strip("`")
        raw = raw[raw.find("{"):]
    data = json.loads(raw[raw.find("{"): raw.rfind("}") + 1])
    return data, msg.usage.input_tokens, msg.usage.output_tokens


def _signals_from_assessment(data: dict):
    """Build the (signals, tactic, reason_en, reason_he, used_llm=True, extra) tuple from a parsed vision
    assessment dict. Shared by the governed path and the governor-absent direct fallback so both produce
    identical signals. The weights/strings are unchanged from the original inline builder."""
    likelihood = float(data.get("scam_likelihood", 0.0) or 0.0)
    tactic = data.get("tactic") or None
    reason_en = data.get("reason_en") or None
    reason_he = data.get("reason_he") or None
    evidence = data.get("evidence_en") or []
    extra = {"kind": data.get("kind"), "deepfake_suspected": bool(data.get("deepfake_suspected"))}

    signals: list[Signal] = []
    if likelihood > 0:
        signals.append(Signal(
            detector="vision", weight=max(0.0, min(1.0, likelihood)),
            text_en=reason_en or "AI image analysis flagged this as likely fraudulent.",
            text_he=reason_he or "ניתוח תמונה של ה-AI סימן זאת כחשוד כהונאה.",
        ))
    if extra["deepfake_suspected"]:
        signals.append(Signal(
            detector="vision", weight=0.5,
            text_en="Signs this image may be AI-generated or manipulated (possible deepfake).",
            text_he="סימנים לכך שהתמונה עשויה להיות מיוצרת או נערכת על ידי AI (זיוף עמוק אפשרי).",
        ))
    for ev in evidence[:3]:
        if isinstance(ev, str) and ev.strip():
            signals.append(Signal(detector="vision", weight=0.0, text_en=ev.strip(), text_he=ev.strip()))

    return signals, tactic, reason_en, reason_he, True, extra


def analyze_image(image_b64: str, media_type: str = "image/png", device_id: str | None = None):
    """Returns (signals, tactic, reason_en, reason_he, used_llm, extra).

    device_id is the SERVER-issued budget identity threaded from /api/analyze-image (LLM-02): it puts this
    second paid Anthropic door under the SAME per-device budget + circuit breaker + honest metrics as the
    text tier. A None device_id (never possible from that authed route, but the default) fails closed to the
    offline neutral signal."""
    # Same privacy gate as the text LLM tier: the image only leaves the device
    # when cloud analysis is explicitly enabled (FRAUDSAFE_CLOUD_AI=1).
    cloud = os.environ.get("FRAUDSAFE_CLOUD_AI") == "1"
    client = _client() if cloud else None
    if client is None or not image_b64:
        sig = [Signal(
            detector="vision", weight=0.30,
            text_en="Couldn't deep-scan this image (AI layer is off). Treat unexpected images with care and verify the sender.",
            text_he="לא ניתן לסרוק את התמונה לעומק (שכבת ה-AI כבויה). התייחס בזהירות לתמונות לא צפויות ואמת את השולח.",
        )]
        return sig, None, None, None, False, {}

    # Strip a data URL prefix if present (do this BEFORE the governor so the cache key hashes the raw
    # image bytes, and an identical image with/without the data-URL prefix collapses to one key).
    if "," in image_b64 and image_b64.strip().startswith("data:"):
        media_type = image_b64.split(";")[0].split(":")[1]
        image_b64 = image_b64.split(",", 1)[1]

    # Route the paid vision call through the governor (cache -> shared per-device budget -> 'llm-vision'
    # circuit breaker -> honest cost/metrics), mirroring the text tier. Call-time guarded import (a
    # module-level import would risk a cycle: llm_governor binds this vision module for its prompt version).
    # The guard covers ONLY the import/attribute lookup, not the invocation (WR-01), so a real error INSIDE
    # a present governed_vision is NOT misread as 'governor absent' and retried with a second, un-governed,
    # billed call. governed_vision is TOTAL: it returns the assessment dict on a real/cached call, or None on
    # EVERY fail-closed exit (device_id None, Redis down, over budget, breaker open, timeout, any error), and
    # it NEVER raises into us.
    try:
        from . import llm_governor
        governed = llm_governor.governed_vision
    except (ImportError, AttributeError):
        governed = None

    if governed is not None:
        try:
            data = governed(image_b64, media_type, device_id)
        except Exception:
            data = None
    else:
        # Governor module absent (a degraded install): fall back to a single direct, un-governed call,
        # still swallowing any error to the neutral fallback so we never raise or hang.
        try:
            data, _in_tok, _out_tok = _raw_vision_call(client, image_b64, media_type)
        except Exception:
            data = None

    if not data:
        # Every degraded / failed / over-budget / no-identity path returns the neutral "couldn't deep-scan"
        # result (used_llm=False) so the verdict falls to the offline signals exactly as a bare API failure
        # did before this tier was governed.
        return [], None, None, None, False, {}

    return _signals_from_assessment(data)
