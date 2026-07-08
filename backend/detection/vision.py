"""Image analysis via Claude vision (real AI) with a graceful fallback.

Handles the channels the rule/text engine can't: scam screenshots (a photo of a
text/email/website), QR codes, and AI-generated/deepfake imagery. When
ANTHROPIC_API_KEY is set the image is sent to a Claude vision model that returns
a structured scam assessment; otherwise we return a neutral "couldn't deep-scan"
signal so the product still responds.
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


def analyze_image(image_b64: str, media_type: str = "image/png"):
    """Returns (signals, tactic, reason_en, reason_he, used_llm, extra)."""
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

    # Strip a data URL prefix if present.
    if "," in image_b64 and image_b64.strip().startswith("data:"):
        media_type = image_b64.split(";")[0].split(":")[1]
        image_b64 = image_b64.split(",", 1)[1]

    try:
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
    except Exception:
        return [], None, None, None, False, {}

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
