"""Structured, content-free logging (Phase 9, BACKEND-05).

An operable fleet needs logs you can correlate. A scam-protection app needs logs that cannot betray
the people it protects. Those pull in opposite directions, and this module resolves them with one
rule:

    **Message content never enters a log. Not redacted afterwards — never written.**

Redaction-after-the-fact was rejected deliberately (D-04): it works until one pattern is missed, and
the first miss puts a real person's message in a log aggregator forever. So there is no "scrub the
sender out of this line" helper here. Callers log ids and outcomes; the content stays in the request
and in the encrypted store.

What a line carries:
  ts, level, logger, msg, request_id, plus whatever explicit non-content extras the caller passed.

Ids: `hashed_id()` returns a SHORT salted hash, using the SAME `security.secret_salt()` basis as the
k-anon community feed — so a device is correlatable ACROSS lines without the raw id ever appearing.
An empty salt still hashes (never returns the raw value); the pseudonym is simply guessable, which
matches how the feed treats an unsalted deployment.

Request ids: a `contextvars` slot set by the middleware in `backend/main.py`, so every line emitted
while handling a request carries the same id without threading it through call signatures. An
inbound `X-Request-Id` is honored (so a proxy's trace id survives), else one is generated, and it is
echoed back on the response.
"""
from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import os
import sys
import uuid

from . import security

_request_id: contextvars.ContextVar[str] = contextvars.ContextVar("fraudsafe_request_id", default="-")

# Standard LogRecord attributes — anything else the caller attached is an explicit extra worth
# emitting. Kept as a set so the formatter stays O(1) per field.
_STD = {
    "name", "msg", "args", "levelname", "levelno", "pathname", "filename", "module", "exc_info",
    "exc_text", "stack_info", "lineno", "funcName", "created", "msecs", "relativeCreated",
    "thread", "threadName", "processName", "process", "taskName", "asctime", "message",
}


def new_request_id() -> str:
    return uuid.uuid4().hex[:16]


def set_request_id(value: str) -> None:
    _request_id.set((value or "-")[:64])


def get_request_id() -> str:
    return _request_id.get()


def hashed_id(value: str | None) -> str:
    """A short, stable, one-way pseudonym for a device/family id — never the raw id.

    Correlatable across lines (same input -> same output for a given deployment secret) without
    putting an identifier that addresses a real person's data into a log.
    """
    if not value:
        return "-"
    return hashlib.sha256(
        (security.secret_salt() + "log:" + str(value)).encode("utf-8")).hexdigest()[:12]


class JsonFormatter(logging.Formatter):
    """One JSON object per line — greppable by hand, parseable by any log pipeline."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "request_id": getattr(record, "request_id", None) or get_request_id(),
        }
        for key, value in record.__dict__.items():
            if key not in _STD and key != "request_id":
                payload[key] = value                    # explicit, caller-chosen, non-content extras
        if record.exc_info:
            # Type and message only — a traceback can quote local variables, and a local in the
            # detection path may hold message text.
            exc_type, exc_value, _ = record.exc_info
            payload["error"] = f"{getattr(exc_type, '__name__', exc_type)}: {exc_value}"
        return json.dumps(payload, ensure_ascii=False, default=str)


_configured = False


def configure(force: bool = False) -> None:
    """Install the JSON formatter on the root logger. Idempotent.

    Level comes from FRAUDSAFE_LOG_LEVEL (default INFO). Structured output is opt-OUT via
    FRAUDSAFE_LOG_PLAIN=1 so a developer tailing a local run can keep human-readable lines.
    """
    global _configured
    if _configured and not force:
        return
    level = getattr(logging, (os.environ.get("FRAUDSAFE_LOG_LEVEL") or "INFO").strip().upper(),
                    logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    if (os.environ.get("FRAUDSAFE_LOG_PLAIN") or "").strip().lower() in ("1", "true", "yes", "on"):
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    else:
        handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(level)
    _configured = True
