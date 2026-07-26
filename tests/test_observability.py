"""Structured logging, request IDs, and probes (Phase 9, BACKEND-05).

The load-bearing test here is the **canary**: analyze a genuinely scammy message through the real
route with logging captured, then assert that none of its text, its sender, or its preview appears
anywhere in the emitted log records. FraudSafe's whole promise is that message content stays private;
a log aggregator is exactly the place that promise quietly dies, so it is enforced rather than
intended (D-04 — content is never written, not redacted afterwards).

Also pinned:
  • request ids propagate to every log line for a request, are echoed on the response, and an
    inbound X-Request-Id is honored;
  • `hashed_id` never returns the raw id and is stable;
  • /healthz stays 200 even when the store is broken (liveness must not react to dependencies —
    otherwise a database blip restarts a healthy fleet) while /readyz goes 503.

No database or Redis required.

    py tests/test_observability.py
"""
from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-obs-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ.setdefault("FRAUDSAFE_RDAP_DISABLED", "1")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class _Capture(logging.Handler):
    """Collect formatted lines AND raw records so the canary can scan both."""

    def __init__(self, formatter):
        super().__init__()
        self.lines: list[str] = []
        self.setFormatter(formatter)

    def emit(self, record):
        try:
            self.lines.append(self.format(record))
        except Exception:                                 # noqa: BLE001
            self.lines.append(str(record.__dict__))


def _client():
    from fastapi.testclient import TestClient
    from backend import main
    return TestClient(main.app)


# ---- the canary --------------------------------------------------------------
def test_no_message_content_reaches_logs(fails: list[str]) -> None:
    from backend import logging_setup
    cap = _Capture(logging_setup.JsonFormatter())
    root = logging.getLogger()
    root.addHandler(cap)
    old_level = root.level
    root.setLevel(logging.DEBUG)                          # capture EVERYTHING, worst case for us
    secret_phrase = "zorbulax gift card redeem code"
    sender = "+972509998877"
    try:
        from backend.detection.orchestrator import analyze
        from backend.schema import AnalyzeRequest
        analyze(AnalyzeRequest(channel="text", sender=sender, content=(
            f"URGENT: your account is suspended. Buy a {secret_phrase} and send it within 24 hours.")))
    except Exception as e:                                # noqa: BLE001
        fails.append(f"setup: analyze() raised: {type(e).__name__}: {e}")
        return
    finally:
        root.removeHandler(cap)
        root.setLevel(old_level)

    blob = "\n".join(cap.lines)
    for needle, label in ((secret_phrase, "message content"),
                          ("zorbulax", "a distinctive content token"),
                          (sender, "the sender")):
        if needle in blob:
            fails.append(f"{label} ({needle!r}) appeared in logs — content must NEVER be logged")


def test_capture_harness_actually_sees_logs(fails: list[str]) -> None:
    """Non-vacuity: if the harness captured nothing, the canary above would pass trivially."""
    from backend import logging_setup
    cap = _Capture(logging_setup.JsonFormatter())
    root = logging.getLogger()
    root.addHandler(cap)
    try:
        logging.getLogger("fraudsafe.test").warning("canary harness self-check")
    finally:
        root.removeHandler(cap)
    if not cap.lines:
        fails.append("the log-capture harness recorded nothing — the canary test would be vacuous")
    elif "canary harness self-check" not in "\n".join(cap.lines):
        fails.append("the harness did not capture its own probe line")


# ---- structure + ids ---------------------------------------------------------
def test_lines_are_json_with_request_id(fails: list[str]) -> None:
    from backend import logging_setup
    cap = _Capture(logging_setup.JsonFormatter())
    root = logging.getLogger()
    root.addHandler(cap)
    old_level = root.level
    root.setLevel(logging.INFO)          # this suite may run before configure() sets the level
    try:
        logging_setup.set_request_id("req-xyz-123")
        logging.getLogger("fraudsafe.test").info("structured line", extra={"device": "dev-hash"})
    finally:
        root.removeHandler(cap)
        root.setLevel(old_level)
    if not cap.lines:
        fails.append("no line captured")
        return
    try:
        obj = json.loads(cap.lines[-1])
    except json.JSONDecodeError as e:
        fails.append(f"log line is not valid JSON: {e}")
        return
    for field in ("ts", "level", "logger", "msg", "request_id"):
        if field not in obj:
            fails.append(f"log line missing {field!r}")
    if obj.get("request_id") != "req-xyz-123":
        fails.append(f"request_id not carried onto the line: {obj.get('request_id')!r}")
    if obj.get("device") != "dev-hash":
        fails.append("explicit non-content extras must be emitted")


def test_hashed_id_never_returns_raw(fails: list[str]) -> None:
    from backend import logging_setup
    raw = "device-abc-123"
    h = logging_setup.hashed_id(raw)
    if raw in h:
        fails.append("hashed_id must never contain the raw id")
    if h != logging_setup.hashed_id(raw):
        fails.append("hashed_id must be stable for the same input")
    if logging_setup.hashed_id("other") == h:
        fails.append("different ids must hash differently")
    if logging_setup.hashed_id(None) != "-":
        fails.append("a missing id should render as '-'")


def test_request_id_round_trip(fails: list[str]) -> None:
    c = _client()
    r = c.get("/api/health")
    if not r.headers.get("X-Request-Id"):
        fails.append("responses must carry an X-Request-Id")
    r2 = c.get("/api/health", headers={"X-Request-Id": "inbound-trace-1"})
    if r2.headers.get("X-Request-Id") != "inbound-trace-1":
        fails.append("an inbound X-Request-Id must be honored (proxy traces must survive)")


# ---- probes ------------------------------------------------------------------
def test_liveness_is_independent_of_dependencies(fails: list[str]) -> None:
    """/healthz must stay 200 with a broken store; only /readyz reacts."""
    from backend import main
    c = _client()
    if c.get("/healthz").status_code != 200:
        fails.append("/healthz must be 200 on a healthy process")
    original = main._store_status
    try:
        main._store_status = lambda: "degraded"
        if c.get("/healthz").status_code != 200:
            fails.append("/healthz must STAY 200 when a dependency is down — a liveness probe that "
                         "fails on dependencies restarts a healthy fleet during an outage")
        r = c.get("/readyz")
        if r.status_code != 503:
            fails.append(f"/readyz must return 503 when the store is degraded, got {r.status_code}")
        elif "store_degraded" not in (r.json().get("reasons") or []):
            fails.append("/readyz should name the reason it is not ready")
    finally:
        main._store_status = original


def test_readyz_ok_when_healthy(fails: list[str]) -> None:
    c = _client()
    r = c.get("/readyz")
    if r.status_code != 200 or r.json().get("status") != "ready":
        fails.append(f"/readyz must be 200/ready on a healthy instance, got {r.status_code} {r.text[:80]}")


def test_probes_leak_no_configuration(fails: list[str]) -> None:
    c = _client()
    for path in ("/healthz", "/readyz"):
        body = c.get(path).text.lower()
        for leak in ("postgres", "redis", "password", "secret", "://"):
            if leak in body:
                fails.append(f"{path} leaked configuration detail ({leak!r})")


CHECKS = [
    ("no message content reaches logs", test_no_message_content_reaches_logs),
    ("capture harness is non-vacuous", test_capture_harness_actually_sees_logs),
    ("lines are JSON with request_id", test_lines_are_json_with_request_id),
    ("hashed_id never returns raw", test_hashed_id_never_returns_raw),
    ("request id round-trips", test_request_id_round_trip),
    ("liveness independent of deps", test_liveness_is_independent_of_dependencies),
    ("readyz ok when healthy", test_readyz_ok_when_healthy),
    ("probes leak no configuration", test_probes_leak_no_configuration),
]


def run() -> int:
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        try:
            check(fails)
        except Exception as e:                            # noqa: BLE001
            fails.append(f"{name}: {type(e).__name__}: {e}")
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    if fails:
        print(f"\n{len(fails)} issue(s):")
        for f in fails:
            print(f"  - {f}")
        return 1
    print(f"\nObservability invariants OK - {len(CHECKS)} checks "
          f"(content-free logs, request ids, liveness/readiness split)")
    return 0


def test_observability_suite():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
