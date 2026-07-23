"""Hardened LLM-call-seam tests — the LLM-03 / LLM-04 behaviors (Phase 6).

Proves the load-bearing properties of the hardened seam in
`backend/detection/llm_intent.py` directly, so a regression is a red build
independent of the eval harness. Every test drives the ISOLATED seams —
`_client`, `_raw_call`, `adjudicate` (and the `anthropic` module the client is
built from) — so NO real network and NO real Anthropic call ever run (the
sanctioned `_raw_call` mock-seam idiom, CLAUDE.md Naming). Each test saves the
original module attributes and restores them in a `finally`, so state never
leaks between cases:

  (1) HARD-TIMED CLIENT        — `_client()` builds the Anthropic client with
                                `timeout=3.0` AND `max_retries=0` (D-05, Pitfall 2):
                                the SDK default 10-min/2-retry blow-up would hang
                                the never-block live verdict.
  (2) USAGE-RETURNING CALL     — `_raw_call` returns the (text, input_tokens,
                                output_tokens) tuple so the governor can price the
                                call (LLM-04).
  (3) ADJUDICATE EXPOSES USAGE — `adjudicate` surfaces the token counts as
                                `adj["usage"]` alongside `used`/`model` (LLM-04).
  (4) BARE-STRING TOLERANCE    — a legacy bare-string `_raw_call` return (the shape
                                `test_prompt_injection_wrapping` still mocks) yields
                                `used=True` with an honest-unknown usage (never crashes).
  (5) DEGRADES WITHOUT BREAKER — with the swappable breaker hook
                                (`llm_governor._call_breakered`, created in a later
                                plan) absent, `adjudicate` degrades to a direct
                                `_raw_call` and still returns `used=True`.

Run:  py tests/test_llm_intent_hardening.py   (or via pytest)
"""
from __future__ import annotations

import os
import sys
import tempfile
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Throwaway data dir + no cloud key — the sanctioned test-isolation seam (importing the
# detection package loads the adaptive model). llm_intent itself never writes, but keeping
# the import offline-deterministic mirrors test_rdap_intel.py.
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-llm-int-"))
os.environ.pop("ANTHROPIC_API_KEY", None)

from backend.detection import llm_intent as li  # noqa: E402

# The engine read handed to adjudicate — a minimal, deterministic context (nothing
# recognised, no rails) so `_pick_model` stays on the fast model and no network is needed.
_ENGINE = {"family": None, "tactics": [], "rails": []}
_JSON = '{"is_scam": true, "scam_likelihood": 0.9, "verdict_family": "other"}'


def test_client_hard_timeout_no_retries():
    """(1) `_client()` must construct the Anthropic client with `timeout=3.0` AND
    `max_retries=0` — a single ~3s attempt, no SDK-default 10-min/2-retry blow-up that
    would hang the never-block live verdict (D-05, Pitfall 2)."""
    recorded: dict = {}

    class _FakeAnthropic:
        def __init__(self, **kwargs):
            recorded.update(kwargs)

    fake_mod = types.ModuleType("anthropic")
    fake_mod.Anthropic = _FakeAnthropic

    orig_mod = sys.modules.get("anthropic")
    orig_cache = li._client_cache
    orig_key = os.environ.get("ANTHROPIC_API_KEY")
    try:
        sys.modules["anthropic"] = fake_mod          # `import anthropic` inside _client() picks this up
        li._client_cache = None                       # force a rebuild
        os.environ["ANTHROPIC_API_KEY"] = "sk-test-fake"
        client = li._client()
        assert client is not None, "a present key + importable SDK must yield a client, got None"
        assert recorded.get("timeout") == 3.0, \
            f"client must be built with timeout=3.0 (D-05), got timeout={recorded.get('timeout')!r}"
        assert recorded.get("max_retries") == 0, \
            f"client must be built with max_retries=0 (Pitfall 2), got max_retries={recorded.get('max_retries')!r}"
    finally:
        li._client_cache = orig_cache
        if orig_mod is not None:
            sys.modules["anthropic"] = orig_mod
        else:
            sys.modules.pop("anthropic", None)
        if orig_key is None:
            os.environ.pop("ANTHROPIC_API_KEY", None)
        else:
            os.environ["ANTHROPIC_API_KEY"] = orig_key


def test_raw_call_returns_usage():
    """(2) `_raw_call` must return the (text, input_tokens, output_tokens) tuple so the
    governor can compute real cost (LLM-04)."""

    class _Block:
        type = "text"
        text = "hello world"

    class _Usage:
        input_tokens = 123
        output_tokens = 45

    class _Msg:
        content = [_Block()]
        usage = _Usage()

    class _FakeMessages:
        def create(self, **kwargs):
            return _Msg()

    class _FakeClient:
        def __init__(self):
            self.messages = _FakeMessages()

    result = li._raw_call(_FakeClient(), "claude-haiku-4-5-20251001", "the prompt")
    assert result == ("hello world", 123, 45), \
        f"_raw_call must return (text, input_tokens, output_tokens), got {result!r}"


def test_adjudicate_exposes_usage():
    """(3) `adjudicate` must surface real token usage as adj['usage'] alongside used/model
    when `_raw_call` returns the (text, in_tok, out_tok) tuple (LLM-04)."""
    orig_client, orig_raw = li._client, li._raw_call
    try:
        li._client = lambda: object()
        li._raw_call = lambda client, model, prompt: (_JSON, 100, 20)
        adj = li.adjudicate("a plausibly scammy message", "text", _ENGINE)
        assert adj.get("used") is True, f"adjudicate must mark used=True on a parsed verdict, got {adj!r}"
        assert adj.get("usage") == {"input_tokens": 100, "output_tokens": 20}, \
            f"adjudicate must expose the token usage so the governor can price it, got {adj.get('usage')!r}"
    finally:
        li._client, li._raw_call = orig_client, orig_raw


def test_adjudicate_tolerates_bare_string():
    """(4) A legacy bare-STRING `_raw_call` return (the exact shape
    test_prompt_injection_wrapping mocks) must still yield used=True with an honest-unknown
    usage (None token counts) — the seam never crashes on the old return shape."""
    orig_client, orig_raw = li._client, li._raw_call
    try:
        li._client = lambda: object()
        li._raw_call = lambda client, model, prompt: _JSON     # BARE STRING, no usage
        adj = li.adjudicate("a plausibly scammy message", "text", _ENGINE)
        assert adj.get("used") is True, \
            f"adjudicate must still work with a bare-string _raw_call return, got {adj!r}"
        usage = adj.get("usage")
        assert usage is None or (usage.get("input_tokens") is None and usage.get("output_tokens") is None), \
            f"a bare-string return must yield honest-unknown usage (None counts), got {usage!r}"
    finally:
        li._client, li._raw_call = orig_client, orig_raw


def test_adjudicate_degrades_without_breaker():
    """(5) With the optional breaker hook (llm_governor._call_breakered) NOT importable,
    `adjudicate` must degrade to a direct `_raw_call` and still return used=True. The hook
    is created in a later plan (06-04); we deterministically block its guarded call-time
    import here so this stays a valid graceful-degradation guard even after that lands."""
    import backend.detection as pkg

    orig_client, orig_raw = li._client, li._raw_call
    calls: list[str] = []

    def fake_call(client, model, prompt):
        calls.append(model)
        return (_JSON, 10, 5)

    # Block `from . import llm_governor`: None in sys.modules makes the import raise
    # ImportError, and we also hide any already-bound package attribute so the guarded
    # import genuinely fails (both restored in finally).
    sentinel = object()
    had_attr = hasattr(pkg, "llm_governor")
    saved_attr = getattr(pkg, "llm_governor", sentinel)
    saved_mod = sys.modules.get("backend.detection.llm_governor", sentinel)
    try:
        if had_attr:
            delattr(pkg, "llm_governor")
        sys.modules["backend.detection.llm_governor"] = None
        li._client = lambda: object()
        li._raw_call = fake_call
        adj = li.adjudicate("a plausibly scammy message", "text", _ENGINE)
        assert calls, "adjudicate must fall back to _raw_call when the breaker hook is absent"
        assert adj.get("used") is True, f"adjudicate must degrade gracefully to used=True, got {adj!r}"
    finally:
        li._client, li._raw_call = orig_client, orig_raw
        if saved_mod is sentinel:
            sys.modules.pop("backend.detection.llm_governor", None)
        else:
            sys.modules["backend.detection.llm_governor"] = saved_mod
        if had_attr:
            setattr(pkg, "llm_governor", saved_attr)
        elif hasattr(pkg, "llm_governor"):
            delattr(pkg, "llm_governor")


def test_adjudicate_no_duplicate_call_on_hook_error():
    """(6) WR-01: an error raised INSIDE a PRESENT breaker hook (_call_breakered) must propagate to
    adjudicate's outer handler and degrade to {"used": False} — it must NOT be misattributed to 'hook
    absent' and retried with a SECOND, un-breakered, un-budgeted, billed _raw_call. The old broad
    `except (ImportError, AttributeError)` wrapped the invocation, so an AttributeError bubbling out of
    a present hook silently issued a duplicate paid call and bypassed the circuit breaker."""
    from backend.detection import llm_governor as gov

    orig_client, orig_raw = li._client, li._raw_call
    orig_breakered = gov._call_breakered
    calls = {"raw": 0, "hook": 0}

    def boom_hook(client, model, prompt):
        calls["hook"] += 1
        raise AttributeError("simulated error surfacing from deep inside _raw_call")

    def count_raw(client, model, prompt):
        calls["raw"] += 1
        return (_JSON, 10, 5)

    try:
        li._client = lambda: object()
        li._raw_call = count_raw
        gov._call_breakered = boom_hook               # a PRESENT hook that raises AttributeError
        adj = li.adjudicate("a plausibly scammy message", "text", _ENGINE)
        assert adj == {"used": False}, f"an error inside a present hook must degrade to offline, got {adj!r}"
        assert calls["hook"] == 1, f"the present hook must be invoked exactly once, got {calls['hook']}"
        assert calls["raw"] == 0, \
            f"there must be NO fallback _raw_call after a present hook raised (no duplicate billed call), got {calls['raw']}"
    finally:
        li._client, li._raw_call = orig_client, orig_raw
        gov._call_breakered = orig_breakered


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    failed = 0
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    for name, fn in tests:
        try:
            fn()
            print(f"  ok    {name}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL  {name}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
