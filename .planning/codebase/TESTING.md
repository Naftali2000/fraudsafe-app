# Testing Patterns

**Analysis date:** 2026-07-19

## Framework: dual-mode, pytest-optional

Tests are plain-Python `test_*` functions with bare `assert`s — **no pytest dependency required**. Each runnable file carries its own `__main__` runner that discovers `test_*` callables in `globals()`, prints `ok`/`FAIL` per test, and exits nonzero on failure:

- `py tests/test_detection.py` (standalone) or `py -m pytest tests/` — both work.
- CI runs the standalone form (`python tests/...`), not pytest. Keep new tests compatible with both: module-level functions, assertion messages on every assert, no fixtures.

## Suite Layout (`tests/`)

| File | Role |
|---|---|
| `tests/test_detection.py` | Regression tests: false positives that must stay fixed, true positives that must keep firing, plus security tests (encryption, tokens, prompt injection, family permissions). ~40 tests. |
| `tests/eval_harness.py` | Metric-budget gate over the labeled corpus. Fails CI if FPR > 4%, danger recall < 95% on critical families, flag recall < 85%, red-team < 90%, or any single critical family drops below 95%. Prints a full scoreboard. |
| `tests/corpus.py` | Labeled data: `SCAMS`, `BENIGN` (deliberately hard negatives — real OTPs, genuine bank alerts), `CRITICAL_FAMILIES` set, exported via `all_cases()`. Grow toward 500+ cases. |
| `tests/red_team.py` | Adversarial evasions (leetspeak, zero-width, homoglyph, spaced letters, RTL/bidi, QR payloads, Hebrew) + multi-turn pig-butchering arcs. Reported on its own budget line. |
| `tests/test_verdict_quality.py` | UX text gate: all user-facing English strings must be ≤ Grade 8 Flesch-Kincaid, contain no jargon (from a `JARGON` list), and recommended actions must be ≤ 25 words and imperative. Ship-blocking, not cosmetic. |

## Test Isolation Pattern (mandatory for new test files)

Set up the environment **before importing backend modules** (module-level, top of file):

```python
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)   # never make live LLM calls
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend... import ...   # noqa: E402
```

Also `sys.stdout.reconfigure(encoding="utf-8", errors="replace")` in `__main__` (Hebrew/Unicode output on Windows).

## Mocking Conventions

No mock library. Patterns used instead:

- **Monkeypatch module attributes, restore in `finally`:** e.g. `test_prompt_injection_wrapping` swaps `llm_intent._client` and `llm_intent._raw_call` with lambdas that capture the prompt, then restores originals. `_raw_call` exists specifically as this seam.
- **Swap module singletons:** `orchestrator.CONVO = ConversationTracker()` for a fresh conversation tracker, restored in `finally` (also done per-arc in the eval harness).
- **Instantiate fresh objects** instead of using globals where possible: `AdaptiveModel()`, `ConversationTracker()`.
- **Env-var save/restore** in `try/finally` for gates like `FRAUDSAFE_CLOUD_AI`.
- Determinism: everything runs offline; the LLM tier is disabled by removing the API key, so results are CI-safe and reproducible.

## Assertion Style

- Every assert carries a message explaining the product rule: `assert "payment:p2p_app" not in dets, "the English word 'bit' must not flag"`.
- Small local helpers reduce noise: `_detectors(text)`, `_url_intel_hits(url, needle)`.
- Both directions are always pinned: each fixed false positive gets a regression test; each true positive gets a "must keep firing" test.
- Expected-exception style: `try: ...; assert False, "must be rejected"; except PermissionError: pass`.

## CI (`.github/workflows/ci.yml`)

- Triggers: push to `master`/`main` and all PRs. Single job on `ubuntu-latest`, Python 3.12.
- Steps, all merge-blocking except the last:
  1. `python tests/test_detection.py` — detection + security regression
  2. `python tests/eval_harness.py` — precision/recall/FP budgets
  3. `python tests/test_verdict_quality.py` — verdict text quality
  4. `pip-audit -r requirements.txt || true` — CVE report only, does **not** fail the build yet

## Coverage Philosophy

No coverage tooling; coverage is behavioral, defined by the corpus + budgets. Quality gates are product metrics (FPR ≤ 4%, danger recall ≥ 95%) rather than line coverage. When adding a detection change: add corpus cases (scam *and* hard-negative benign), a regression test in `test_detection.py`, and red-team variants if the change concerns evasion. Frontend (`frontend/app.html`) and the Android shell have no automated tests.
