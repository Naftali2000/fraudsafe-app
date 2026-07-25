---
quick_id: 260725-jn3
slug: fix-adaptive-url-indicator
date: 2026-07-25
status: complete
commit: aed7956
---

# Quick Task 260725-jn3 — Summary

## What changed

- **`backend/detection/adaptive.py` `_indicators()`** — the `u:` URL-host line now
  calls `url_intel._host(u)` (urlparse-based, validated, lowercased) and skips empty
  results, replacing `re.sub(r"^https?://", "", u.split("/")[0])`. Fixes the
  `u:https:` / `u:http:` scheme-junk collapse (P0-5 / D7-DEFER-1). Added a
  module-level `from . import url_intel` (leaf module — no import cycle: url_intel
  imports only `schema` + `_generated.taxonomy`).
- **`tests/test_adaptive_url_indicator.py`** (new, 6 cases, dual-entry `run()` +
  `test_*`, isolation seam mirroring `test_corroboration.py`): real host, no
  scheme-only indicator, bare `www.`, Hebrew-adjacent URL, distinct-hosts-don't-
  collapse, and a defense-in-depth check that no `u:` indicator carries a
  scheme/slash/query.

## Verification

| Gate | Result |
|------|--------|
| `test_adaptive_url_indicator.py` (new) | 6/6 ✅ |
| `test_corroboration.py` (uses `_indicators`) | 6/6 ✅ |
| `test_detection.py` | 96/96 ✅ |
| `test_verdict_quality.py` | ✅ (66 strings) |
| `eval_harness.py` | **PASS — byte-identical to baseline** (EN FPR 2.0% [5/252], HE FPR 2.9% [1/35], recall 100%/100%, flag 100%, red-team 96.4% [27/28], ML lift 69/99) |

The `eval_harness.py` file is unchanged; the numeric results are byte-identical
(`diff` empty) — the fix removes the bug without perturbing the FPR budget, because
the pristine-model eval never promoted the collapsed `u:https:` weight far enough to
change a verdict. Confirms the D7-DEFER-1 prediction ("pristine model → expected no
verdict change").

## Why it matters

Restores per-host adaptive URL learning (every https link no longer shares one
indicator) and closes a latent FPR vector where a single spammed link could raise
the shared `u:https:` weight enough to tag every later URL-bearing message.

## Follow-ups (unchanged, still open)

- **D7-DEFER-2** — `ingest_feedback` `was_fine=True` dampening branch still has no
  distinct-device gate (separate learning-design change; PoW raised per-device cost
  but didn't add the gate).
- The rest of the FraudSafe Opus Action Prompt backlog: store-layer P0s (P0-1/P0-2/
  P1-6/P1-10) to be folded into Phase 8 (Postgres); store-independent P0-3/P0-4/P0-6/
  P0-8 as future quick tasks.

## Commit

- `aed7956` — fix(adaptive): extract real URL host, never emit u:https: (P0-5 / D7-DEFER-1)
