# Phase 4: Compact ML Signal - Pattern Map

**Mapped:** 2026-07-21
**Files analyzed:** 12 (2 new code, 1 new test, 1 new binary artifact, 8 modified)
**Analogs found:** 12 / 12 (every new/modified file has a concrete in-repo analog)

> Consumed by `gsd-planner`. Every excerpt below is a real, current line range in this
> repo — copy the *pattern*, not the literal text. The single most load-bearing analog
> for the whole phase is the **fitted-cap import-time assert** in `engine.py:292-299`
> (`struct:prize_call_to_claim`): a sub-critical, corroborating, colon-namespaced signal
> whose weight is asserted `< CALIBRATION["critical_weight"]` at import. `ml:scam_prob` is
> the same shape.

---

## File Classification

| New/Modified File | Role | Data Flow | Closest Analog | Match Quality |
|-------------------|------|-----------|----------------|---------------|
| `backend/detection/ml_signal.py` **(NEW)** | detector / signal producer | transform (text → float → bounded `Signal`), request-response | `backend/detection/url_intel.py` (+ `adaptive.MODEL` singleton) | role-match (offline, no-network signal producer w/ graceful `[]` return) |
| `tools/train_ml_signal.py` **(NEW)** | build-time tool / trainer | batch (corpus → fitted head → ONNX artifact + fitted cap into `calibration.yaml`) | `tools/fit_calibration.py` | role-match (fitted / versioned / drift-gated / deterministic-emit / fail-closed) |
| `backend/detection/_models/ml_signal.int8.onnx` **(NEW)** | durable model artifact (binary) | n/a (bundled, read-once) | *no analog* — see No Analog Found | none |
| `backend/detection/engine.py` **(MOD)** | detector orchestration | request-response | itself — insert after `_damp_false_positives` (line 696); mirror the `signals += …` + `Signal(detector="ns:…")` idiom | exact (self) |
| `backend/detection/orchestrator.py` **(VERIFY / likely no-op)** | fusion orchestrator | request-response | itself — `score()` already floors DANGER only at `>= critical_weight`; `MODEL_VERSION` already stamps | exact (self) |
| `detection-data/calibration.yaml` **(MOD)** | fitted SSOT (config data) | n/a | itself — the `fitted:` block (lines 37-41) | exact (self) |
| `backend/detection/_generated/calibration.py` **(MOD, regenerated)** | generated config | n/a | itself — the `CALIBRATION` dict + `MODEL_VERSION` | exact (self, recompiled) |
| `tools/compile_detection.py` **(MOD)** | SSOT compiler | transform | itself — `emit_calibration()` (lines 1197-1236) | exact (self) |
| `detection-data/schema/calibration.schema.json` **(MOD)** | schema contract | n/a | itself — the `fitted` properties block (lines 15-25) | exact (self) |
| `tests/eval_harness.py` **(MOD)** | eval gate (test) | batch | itself — `run()` accounting loop + the `orchestrator.CONVO` swap idiom (lines 155-165) | exact (self) |
| `tests/test_ml_signal.py` **(NEW)** | unit test | request-response | `tests/test_detection.py` (plain-`assert` idiom) + `tests/test_verdict_quality.py` (isolation seam + evidence-grounding) | role-match |
| `requirements.txt` **(MOD)** | dependency manifest | n/a | itself — the two-tier runtime-vs-build split (lines 1-27) | exact (self) |

---

## Pattern Assignments

### `backend/detection/ml_signal.py` (NEW — detector / signal producer)

**Primary analog:** `backend/detection/url_intel.py` — the existing *offline, no-network,
namespaced-signal producer that degrades to `[]`*. Secondary analog for the load-once
runtime object: `adaptive.MODEL` / `conversation.TRACKER` (module-level UPPER_CASE
singletons, imported in `orchestrator.py:21-22`).

**Module header + import idiom** — copy `url_intel.py:1-15` shape (rich "why" docstring, then `from __future__`, then `from ..schema import Signal`):
```python
"""URL & domain intelligence (heuristic layer).

Transparent, offline checks that need no network or API key: ...
These are deliberately explainable: every finding becomes a human-readable Signal ...
"""
from __future__ import annotations
import re
from urllib.parse import urlparse
from ..schema import Signal
```
> DIVERGENCE from the analog: url_intel's docstring promises "every finding becomes a
> human-readable Signal". `ml:scam_prob` is the deliberate opposite — it emits **empty**
> `text_en`/`text_he` (GATE-03). Say so in the docstring; do not copy the "explainable
> evidence" claim.

**Fitted-cap import-time assert** — this is the phase's keystone pattern. Copy `engine.py:292-299` EXACTLY in shape:
```python
# engine.py:292-299 — the pattern ml_signal.py must mirror for _ML_CAP
_PRIZE_CALL_TO_CLAIM_WEIGHT = 0.33
assert _PRIZE_CALL_TO_CLAIM_WEIGHT < CALIBRATION["critical_weight"], \
    "struct:prize_call_to_claim must stay below the critical floor (a corroborating flag, not a critical family)"
```
For ml_signal.py (reads the fitted cap from the compiled SSOT, per AI-SPEC §3):
```python
from ._generated.calibration import CALIBRATION
_ML_CAP    = CALIBRATION["ml_cap"]
_ML_WEIGHT = CALIBRATION["ml_weight"]
assert _ML_CAP < CALIBRATION["critical_weight"], \
    "ml:scam_prob must stay below the critical floor (CALIB-04: no model-alone DANGER)"
```
The `from ._generated.calibration import CALIBRATION` line copies `engine.py:39`.

**Graceful-degradation → sentinel `[]`** — copy the guard-clause-returns-`[]` idiom from `url_intel.py:118-122` and `327-334` (return an empty `list[Signal]` on any "not valid / not present"; NEVER raise):
```python
# url_intel.py:118-122
def analyze_url(url: str) -> list[Signal]:
    signals: list[Signal] = []
    host = _host(url)
    if not host:
        return signals
```
CONVENTIONS.md line 124 codifies this: "Sentinel returns (`None` / empty list) rather
than exceptions." The AI-SPEC §3 `scam_prob()`/`signal()` bodies already follow it
(`try/except Exception: return None` → caller returns `[]`).

**Load-once module singleton** — the `_session()` lazy singleton in AI-SPEC §3 is the
runtime analog of `adaptive.MODEL` (loaded once at import, never per request). CONVENTIONS.md
line 104: module singletons are UPPER_CASE (`MODEL`, `TRACKER`, `LIMITER`, `CONVO`). Match
that naming if you promote the session to a module global.

**Robust artifact path (fix the AI-SPEC's fragile literal):** AI-SPEC §3 hard-codes
`"backend/detection/_models/ml_signal.int8.onnx"` — that is CWD-relative and breaks under
`uvicorn`/pytest/Render. Use the package-relative idiom the repo uses for locating its own
files (`Path(__file__).resolve().parent`, as in `eval_harness.py:24`, `fit_calibration.py:86`):
```python
from pathlib import Path
_MODEL_PATH = Path(__file__).resolve().parent / "_models" / "ml_signal.int8.onnx"
```

**Signal construction** — copy the colon-namespaced `Signal(...)` idiom from `engine.py:636-637` / `url_intel.py:130-134`, but with EMPTY evidence text:
```python
# shape from engine.py:636-637 — detector is a colon-namespaced string
signals.append(Signal(detector="payment:" + name, weight=_RAIL_WEIGHT[name],
                      text_en=en, text_he=he))
```
ML variant (empty evidence, GATE-03 — see Shared Patterns §Evidence-Grounding):
```python
return [Signal(detector="ml:scam_prob", weight=round(w, 3), text_en="", text_he="")]
```

**One-call aggregator for the engine** — copy `url_intel.il_signals()` (`url_intel.py:364-366`): a single public entry the engine calls once.

---

### `tools/train_ml_signal.py` (NEW — build-time trainer)

**Analog:** `tools/fit_calibration.py` — the fitted / versioned / drift-gated / deterministic
tool that emits into `detection-data/calibration.yaml`. This is a near-exact structural
template; the ML internals (embed → LogReg → CalibratedClassifierCV → ONNX → int8) are the
only genuinely new part (AI-SPEC §3-4 already specify them).

**Engine-isolation + determinism preamble** — copy `fit_calibration.py:78-95` verbatim in spirit (fresh data dir, pop API key, `sys.path` insert, UTF-8 reconfigure):
```python
# fit_calibration.py:78-95
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-fit-")
os.environ.pop("ANTHROPIC_API_KEY", None)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from backend.schema import AnalyzeRequest
from backend.detection.orchestrator import analyze, score      # the shared seam
from tools.campaign_split import campaigns, split, DEFAULT_SEED
from tests.corpus import all_cases, CRITICAL_FAMILIES
```
Use `tools/train_ml_signal.py` as prefix; reuse `campaign_split.campaigns/split` +
`DEFAULT_SEED` so external data is trained on but the **leakage-safe campaign/time/novelty
holdout is preserved** (D-02) — `run_fit()` at `fit_calibration.py:520-530` shows the exact
`split(...)["fit"]` vs `time_holdout + novelty_holdout` partition to reuse.

**The budget as a governing invariant, NEVER loosened** — copy `fit_calibration.py:97-101`:
```python
MAX_FPR = 0.04              # a false alarm costs a senior's trust as much as a miss
MIN_CRIT_RECALL = 0.95
LANGS = ("en", "he")
```

**Version constant that feeds MODEL_VERSION** — copy `fit_calibration.py:105-106`:
```python
FIT_DATE = "2026-07-21"     # authored constant, NOT a runtime timestamp (Pitfall 2)
CAL_VERSION = 3             # bump on every re-fit -> feeds MODEL_VERSION (D-09)
```
The ML re-fit must **bump the `version:` integer** in calibration.yaml (drives MODEL_VERSION,
CALIB-02) — either here or in fit_calibration.py, whichever writes the file.

**Fail-closed on an infeasible fit** — copy the `FitError` pattern (`fit_calibration.py:136`, raised at `289-296`). The fitted `ml_cap` search MUST refuse to emit if it can't hold EN & HE FPR ≤ 4%:
```python
# fit_calibration.py:289-296
if not feas:
    raise FitError(
        "INFEASIBLE: no (caution_t, critical_weight) operating point holds EN & HE "
        "FPR <= 4% ... The budget is a hard constraint and is NEVER loosened — fix the "
        "corpus ... or the signal weights, then re-fit.")
```
Mirror this: fit `ml_cap` as the largest cap that holds the FPR budget on the holdout; if
none does, raise. The constrained-search skeleton (grid → feasible → max-margin plateau →
deterministic tie-break) is `fit_calibration._select` (`fit_calibration.py:258-327`).

**Deterministic emit into calibration.yaml** — copy `_f()` + `emit_yaml()` (`fit_calibration.py:437-515`): round-trip float repr, LF endings, no timestamp, fixed section order. This text is what the drift gate byte-compares.
```python
# fit_calibration.py:437-439 — byte-stable float rendering
def _f(x: float) -> str:
    return repr(round(float(x), PRECISION))
```
Add `ml_weight` / `ml_cap` lines to the `fitted:` block render (mirror lines 483-486).

**`--check` drift gate + recompile driver** — copy `main()` (`fit_calibration.py:584-618`): `--check` re-fits and byte-compares (`return 1` on drift, writes nothing); normal mode writes the yaml then calls `compile_detection.main([])` to regenerate `_generated/calibration.py`.
```python
# fit_calibration.py:598-606 — the drift gate the CI job runs
if args.check:
    current = CAL_YAML.read_bytes() if CAL_YAML.exists() else b""
    if current != text.encode("utf-8"):
        print("DRIFT: a fresh fit does not match the committed ...", file=sys.stderr)
        return 1
```
> DECISION for planner: the ONNX artifact is NOT deterministically re-fittable in CI the way
> a scalar threshold is (embedding + int8 quant + torch nondeterminism). The scalar
> `ml_weight`/`ml_cap` in calibration.yaml CAN be drift-gated the same way `caution_t` is; the
> `.onnx` binary should be drift-gated by **hash**, not by re-training in CI. See No Analog
> Found — the binary artifact has no existing drift-gate analog and needs a design decision.

---

### `backend/detection/engine.py` (MOD — insert the ML fusion point)

**Analog:** itself. AI-SPEC §4 specifies one insertion, AFTER the benign dampers.

**Exact insertion site** — `engine.py:696-697`, immediately after `_damp_false_positives`:
```python
# engine.py:696-697 — insert `signals += ml_signal.signal(text)` right AFTER this line
signals = _damp_false_positives(signals, text, rails, top_family, has_url,
                                channel=channel, sender=sender)
```
Add `from . import ml_signal` to the import block (`engine.py:19-20` neighborhood, matching
`from . import url_intel, normalize`). The engine already truncates to `ENGINE_MAX_CONTENT`
(`engine.py:51`, `609`) — pass that same truncated `text` so the model and the rules judge
identical bytes (AI-SPEC "truncation chain"; §4b preprocessing parity).

**Cost-skip optimization (optional, AI-SPEC §4b "cheaper-model routing"):** ML can't raise
DANGER and adds no evidence, so skip it when a critical rule already fired. The `_critical_present`
predicate to reuse is `orchestrator.py:63-68`; a local `any(s.weight >= CALIBRATION["critical_weight"] …)`
check over `signals` before calling `ml_signal.signal()` mirrors the damper's own corroboration
test at `engine.py:556-560`.

---

### `backend/detection/orchestrator.py` (VERIFY — expected no-op)

**Analog:** itself. AI-SPEC §4 asserts "orchestrator.py needs NO change." Confirmed by reading:

- **Critical floor already gates ML out of DANGER** — `_critical_present` (`orchestrator.py:63-68`) floors DANGER only on `s.weight >= CALIBRATION["critical_weight"]`. Because `_ML_CAP < critical_weight` (asserted at import) and `critical_weight (0.37) < danger_t (0.62)`, a lone `ml:scam_prob` fuses to `conf = weight ≤ 0.37 < 0.62` and is never critical → reaches CAUTION, never DANGER. Structurally correct with zero change.
- **Empty ML evidence is silently dropped** — the evidence loop `orchestrator.py:177-184` skips any signal whose localized line is empty (`if line and line not in seen`). An `ml:scam_prob` with `text_en=""`/`text_he=""` contributes to the score but never to `evidence[]` (GATE-03).
- **model_version already stamps ML** — `orchestrator.py:249-250` stamps `MODEL_VERSION` (from `_generated/calibration.py`) onto every `Verdict`. Since `MODEL_VERSION` hashes the fitted values (see compile_detection below), adding `ml_weight`/`ml_cap` auto-rolls it — CALIB-02 satisfied with no orchestrator edit.

**Planner action:** treat as verify-only. If any change is needed it is a test, not code — assert an ML-alone message reaches at most CAUTION via the real `analyze()`.

---

### `detection-data/calibration.yaml` (MOD — add the fitted ML cap/weight)

**Analog:** itself, the `fitted:` block (`calibration.yaml:37-41`):
```yaml
fitted:
  caution_t: 0.29
  danger_t: 0.62
  critical_weight: 0.37
  alert_floor: 0.62
```
Add `ml_weight` / `ml_cap` here (machine-emitted by the trainer, NEVER hand-edited — the
banner at lines 8-11 says so). Bump `version:` (line 31). Update `provenance.method` /
`corpus_n` / `corpus_sha256` (lines 58-63) to reflect the corpus + curated external data.

---

### `backend/detection/_generated/calibration.py` (MOD — regenerated only)

**Analog:** itself. Never hand-edited — the banner (`_generated/calibration.py:1-15`) and the
CI drift gate forbid it. After the trainer writes calibration.yaml and `compile_detection`
runs, this file's `CALIBRATION` dict (lines 21-27) gains `ml_cap`/`ml_weight` and `MODEL_VERSION`
(line 32) changes. Planner does NOT edit this file directly.

---

### `tools/compile_detection.py` (MOD — thread ml_weight/ml_cap through the emitter)

**Analog:** itself — `emit_calibration()` (`compile_detection.py:1197-1236`). The `CALIBRATION`
dict is assembled by hand from `fitted`/`held` (lines 1208-1215) — new keys must be added here or they will NOT reach `_generated/calibration.py`:
```python
# compile_detection.py:1208-1215 — add "ml_cap"/"ml_weight" reading from fitted
fitted, held = cal["fitted"], cal["held"]
calibration = {
    "alert_floor": float(fitted["alert_floor"]),
    "caution_t": float(fitted["caution_t"]),
    "critical_weight": float(fitted["critical_weight"]),
    "danger_t": float(fitted["danger_t"]),
    "fusion_scale": float(held["fusion_scale"]),
}
```
`MODEL_VERSION` already hashes the full `fitted` dict (`compile_detection.py:1217-1225`), so the
new keys automatically roll the version — no separate version wiring needed.

---

### `detection-data/schema/calibration.schema.json` (MOD — allow the new keys)

**Analog:** itself. **GOTCHA (hard compile failure if skipped):** the `fitted` block is
`additionalProperties: false` with an explicit `required` list (`calibration.schema.json:18-25`).
Adding `ml_weight`/`ml_cap` to calibration.yaml WITHOUT extending this schema is a hard
`_validate` failure at `compile_detection.py:513`. Extend the `fitted.properties` block:
```json
// calibration.schema.json:20-25 — add ml_cap/ml_weight here
"properties": {
  "caution_t": { "type": "number", "minimum": 0, "maximum": 1 },
  "danger_t": { "type": "number", "minimum": 0, "maximum": 1 },
  "critical_weight": { "type": "number", "minimum": 0, "maximum": 1 },
  "alert_floor": { "type": "number", "minimum": 0, "maximum": 1 }
}
```
> DECISION for planner: `ml_cap` is a fused weight ∈ [0,1] and fits the existing bound.
> `ml_weight` is a **slope** (`w = min(ml_cap, ml_weight * p)`) that may exceed 1.0 —
> the schema's `"maximum": 1` would reject it. Either (a) constrain the fit so `ml_weight ≤ 1`,
> (b) give `ml_weight` a wider `maximum`, or (c) put both under a new `ml:` block (which also
> needs a top-level schema addition, since the root is `additionalProperties: false` at line 8).

---

### `tests/eval_harness.py` (MOD — ML recall-delta + ML-alone-DANGER + ablation)

**Analog:** itself. Extend `run()` (`eval_harness.py:70-222`) in place. AI-SPEC §5 lists the
four new merge-blocking assertions.

**Reuse the exact per-language accounting** — the counters + `slice_fails` gate (`eval_harness.py:75-140`) already compute EN/HE FPR and critical recall; the ML additions compare the SAME numbers with and without ML.

**Toggle mechanism (rules-only vs rules+ML)** — copy the `orchestrator.CONVO` swap idiom the harness already uses to null out a layer (`eval_harness.py:155-165`):
```python
# eval_harness.py:155-165 — the layer-swap idiom to copy for an ML on/off toggle
orig = orchestrator.CONVO
for a in red_team.arc_cases():
    orchestrator.CONVO = ConversationTracker()
    ...
orchestrator.CONVO = orig
```
Apply the same shape to disable `ml_signal` (e.g. monkeypatch `ml_signal.signal` to return
`[]`, or an env flag the module reads) so the harness can measure `recall_delta(rules+ML,
rules-only)` on the leakage-safe holdout.

**Evidence-grounding predicate to reuse for the "ML shows no evidence" gate** — `evidence_ok` (`eval_harness.py:56-67`) already asserts every DANGER/CAUTION carries a non-empty evidence token; an ML-raised CAUTION passes it ONLY if a rule token co-fired, which is exactly the CALIB-04 corroboration property. Reuse it; add the ML-alone-DANGER scan alongside (`count(DANGER from ml:scam_prob alone) == 0`).

**Holdout split reuse** — `run_holdout_report()` (`eval_harness.py:225-271`) already reserves the
leakage-safe `time_holdout + novelty_holdout` slice via `tools.campaign_split`. The ML recall
delta must be measured there (AI-SPEC "novel-campaign generalization"), not on the fit set.

---

### `tests/test_ml_signal.py` (NEW — unit + fault-injection)

**Analogs:** `tests/test_detection.py` (plain-`assert` idiom) + `tests/test_verdict_quality.py`
(isolation seam + the GATE-03 honesty check).

**Isolation preamble** — copy `test_verdict_quality.py:27-33` (throwaway data dir, pop API key, then import the real orchestrator):
```python
# test_verdict_quality.py:27-33
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-vq-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
from backend.detection.orchestrator import analyze
from backend.schema import AnalyzeRequest
```

**Behavioural test idiom** — copy the `test_detection.py` plain-assert-on-`risk_level` shape (`test_detection.py:93-103`):
```python
# test_detection.py:98-99 — the assertion idiom to mirror
v = analyze(AnalyzeRequest(channel=channel, content="crypto"))
assert v.risk_level == "safe", f'"crypto" scored {v.risk_level} on channel={channel}'
```

**Tests to write (from AI-SPEC critical failure modes + §5 rubric):**
1. **Bounded / no model-alone DANGER** — import-time `assert _ML_CAP < critical_weight` holds; a message that fires only `ml:scam_prob` reaches at most CAUTION. (mirrors the `struct:prize_call_to_claim` guard, `engine.py:298`).
2. **Empty evidence (GATE-03)** — `ml_signal.signal(text)` returns a `Signal` with `text_en == "" and text_he == ""`; assert it never appears in `Verdict.evidence`. (mirrors `test_verdict_quality.check_versions_absent`, `test_verdict_quality.py:98-124`).
3. **Graceful degradation** — with a missing/corrupt `.onnx` (point `_MODEL_PATH` at a bad file) and with a forced-exception / NaN emit, `signal()` returns `[]` and `analyze()` still returns a full rules-only verdict. (mirrors the sentinel-return convention; fault-injection is new).
4. **Probability-validity gate** — a head emitting `NaN`/`inf`/`>1` is dropped to `[]` (AI-SPEC §4b Pydantic `MLScore` gate).

---

### `requirements.txt` (MOD — add the two dependency tiers)

**Analog:** itself. The file ALREADY encodes the exact runtime-vs-build split this phase needs
(`requirements.txt:17-27`). Copy that comment-banner convention:
```
# ---- build / CI-time only — NOT imported by the runtime request path --------
# ... PyYAML ... jsonschema ... run only in tools/ build scripts and CI ...
PyYAML==6.0.3
jsonschema==4.26.0
```
- Add `onnxruntime` + `onnxruntime-extensions` to the **runtime** (top) tier — the only new deps on the `/api/analyze` path (AI-SPEC §2).
- Add `sentence-transformers`, `torch`, `transformers`, `scikit-learn`, `skl2onnx`, `onnxconverter-common`, `optimum[onnxruntime]` under the **build/CI-only** banner.
- Every new pin must clear the fail-closed `dependency-audit` gate (`tests/audit_deps.py`, HIGH/CRITICAL CVE → non-zero exit). Pin with a justification comment like the `cryptography` pin (lines 6-14).

---

## Shared Patterns

### Fitted-cap invariant (CALIB-04 — the keystone)
**Source:** `backend/detection/engine.py:292-299` (the `< critical_weight` form) and `328-333`
(the `>= critical_weight` mirror). **Apply to:** `ml_signal.py` (import-time assert) + a
test in `test_ml_signal.py` + the harness ML-alone-DANGER scan.
```python
_PRIZE_CALL_TO_CLAIM_WEIGHT = 0.33
assert _PRIZE_CALL_TO_CLAIM_WEIGHT < CALIBRATION["critical_weight"], \
    "struct:prize_call_to_claim must stay below the critical floor (a corroborating flag, not a critical family)"
```
This is the exact structural guarantee `ml:scam_prob` needs; the fitted floor is read from
`_generated/calibration.py` (`engine.py:39`) so a re-fit that moves the floor moves the guard.

### Graceful degradation → sentinel `[]` / `None` (D-04, never block)
**Source:** `url_intel.py:118-122` / `327-334` (return `[]`), `engine.py:717-718` (`try/except: pass`),
CONVENTIONS.md line 124. **Apply to:** `ml_signal.py` (any load/inference failure → `[]`),
engine insertion (`signals += ml_signal.signal(text)` where `signal()` is total).

### Colon-namespaced Signal with empty-HE fallback (schema contract)
**Source:** `backend/schema.py:70-75`. **Apply to:** the `ml:scam_prob` Signal.
```python
class Signal(BaseModel):
    detector: str          # colon-namespaced, e.g. "url_intel", "payment:crypto"
    weight: float          # 0..1
    text_en: str           # human evidence (EMPTY for ml:scam_prob)
    text_he: str = ""      # falls back to EN if empty
```
Detector-ID convention (CONVENTIONS.md line 106): colon-namespaced strings — `ml:scam_prob`
is consistent with `payment:crypto`, `struct:prize_advance_fee`, `tactic:platform_switch`.

### Evidence-grounding — score moves, reason stays a rule token (GATE-03)
**Source:** the skip-empty evidence loop `orchestrator.py:177-184`; the gate `eval_harness.evidence_ok`
(`eval_harness.py:56-67`); the honesty test `test_verdict_quality.check_versions_absent`
(`test_verdict_quality.py:98-124`). **Apply to:** `ml_signal.py` (empty text), a
`test_ml_signal.py` test, and the harness. An ML-raised CAUTION passes `evidence_ok` ONLY if a
rule token co-fired — that IS the corroboration proof.

### SSOT → generated → drift-gate (CALIB-01/02, reproducibility)
**Source:** `calibration.yaml` (source) → `compile_detection.emit_calibration`
(`compile_detection.py:1197-1236`) → `_generated/calibration.py` (generated) →
`fit_calibration.py --check` byte-compare (`fit_calibration.py:598-606`), wired as a CI
drift-gate job. **Apply to:** the fitted `ml_weight`/`ml_cap` (fully drift-gateable). The
`.onnx` binary needs a hash-based variant (see No Analog Found).

### Deterministic emit (byte-stable, no timestamps)
**Source:** `fit_calibration.py:437-515` (`_f` round-trip float repr, LF endings, authored
`FIT_DATE` not `now()`, sorted collections). **Apply to:** `train_ml_signal.py`'s calibration.yaml
render. Pitfall the analog calls out: never emit a runtime timestamp (`fit_calibration.py:105`).

### Test / tool isolation seam
**Source:** `FRAUDSAFE_DATA_DIR = tempfile.mkdtemp(...)` + `os.environ.pop("ANTHROPIC_API_KEY")`
at the top of `eval_harness.py:22-23`, `fit_calibration.py:83-84`, `test_verdict_quality.py:27-28`.
**Apply to:** `train_ml_signal.py` and `test_ml_signal.py`.

### The shared fusion seam — never re-implement noisy-OR
**Source:** `orchestrator.score()` (`orchestrator.py:71-81`); consumed by the fitter at
`fit_calibration.py:155`. **Apply to:** any harness/trainer accounting that needs a fused
confidence — call `analyze()`/`score()`, never re-derive fusion (fit/serve-skew defense).

### model_version stamping is automatic (CALIB-02)
**Source:** `compile_detection.py:1217-1225` hashes the `fitted` dict into `MODEL_VERSION`;
`orchestrator.py:249-250` stamps it on every Verdict. **Consequence:** adding `ml_weight`/`ml_cap`
to `fitted:` rolls `model_version` with zero orchestrator change — the ML model version rides
the existing stamp.

---

## No Analog Found

| File / concern | Role | Data Flow | Reason |
|------|------|-----------|--------|
| `backend/detection/_models/ml_signal.int8.onnx` | binary model artifact | bundled read-once | No binary model is bundled today. `vision.py` uses the cloud API with a neutral no-key fallback (no local weights); `adaptive.py` persists a *JSON* model to the data dir, not a shipped binary. Needs a decision: **where the binary lives (git vs LFS vs build-fetched), and how the SSOT drift-gate covers it** — the scalar drift-gate re-fits in CI, but an int8 ONNX export is not bit-reproducible under torch, so it must be **hash-pinned** (store the artifact's sha256 in calibration.yaml `provenance` and byte-compare) rather than re-trained in the `--check` job. |
| ONNX runtime inference (`ort.InferenceSession`, in-graph tokenizer, int8) | runtime inference | transform | No in-process model inference exists anywhere in the codebase. The *singleton lifecycle* has an analog (`adaptive.MODEL`), but the actual ORT session + `onnxruntime-extensions` custom-ops + `intra_op_num_threads` bounding are new — follow AI-SPEC §3 verbatim (it is copy-paste-runnable), not a repo analog. |
| Embedding / calibrated-head training internals (`SentenceTransformer`, `CalibratedClassifierCV`, `skl2onnx`, `optimum` int8) | trainer internals | batch | `fit_calibration.py` fits scalar thresholds, not a model — its *structure* (fit→emit→drift-gate) is the analog, but there is no repo precedent for embeddings/sklearn/ONNX export. Use AI-SPEC §3-4 for the mechanics; use `fit_calibration.py` for the scaffolding around them. |

---

## Metadata

**Analog search scope:** `backend/detection/` (all 11 modules), `backend/detection/_generated/`,
`backend/schema.py`, `tools/` (all 6 tools), `tests/` (harness, corpus, detection, verdict-quality),
`detection-data/` (calibration.yaml + schema/), `requirements.txt`, `.github/workflows/ci.yml`,
`.claude/skills/fraudsafe-dev/SKILL.md`.
**Files scanned (read or grepped):** 18.
**Pattern extraction date:** 2026-07-21.
