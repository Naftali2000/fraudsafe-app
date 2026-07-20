# Phase 3: Calibration & Corpus - Pattern Map

**Mapped:** 2026-07-20
**Files analyzed:** 20 (11 new, 9 modified)
**Analogs found:** 20 / 20 (every new/changed file has a strong in-repo analog — Phase 3 is ~70% wiring proven substrate)

> Governing rule for every executor: this phase is a **refactor of hand-tuned constants into a compiled, drift-gated SSOT** plus a **consent-gated capture substrate**. Almost nothing here is invented — copy the Phase 2 compile→`_generated/`→drift-gate machinery for calibration, and copy `store.py`/`security.py`/`adaptive.py` for capture. **No new runtime or test-path dependency** (no numpy/sklearn/datasketch/pandas — stdlib only; the three build-time deps PyYAML/jsonschema/cryptography are already pinned).

---

## File Classification

| New/Modified File | Role | Data Flow | Closest Analog | Match Quality |
|-------------------|------|-----------|----------------|---------------|
| `detection-data/calibration.yaml` (NEW) | config / SSOT source | transform (build-time) | `detection-data/normalize.yaml` | exact (SSOT-yaml) |
| `detection-data/schema/calibration.schema.json` (NEW) | config / schema | validation | `detection-data/schema/normalize.schema.json` | exact |
| `backend/detection/_generated/calibration.py` (NEW) | config / generated | transform output | `backend/detection/_generated/taxonomy.py` | exact |
| `tools/fit_calibration.py` (NEW) | tool / build-time | batch / transform | `tools/compile_detection.py` + `tests/eval_harness.py` + `adaptive._indicators`/`_cluster` | role+flow match |
| `tools/compile_calibration.py` (NEW, or fold into `compile_detection.py`) | tool / compiler | transform | `tools/compile_detection.py` `emit_python`/`_write`/`main` | exact |
| `backend/detection/review_capture.py` (NEW) | service / capture | event-driven | `adaptive.py` (module shape) + `store.py` + `security.py` | role+flow match |
| review-queue store fns (NEW — in `store.py` or new module) | persistence / store | CRUD | `store.py` `add_report`/`_read`/`_write`/`_update_device` | exact |
| `tools/review_queue.py` (NEW — operator CLI) | tool / CLI | batch (human-in-loop) | `tools/compile_detection.py` `main()` + `store.py` reads | role match |
| `tools/ingest_dataset.py` (NEW — dataset→corpus) | tool / CLI | file-I/O / batch | `tests/eval_harness.py` in-process `analyze()` loop + SKILL.md CSV recipe | role+flow match |
| `tests/test_calibration.py` (NEW) | test | assert-suite | `tests/test_compiler.py` | exact |
| `tests/test_capture_queue.py` (NEW) | test | assert-suite | `tests/test_detection.py` + `eval_harness` DATA_DIR isolation | exact |
| `tests/test_corpus.py` (NEW) | test | assert-suite | `tests/test_compiler.py` + `corpus.all_cases` | exact |
| `backend/detection/orchestrator.py` (MODIFY) | service / fusion | request-response | itself + `normalize.py`'s `from ._generated.taxonomy import …` | exact |
| `backend/schema.py` (MODIFY) | model / contract | — | the `fraud_variant` additive field (`schema.py:94-97`) | exact |
| `tests/corpus.py` (MODIFY) | test data | — | itself (5-tuple → 6-tuple) | exact |
| `tests/eval_harness.py` (MODIFY) | test / budget gate | batch | itself | exact |
| `backend/main.py` (MODIFY) | controller / route | request-response | `/api/report`+`/api/feedback` (`main.py:186-208`) + `/api/family/join` limiter | exact |
| `backend/security.py` (MODIFY) | middleware / limiter | request-response | `LIMITER`/`JOIN_LIMITER` (`security.py:170-174`) | exact |
| `.github/workflows/ci.yml` (MODIFY) | config / CI | — | the `detection-data-drift` job (`ci.yml:87-128`) | exact |
| `tests/test_verdict_quality.py` (MODIFY) | test | assert-suite | itself (extend) | exact |

---

## Pattern Assignments

### GROUP A — The calibration SSOT pipeline (mirror Phase 2 exactly)

The whole of Group A is a copy of the `detection-data/*.yaml → tools/compile_detection.py → backend/detection/_generated/*.py → CI drift gate` triangle. Copy that shape; do not invent a new loader.

---

#### `detection-data/calibration.yaml` (NEW — config/SSOT source)

**Analog:** `detection-data/normalize.yaml`

**Header + `version:` convention to copy** (`detection-data/normalize.yaml:1-18`):
```yaml
# detection-data/normalize.yaml - anti-evasion normalization tables (SSOT).
#
# THIS IS A HAND-EDITED SOURCE FILE. Both runtimes build their de-obfuscation
# maps from this one document (DATA-05): tools/compile_detection.py emits it
# into backend/detection/_generated/taxonomy.py ...
#
# Contract: detection-data/schema/normalize.schema.json
version: 1
```

For calibration, the **values are machine-emitted by the fitter** (unlike the hand-authored normalize.yaml), so the header must say "do not hand-edit values; re-fit to change them." Target shape (from `03-RESEARCH.md` Pattern 4): top-level `version`, `fitted:{caution_t,danger_t}`, `held:{critical_weight,fusion_scale}`, `constraints:{max_fpr,min_critical_recall,per_language}`, `provenance:{corpus_sha256,corpus_n,seed,method,fit_date}`, `holdout_metrics:{en,he}`. Bump `version` on every re-fit (feeds `model_version`, D-09).

---

#### `detection-data/schema/calibration.schema.json` (NEW — jsonschema contract)

**Analog:** `detection-data/schema/normalize.schema.json` (full file, 28 lines — the minimal schema shape) and `taxonomy.schema.json` for `required`/`$defs`.

**Copy this exact envelope** (`normalize.schema.json:1-9`):
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://fraudsafe.app/detection-data/schema/calibration.schema.json",
  "title": "FraudSafe SSOT — fitted calibration",
  "description": "Draft 2020-12 contract for detection-data/calibration.yaml ...",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "version": { "type": "integer", "minimum": 1 },
```
Use `"required": ["version", ...]` and `"additionalProperties": false` as `taxonomy.schema.json:7-8` does. Numeric thresholds as `{"type":"number","minimum":0,"maximum":1}`. This schema is validated at compile time via `_validate(doc, schema_name, label)` in `compile_detection.py:346` — the same call the four existing schemas ride.

---

#### `backend/detection/_generated/calibration.py` (NEW — compiled fitted values + version constants)

**Analog:** `backend/detection/_generated/taxonomy.py`

**Copy the banner verbatim (adapt filename)** (`_generated/taxonomy.py:1-14`, emitted from `compile_detection.py:763-777` `_BANNER_PY`):
```python
"""GENERATED FILE — DO NOT EDIT.

Compiled from the detection-data/ single source of truth by tools/compile_detection.py.
Hand-edit detection-data/*.yaml and re-run the compiler:

    py tools/compile_detection.py

Any change made here directly is destroyed by the next compile, and the CI
drift gate ("Detection-data drift gate") fails the build the moment this file
stops matching the source it was generated from.

Pure Python with no third-party imports ...
"""
```

**Constant-emission shape to copy** (`_generated/taxonomy.py:16-23`):
```python
from __future__ import annotations

SOURCE_VERSIONS = {
    'indicators': 1,
    'normalize': 1,
    ...
}
```
Emit a single `CALIBRATION = {"caution_t": …, "danger_t": …, "critical_weight": …, "fusion_scale": 1.0}` dict plus the two version constants `RULESET_VERSION = "rs_…"` and `MODEL_VERSION = "cal_v1_…"` (D-09 / CALIB-02). `"DO NOT EDIT"` must appear in the banner — `test_compiler.py:248-250` asserts `taxonomy.py` has it; add the same assertion for `calibration.py`.

---

#### `tools/fit_calibration.py` (NEW — the fit: score → cluster → split → grid → emit yaml)

**Analogs (three, combined):** `tools/compile_detection.py` (determinism + CLI + `_write`), `tests/eval_harness.py` (reads corpus, computes per-language FPR/recall), `backend/detection/adaptive.py` (`_indicators`/`_cluster` for campaign clustering).

**Determinism discipline — this is the load-bearing copy** (`compile_detection.py:46-51`, module docstring):
```
Determinism (why the drift gate works at all): families/registries are sorted by
id, dict keys are emitted in a fixed order, floats use round-trip repr, and NO
timestamp or host detail is ever written. Re-running the compiler on unchanged
input produces byte-identical files, so `git diff --exit-code` means precisely
"the artifacts match the source" and nothing else.
```
The fitter MUST obey this or the drift gate can never pass (`03-RESEARCH.md` Pitfall 2): sort every collection before iterating, use `random.Random(SEED)` over **sorted** campaign ids, round thresholds to fixed precision, emit floats with round-trip `repr`.

**Constants + paths to copy** (`compile_detection.py:60-71`):
```python
ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "detection-data"
SCHEMA_DIR = DATA / "schema"
PARITY_OUT = ROOT / "backend" / "detection" / "_generated" / "parity.json"
...
class CompileError(Exception):
    """A gate rejected the SSOT. The message names the offending id and field."""
```
Define `CAL_OUT = ROOT / "detection-data" / "calibration.yaml"` and reuse a `FitError`(→`CompileError`) analog. Exit non-zero and write nothing on gate failure, exactly as `main()` does (`compile_detection.py:1185-1206`).

**Per-language budget accounting to reuse (do NOT reinvent metrics)** — the fitter's grid must call the SAME per-language FPR/recall logic the harness uses (`eval_harness.py:34-47, 119-138`):
```python
MAX_FPR = 0.04              # a false alarm costs trust — keep it near-zero
MIN_RECALL_DANGER = 0.95    # critical-family scams must be caught AT danger level
...
def fpr(l):     return fp[l] / benign[l] if benign[l] else 0.0
def drecall(l): return crit_danger[l] / crit_total[l] if crit_total[l] else 0.0
```
The grid-search shape and `feasible()`/max-margin selection are spelled out in `03-RESEARCH.md` Pattern 2 — copy that, keeping it stdlib.

**Campaign clustering — reuse the two existing repo pieces (do NOT write new regexes/normalizer):**
- `adaptive._indicators(text)` (`adaptive.py:65-84`) returns `u:/w:/h:/p:/b:/t:` fingerprints — use the strong ones (`u:/w:/h:/p:`) as shared-artifact edges.
- `normalize.for_matching(text)` (`normalize.py:97-108`) — NFKC + homoglyph fold + zero-width strip, the SAME normalization the engine sees, so clusters match detection reality.
- The connected-components / union-find is in `03-RESEARCH.md` Pattern 3; `adaptive._cluster` (`adaptive.py:230-247`) is the existing overlap-clustering precedent (`overlap >= 2` on strong indicators).

**CRITICAL — the shared score seam (defeats fit/serve skew, Pitfall 1):** the fitter must import and call the runtime fusion, never reimplement it. See the orchestrator refactor below — expose a threshold-free `score(signals) -> (conf, critical)` in `orchestrator.py` and have `fit_calibration.py` call it.

---

#### `tools/compile_calibration.py` (NEW — calibration.yaml → _generated/calibration.py) OR fold into `compile_detection.py`

**Analog:** `tools/compile_detection.py` `emit_python` + `_write` + `main`.

**Byte-stable writer to copy verbatim** (`compile_detection.py:1169-1182`):
```python
def _write(path: Path, text: str) -> bool:
    """Write only when the bytes change, and always with LF endings.
    Byte-stability is the whole basis of the drift gate ..."""
    path.parent.mkdir(parents=True, exist_ok=True)
    new = text.encode("utf-8")
    old = path.read_bytes() if path.exists() else None
    if old == new:
        return False
    with path.open("wb") as fh:
        fh.write(new)
    return True
```

**Version-hash seam (CALIB-02 / D-09)** — the compiler already carries a `versions` dict (`compile_detection.py:628-630`) that becomes `SOURCE_VERSIONS`:
```python
        "versions": {
            "taxonomy": taxonomy.get("version", 1), "tactics": tactics.get("version", 1),
            "indicators": indicators.get("version", 1), "normalize": normalize.get("version", 1),
```
Phase 3 ADDS hashing on top of this seam (per `03-RESEARCH.md` Pattern 5): `RULESET_VERSION = "rs_" + hashlib.sha256(parity_json_bytes).hexdigest()[:12]` (changes iff `detection-data/` changes — hash the already-emitted `parity.json` bytes) and `MODEL_VERSION = "cal_v%d_%s" % (cal["version"], sha256(generated_calibration_py_bytes)[:8])`. Emit both as string constants into `_generated/calibration.py`. Register the new output in `main()`'s `changed` list (`compile_detection.py:1193-1197`).

---

### GROUP B — Runtime wiring (read from the compiled source; stamp versions)

---

#### `backend/detection/orchestrator.py` (MODIFY — delete literals, import compiled calibration, add score() seam, stamp versions)

**Analog:** itself + `normalize.py`'s generated-import pattern.

**The literals to DELETE** (`orchestrator.py:20-21, 35`):
```python
DANGER_T = 0.62
CAUTION_T = 0.30
...
CRITICAL_WEIGHT = 0.40
```

**Replace with the generated-import pattern** copied from `normalize.py:32-37`:
```python
from ._generated.taxonomy import (  # noqa: E402  (data import, not a cycle)
    HOMOGLYPH as _HOMOGLYPH,
    INVISIBLE as _INVISIBLE,
    ...
)
```
→ becomes `from ._generated.calibration import CALIBRATION, RULESET_VERSION, MODEL_VERSION`. There must be **no shadow constant** left (Phase 2 D-03b; `test_calibration.py` asserts `orchestrator.DANGER_T` is gone/imported).

**The fusion + risk-level functions to refactor into the shared seam** (`orchestrator.py:38-57`):
```python
def _fuse_confidence(signals: list[Signal]) -> float:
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
```
Rewrite `_risk_level` / `_critical_present` to read `CALIBRATION["danger_t"]`, `CALIBRATION["caution_t"]`, `CALIBRATION["critical_weight"]`, and expose the threshold-free `score(signals) -> (conf, critical)` seam (`03-RESEARCH.md` Pattern 1) that `fit_calibration.py` imports.

**Call sites that reference the literals and must be updated** (`03-RESEARCH.md` cites, verified): `orchestrator.py:49,51,57` (defs above), `:119,:121-123` (the critical floor in `analyze`), `:228-231` (the same floor in `analyze_image`):
```python
    level = _risk_level(confidence)
    if level != "danger" and critical:
        level = "danger"
        confidence = max(confidence, DANGER_T)     # <- DANGER_T reference to update
```

**Version stamping (CALIB-02 / D-09)** — set the two additive Verdict fields from the generated constants in BOTH `analyze` and `analyze_image` return sites. The `model_versions` dict already assembled at `orchestrator.py:187-191` is the precedent for wiring version metadata into the Verdict:
```python
        model_versions={
            "engine": "2.0.0",
            "taxonomy_families": str(engine.coverage()["families"]),
            ...
        },
        fraud_variant=family_variant,        # <- additive-field precedent (D-05)
```
Add `ruleset_version=RULESET_VERSION, model_version=MODEL_VERSION` beside `fraud_variant`. `store.add_log` already `model_dump()`s the whole verdict (`store.py:350-358`), so both fields persist into `audit_log.json` for free.

---

#### `backend/schema.py` (MODIFY — add `ruleset_version` + `model_version` to Verdict)

**Analog:** the `fraud_variant` additive field — this is the exact precedent, same file.

**Copy the additive-nullable pattern** (`schema.py:94-97`):
```python
    # Mirrors fraud_family for a matched sub-campaign / variant (D-05), e.g.
    # "kvish6_enforcement_pressure". Optional/nullable — no breaking change; it
    # simply rides along when the top-matching variant differs from the family.
    fraud_variant: Optional[str] = None
```
Add, in the same `Verdict` class (`schema.py:78-102`), right after the classification block:
```python
    ruleset_version: Optional[str] = None   # additive, nullable — like fraud_variant (D-09)
    model_version:   Optional[str] = None
```
Additive + `Optional[...] = None` = no breaking change to any client (clients render the Verdict, never reinterpret — `CLAUDE.md` API contract). If a `ConsentRequest`/`ContributeRequest` model is added for the capture endpoints, copy the `field_validator(..., mode="before")` sanitizer pattern (`schema.py:59-67`, `_clean` at `:22-27`, `MAX_CONTENT` cap at `:17`) — truncate-not-reject.

---

#### `tests/eval_harness.py` (MODIFY — read thresholds from calibration; unpack 6-tuple; add holdout mode)

**Analog:** itself.

- The engine imports at `eval_harness.py:26-31` already pull `orchestrator`; after the refactor the harness inherits calibration through `orchestrator._risk_level` automatically (it calls `analyze()`), so the main change is: (1) if any budget constant is read as a literal, read it from `_generated.calibration` instead; (2) unpack the new 6th `provenance` element from `all_cases()` in lockstep with `corpus.py` (the `for c in all_cases()` loop at `:87` consumes dicts, so if `all_cases()` adds the key the loop is unaffected — verify).
- Add a `--split holdout` mode so the budget is measured on the **held-out** slice, not the fit set (CALIB-05 / `03-RESEARCH.md` Wave-0 gaps). The per-language gate machinery to reuse is `slice_fails()` (`eval_harness.py:129-138`) and the `HE_GATE_MIN_CASES` auto-flip (`:47, :141`).

---

### GROUP C — The consent-gated capture substrate (reuse store + security + adaptive)

The poisoning defense is the **human review gate**; the DoS defense is the **rate limit**. Different controls — add both (`03-RESEARCH.md` Pitfall 6). Capture writes ONLY to the encrypted review queue; it must NEVER auto-enter `corpus.py` or move an `adaptive.py` weight.

---

#### review-queue store functions (NEW — add to `store.py` or a sibling module)

**Analog:** `store.py` — `add_report`, `REPORT_FILE`, `_read`/`_write`, `_update_device`, `register_device`.

**The file-constant + encrypted read/write to copy** (`store.py:33-68`):
```python
DATA_DIR = Path(os.environ.get("FRAUDSAFE_DATA_DIR", Path(__file__).parent / "data"))
...
REPORT_FILE = DATA_DIR / "reports.json"
...
def _read(f: Path) -> list:
    _ensure()
    if not f.exists():
        return []
    raw = f.read_bytes()
    ...
    try:
        return json.loads(security.decrypt(raw))
    except ValueError:
        pass
    ...

def _write(f: Path, data: list) -> None:
    _ensure()
    payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
    f.write_bytes(security.encrypt(payload))
```
Add `REVIEW_QUEUE_FILE = DATA_DIR / "review_queue.json"` and an `enqueue_review(record)` that appends under `_lock` with a **max-queue cap** (evict/refuse when full — D-05.3). NOTE the RESEARCH caveat: the queue holds message content, so prefer **failing closed** on encryption rather than the plaintext degrade path other files tolerate.

**The append-under-lock pattern to copy** (`store.py:402-412`, `add_report`):
```python
def add_report(target, verdict_id, to_authority, device_id=None) -> dict:
    with _lock:
        reports = _read(REPORT_FILE)
        record = {"target": target, "verdict_id": verdict_id,
                  "to_authority": to_authority, "device_id": device_id}
        reports.insert(0, record)
        _write(REPORT_FILE, reports)
        ...
    return record
```

**Consent flag on the device record — copy the `_update_device` pattern** (`store.py:124-129`), which is exactly what `03-RESEARCH.md` Consent-flag example calls:
```python
def _update_device(device_id: str, **fields) -> None:
    devices = _read(DEVICE_FILE)
    for d in devices:
        if d["id"] == device_id:
            d.update(fields)
    _write(DEVICE_FILE, devices)
```
→ `set_training_consent(device_id, on)` calls `_update_device(device_id, training_capture_consent=on, consent_ts=time.time())`; revocation (`on=False`) also calls a new `purge_pending_for(device_id)` that drops that device's un-reviewed captures (D-05.1). `has_training_consent(device_id)` reads the device record via the `_device()` helper (`store.py:132-136`).

---

#### `backend/detection/review_capture.py` (NEW — consent check + enqueue, rate-limited, salted)

**Analog:** `adaptive.py` (module shape, `_indicators`, singleton) + `store.py` + `security.py`. The full target function is in `03-RESEARCH.md` §Code Examples "Review-queue record".

**Reuse `_indicators` for dedup + PII decisions** (`adaptive.py:65-84`) — the same extractor identifies scam artifacts to KEEP and to salt-hash:
```python
def _indicators(text: str) -> list[str]:
    ...
    for u in _URL_RE.findall(text or ""):
        host = ...
        inds.add("u:" + host)
    for c in _CRYPTO_RE.findall(text or ""):
        inds.add("w:" + ...)
    ...
    return list(inds)
```

**k-anon salt derives from the SAME server secret** (Phase-7-ready, LEARN-05) — `security._get_fernet` already reads `FRAUDSAFE_SECRET` (`security.py:64-68`); derive the salt the same way:
```python
        env = os.environ.get("FRAUDSAFE_SECRET", "").strip()
        ...
        key = base64.urlsafe_b64encode(hashlib.sha256(env.encode()).digest())
```
Never store raw indicators — store `sha256(salt + indicator)[:16]` (never raw text). Shape the record with `review_status:"pending"`, `engine_suggestion` (SUGGESTION ONLY, kept distinct from any future human label), `reporter_pseudonym`, `cluster_id:None`, `indicator_hashes`, `capture_ts` so Phase 7 attaches without a rewrite (D-05.6).

---

#### `backend/security.py` (MODIFY — add `CAPTURE_LIMITER`)

**Analog:** `LIMITER` / `JOIN_LIMITER` instances.

**Copy the instance-declaration pattern verbatim** (`security.py:170-174`):
```python
LIMITER = RateLimiter(limit=120, window=60)
REGISTER_LIMITER = RateLimiter(limit=10, window=300)  # registration is rarer
JOIN_LIMITER = RateLimiter(limit=8, window=3600)
```
Add `CAPTURE_LIMITER = RateLimiter(limit=…, window=…)` tuned for capture-flood defense. The `RateLimiter.allow(key)` sliding-window class it instantiates is `security.py:148-167` — no new code, just a new instance (Don't-Hand-Roll).

---

#### `backend/main.py` (MODIFY — capture hooks + consent endpoints)

**Analog:** the existing `/api/report` + `/api/feedback` hooks and `/api/family/join`'s dedicated-limiter pattern.

**The capture hook site to extend** (`main.py:186-208`) — note both endpoints already call `_auth` and already feed `adaptive.py`; Phase 3 adds a capture-to-queue call **beside** (not replacing) the existing `ingest_report`/`ingest_feedback`, gated on consent:
```python
@app.post("/api/report")
def report(req, request, x_device_id=Header(None), x_device_token=Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    record = store.add_report(req.target, req.verdict_id, req.to_authority, dev["id"])
    campaign = None
    if req.content:
        from .detection.adaptive import MODEL as ADAPTIVE
        campaign = ADAPTIVE.ingest_report(req.content, req.fraud_family)   # <- LEAVE AS-IS (runtime learning, D-06)
    return {"ok": True, "report": record, "campaign": campaign and campaign.get("id")}
```
Add (guarded by `store.has_training_consent(dev["id"])` and `security.CAPTURE_LIMITER.allow(dev["id"])`) a `review_capture.enqueue(...)` call — writing ONLY to the review queue. **Do not** route the new capture through `ingest_report` (Pitfall 6).

**Dedicated-limiter + `_auth` route pattern to copy for the new consent/contribute endpoints** (`main.py:238-249`, `/api/family/join`):
```python
@app.post("/api/family/join")
def family_join(req, request, x_device_id=Header(None), x_device_token=Header(None)):
    dev = _auth(request, x_device_id, x_device_token)
    if not security.JOIN_LIMITER.allow(dev["id"]):
        raise HTTPException(status_code=429, detail="Too many join attempts — wait a while and try again.")
    ...
```
New endpoints (e.g. `POST /api/consent`, `POST /api/contribute`) follow this exact skeleton: `_auth` → limiter → store call → `{"ok": True}`. HTTP errors use `raise HTTPException(status_code=…, detail="short human sentence.")` (`main.py:77`, CLAUDE.md error convention).

---

#### `tools/review_queue.py` (NEW — operator CLI: present pending, human-confirm, export to corpus)

**Analog:** `tools/compile_detection.py` `main()` CLI skeleton + `store.py` reads. RESEARCH Open-Q 4 recommends a **local operator CLI, not an HTTP endpoint** (avoids adding a privileged authz surface to a consumer app; export is a git-committed, CI-gated change anyway).

**CLI driver skeleton to copy** (`compile_detection.py:1185-1210`):
```python
def main(argv: list[str]) -> int:
    try:
        model = build_model()
    except CompileError as exc:
        print(..., file=sys.stderr)
        return 1
    ...
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
```
Reads the encrypted queue via the new `store` review-queue reader; presents each pending case with its engine SUGGESTION; the human confirms family+channel+lang+provenance (the ENGINE NEVER assigns the label — CALIB-05/D-01/D-04); export appends confirmed cases to `tests/corpus.py` in the 6-tuple format. Export is a deliberate, separate call — never automatic.

---

#### `tools/ingest_dataset.py` (NEW — dataset CSV → engine-suggest → human-confirm → corpus)

**Analog:** the in-process `analyze()` loop in `eval_harness.py` + the SKILL.md CSV recipe.

**In-process analyze idiom (NOT per-message API calls) to copy** (`eval_harness.py:87-92`; SKILL.md "Testing against an external dataset"):
```python
    for c in all_cases():
        ...
        v = analyze(AnalyzeRequest(channel=c["channel"], content=c["text"], sender=c["sender"]))
        r = v.risk_level
```
Feeds the SAME human review gate as beta captures (one gate, two feeders — `03-RESEARCH.md` diagram). Only real-sourced rows (D-02: exclude SpamShield's ~20% synthetic); attribution for CC BY 4.0 sources goes in `detection-data/LANDSCAPE.md` / a `NOTICE` file. One-time human ingest step, NOT on the CI path.

---

### GROUP D — Corpus growth (leakage-safe, provenance-stamped)

---

#### `tests/corpus.py` (MODIFY — 6th tuple element `provenance`; grow toward ≥500; add `campaign_id`)

**Analog:** itself. The full target is in `03-RESEARCH.md` §Code Examples "corpus.py provenance extension".

**The 5-tuple format + `all_cases()` unpacker that change together** (`corpus.py:46, 561-567`):
```python
SCAMS = [
    # (text, channel, sender, family_hint, lang)
    ("This is your bank's fraud team. To cancel the transfer, read me the 6-digit code ...", "call", None, "otp_social_eng", "en"),
    ...
]

def all_cases():
    for text, channel, sender, fam, lang in SCAMS:
        yield {"text": text, "channel": channel, "sender": sender, "label": "scam",
               "family": fam, "critical": fam in CRITICAL_FAMILIES, "lang": lang}
    for text, channel, sender, fam, lang in BENIGN:
        yield {"text": text, ... "lang": lang}
```
Becomes a **6-tuple** `(text, channel, sender, family_hint, lang, provenance)`; `all_cases()` unpacks the 6th and yields `"provenance": prov`. **Every consumer must update in lockstep** — the only runtime consumer is `eval_harness.py` (its loop reads the dict, so it is tolerant, but any tuple-unpacking helper must change). `provenance ∈ {"beta-confirmed","dataset:mendeley","dataset:uci","dataset:spamshield","dataset:nazario","reconstructed","verbatim"}` — reuses the taxonomy.yaml provenance vocab; NO `"engine-*"` provenance allowed (that is the machine-checkable form of "labels never engine-derived").

**`CRITICAL_FAMILIES` set that drives per-family gating — unchanged, keep as-is** (`corpus.py:38-43`):
```python
CRITICAL_FAMILIES = {
    "otp_social_eng", "family_emergency", "gov_impersonation_tax", "safe_account",
    "tech_support", "phishing_bank", "wallet_drainer", "sextortion",
    "virtual_kidnapping", "il_toll_kvish6", "financial_sextortion_minor",
    "phantom_hacker",
}
```
The N=2→50%-reads-as-fail warning that motivates CV-over-tiny-holdouts is in the corpus.py header comments and `03-RESEARCH.md` Pitfall 3. HE benign hard-negatives are the highest-leverage growth (at 35 HE benign, one FP = pass, two = fail — Pitfall 4).

---

### GROUP E — Tests + CI (plain-assert, dual-entry; fold into the drift gate)

---

#### `tests/test_calibration.py` (NEW) / `tests/test_capture_queue.py` (NEW) / `tests/test_corpus.py` (NEW)

**Analog:** `tests/test_compiler.py` (the canonical plain-assert, dual-entry gate test) + `tests/test_detection.py` (the `def test_*` + DATA_DIR-isolation idiom).

**Dual-entry runner to copy** (`test_compiler.py:353-393`):
```python
CHECKS = [
    ("determinism", check_determinism),
    ("referential integrity", check_integrity_gate),
    ...
]

def run() -> int:
    fails: list[str] = []
    for name, check in CHECKS:
        before = len(fails)
        check(fails)
        print(f"  {'ok  ' if len(fails) == before else 'FAIL'}  {name}")
    ...
    return 1 if fails else 0

# pytest entry points
def test_determinism():
    f = []
    check_determinism(f)
    assert f == []

if __name__ == "__main__":
    sys.exit(run())
```

**Determinism check to copy for the fit drift gate** (`test_compiler.py:96-104`):
```python
def check_determinism(fails: list[str]) -> None:
    model = C.build_model()
    for name, emit in (("taxonomy.py", C.emit_python), ...):
        first, second = emit(model), emit(C.build_model())
        if first != second:
            fails.append(f"determinism: {name} differs between two compiles of the same source")
```
→ `test_calibration.py` runs the fit twice on the committed corpus and asserts byte-identical `calibration.yaml`/`calibration.py`.

**Test-isolation seam for `test_capture_queue.py`** (must run before importing `backend.store`) — copy from `test_detection.py:18` / `eval_harness.py:21-24`:
```python
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
```
This is the seam that lets the capture-queue test submit a report and assert it landed in `review_queue.json` as `pending`, is ABSENT from `corpus.py`, and left `adaptive_model.json` weights UNCHANGED (LEARN-01, the anti-poisoning proof — `03-RESEARCH.md` §Test Map).

**Mutate-and-assert-reject pattern** for leakage/provenance gates (`test_compiler.py:60-92`, `_compile_with`/`_rejects`) — the model for `test_corpus.py` asserting a bad-provenance or a straddling-`campaign_id` case is rejected.

---

#### `.github/workflows/ci.yml` (MODIFY — fold calibration drift + test_calibration into the drift gate)

**Analog:** the `detection-data-drift` job.

**The drift-gate job to extend** (`ci.yml:87, 106-128`):
```yaml
  detection-data-drift:
    name: "Detection-data drift gate (SSOT ↔ generated)"
    ...
      - name: Recompile the detection-data SSOT
        run: python tools/compile_detection.py
      - name: Fail if the generated artifacts differ from a fresh compile
        run: |
          git add --intent-to-add backend/detection/_generated frontend/detection/_generated
          git diff --exit-code --stat backend/detection/_generated frontend/detection/_generated
      - name: Compiler gate tests (integrity, bilingual, provenance, portability)
        run: python tests/test_compiler.py
```
Add a `python tools/fit_calibration.py --check` (re-fit) + `git diff --exit-code detection-data/calibration.yaml backend/detection/_generated/calibration.py` step in this same job, and a `python tests/test_calibration.py` step. Watch `backend/detection/_generated/calibration.py` in the diff paths so a stale/hand-edited copy goes red exactly as `taxonomy.py` does. RESEARCH recommends folding into this existing job rather than a new one.

---

#### `tests/test_verdict_quality.py` (MODIFY — versions never in user copy)

**Analog:** itself (extend). Add an assertion that `ruleset_version`/`model_version` strings never appear in `plain_explanation`/`recommended_action`/`evidence` or the frontend render path (D-09/D-12 — no raw scores/versions to users). This is the honesty gate; CLAUDE.md marks `test_verdict_quality.py` as the enforcer of "no raw scores shown to end users."

---

## Shared Patterns

### Encryption at rest (Fernet) — reuse, never hand-roll
**Source:** `backend/security.py:91-104` (`encrypt`/`decrypt`), `:54-81` (`_get_fernet`)
**Apply to:** the review-queue store functions; the k-anon salt in `review_capture.py`
```python
def encrypt(data: bytes) -> bytes:
    f = _get_fernet()
    return f.encrypt(data) if f else data

def decrypt(data: bytes) -> bytes:
    f = _get_fernet()
    if not f:
        raise ValueError("encryption unavailable")
    try:
        return f.decrypt(data)
    except (InvalidToken, TypeError) as e:
        raise ValueError("not an encrypted payload") from e
```
Key derives from `FRAUDSAFE_SECRET` (`:64-68`). The SAME secret derives the Phase-7 k-anon salt. (Queue caveat: fail closed rather than degrade to plaintext — it holds message content.)

### Rate limiting — reuse the sliding-window limiter
**Source:** `backend/security.py:148-174` (`RateLimiter` class + the three module instances)
**Apply to:** every capture/consent/contribute endpoint (add `CAPTURE_LIMITER`)
```python
class RateLimiter:
    def __init__(self, limit: int = 120, window: float = 60.0) -> None: ...
    def allow(self, key: str) -> bool: ...

LIMITER = RateLimiter(limit=120, window=60)
JOIN_LIMITER = RateLimiter(limit=8, window=3600)   # dedicated brute-force guard — the model to copy
```

### Auth on every data endpoint
**Source:** `backend/main.py:72-81` (`_auth`), applied per-endpoint
**Apply to:** all new capture/consent/contribute routes
```python
def _auth(request, x_device_id, x_device_token) -> dict:
    key = x_device_id or (request.client.host if request.client else "anon")
    if not security.LIMITER.allow(key):
        raise HTTPException(status_code=429, detail="Too many requests — slow down.")
    dev = store.verify_device(x_device_id or "", x_device_token or "")
    if not dev:
        raise HTTPException(status_code=401, detail="Unknown or invalid device credentials.")
    return dev
```

### Deterministic compile → generated artifact → `git diff --exit-code` drift gate
**Source:** `tools/compile_detection.py:46-51` (determinism note), `:1169-1182` (`_write` LF/byte-stable), `ci.yml:116-119` (the gate)
**Apply to:** `fit_calibration.py`, `compile_calibration.py`, and the CI job — this is the CALIB-01 reproducibility guarantee. Sort collections, `random.Random(SEED)` over sorted ids, round-trip `repr` floats, LF endings, no timestamps.

### Generated-file discipline (banner + import-at-runtime + no shadow)
**Source:** `_generated/taxonomy.py:1-14` (banner), `normalize.py:32-37` (`from ._generated… import …`)
**Apply to:** `_generated/calibration.py` + `orchestrator.py` — runtime imports the pure-Python compiled artifact; the source (yaml) never touches `/api/analyze`; no hand-maintained shadow constant.

### Module docstring voice (product/security-oriented, references planning docs)
**Source:** every backend module (e.g. `store.py:1-21`, `security.py:1-15`, `orchestrator.py:1-8`)
**Apply to:** every new module. CLAUDE.md: "Every module opens with a rich, product-oriented docstring explaining *why* the module exists, its security/privacy model, and how to run it." `from __future__ import annotations` at the top of every module; modern typing (`str | None`, `list[str]`); section banners `# ---- name ----` padded to ~78 cols; `snake_case` funcs, `UPPER_CASE` constants/singletons, `_`-prefixed private helpers.

### Provenance honesty (never engine-derived; reconstructed ≠ captured)
**Source:** `compile_detection.py:375-383` (`_gate_provenance`), enforced in `test_compiler.py:167-184`
**Apply to:** `corpus.py` provenance field + the review/export gate — the allowed-provenance allowlist and the "no engine-derived label" rule are the machine-checkable form of CALIB-05.

---

## No Analog Found

None. Every new/changed file maps to a strong in-repo analog. The genuinely *new* logic (with no direct code analog, only a method reference) is the statistics inside `fit_calibration.py` — the constrained max-margin grid search and the campaign-grouped K-fold split. These have **no existing code** to copy (there is no prior fitter in the repo), but:
- their **algorithm** is fully specified in `03-RESEARCH.md` Patterns 2 & 3 (stdlib, ~30–40 lines each),
- their **inputs** reuse `adaptive._indicators` + `normalize.for_matching`,
- their **metrics** reuse `eval_harness`'s per-language FPR/recall accounting,
- their **determinism + I/O + CLI** copy `compile_detection.py`.

So the planner should treat the fitter's math as "implement from RESEARCH spec, stdlib only" and everything around it as "copy the cited analog."

---

## Metadata

**Analog search scope:** `backend/`, `backend/detection/`, `backend/detection/_generated/`, `tools/`, `tests/`, `detection-data/`, `detection-data/schema/`, `.github/workflows/`
**Files scanned (read or grepped):** orchestrator.py, schema.py, normalize.py, adaptive.py, store.py, security.py, main.py, corpus.py, eval_harness.py, test_compiler.py, test_detection.py, compile_detection.py, _generated/taxonomy.py, _generated/__init__.py, normalize.yaml, normalize.schema.json, taxonomy.schema.json, ci.yml (18 files)
**Key finding:** Phase 3 introduces zero new dependencies. Every "hard" sub-problem — encryption, rate-limiting, indicator extraction, normalization, drift-gating, per-language budgets, additive schema fields, deterministic compile — already has a battle-tested home. Guard: reject any plan proposing numpy/scipy/sklearn/pandas/datasketch (scope creep against the "stdlib sufficient at n≈500" finding).
**Pattern extraction date:** 2026-07-20
