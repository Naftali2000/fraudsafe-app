# Phase 5: URL Threat Intelligence - Pattern Map

**Mapped:** 2026-07-22
**Files analyzed:** 18 (8 new, 10 modified/extended)
**Analogs found:** 15 exact/role-match / 18 — 3 pieces are net-new (Ed25519 detached-signature bundle, daemon refresh loop, Web Risk prefix-DB) and carry only a *partial* analog + a RESEARCH.md pattern.

> Consumes `05-CONTEXT.md` (D-01..D-08) and `05-RESEARCH.md`. Feed set is **URLhaus bundled (CC0) + Google Web Risk live-query + RDAP domain-age**; OpenPhish dropped, Safe Browsing swapped for Web Risk (D-01/D-08).
> The load-bearing analog for the whole phase is **`backend/detection/ml_signal.py`** — the Phase-4 compact-ML signal is the *same shape* as a feed hit: a bounded, sub-critical, CALIBRATION-fitted `Signal` from a guarded-optional runtime with graceful degradation. Copy it first.

---

## File Classification

| New/Modified File | Role | Data Flow | Closest Analog | Match |
|-------------------|------|-----------|----------------|-------|
| `backend/detection/feed_intel.py` | detection module | request-response + in-mem lookup | `backend/detection/ml_signal.py` | **exact** |
| `backend/detection/rdap_intel.py` | detection module | request-response + off-path network (cached) | `backend/detection/llm_intent.py` (+ ml_signal weight discipline) | role-match |
| `backend/feeds/__init__.py` (FEEDS singleton + swap) | service / singleton | event-driven (swap on refresh) | `backend/security.py` `_get_fernet` lazy singleton + `RateLimiter` module singleton | role-match |
| `backend/feeds/bundle.py` (Ed25519 sign/verify + atomic swap) | service / crypto | file-I/O + transform | `backend/security.py` (guarded crypto import + env key) + **RESEARCH Pattern 2** | partial (net-new format) |
| `backend/feeds/refresh.py` (daemon fetch/normalize/sign job) | service / background job | batch + file-I/O + daemon loop | `backend/store.py` (DATA_DIR + RLock + `_read`/`_write` + fail-closed) + `llm_intent._client` opt-in | partial (net-new loop) |
| `tools/feed_keys.py` (Ed25519 keygen CLI) | tool / utility | CLI + file-I/O | `tools/fit_calibration.py` `main()`/argparse + `security.py` key handling | role-match |
| `tests/test_feed_intel.py` | test | unit | `tests/test_ml_signal.py` | **exact** |
| `tests/test_feed_bundle.py` | test | unit | `tests/test_ml_signal.py` (fault-injection/monkeypatch idiom) | role-match |
| `tests/test_rdap_intel.py` | test | unit | `tests/test_ml_signal.py` (graceful-degradation + monkeypatch) | role-match |
| `tests/test_feed_licenses.py` | test | doc-coverage check | `tests/test_landscape_coverage.py` | **exact** |
| `detection-data/calibration.yaml` | config / SSOT data | transform (fit→emit) | itself — the `fitted:` block; `ml_cap`/`ml_weight` precedent | **exact** |
| `detection-data/schema/calibration.schema.json` | config / schema | — | itself — the `ml_cap`/`ml_weight` property precedent | **exact** |
| `detection-data/indicators.yaml` | config / data | — | itself — the `brands:` top-level DATA-list block | **exact** |
| `detection-data/schema/indicators.schema.json` | config / schema | — | itself — the `brands`/`brandList` `$defs` | **exact** |
| `NOTICE` | doc | — | itself — the numbered per-source block + the SpamShield/Nazario for-profit-drop precedent | **exact** |
| `requirements.txt` | config | — | itself — the `onnxruntime` pinned-with-justification block | **exact** |
| `backend/main.py` | controller / entry point | startup + request-response | itself — `_load_dotenv` module-load, `/api/coverage` public endpoint, `/api/health` | modify-in-place |
| `backend/detection/engine.py` | detection wiring | — | itself — the `signals += ml_signal.signal(text)` wiring (705-706) | modify-in-place |
| `tools/compile_detection.py` | tool | transform | itself — `_build_brands` + `SENDER_BRANDS`/`URL_BRANDS` emit (Python + JS + parity) | modify-in-place |
| `tools/fit_calibration.py` | tool | transform | itself — `emit_yaml` `ml_cap`/`ml_weight` lines (499-500) | modify-in-place |

---

## Pattern Assignments

### `backend/detection/feed_intel.py` (detection module, request-response)

**Analog:** `backend/detection/ml_signal.py` — the Phase-4 bounded sub-critical signal. This is a **1:1 structural template**: a feed hit is exactly the same kind of object as `ml:scam_prob`. Secondary analogs: `url_intel.py` (canonicalization), `security.py` (lazy singleton-with-lock).

**Module header + `from __future__` + CALIBRATION import** (ml_signal.py:43-53) — copy the docstring *voice* (product-oriented "why", security/privacy model, how-to-run) per CLAUDE.md:
```python
from __future__ import annotations
import logging, math, os
from pathlib import Path
from ..schema import Signal
from ._generated.calibration import CALIBRATION, MODEL_VERSION
```

**Guarded optional runtime import — degrade, never crash the app** (ml_signal.py:55-65). For feed_intel this guards nothing new (URLhaus cache is stdlib), but the Web Risk key/DB absence and the FEEDS-empty case degrade the SAME way:
```python
try:
    import onnxruntime as ort
    _ORT_OK = True
except ImportError:  # pragma: no cover - exercised via import-block in tests/test_ml_signal.py
    ort = None
    _ORT_OK = False
```

**Sub-critical weight, ASSERTED AT IMPORT** (ml_signal.py:87-90) — the URL-03 / D-05 anchor. Copy verbatim, renamed. This is the single most load-bearing pattern in the phase:
```python
_ML_CAP = CALIBRATION["ml_cap"]        # fitted on the leakage-safe holdout (D-01/CALIB-04)
_ML_WEIGHT = CALIBRATION["ml_weight"]  # fitted P(scam)->contribution slope
assert _ML_CAP < CALIBRATION["critical_weight"], \
    "ml:scam_prob must stay below the critical floor (CALIB-04: no model-alone DANGER)"
```
→ becomes `assert _FEED_WEIGHT < CALIBRATION["critical_weight"], "feed hit must stay below the critical floor (URL-03: never DANGER alone)"`. The engine already ships **two** live examples of this exact idiom to mirror: `struct:prize_call_to_claim` (engine.py:297-299, sub-critical corroborator) and `struct:prize_advance_fee` (engine.py:331-333, at/above-critical).

**Package-relative artifact path (NOT cwd-relative)** (ml_signal.py:92-93) — the bundle/cache lives under `FRAUDSAFE_DATA_DIR` (use store.py's `DATA_DIR`), but any packaged seed bundle uses this idiom:
```python
_MODEL_PATH = Path(__file__).resolve().parent / "_models" / "ml_signal_tfidf.onnx"
```

**Lazy singleton, loaded once — never per request** (ml_signal.py:95-110) — the FEEDS in-memory `frozenset` is loaded/verified once and swapped by reference; `signal()` only ever reads it (URL-02 never-block; RESEARCH Pitfall 3):
```python
_SESS = None            # the one ORT session, loaded once (like adaptive.MODEL) — never per request
def _session() -> "ort.InferenceSession":
    global _SESS
    if _SESS is None:
        so = ort.SessionOptions(); so.intra_op_num_threads = 1
        _SESS = ort.InferenceSession(str(_MODEL_PATH), sess_options=so, providers=["CPUExecutionProvider"])
    return _SESS
```

**The bounded-Signal aggregator + env-disable flag** (ml_signal.py:138-155, 121) — `signal(text) -> list[Signal]` is the one public entry the engine calls; total (returns `[]` on any failure); carries a plain-language bilingual reason (never a raw score); honors a `FRAUDSAFE_*_DISABLED` env for the rules-only calibration fit:
```python
def signal(text: str) -> list[Signal]:
    p = scam_prob(text)
    if p is None:
        return []
    w = min(_ML_CAP, _ML_WEIGHT * max(0.0, p - _ML_ONSET))
    if w <= 0.0:
        return []
    return [Signal(detector="ml:scam_prob", weight=round(w, 3),
                   text_en=_ML_REASON_EN, text_he=_ML_REASON_HE)]
```
→ feed_intel emits `Signal(detector="feed:urlhaus" | "feed:webrisk", weight=_effective_weight(age, host), text_en=…, text_he=…)`. Detector IDs are **colon-namespaced** per CLAUDE.md (`feed:urlhaus`, `feed:webrisk`).

**Decay / shared-host-cap / allowlist (D-06/D-07)** — RESEARCH Pattern 1 (05-RESEARCH.md:199-217) supplies the exact `_decay`/`_effective_weight` bodies; all four params (`feed_weight`, `feed_half_life_days`, `feed_max_age_days`, `feed_sharedhost_cap`) come from `CALIBRATION[...]`, never hard-coded.

**URL canonicalization — reuse, do not re-implement** (url_intel.py:69-79, 99-103) — parity with the offline layer + the ccSLD handling is already solved. feed_intel imports these:
```python
def _host(url: str) -> str:
    try:
        host = (urlparse(_normalize(url)).hostname or "").lower()
    except ValueError:
        return ""
    if not re.fullmatch(r"[a-z0-9._-]+|\[[0-9a-f:]+\]", host):
        return ""
    return host

def _registrable(labels: list[str]) -> str:   # 'israelpost.co.il', not 'co.il'
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _CCSLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else ".".join(labels)
```
The `shared_hosts` list (D-07) *extends* `url_intel.SHORTENERS` (url_intel.py:32-35) but ships as **DATA** in indicators.yaml (see below), read from `_generated.taxonomy` the way url_intel reads `URL_BRANDS`/`INDICATORS` (url_intel.py:22-28).

---

### `backend/detection/rdap_intel.py` (detection module, off-path cached network)

**Analog:** `backend/detection/llm_intent.py` — the existing off-critical-path, opt-in, network-degrades-gracefully layer. Secondary: `ml_signal.py` for the CALIBRATION weight + import discipline.

**Opt-in tier: build-once client that returns `None` when absent** (llm_intent.py:87-103) — the exact model for whodap-absent / `.il`-no-RDAP graceful fallback (D-02, URL-04):
```python
_client_cache = None
def _client():
    global _client_cache
    if _client_cache is not None:
        return _client_cache
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return None                    # ← whodap missing / RDAP absent degrades identically
    try:
        import anthropic
        _client_cache = anthropic.Anthropic(api_key=key)
    except Exception:
        return None
    return _client_cache
```

**Network call isolated for mocking + `except → neutral`** (llm_intent.py:106-112, 158-168) — `_raw_call` is deliberately isolated "so the fusion logic is unit-testable with a mock" (the sanctioned `_`-helper pattern, CLAUDE.md Naming). rdap_intel isolates the `whodap` lookup the same way so `test_rdap_intel.py` mocks it:
```python
def _raw_call(client, model: str, user_prompt: str) -> str:
    """Isolated API call (mock this in tests). Returns the model's text."""
    ...
# and the total wrapper:
    try:
        raw = _raw_call(client, model, prompt); data = _parse(raw)
    except Exception:
        return {"used": False}
```
→ rdap catches `whodap.errors.WhodapError` (the base of `NotFoundError` for `.il`/`.io`/`.de`) → `[]`. RESEARCH Pattern 4 (05-RESEARCH.md:271-288) supplies the `_domain_age_signal` body. Weight/threshold (`rdap_weight`, `rdap_young_days`) come from `CALIBRATION`, detector ID `rdap:young_domain`.

**Weight from CALIBRATION** — same import + (if it can escalate) the sub-critical `assert` from ml_signal.py:87-90.

---

### `backend/feeds/` — refresh + bundle sign/verify (service / background job)

Three responsibilities; RESEARCH §"Recommended Project Structure" (05-RESEARCH.md:180-193) allows folding into one package.

**FEEDS singleton + reference-swap** — analog `security.py` `_get_fernet` lazy-singleton-under-lock (security.py:37-38, 54-81) and the module-singleton idiom (`LIMITER = RateLimiter(...)`, security.py:170; `adaptive.MODEL`). RESEARCH Pattern 3 (05-RESEARCH.md:252-266) supplies the `_Feeds.swap()` body. The swap is a single reference assign (atomic in CPython); `signal()` reads `FEEDS.cache` only.

**Ed25519 sign (server) / verify-before-swap (client)** — **partial analog**: the *primitive-usage discipline* is `security.py`'s guarded crypto import + env-derived key; the *detached-sig-over-canonical-JSON + atomic `os.replace` + version-monotonic downgrade refusal* is net-new (RESEARCH Pattern 2, 05-RESEARCH.md:219-245). Mirror these two security.py pieces:
```python
# guarded import — degrade, never hard-fail (security.py:27-32)
try:
    from cryptography.fernet import Fernet, InvalidToken
    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    Fernet = InvalidToken = None
    _HAVE_CRYPTO = False

# env-secret key priority, lock-guarded lazy build (security.py:54-81)
env = os.environ.get("FRAUDSAFE_SECRET", "").strip()
if env:
    key = base64.urlsafe_b64encode(hashlib.sha256(env.encode()).digest())
    _key_source = "env"
```
→ `FEED_SIGNING_KEY` (private, Render secret, D-04) mirrors `FRAUDSAFE_SECRET`; the public key is a **pinned constant** in the verifier. Use `cryptography.hazmat.primitives.asymmetric.ed25519` (no new dep, D-04). `InvalidSignature` → keep last-good bundle (never swap unverified).

**Refresh daemon loop + on-disk cache/bundle** — **partial analog** (no background thread exists today). The persistence half copies `store.py` exactly:
```python
DATA_DIR = Path(os.environ.get("FRAUDSAFE_DATA_DIR", Path(__file__).parent / "data"))   # store.py:33
_lock = threading.RLock()                                                                 # store.py:41
def _ensure() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)                                            # store.py:44-45
```
And the **fail-closed refuse-don't-crash** discipline (store.py:461-474) is the model for "URLHAUS_AUTH_KEY absent → skip refresh, keep last-good bundle + staleness note" (RESEARCH Pitfall 5):
```python
def enqueue_review(record: dict) -> bool:
    if security.encryption_status() != "encrypted_at_rest":
        return False                      # fail closed — the queue holds message content
    with _lock:
        queue = _read(REVIEW_QUEUE_FILE)
        if len(queue) >= REVIEW_QUEUE_MAX:
            return False
        ...
```
The opt-in-skip-on-missing-key mirrors `llm_intent._client()` returning `None`. The loop body (`while True: try: _build_verify_swap() except Exception: pass; time.sleep(...)`) is RESEARCH Pattern 3 — **no APScheduler/celery** (matches the `threading.RLock` house idiom).

---

### `tools/feed_keys.py` (Ed25519 keygen CLI — dev/ops only)

**Analog:** `tools/fit_calibration.py` `main()` (argparse entry) + `tools/review_queue.py:253-307` (the `argparse.ArgumentParser` + subcommand + `if __name__ == "__main__": sys.exit(main(...))` idiom), plus `security.py`'s key-emit/restrict discipline.

```python
# tools/review_queue.py:253, 307 — the CLI shell to copy
def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(...)
    ...
if __name__ == "__main__":
    ...
```
Emits a base64 private key (→ paste into the `FEED_SIGNING_KEY` Render secret) and the base64 public key (→ paste into the verifier's pinned constant). Reuse `security._restrict` (security.py:42-51) if it ever writes a key file.

---

### `tests/test_feed_intel.py` (unit)

**Analog:** `tests/test_ml_signal.py` — **exact**. It already proves *bounded / graceful-degradation / plain-reason* for the twin signal.

**Isolation seam (copy verbatim)** (test_ml_signal.py:29-41):
```python
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
os.environ.setdefault("FRAUDSAFE_DATA_DIR", tempfile.mkdtemp(prefix="fraudsafe-ml-"))
os.environ.pop("ANTHROPIC_API_KEY", None)
from backend.detection.orchestrator import analyze, score
from backend.detection._generated.calibration import CALIBRATION
```

**Sub-critical / never-DANGER-alone through the SHARED fusion seam** (test_ml_signal.py:44-54) — the template for URL-03's `sub_critical` + `corroborated_escalates` cases:
```python
def test_bounded_no_model_alone_danger():
    assert ml_signal._ML_CAP < CALIBRATION["critical_weight"]
    conf, critical = score([Signal(detector="ml:scam_prob", weight=ml_signal._ML_CAP, text_en="", text_he="")])
    assert not critical
    assert conf < CALIBRATION["danger_t"], "a lone signal at the cap could floor DANGER alone"
```
Use `orchestrator.score()` (the public fit/serve seam, orchestrator.py:71-81) — never re-implement noisy-OR.

**Graceful-degradation via monkeypatch** (test_ml_signal.py:77-88) — the template for `never_block` (monkeypatch `open`/`httpx` to raise, assert `signal()` still reads the in-mem cache) and the empty-FEEDS case:
```python
orig_path, orig_sess = ml_signal._MODEL_PATH, ml_signal._SESS
try:
    ml_signal._MODEL_PATH = Path("/nonexistent/...onnx"); ml_signal._SESS = None
    assert ml_signal.signal("...") == []
    ...
finally:
    ml_signal._MODEL_PATH, ml_signal._SESS = orig_path, orig_sess
```

**Standalone runner (copy verbatim)** (test_ml_signal.py:133-145) — plain-Python, no pytest dep:
```python
if __name__ == "__main__":
    failed = 0
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    for name, fn in tests:
        try: fn(); print(f"  ok    {name}")
        except AssertionError as e: failed += 1; print(f"  FAIL  {name}: {e}")
    sys.exit(1 if failed else 0)
```

### `tests/test_feed_bundle.py` (unit)
**Analog:** `tests/test_ml_signal.py` (same isolation seam + monkeypatch idiom). Sign→verify round-trip, **tamper → InvalidSignature → keep last-good**, **lower/equal version refused** (downgrade). Use `cryptography`'s Ed25519 directly (no fixture key committed — generate in-test).

### `tests/test_rdap_intel.py` (unit)
**Analog:** `tests/test_ml_signal.py` graceful-degradation test (monkeypatch the isolated `_raw_call`-equivalent). Assert: `.xyz`/`.top` young-domain fires; **`.il` returns `[]` and does NOT raise** (RESEARCH Pitfall 2); a timeout → `[]`. Mock the isolated whodap lookup exactly as ml_signal mocks `_SESS`.

### `tests/test_feed_licenses.py` (doc-coverage check)
**Analog:** `tests/test_landscape_coverage.py` — **exact**. Machine-check that `NOTICE` carries a license-summary block per *integrated* feed (URL-05). Copy the doc-parse + per-item assertion + `run()`/pytest-entry/`__main__` shape:
```python
# test_landscape_coverage.py:64-72 — parse a marked block from a doc
def _block(name: str) -> str | None:
    start = f"<!-- COVERAGE:{name}:START -->"; end = f"<!-- COVERAGE:{name}:END -->"
    i = TEXT.find(start); j = TEXT.find(end)
    return TEXT[i + len(start):j] if not (i == -1 or j == -1 or j < i) else None
# :237-259 run() aggregates fails; :263-284 pytest entry points; :287-288 sys.exit(run())
```
Assert each of `{URLhaus, Google Web Risk}` (the integrated set — OpenPhish/SB deliberately ABSENT) appears with cache/redistribution/attribution terms; mirror the `NEW_P2_FAMILIES`-style documented-ground-truth constants (test_landscape_coverage.py:51-59) for the expected feed set.

---

### SSOT plumbing (extend-in-place; analog is the file's own existing block)

**`detection-data/calibration.yaml`** — add 6 keys under `fitted:` (calibration.yaml:45-51). The values are **machine-emitted, never hand-edited** (drift gate); the `provenance.method` string must record the fitting discipline. For `feed_weight` follow the **`danger_t`/`alert_floor` non-identifiable precedent** (RESEARCH Pitfall 4): it is a principled bound (`< critical_weight`) budget-verified, not corpus-fit — record `method: "principled bound (< critical_weight), budget-verified; non-identifiable from static corpus"`:
```yaml
fitted:
  caution_t: 0.29
  danger_t: 0.62
  critical_weight: 0.37
  alert_floor: 0.62
  ml_cap: 0.33
  ml_weight: 8.0
  # + feed_weight, feed_half_life_days, feed_max_age_days, feed_sharedhost_cap, rdap_weight, rdap_young_days
```
Emission point is **`tools/fit_calibration.py` `emit_yaml`** (fit_calibration.py:494-500) — add the `f"  feed_weight: {_f(sel['feed_weight'])}\n"` lines there so a fresh `--check` stays byte-identical (fit_calibration.py:654-680). Bump `version:`.

**`detection-data/schema/calibration.schema.json`** — add the 6 keys to `fitted.required` + `fitted.properties` (calibration.schema.json:18-27). `additionalProperties:false` (line 19) **forces** declaration — a fitted key with no schema entry is a hard compile failure. Copy the `ml_cap` property shape (a `[0,1]` bound + a description explaining the `< critical_weight` invariant); `feed_half_life_days`/`feed_max_age_days` need a wider `maximum` (days, not a probability) exactly as `ml_weight` widened its bound to 8 (calibration.schema.json:26).

**`detection-data/indicators.yaml`** — add `shared_hosts:` + `high_trust_allowlist:` as top-level DATA lists, modeled on the `brands:` block (indicators.yaml:292, 311-327). These are **DATA that also reaches the JS engine** (D-07), so they belong here, not as Python literals:
```yaml
brands:
  sender:
    - paypal
    - apple
    ...
```

**`detection-data/schema/indicators.schema.json`** — add `shared_hosts`/`high_trust_allowlist` to top-level `properties` with a `$defs` list type, modeled on `brands`/`brandList` (indicators.schema.json:16, 19-34). Host tokens are lowercase dotted domains — a `pattern` like `^[a-z0-9.-]+$` (looser than `brandList`'s `^[a-z0-9]+$`).

**`tools/compile_detection.py`** — emit the two new lists into BOTH `_generated/taxonomy.py` (Python) and the JS artifact + `parity.json`, modeled on `_build_brands` (compile_detection.py:463-483) and the `SENDER_BRANDS`/`URL_BRANDS` emit (Python 851-852, JS 1047-1048, parity 1167). feed_intel then imports them like url_intel imports `URL_BRANDS` (url_intel.py:22).

**`NOTICE`** — add a numbered per-feed license block modeled on the existing sources (NOTICE:19-42) and the **for-profit-drop precedent** already recorded (NOTICE:14-16: "SpamShield and the Nazario… corpora were… DROPPED… because their commercial-use licensing is unclear and FraudSafe is a for-profit product"). Document URLhaus (CC0, bundled), Web Risk (Google terms, live-query not redistributed), and — per D-08 — record that OpenPhish was DROPPED and SB swapped. `test_feed_licenses.py` machine-checks this file.

**`requirements.txt`** — add `whodap==0.1.16` as a pinned block with a justification comment, modeled on the `onnxruntime` block (requirements.txt:17-28) and the `cryptography` CVE-history block (7-15). **Gate the pin behind the package-legitimacy `checkpoint:human-verify`** (slopcheck + fail-closed pip-audit, RESEARCH §Package Audit / A4) — `whodap` is `[ASSUMED]` (slopcheck could not run on 3.14). `httpx` is already transitively present (via `anthropic`); no new HTTP dep.

---

### Wiring points (modify-in-place)

**`backend/detection/engine.py`** — fuse feed_intel exactly where ml_signal is fused (engine.py:699-706), including the cost-skip if a rule already floors DANGER:
```python
if not any(s.weight >= CALIBRATION["critical_weight"] for s in signals):
    signals += ml_signal.signal(text)
```
→ add `signals += feed_intel.signal(text)` beside it (import at engine.py:20 with `url_intel, normalize, ml_signal`). RDAP is **off-path** — do NOT add `rdap_intel` to this synchronous seam; wire it as the cached/off-critical-path lookup per CONTEXT Integration Points. The existing url-intel wiring (engine.py:664-669) shows how per-URL signals get collected.

**`backend/main.py`** — three touch points, each with an in-file analog:
- *Start the refresh daemon* — module-load side-effect idiom (`_load_dotenv()` at main.py:32; `LIMITER = RateLimiter(...)` at security.py:170). Start `threading.Thread(target=_refresh_loop, daemon=True).start()` at startup.
- *Serve the signed bundle same-origin* (D-03) — model on the public, rate-limited, non-personal endpoint `/api/coverage` (main.py:389-404) or the static mount (main.py:448-449).
- *Surface bundle staleness* — extend `/api/health` (main.py:121-134), which already reports `security`/`cloud_ai` sub-status.

---

## Shared Patterns

### 1. Sub-critical weight asserted at import (URL-03 / D-05) — the phase's spine
**Sources:** `ml_signal.py:87-90`, `engine.py:297-299` (`struct:prize_call_to_claim`), `engine.py:331-333` (`struct:prize_advance_fee`).
**Apply to:** `feed_intel.py`, `rdap_intel.py`, and the `sub_critical`/`corroborated_escalates` tests.
```python
assert _FEED_WEIGHT < CALIBRATION["critical_weight"], \
    "feed hit must stay below the critical floor (URL-03: never DANGER alone)"
```
The structural guarantee is doubly enforced: (a) the import-assert, and (b) `orchestrator._critical_present` (orchestrator.py:63-68) only floors DANGER on `weight >= critical_weight`. The CALIB-04 ml-alone clamp (orchestrator.py:158-162) is the precedent if a feed hit ever needs the same "downgrade-if-sole-cause" treatment.

### 2. Graceful degradation / opt-in tier (D-02, URL-04, never-block)
**Sources:** guarded import `ml_signal.py:55-65` ≙ `security.py:27-32`; opt-in-key-returns-None `llm_intent.py:90-103`; env priority `security.py:54-81`.
**Apply to:** feed_intel (Web Risk key/DB absent), rdap_intel (whodap absent, `.il` no-RDAP), feeds refresh (URLHAUS_AUTH_KEY / FEED_SIGNING_KEY absent → keep last-good + staleness). Every external dependency degrades to "no extra signal," never to a broken verdict path (RESEARCH §Environment Availability).

### 3. Fitted-not-hard-coded (calibration SSOT + drift gate, D-06)
**Sources:** `CALIBRATION[...]` read `ml_signal.py:87-88`; emit `fit_calibration.py:494-500`; drift `--check` `fit_calibration.py:654-680`; schema `additionalProperties:false` `calibration.schema.json:19`.
**Apply to:** every feed/RDAP weight + decay param. No `_FEED_WEIGHT = 0.30` literal in code — it reads `CALIBRATION["feed_weight"]` compiled from the YAML SSOT.

### 4. Persistent-disk store on the Render disk (FRAUDSAFE_DATA_DIR + RLock + fail-closed)
**Source:** `store.py:33-45` (DATA_DIR/RLock/`_ensure`), `store.py:461-474` (fail-closed refuse-don't-crash).
**Apply to:** the on-disk hashed cache + signed bundle. `FRAUDSAFE_DATA_DIR` is the overridable seam tests use for isolation (also the `test_ml_signal.py:34` tempdir idiom).

### 5. Ed25519 via `cryptography` only (D-04, no new crypto dep)
**Source:** the guarded-crypto-import + env-derived-key discipline `security.py:27-32, 54-81`. The private key is an env secret (`FEED_SIGNING_KEY` ≙ `FRAUDSAFE_SECRET`); the public key is pinned. Never hand-roll EdDSA (RESEARCH §Don't Hand-Roll). Format/verify-before-swap/downgrade-refusal is RESEARCH Pattern 2.

### 6. Module-style conventions (CLAUDE.md — every new .py)
**Source:** `url_intel.py:1-15`, `ml_signal.py:1-53`, `security.py:1-25`.
Rich product-oriented docstring (the "why", the security/privacy model, how-to-run) · `from __future__ import annotations` · section banners `# ---- name -----------` · colon-namespaced detector IDs (`feed:urlhaus`, `feed:webrisk`, `rdap:young_domain`) · UPPER_CASE tunables with justification comments · private `_helpers` isolated for test-mocking · sentinel `[]`/`None` returns over exceptions.

### 7. Standalone-runnable plain-Python test (no pytest dep)
**Source:** `test_ml_signal.py:133-145`, `test_landscape_coverage.py:237-288`.
**Apply to:** all four new tests — the `if __name__ == "__main__"` collect-and-run loop + `sys.exit(1 if failed else 0)`, AND pytest-visible `test_*` functions.

---

## No Analog Found (net-new — planner uses RESEARCH.md patterns)

| Piece | Role | Data Flow | Closest partial | Reason |
|-------|------|-----------|-----------------|--------|
| Ed25519 detached-signature versioned bundle + verify-before-swap + version-monotonic downgrade refusal | service / crypto | file-I/O + transform | `security.py` (Fernet is *symmetric encryption*, not signing) + the calibration/parity canonical-bytes SSOT discipline | No signing/bundle format exists in the tree. Use **RESEARCH Pattern 2** (05-RESEARCH.md:219-245) + atomic `os.replace`. |
| Daemon refresh loop (background thread on the verdict host) | service / background job | daemon loop + batch | module-singleton init (`security.LIMITER`, `adaptive.MODEL`) + `store` RLock | No background thread runs today (all handlers are sync `def`). Use **RESEARCH Pattern 3** (05-RESEARCH.md:252-266); no APScheduler/celery. |
| Web Risk local hash-prefix DB maintenance (`threatLists.computeDiff` + `hashes.search`) | service | batch diff + O(1) prefix lookup | `ml_signal` bundled-artifact-loaded-once (for the local-DB read shape) | No feed-diff protocol exists. Use **RESEARCH Code Examples** (05-RESEARCH.md:363-375) via `httpx` REST — NOT the `google-cloud-webrisk` SDK (pulls grpc/protobuf into a pip-audited tree). |

All three degrade to "no signal, never block," so absence is safe (RESEARCH §Environment Availability).

---

## Metadata

**Analog search scope:** `backend/detection/` (url_intel, ml_signal, engine, orchestrator, llm_intent), `backend/` (security, store, main), `tests/` (test_ml_signal, test_landscape_coverage), `detection-data/` + `detection-data/schema/` (calibration + indicators yaml/json), `tools/` (fit_calibration, compile_detection, review_queue), `NOTICE`, `requirements.txt`.
**Files scanned:** 19 read in full/section + 4 grep sweeps.
**Key convention source:** `CLAUDE.md` (module style, colon-namespaced signal IDs, UPPER_CASE tunables, calibration SSOT/drift-gate discipline, noisy-OR + `critical_weight` fusion).
**Pattern extraction date:** 2026-07-22
