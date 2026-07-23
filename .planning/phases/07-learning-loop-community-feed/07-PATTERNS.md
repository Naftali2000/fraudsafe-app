# Phase 7: Learning Loop & Community Feed - Pattern Map

**Mapped:** 2026-07-23
**Files analyzed:** 9 (6 modified + 3 new); `backend/main.py` carries two distinct change-sites
**Analogs found:** 9 / 9 — every file has a strong in-repo analog (6 are *self-analogs*: the change extends a seam that already lives in the same file; 3 new tests map to one shipped test scaffold)

> **Verification note:** RESEARCH cited exact seams with file:line. Every one was re-read in this session against the live source and **matches** (line numbers current as of 2026-07-23). Where RESEARCH and the live code differ in a load-bearing way it is called out inline (there was one: `c.sample` at `app.html:766` is in the *self-learned clusters* card, not the community-feed card).

> **Two-plane discipline (the governing pattern, RESEARCH §Pattern 1):** every file below sits in exactly one plane and the planner must not let them bleed. **Detection plane** = raw indicators, encrypted, engine-internal, never served (`adaptive.weights`, the SSOT candidate delta). **Feed plane** = salted-hash indicators + distinct-device counts, served, aggregate-only, never raw text (`/api/community`, the salted aggregate ledger). The k=5 distinct-*device* primitive is shared by both planes.

---

## File Classification

| New/Modified File | Role | Data Flow | Plane | Closest Analog | Match Quality |
|-------------------|------|-----------|-------|----------------|---------------|
| `backend/detection/adaptive.py` | service / model (detection engine) | event-driven (report → corroboration → bounded weight move) | detection | itself — `ingest_report:156` gap + `active_campaigns:307` aggregate readout | self / exact |
| `backend/main.py` — ingest wiring | route / controller | request-response | detection | its own `/api/report:227` handler (line 244) | self |
| `backend/main.py` — `/api/community` | route / controller | request-response (read aggregate) | feed | `/api/coverage:438` + `/api/metrics:457` (both in-file) | exact |
| `backend/detection/review_capture.py` | utility (crypto / one-way hash) | transform | feed | itself — `_salt:126` / `salted:133`; reconcile to `security.secret_salt:91` | self / exact |
| `tools/review_queue.py` | CLI / operator tool | batch (offline, human+eval gated) | promotion | itself — `main:253` subparser block + `confirm:143`; invokes `eval_harness.run:91` + `compile_detection.main:1329` | self / exact |
| `detection-data/indicators.yaml` | config / data (SSOT source) | batch (compiled → `_generated/*`) | detection | itself — existing indicator entries `17+` (`version:15`) | self |
| `frontend/app.html` | component (single-file PWA view) | request-response (fetch + render) | feed | its own `engineSection:754` render block | self |
| `tests/test_corroboration.py` (NEW) | test | unit | detection | `tests/test_review_export.py:31-47` isolation scaffold | role-match |
| `tests/test_promote_gate.py` (NEW) | test | integration | promotion | `tests/test_review_export.py` scaffold + subprocess eval invoke | role-match |
| `tests/test_community_kanon.py` (NEW) | test | unit | feed | `tests/test_review_export.py:31-47` isolation scaffold | role-match |

---

## Pattern Assignments

### `backend/detection/adaptive.py` (service/model, event-driven, DETECTION plane)

**Analog:** itself — the corroboration logic to replace and the aggregate-readout to copy both already live here.

**LEARN-03 core change — the gap to close** (`ingest_report`, lines 166-187, gap at 169-181):
```python
# CURRENT (VERIFIED adaptive.py:166-181) — two defeatable weaknesses:
inds = _indicators(text)
import hashlib as _h
rhash = _h.sha256((text or "").strip().lower().encode()).hexdigest()[:12]   # MESSAGE hash, not device
for ind in inds:
    if ind.startswith(("u:", "w:", "h:", "p:")):     # (1) specific → promoted on ONE report (poisoning gap)
        self.weights[ind] = min(MAX_WEIGHT, self.weights.get(ind, 0.0) + LEARN_RATE)
        self.pending.pop(ind, None)
        continue
    seen = self.pending.get(ind, [])                 # generic → require corroboration
    if rhash not in seen:
        seen.append(rhash)
    self.pending[ind] = seen[-5:]
    if len(set(seen)) >= 2:                          # (2) threshold 2, and TWO msgs from ONE device pass
        self.weights[ind] = min(MAX_WEIGHT, self.weights.get(ind, 0.0) + LEARN_RATE)
        self.pending.pop(ind, None)
```
Target (RESEARCH §Pattern 2): signature gains `device_id`; `pending[ind]` becomes a **set of salted device pseudonyms**; threshold 2→5; **delete the `startswith(("u:","w:","h:","p:"))` fast-path** so ALL types are gated. Reuse the shipped hash — do not hand-roll:
```python
pseudo = review_capture.salted("dev:" + (device_id or ""))   # same salted identity the queue writes (review_capture.py:189)
K = 5
for ind in inds:                                     # every type gated now (D-04) — no fast-path
    seen = set(self.pending.get(ind, []))
    seen.add(pseudo)                                 # DEDUP by (device, indicator): a set → one device once (D-05)
    self.pending[ind] = list(seen)[-64:]
    if len(seen) >= K:                               # 5 DISTINCT DEVICES
        self.weights[ind] = min(MAX_WEIGHT, self.weights.get(ind, 0.0) + LEARN_RATE)
        self.pending.pop(ind, None)
```

**Aggregate-only readout to MIRROR** for the new `community_trends()` (`active_campaigns`, lines 307-316) — this is the exact "served side strips raw content" discipline the feed test enforces:
```python
# VERIFIED adaptive.py:307-316
def active_campaigns(self, limit: int = 5) -> list[dict]:
    # AGGREGATE-ONLY (F3): the raw 120-char message `sample` is deliberately NOT
    # returned. ... Only non-content aggregates — id, family id, count, age — leave here.
    cs = sorted(self.campaigns, key=lambda c: (c["count"], c["last_seen"]), reverse=True)
    return [{"id": c["id"], "family": c.get("family"), "count": c["count"],
             "age_hours": round((time.time() - c["first_seen"]) / 3600, 1)}
            for c in cs[:limit]]
```
The new `community_trends(k=5, window_days=...)` follows this shape but **counts distinct salted devices** (not `count` = reports) and additionally its backing *store* holds only salted hashes.

**Encrypted persistence to extend** (`_save:135-153` / `_load:109-133`): the new salted per-family aggregate ledger persists via the SAME `_save`/`_load` Fernet path — add keys to the `json.dumps({...})` payload at 146-152 and the `d.get(...)` block at 126-133; respect the bounded-trim idiom (`pending` trim at 144-145).

**Caps that are the adaptive layer's ENTIRE safety budget** (do NOT weaken — RESEARCH Pitfall 3, the layer is live but NOT eval-gated): `MAX_WEIGHT = 0.6` (line 49), `LEARN_RATE = 0.18` (48), `adaptive:learned` output capped `min(0.55, total)` (294), `_too_common` benign guard (270-281).

**Anti-pattern (D-06):** do NOT route `observe:203-249` (`OBSERVE_MAX 0.35`) through the k=5 gate — it is device-agnostic self-learning, not corroboration.

**New `s:` template indicator** (D-09 4th type) goes in `_indicators:66-85` (currently emits `t:/b:/u:/w:/h:/p:`, no `s:`). Derive from `normalize.for_matching()` — see Shared Patterns.

---

### `backend/main.py` — ingest wiring (route, request-response, DETECTION plane)

**Analog:** its own `/api/report` handler. The change is **one keyword argument**.

**The one-line wiring the whole gate depends on** (`report`, lines 240-244):
```python
# VERIFIED main.py:240-244
owns = bool(req.verdict_id) and store.set_user_action(req.verdict_id, "reported", dev["id"])
campaign = None
if owns and req.content and security.INGEST_LIMITER.allow("ingest:" + dev["id"]):
    from .detection.adaptive import MODEL as ADAPTIVE
    campaign = ADAPTIVE.ingest_report(req.content, req.fraud_family)     # ← add device_id=dev["id"]
```
`dev["id"]` is already in scope (ownership gate + `INGEST_LIMITER` key both use it). `/api/feedback:259-281` has the identical shape at line 269-271 if feedback should thread device too (planner's call — `ingest_feedback` currently takes no device).

---

### `backend/main.py` — `/api/community` (route, request-response, FEED plane)

**Analog:** `/api/coverage:438` (aggregate-only + per-IP rate limit) and `/api/metrics:457` (honest-or-nothing). Both are in the same file, a few hundred lines up.

**DELETE this fabricated feed** (`community`, lines 533-550) — note it takes **no `request`** and has **no rate limit** today:
```python
# VERIFIED main.py:533-550 — the LEARN-04 delete target
@app.get("/api/community")
def community(lang: str = "en"):
    feed_en = [
        {"title": "Fake parcel 'customs fee' texts", "trend": "+38% today", ...},
        ...
    ]
    # "demo": clients should label this feed as illustrative example data.
    return {"campaigns": feed_he if lang == "he" else feed_en, "demo": True}
```

**Rate-limit + aggregate pattern to COPY** (`/api/coverage`, lines 447-453):
```python
# VERIFIED main.py:447-453 — public, unauthenticated, per-IP limited, aggregate-only
ip = request.client.host if request.client else "anon"
if not security.LIMITER.allow("coverage:" + ip):
    raise HTTPException(status_code=429, detail="Too many requests — slow down.")
from .detection.adaptive import MODEL as ADAPTIVE
return {"engine": engine.coverage(), "learning": ADAPTIVE.stats(),
        "campaigns": ADAPTIVE.active_campaigns()}
```

**Honest-or-nothing pattern to COPY** (`/api/metrics`, lines 483-498) — the D-08 "never a fabricated number" contract already has a shipped idiom:
```python
# VERIFIED main.py:483-498 — never a fake 0; return an explicit unavailable/empty shape
r = redis_client.get_redis()
if r is None:
    return {"available": False, "reason": "metrics store unavailable"}   # honest unknown
...
return {"available": True, "analyzed": analyzed, "escalated": escalated, ...}
```

**Target shape** (RESEARCH §Code Examples): new `community(request: Request, lang="en")` — add the `request` param (current def lacks it), per-IP `security.LIMITER.allow("community:" + ip)`, read `ADAPTIVE.community_trends(k=5, window_days=COMMUNITY_WINDOW_DAYS)`, and below k=5 return `{"trends": [], "status": "not_enough_data"}` — never a number. Feed is intentionally **unauthenticated** (no `_auth:86` call), exactly like coverage/metrics. Add a module constant `COMMUNITY_WINDOW_DAYS = 30` with a justification comment (do NOT reuse the Phase-5 `feed_half_life_days` calibration keys — RESEARCH Pitfall 7).

---

### `backend/detection/review_capture.py` (utility/crypto, transform, FEED plane)

**Analog:** itself — the salted primitive is already shipped and in use; the change is a one-symbol salt-basis reconciliation (D-10).

**The salted primitive to REUSE verbatim** (never re-implement — a second impl risks a different salt basis → incomparable hashes):
```python
# VERIFIED review_capture.py:126-137 — already shipped, already writes reporter_pseudonym/indicator_hashes
def _salt() -> bytes:
    """k-anon salt ... derived from the SAME server secret that keys the Fernet-at-rest cipher."""
    return hashlib.sha256(("kanon:" + os.environ.get("FRAUDSAFE_SECRET", "")).encode()).digest()

def salted(indicator: str) -> str:
    return hashlib.sha256(_salt() + indicator.encode()).hexdigest()[:16]
```

**D-10 reconciliation** (RESEARCH Open-Q2 / Runtime State Inventory): swap `os.environ.get("FRAUDSAFE_SECRET", "")` → `security.secret_salt()` so a key-file-only box (no env var) is still salted:
```python
# VERIFIED security.py:91-109 — the canonical basis D-10 names (env → file → generate; never empty)
def secret_salt() -> str:
    env = os.environ.get("FRAUDSAFE_SECRET", "").strip()
    if env:
        return env
    _get_fernet()                       # materialize the key file via env→file→generate
    if _KEY_FILE.exists():
        return _KEY_FILE.read_bytes().strip().decode("utf-8", "replace")
    return ""
```
> **State caveat (documented, low-risk):** on Render (`FRAUDSAFE_SECRET` set) the two bases are identical → no-op. On a key-file-only dev box, existing `data/review_queue.json` salted values become incomparable to new ones — harmless pre-k=5 in early beta, but the plan must state it consciously.

**Phase-7-ready record fields to feed the aggregate** (`enqueue` record, lines 176-194): `reporter_pseudonym = salted("dev:" + device_id)` (189), `indicator_hashes` (191-192, strong artifacts only), `cluster_id: None` (190, "filled by Phase 7 burst-dedup"), `capture_ts` (193). The comments explicitly reserve these for this phase.

---

### `tools/review_queue.py` (CLI/operator tool, batch, PROMOTION pipeline)

**Analog:** itself — `promote`/`rollback` are new subparsers beside the existing `list`/`confirm`/`export`, reusing the same helpers.

**Subparser structure to EXTEND** (`main`, lines 253-278) — add `promote`/`rollback` beside these:
```python
# VERIFIED review_queue.py:253-278 — argparse subparsers; add promote/rollback here
def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="review_queue", description="... LOCAL and offline; no HTTP surface.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", ...)
    c = sub.add_parser("confirm", ...); c.add_argument("index", type=int, ...); ...
    e = sub.add_parser("export", ...); e.add_argument("--target", default=str(CORPUS_PATH), ...)
    args = p.parse_args(argv)
    if args.cmd == "list":    return _print_list()
    if args.cmd == "confirm": ...
    if args.cmd == "export":  ...
```

**Reuse (do NOT rebuild):** `_load_queue:93` (`store.read_review_queue`), `_valid_families:76`, `is_critical:86`, `confirm:143`, the fail-closed encrypted-write guard `_save_queue:97-104`, `_ROOT:54`, `CORPUS_PATH:72`. The module docstring (9-13) states the "privileged writes stay offline-CLI, no `/api` surface" rationale the promote/rollback commands inherit.

**The eval gate is a hard, existing contract** — the CLI *invokes* `tests/eval_harness.py` and refuses on non-zero exit; it NEVER edits it:
```python
# VERIFIED eval_harness.py: run() (line 91) returns int 0/1; _reset_adaptive (62-74) proves the
# adaptive layer runs on a PRISTINE model inside the harness → the adaptive move is NOT eval-gated.
# The promote CLI shells out and obeys the verdict:
rc = subprocess.run([sys.executable, "tests/eval_harness.py"], cwd=_ROOT).returncode
if rc != 0:
    _revert_candidate_delta(...)          # revert the yaml + recompiled artifacts
    raise SystemExit("promotion REFUSED: eval harness failed — FPR/recall would regress")
```

**Ordered promote steps (RESEARCH §Pattern 3, Pitfall 4 — recompile is NOT optional):**
1. gather confirmed / k≥5-corroborated indicators (raw, from the queue via `_load_queue`),
2. append a **versioned delta** into `detection-data/indicators.yaml`,
3. run `tools/compile_detection.py` → `_generated/*` + `RULESET_VERSION` rolls,
4. run `tests/eval_harness.py`; exit 0 → leave committed, exit 1 → **revert + abort**.

`rollback` = revert detection-data to the prior committed `RULESET_VERSION` (git revert of the promote commit) + recompile.

**Version-stamp seam** (`compile_detection.emit_calibration`, line 1288) — rolls automatically, cannot be forgotten:
```python
# VERIFIED compile_detection.py:1288 — content-hash over parity.json bytes
ruleset_version = "rs_" + hashlib.sha256(parity_bytes).hexdigest()[:12]
```
`main:1329` writes all four artifacts (`taxonomy.py`, `taxonomy.js`, `parity.json`, `calibration.py`). Current shipped stamp: `RULESET_VERSION = 'rs_6e844ed5c852'` (`_generated/calibration.py:39`).

---

### `detection-data/indicators.yaml` (config/data SSOT, batch-compiled, DETECTION plane)

**Analog:** itself — the promote CLI appends a delta in the existing entry format.

**Structure the delta must match** (`version:15`, indicators list `17+`):
```yaml
# VERIFIED indicators.yaml:15-25
version: 1
indicators:
  - id: bank_details
    kind: rail
    weight: 0.35
    regex: '\b(account number|card number|cvv|...)\b'
    flags: [i]
    evidence:
      en: 'Asks for full card or online-banking details — never share these.'
      he: 'מבקש פרטי כרטיס מלאים או בנקאות מקוונת — לעולם אל תשתף אותם.'
```
Contract: `detection-data/schema/indicators.schema.json`. A dangling reference is a failed build; a stale `_generated/*` reddens the CI drift gate (`ci.yml:91-125`). Compiling INTO this SSOT (rather than a separate runtime-loaded candidate file) keeps drift-gate coverage + JS/offline parity — RESEARCH §Pattern 3 / Assumption A2.

---

### `frontend/app.html` (component, request-response, FEED plane)

**Analog:** its own `engineSection` render block — change the consumed shape, reuse the card idiom.

**Current feed consumer** (`engineSection`, lines 754-772):
```javascript
// VERIFIED app.html:754-762 — reads com.campaigns, guards on !com.demo, renders title/area/trend/severity
async function engineSection(cov){
  const com=await api("/api/community?lang="+lang);
  let out="";
  if(com&&com.campaigns&&com.campaigns.length&&!com.demo){        // the demo guard already suppresses the fake feed
    out+=`<div class="card"><h2>${t("radarTitle")}</h2>
      <p class="muted tiny" ...>${t("radarSub")}</p>
      ${com.campaigns.map(c=>`<div class="row"><span class="sig ${esc(c.severity)}"></span>
        <div class="g"><div class="t">${esc(c.title)}</div><div class="s">${esc(c.area)}</div></div>
        <span class="trend">${esc(c.trend)}</span></div>`).join("")}</div>`;}
```
Change to consume the new `{trends:[{family, family_name, count, as_of}], status}` shape; render `not_enough_data` as an honest empty state. Dense single-file JS idiom (CLAUDE.md Frontend Style): `const`-heavy, `esc()` every interpolation, `api()` helper (never raw fetch), `t(k)` i18n.

**i18n keys** (already present, reuse/adjust): `radarTitle`/`radarSub`/`demoTag` at **317-318** (en) and **409-410** (he).

> **Correction to a RESEARCH aside:** the `${esc(c.sample)}` at **line 766** is inside the *self-learned clusters* card (`cov.campaigns`, lines 763-767), NOT the community-feed card (757-762). It renders `undefined` because `active_campaigns()` strips `sample` (adaptive.py:308). The LEARN-04 frontend pass MAY clean this cosmetic mismatch but it is a different card than the feed replacement — do not conflate them.

---

### `tests/test_corroboration.py` (NEW — unit, DETECTION plane)

**Analog:** `tests/test_review_export.py` isolation scaffold.

**Isolation + dual-entry scaffold to COPY** (lines 31-47):
```python
# VERIFIED test_review_export.py:31-47 — DATA_DIR set BEFORE importing backend.store; no live LLM
import os, sys, tempfile
from pathlib import Path
os.environ["FRAUDSAFE_DATA_DIR"] = tempfile.mkdtemp(prefix="fraudsafe-<name>-test-")
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend import store                              # noqa: E402
# ... dual entry: def run() -> int  AND  def test_*()  (plain assert, runnable standalone or via pytest)
```
For the adaptive singletons, mirror `eval_harness._reset_adaptive:62-74` (rebind `adaptive._DATA_DIR`/`._MODEL_FILE` to a temp dir + reinstantiate `AdaptiveModel()`) so each test starts pristine.

**Cases (RESEARCH Test Map):** 4 distinct devices → no weight move; the 5th distinct device → move; 5 reports from ONE device → no move (dedup); `u:/w:/h:/p:` no longer promote on a single report.

---

### `tests/test_promote_gate.py` (NEW — integration, PROMOTION plane)

**Analog:** `test_review_export.py` scaffold + a subprocess eval invoke.

Needs a temp SSOT copy + a deliberately FPR-regressing delta fixture. Assert `promote()` refuses when `eval_harness` returns rc≠0 (and reverts the yaml + `_generated/*`); assert `rollback` restores the prior `RULESET_VERSION`. Guard: `git diff --exit-code tests/eval_harness.py` (byte-identity — the harness is sacred).

---

### `tests/test_community_kanon.py` (NEW — unit, FEED plane)

**Analog:** `test_review_export.py:31-47` isolation scaffold.

**Cases (RESEARCH Test Map + Pitfall 6):** <5 reporters → `{status:"not_enough_data"}`; ≥5 → `{family, count, as_of}`; and the load-bearing LEARN-05 assertion — **every string value in the served/stored aggregate is a salted hex, an SSOT family id/name (`FAMILY_BY_ID`), or a number** — zero raw substrings of any report input.

---

## Shared Patterns

### Salted one-way indicator hash (LEARN-05, D-10)
**Source:** `backend/detection/review_capture.py:126-137` (`_salt`/`salted`) reconciled to `backend/security.py:91` (`secret_salt`).
**Apply to:** `adaptive.py` (device pseudonym + salted aggregate ledger), `review_capture.py` (basis swap), the feed endpoint, `test_community_kanon.py`.
Reuse `review_capture.salted(...)` everywhere — one salt basis or the hashes are incomparable across the two planes. Do NOT hand-roll a second sha256 wrapper.

### Aggregate-only served readout (F3, LEARN-05)
**Source:** `backend/detection/adaptive.py:307-316` (`active_campaigns` strips the raw `sample`).
**Apply to:** the new `community_trends()` and `/api/community`.
Served shape carries only ids, salted hex, counts, timestamps — never a message-derived string.

### Honest-or-nothing response (D-08 honesty constraint)
**Source:** `backend/main.py:483-498` (metrics returns `{"available": False, ...}`, never a fake 0).
**Apply to:** `/api/community` (below k=5 → `{"status": "not_enough_data"}`), and the frontend empty state.

### Public unauthenticated endpoint + per-IP rate limit
**Source:** `backend/main.py:447-449` (`security.LIMITER.allow("coverage:" + ip)` + 429).
**Apply to:** `/api/community` (`"community:" + ip`). No `_auth` — aggregate/public by design (ASVS V2/V13).

### Encrypted-at-rest durable ledger
**Source:** `backend/detection/adaptive.py:135-153` (`_save`/`_load`, Fernet via `security.encrypt`) + bounded-trim idiom (144-145); `store._write` fail-closed guard mirrored in `review_queue._save_queue:97-104`.
**Apply to:** the salted per-family aggregate ledger and the re-keyed `pending` — extend the existing payload, do NOT add a new store. (RESEARCH A1: keep it here, NOT Redis, NOT the consent-gated queue.)

### Reuse the shipped rate limiters (do NOT add new counters)
**Source:** `backend/security.py:191` (`LIMITER` 120/60), `:199` (`REGISTER_LIMITER` 5/600 — now **load-bearing for LEARN-03** Sybil defense, Pitfall 5), `:218` (`INGEST_LIMITER` 12/300 — the D-05 per-device burst gate, already wired at `main.py:242`).

### Offline test isolation + dual-entry
**Source:** `tests/test_review_export.py:31-47` (`FRAUDSAFE_DATA_DIR = tempfile.mkdtemp(...)` before importing `backend.store`; `run()` + `def test_*`; plain assert; temp corpus, real files untouched) + `eval_harness._reset_adaptive:62-74` for pristine singletons.
**Apply to:** all three new test files.

### Module conventions (CLAUDE.md)
**Apply to:** every changed/new module — rich why-oriented docstring, `from __future__ import annotations`, UPPER_CASE tunables with justification comments (`COMMUNITY_WINDOW_DAYS = 30`), colon-namespaced indicator ids (`s:` joins `t:/b:/u:/w:/h:/p:`), section banners, relative imports (`from .. import security`).

---

## No Analog Found

None. Every file has a strong in-repo analog — 6 change-sites extend a seam that already lives in the same file (the strongest possible "copy the adjacent pattern"), and the 3 new tests all map to `tests/test_review_export.py`. The two design recommendations flagged MEDIUM by RESEARCH (candidate-delta-into-SSOT A2; template-hash derivation A3) have grounded patterns to copy (`indicators.yaml` entry format; `normalize.for_matching:97`), so no file needs to fall back to RESEARCH abstractions.

| File | Role | Data Flow | Reason |
|------|------|-----------|--------|
| *(none)* | — | — | Full analog coverage. |

---

## Metadata

**Analog search scope:** `backend/`, `backend/detection/`, `tools/`, `tests/`, `detection-data/`, `frontend/` (repo root `fraudsafe-app/`).
**Files scanned (read in-session):** `adaptive.py`, `review_capture.py`, `security.py`, `main.py` (3 ranges), `normalize.py`, `review_queue.py`, `indicators.yaml`, `test_review_export.py`, `eval_harness.py`, `compile_detection.py`, `app.html` (2 ranges) — plus grep across all `*.py`.
**Seam verification:** every RESEARCH-cited file:line re-read and confirmed current (2026-07-23). One load-bearing correction logged (`app.html:766` `c.sample` is in the clusters card, not the feed card).
**Pattern extraction date:** 2026-07-23
