---
phase: 07-learning-loop-community-feed
reviewed: 2026-07-23T12:33:53Z
depth: deep
diff_range: 654c92f..HEAD
files_reviewed: 10
files_reviewed_list:
  - backend/detection/adaptive.py
  - backend/detection/review_capture.py
  - backend/main.py
  - tools/review_queue.py
  - frontend/app.html
  - frontend/sw.js
  - tests/test_corroboration.py
  - tests/test_promote_gate.py
  - tests/test_community_kanon.py
  - tests/test_detection.py
findings:
  high: 2
  medium: 4
  low: 3
  total: 9
status: issues-found
---

# Phase 07: Learning Loop & Community Feed — Code Review Report

**Reviewed:** 2026-07-23T12:33:53Z
**Depth:** deep (cross-file trace: main.py → adaptive.py → schema.py → store.py → security.py; review_queue.py CLI traced end to end including its git/subprocess seams)
**Files Reviewed:** 10 (`detection-data/` had no changes in this diff — confirmed via `git diff --stat`, nothing to review there)
**Status:** issues-found → **resolved** — the review-fix pass (2026-07-23) closed 8/9; the dedicated Sybil-hardening pass (2026-07-23) then closed the last one, MEDIUM-02

---

## Resolution — review-fix pass (2026-07-23)

All HIGH / MEDIUM / LOW findings were fixed with tests, each committed atomically on the
`master` working tree. MEDIUM-02 was intentionally deferred out of the review-fix pass (it is a
threat-model change, not a review-fix) and then closed in a **dedicated Sybil-hardening pass
(2026-07-23)** — a registration proof-of-work; see its row and the annotation under MEDIUM-02.

| Finding | Outcome | Commit |
|---|---|---|
| **HIGH-01** | FIXED (+ regression test) | `50ee21d` |
| **HIGH-02** | FIXED (+ test) | `64d7121` |
| **MEDIUM-01** | FIXED (+ test) | `53a87c6` |
| **MEDIUM-02** | FIXED (registration proof-of-work + test) | `378f7f1` · `4a3e7db` · `54f6d37` |
| **MEDIUM-03** | FIXED (test rewritten) | `18555d4` |
| **MEDIUM-04** | FIXED (+ test) | `338b08d` |
| **LOW-01** | DOCUMENTED as deferred (D7-DEFER-2) | `40c0ed3` |
| **LOW-02** | FIXED | `b3c1106` |
| **LOW-03** | FIXED (+ test) | `77752a0` |

**Gates (all green):** `eval_harness.py` PASS + byte-identical (sacred, untouched) ·
`test_detection.py` 96/96 · `test_corroboration.py` 6/6 · `test_promote_gate.py` 6/6 ·
`test_community_kanon.py` 8/8 · `test_verdict_quality.py` 66 strings ·
`fit_calibration.py --check` EN/HE fpr 0.000, crit 1.000.

Per-finding outcomes are also annotated inline under each heading below.

---

## Summary

The k=5 distinct-device corroboration re-key (LEARN-03) is implemented correctly on
its happy path: the single-report fast-path is genuinely gone for every indicator
type (`t:`/`b:`/`u:`/`w:`/`h:`/`p:`/`s:`), the device pseudonym is the
server-issued `dev["id"]` (never client free-text), dedup is by salted pseudonym so
repeats from one device never accumulate, the `Lock→RLock` change is correct and
covers every new mutation path, and the two-plane separation (raw/encrypted
detection plane vs. salted/aggregate feed plane) holds — I could not find a path
where message-derived text reaches `/api/community`, the persisted community
ledger, or a log line. `tools/review_queue.py promote()`'s eval-gate-and-revert is
correctly `finally`-guarded against both refusal and crash. The five test suites
the task named as green are indeed exercising real invariants, not tautologies.

That said, five categories of latent defects survived that green gate, precisely
because the tests only exercise happy paths and pristine state:

1. **`rollback()`'s SSOT snapshot only covers 1 of the 5 files it mutates**, so a
   recompile failure *after* a successful multi-file `git checkout` leaves a
   half-reverted tree — the exact failure mode the function's own docstring
   promises can't happen.
2. **The community feed's family axis trusts an unverified, client-supplied
   string.** `req.fraud_family` is never cross-checked against the content or the
   device's own stored verdict, so ~5 registered devices (the same Sybil
   prerequisite the corroboration gate already assumes away) can fabricate an
   arbitrary "trending scam family" on the feed that this phase explicitly built
   to replace a *known-fabricated* demo feed. The tactic axis does not share this
   flaw (it's regex-derived from the actual text).
3. A **localization regression**: the new `/api/community` payload always serves
   English family/tactic labels, even though the SSOT has Hebrew translations
   sitting right next to the English ones, and the endpoint dropped its `lang`
   parameter entirely.
4. Two places where the security model is **weaker than its own comments claim**:
   legacy pre-migration `pending` entries silently count toward the new
   distinct-*device* threshold, and the entire k=5 defense rests on device
   registration being expensive, which it isn't.
5. A **stale test** that still passes post-rewrite but no longer tests what its
   name says it tests, because it wasn't updated to pass `device_id=` like its two
   sibling tests in the same file were.

## High

### HIGH-01: `rollback()` can leave detection-data in a half-reverted, inconsistent state

> **[review-fix 2026-07-23] FIXED — `50ee21d`.** `_snapshot_ssot` gained an `extra_paths` arg; `rollback` now snapshots EVERY tracked `detection-data/*.yaml` it git-checks-out, so a post-checkout recompile failure restores the full SSOT. New promote-gate regression test injects a post-checkout recompile failure and asserts all five yaml files are byte-restored.

**File:** `tools/review_queue.py:299-311` (`_snapshot_ssot`) and `tools/review_queue.py:505-545` (`_tracked_detection_yaml`, `rollback`)

**Issue:** `_snapshot_ssot()` only ever captures `INDICATORS_YAML` (`detection-data/indicators.yaml`, line 302-303) plus the `_generated` artifact trees. But `rollback()` computes `yamls = _tracked_detection_yaml()` (line 526), which is **all five** tracked `detection-data/*.yaml` files (verified: `calibration.yaml`, `indicators.yaml`, `normalize.yaml`, `tactics.yaml`, `taxonomy.yaml`), and runs `git checkout <to> -- <all five>` (line 533) against the working tree. If that checkout succeeds but the subsequent recompile fails (line 537-538, e.g. because the just-checked-out `taxonomy.yaml`/`tactics.yaml`/`normalize.yaml`/`calibration.yaml` are incompatible with the pre-rollback `indicators.yaml`, or any transient compiler error), the `finally` block (line 543-545) calls `_restore_ssot(snapshot)` — which only knows how to restore `indicators.yaml`. The other four yaml files stay checked out to `to`'s version. The working tree ends up with `indicators.yaml` back at its pre-rollback content while the other four SSOT source files sit at a *different* committed version — a genuinely mixed, inconsistent SSOT, silently, with no error surfaced about the partial restore.

This directly contradicts the function's own documented guarantee: *"Reuses the shared `_snapshot_ssot`/`_restore_ssot` guard so a failed `git checkout` or recompile cannot leave a half-reverted tree."*

This path is **completely untested**: `tests/test_promote_gate.py::check_rollback_restores_prior` only calls `rollback(to="HEAD")` on a state where just-promoted `indicators.yaml` is the only file that actually changed, and the recompile always succeeds (`done=True` before `finally` ever needs to restore anything). The recompile-fails-after-checkout-succeeds branch has zero coverage.

**Fix:** Either widen `_snapshot_ssot()` to snapshot every path `_tracked_detection_yaml()` returns (not just the hardcoded `INDICATORS_YAML`), or give `rollback()` its own snapshot that includes all five files:

```python
def _snapshot_ssot(extra_paths: tuple[Path, ...] = ()) -> dict[Path, bytes]:
    snap: dict[Path, bytes] = {}
    for p in (INDICATORS_YAML, *extra_paths):
        if p.exists():
            snap[p] = p.read_bytes()
    for d in _SSOT_GENERATED_DIRS:
        ...
    return snap

def rollback(to: str = "HEAD") -> str:
    yamls = _tracked_detection_yaml()
    if not yamls:
        raise RuntimeError("no tracked detection-data/*.yaml to roll back")
    snapshot = _snapshot_ssot(extra_paths=tuple(_ROOT / y for y in yamls))
    ...
```
Add a test that injects a recompile failure (e.g. `monkeypatch compile_detection.main` to return 1) after a multi-file checkout and asserts **all five** yaml files are restored, not just `indicators.yaml`.

### HIGH-02: `/api/community`'s family axis can be fabricated — `req.fraud_family` is never checked against report content or the stored verdict

> **[review-fix 2026-07-23] FIXED — `64d7121`.** `/api/report` now credits the SERVER-derived family: new `store.verdict_family_for` reads the engine family of the F5-owned verdict, falling back to an offline re-derivation from the reported content; `req.fraud_family` is ignored for the feed (mirrors the text-derived tactic axis). Test proves a mislabeled client family is not credited to the ledger.

**File:** `backend/main.py:244` (call site), `backend/detection/adaptive.py:260-262` (crediting), `backend/schema.py:142` (schema)

**Issue:** `ReportRequest.fraud_family` (`backend/schema.py:142`) is a free client string, only length-capped (`max_length=64`) — not an enum, not derived server-side. `backend/main.py:244` passes it straight through: `ADAPTIVE.ingest_report(req.content, req.fraud_family, device_id=dev["id"])`. Inside `ingest_report`, the *only* gate before crediting the community ledger is membership in the SSOT id set:

```python
# backend/detection/adaptive.py:260-262
if family is not None and family in FAMILY_BY_ID:    # SSOT-known families only (rejects client junk keys)
    self._record_reporter(self.community, family, pseudo, now)
```

There is no check that `family` has anything to do with `text`. `store.set_user_action()` (the `owns` gate in `main.py:240`) only verifies the `verdict_id` belongs to a verdict this device previously received — it never compares `req.fraud_family` against that verdict's own (engine-computed) `fraud_family`. Concretely: a device can `POST /api/analyze` with any innocuous content to obtain an owned `verdict_id`, then `POST /api/report` with `{verdict_id, content: "hello", fraud_family: "pig_butchering"}` (or any real family id) and it will be credited to `self.community["pig_butchering"]`. Repeat with 5 registered devices (the same registration cost already discussed in MEDIUM-02) and `/api/community` will report `pig_butchering` as an actively-trending, k=5-corroborated scam family — a fully fabricated data point on the exact feed this phase was built to make honest (D-08: *"never a fabricated number"*; CLAUDE.md: *"No fabricated data shown to users... must be real or clearly labeled as examples"*).

The **tactic axis does not have this flaw** — tactic crediting (`adaptive.py:268-270`) is derived by regex-matching the actual report text against the SSOT tactic patterns, so a report can't claim a tactic it doesn't textually exhibit. Only the client-supplied `family` field is unchecked.

**Fix:** Don't trust the request body's `fraud_family` for the community-feed write path. The server already has the real, engine-computed family for that `verdict_id` in the log (`orchestrator.py` sets `Verdict.fraud_family`, and `store.add_log` persists the full verdict). Look it up instead of trusting the client:

```python
# backend/main.py — /api/report, replace the blind pass-through
owns = bool(req.verdict_id) and store.set_user_action(req.verdict_id, "reported", dev["id"])
verified_family = store.verdict_family_for(req.verdict_id, dev["id"]) if owns else None  # new store helper: reads the STORED verdict's own fraud_family
campaign = None
if owns and req.content and security.INGEST_LIMITER.allow("ingest:" + dev["id"]):
    from .detection.adaptive import MODEL as ADAPTIVE
    campaign = ADAPTIVE.ingest_report(req.content, verified_family, device_id=dev["id"])
```
If the verdict has aged out of the (1000-entry, short-retention) log, fail closed — credit no family rather than trusting the client. As a smaller interim mitigation, at minimum don't feed client-supplied `family` into the *public feed* (`self.community`) while still allowing it for the lower-stakes internal campaign clustering that already existed pre-phase-7.

## Medium

### MEDIUM-01: Legacy pre-migration `pending` entries count toward the new k=5 distinct-*device* threshold

> **[review-fix 2026-07-23] FIXED — `53a87c6`.** `_load` now shape-filters `pending` to well-formed 16-hex device pseudonyms, discarding legacy 12-hex message hashes so a stale message-hash can never count as a distinct device and lower the effective k=5 bar. Test loads a legacy-shaped file and asserts the discard (and that a valid 16-hex vote survives).

**File:** `backend/detection/adaptive.py:248-254`

**Issue:**
```python
for ind in inds:                                     # ALL types gated (D-04) — no fast-path
    seen = set(self.pending.get(ind, []))            # legacy 12-hex message hashes are tolerated:
    seen.add(pseudo)                                 # they never reach 5 DISTINCT device pseudonyms
    self.pending[ind] = list(seen)[-64:]             # and age out via the _save trim (no migration)
    if len(seen) >= CORROBORATION_K:                 # 5 DISTINCT DEVICES → promote (bounded)
```
`self.pending` is loaded as-is from any pre-existing `adaptive_model.json` (`_load()`, no migration/filter). Under the *old* algorithm, a generic indicator (`t:`/`b:`) that had exactly one un-promoted vote at the moment this code deploys is a 12-hex `sha256(text)[:12]` message hash — not a device pseudonym. The new code folds that legacy string into the same `set()` used to count distinct *devices*, with no check on its shape or provenance. A stale 12-hex hash therefore counts as "1 distinct device" toward `CORROBORATION_K`, silently lowering the effective bar to 4 genuinely-distinct devices for any indicator that already had exactly one pending legacy vote at deploy time (the old algorithm's own promote-and-clear-at-2 behavior means an un-promoted indicator can have at most one residual legacy entry). This is self-limiting and one-time (it can't be re-created after the deploy, since all new entries are real device pseudonyms), but it is a real, if narrow, weakening of the stated "5 DISTINCT DEVICES" guarantee, and it is invisible to every test in the suite because `_pristine()`/`AdaptiveModel()` in all three new test files starts from an empty `pending` dict — the contamination scenario requires a *non-pristine* model loaded from an old-format file, which nothing exercises.

**Fix:** Filter by shape on load, or simply reset `pending` across this migration (safe: pending entries are, by definition, not-yet-promoted and will re-accumulate correctly under the new rule):
```python
# in _load(), after self.pending = d.get("pending", {})
_PSEUDO_RE = re.compile(r"^[0-9a-f]{16}$")
self.pending = {k: [v for v in vs if _PSEUDO_RE.match(v)] for k, vs in self.pending.items()}
self.pending = {k: v for k, v in self.pending.items() if v}
```

### MEDIUM-02: The k=5 corroboration gate's real strength depends on device-registration cost, which is low

> **[Sybil-hardening pass 2026-07-23] FIXED — `378f7f1` (backend) · `4a3e7db` (frontend) · `54f6d37` (test).** Device registration now carries a privacy-preserving **proof-of-work** so mass self-service registration must pay a per-device compute cost, raising the price of the ~5 "distinct devices" the k=5 gate and the community feed assume away. A new `GET /api/register-challenge` mints a **stateless, HMAC-signed** challenge over `security.secret_salt()` (`<bucket>.<rand>` + `sig` + `bits`), rate-limited by its own `REGISTER_CHALLENGE_LIMITER` (same class/config as the register limiter, a **separate instance** so household register throughput stays at 5/10 min instead of being halved). `POST /api/register` verifies, before issuing a token: constant-time HMAC (forged/edited → 400), freshness (bucket within the last two 10-min windows → stale 400), the **leading-zero-bits** proof (too-weak → 400), and **single-use** replay via a bounded, TTL'd solutions cache mirroring the `LIMITER` idiom (replay → 400). Existing device tokens are untouched — this gates only NEW registrations.
>
> **Difficulty / policy.** `FRAUDSAFE_REGISTER_POW_BITS` defaults to a **conservative 16** (2¹⁶ hashes — sub-second on any phone, verified byte-identical JS↔hashlib) and is clamped to ≤24 so a typo can't wedge onboarding; tune it up as the threat model demands. `FRAUDSAFE_REGISTER_POW=0` is a clean kill-switch. **Fail-open is INFRA-ONLY**: if no server secret is configured (`secret_salt()` empty — the crypto-absent degraded mode) the check is skipped with a loud `logging.warning` and registration still succeeds, because a guardian app must never refuse to onboard on a missing secret. The client (app.html) solves in an **inline Web Worker** (no UI freeze) and, if the challenge fetch fails or no Worker exists, registers without a proof so onboarding never dead-ends against an older/un-secret'd server; `sw.js` cache bumped v19→v20 to force installed PWAs to update.
>
> **Android (report-only).** Grepped `android-app/` (`com/fraudsafe/app/*.java`): the native services only ever call `FraudSafeShield.configure()` (receives the server + device token from the WebView) and `Scanner.java` → `POST /api/analyze` / blocklist. **There is no native `/api/register` path** — the WebView (`app.html`) owns registration and native services reuse the issued token (per CLAUDE.md), so the app.html solver fully covers Android. No native follow-up needed.
>
> **Gates (all green):** `test_register_pow.py` 8/8 (valid · forged · stale · weak · replay · missing · kill-switch · fail-open) · `eval_harness.py` PASS + byte-identical (sacred, untouched) · `test_detection.py` 96/96 · `test_corroboration.py` 6/6 · `test_community_kanon.py` 8/8 · `test_promote_gate.py` 6/6 · `test_verdict_quality.py` 66 strings · `fit_calibration.py --check` EN/HE fpr 0.000, crit 1.000. This does not by itself close LOW-01 (uncorroborated feedback-dampening remains `deferred-items.md` D7-DEFER-2), but it removes the cheap-Sybil premise that made LOW-01 and HIGH-02 exploitable at scale.
>
> _Original deferral note (superseded):_ raising registration cost is a threat-model / learning-design change, out of scope for a review-fix pass; addressed here in the dedicated pass.

**File:** `backend/security.py:199` (`REGISTER_LIMITER = RateLimiter(limit=5, window=600)`), `backend/main.py:105-110` (`/api/register`), `backend/detection/adaptive.py:69` (`CORROBORATION_K = 5`)

**Issue:** This is pre-existing infrastructure, not new code in this diff, but it's central to whether LEARN-03 achieves what its own comments claim ("k=5 plus the MAX_WEIGHT / LEARN_RATE caps are this layer's ENTIRE safety budget"). `/api/register` is free, unauthenticated, self-service (no CAPTCHA, no email/phone verification, no device attestation), gated only by `REGISTER_LIMITER` — 5 registrations per 10 minutes **per IP**. An attacker can trivially script 5 registrations, then for each device call `/api/analyze` (to obtain an owned `verdict_id` for arbitrary content) followed by `/api/report` — all within `INGEST_LIMITER`'s per-device budget (12/300s, easily covers 1 call). Getting past one IP's 5-per-10-minutes limit requires nothing more than IP rotation (cheap, widely available) or simply waiting ~10 minutes between batches — over a day that's dozens of "distinct" devices from one residential connection alone. The k=5 gate is correctly implemented as designed; the design's threat model just doesn't hold up against a low-effort scripted Sybil, which directly undermines both this finding's sibling (HIGH-02) and the adaptive-weight-promotion path itself (an attacker can, with the same setup, promote or suppress arbitrary detection indicators, not just fabricate feed trends).

**Fix:** Not fixable inside this diff's file set, but worth a follow-up: proof-of-work or a stronger per-registration friction (e.g., device attestation via the Android app, or an escalating registration cost per IP/subnet), and/or treat `CORROBORATION_K` as a floor rather than a ceiling for indicators that would move detection behavior meaningfully (e.g., require a longer time-spread between the 5 corroborating reports, which a scripted burst can't fake as cheaply as it can fake device count).

### MEDIUM-03: `test_adaptive_many_devices_same_text_no_poison` no longer tests "many devices" — it was not updated for the device-keyed rewrite

> **[review-fix 2026-07-23] FIXED — `18555d4`.** Rewritten (as `test_adaptive_same_text_is_device_keyed_not_report_count`) to pass many DISTINCT `device_id=` kwargs with the same text: asserts that report volume from one device — and a 50-report burst from only 4 distinct devices — does NOT poison, while 5 genuinely-distinct devices corroborate and promote.

**File:** `tests/test_detection.py:571-580` (unchanged by this diff; its two sibling tests immediately above/below were updated)

**Issue:**
```python
def test_adaptive_many_devices_same_text_no_poison():
    # 50 attacker-controlled devices all reporting the SAME benign text must not
    # promote its tokens — corroboration is by distinct message, not report count.
    from backend.detection.adaptive import AdaptiveModel
    m = AdaptiveModel()
    benign = "your bank statement is ready to view online"
    for _ in range(50):
        m.ingest_report(benign)
    assert not any(w.startswith("t:statement") or w.startswith("t:ready") for w in m.weights), \
        "many devices repeating one text must not poison the model"
```
None of the 50 calls pass `device_id=`. Under the new signature, every call collapses to the exact same fixed pseudonym `salted("dev:" + "")`, so `len(seen)` can never exceed 1 regardless of loop count — the assertion passes, but for a reason that has nothing to do with "many devices": it would pass identically if the per-device dedup logic were completely broken, because this test never varies `device_id` in the first place. Grepping the whole `tests/` tree confirms this is the *only* remaining `ingest_report(...)` call anywhere without an explicit `device_id=` — its two neighbors in the same file (`test_adaptive_review_gate_resists_poisoning`, `test_adaptive_promotes_specific_indicators_immediately`) were correctly updated in this diff to use per-call `device_id=`. Worse, its own premise is now backwards: under the new model, 5+ *genuinely* distinct devices reporting identical text is exactly the intended corroboration signal and *should* promote (as `test_corroboration.py::test_five_distinct_devices_move` correctly asserts) — so a faithfully-updated version of this test would need to assert the opposite of what it currently asserts. As written it is redundant with (a weaker version of) `test_corroboration.py::test_one_device_no_move` and provides no coverage of its stated concern.

**Fix:** Either delete it (already covered by `test_corroboration.py::test_one_device_no_move`) or repair it to test what it claims:
```python
def test_adaptive_one_device_repeating_text_no_poison():
    from backend.detection.adaptive import AdaptiveModel
    m = AdaptiveModel()
    benign = "your bank statement is ready to view online"
    for _ in range(50):
        m.ingest_report(benign, device_id="solo-repeat-device")   # ONE device, many calls
    assert not any(w.startswith("t:statement") or w.startswith("t:ready") for w in m.weights), \
        "one device repeating one text 50x must not self-promote — one device is one pseudonym"
```

### MEDIUM-04: `/api/community` always serves English family/tactic labels — the endpoint dropped its `lang` parameter and ignores the SSOT's Hebrew fields

> **[review-fix 2026-07-23] FIXED — `338b08d`.** `lang` threaded back through `community_trends` and `/api/community` (default `en`); `he` serves the SSOT Hebrew labels (family `name_he`, tactic 4-tuple index 3). The PWA passes the current UI lang. Response shape and the salted / aggregate-only / no-raw-text contract are unchanged. Test covers the HE labels.

**File:** `backend/detection/adaptive.py:450` and `:461` (`community_trends`), `backend/main.py:544-560` (`/api/community`)

**Issue:** The rewritten `community_trends()` builds each served item as:
```python
# family axis, adaptive.py:450
out.append({"axis": "family", "key": fam, "label": meta["name"], ...})
# tactic axis, adaptive.py:461
out.append({"axis": "tactic", "key": name, "label": sig[2], ...})
```
`meta["name"]` and `sig[2]` are always the **English** SSOT label. But `FAMILY_BY_ID[fam]` carries a `name_he` field right next to `name` (verified in `backend/detection/_generated/taxonomy.py`, e.g. `'name': "Fake booking / hotel payment verification"`, `'name_he': 'הזמנת נופש מזויפת / אימות תשלום מלון'`), and `TACTIC_SIGNALS[name]` is a 4-tuple whose 4th element is the Hebrew label (e.g. `'urgency': (regex, 0.28, "It pressures you to act fast...", 'זה לוחץ עליך לפעול מהר...')`) — `adaptive.py`'s own comment even names it: *"Only the regex (index 0 of the 4-tuple) is needed here; the public label (index 2) is read at read-out time"* — index 3 (Hebrew) is never touched. Compounding this, the old endpoint signature `def community(lang: str = "en")` was replaced with `def community(request: Request)` (`main.py:545`) — the new endpoint has no language awareness at all, and the frontend correspondingly stopped sending `?lang=` (`frontend/app.html:757`, `const com=await api("/api/community")`). Every Hebrew-reading user will see correctly-localized axis/age chrome (client-side `t("axisFamily")`/`t("asToday")` etc.) sitting next to an English scam-family or tactic name — a half-translated screen, breaking this app's explicit "Bilingual by design" convention (CLAUDE.md) for a brand-new, user-facing feature. Given a meaningful share of the fraud families in this taxonomy are Israel-specific (Bituach Leumi, Yad2, Kvish 6, Israel Post), Hebrew-speaking users are not an edge case here.

**Fix:** Thread `lang` back through, and use the field that already exists:
```python
# adaptive.py — community_trends(self, k=5, window_days=30, lang="en")
label = meta["name_he"] if lang == "he" and meta.get("name_he") else meta["name"]
...
label = sig[3] if lang == "he" and len(sig) > 3 and sig[3] else sig[2]
```
```python
# main.py
@app.get("/api/community")
def community(request: Request, lang: str = "en"):
    ...
    trends = ADAPTIVE.community_trends(k=5, window_days=COMMUNITY_WINDOW_DAYS, lang=lang)
```
and restore `?lang=`+lang to the frontend's `api("/api/community?lang="+lang)` call.

## Low

### LOW-01: `ingest_feedback`'s dampening branch has no corroboration gate — one device can zero out any promoted weight

> **[review-fix 2026-07-23] DOCUMENTED / DEFERRED — `40c0ed3`.** Pre-existing (LEARN-03 touched only the `was_fine=False` branch); recorded as `deferred-items.md` D7-DEFER-2 and paired with MEDIUM-02. Not expanded in scope here — gating dampening is a learning-design change (its own distinct-device ledger + threshold, or a per-(device, indicator) cumulative-decay cap).

**File:** `backend/detection/adaptive.py:288-298` (unchanged by this diff — pre-existing, flagged because it's directly germane to the phase's own "one device cannot contribute >1 pseudonym on ANY path" goal)

**Issue:** `ingest_feedback(text, was_fine=True, device_id=...)` applies `DECAY` (0.9×) to every matched, already-weighted indicator with no distinct-device requirement at all — a single device can call `/api/feedback` with `was_actually_fine=True` on content containing an already-promoted indicator repeatedly (bounded only by `INGEST_LIMITER`, 12 per 5 minutes) and, over a few windows, drive that weight to `< 0.03` and delete it unilaterally. This is asymmetric with (and much weaker than) the k=5-gated promotion path this phase just hardened. The blast radius is bounded — it can only weaken a signal the adaptive layer already learned, not fabricate a new false-danger verdict, and other detection layers (rule engine, taxonomy) are unaffected — but it's a real single-device poisoning vector against the "self-correcting false positives" mechanism (e.g., a scam operator using one device to erase their own domain's learned weight). Out of this diff's literal scope (the lines are unchanged context, only the `was_fine=False` branch was touched), included because it's a real gap in the property the focus area asks about.

**Fix:** Apply the same `CORROBORATION_K`-style distinct-device gate to dampening, or at minimum cap cumulative decay per (device, indicator) so one device can't single-handedly zero out a weight it didn't need 5 devices to build.

### LOW-02: Dead `demoTag` translation key left behind in both locales

> **[review-fix 2026-07-23] FIXED — `b3c1106`.** Removed the unused `demoTag` key from both `T.en` and `T.he` (no remaining call site; grep-confirmed no `t("demoTag")` usage anywhere).

**File:** `frontend/app.html:319` (EN), `frontend/app.html:412` (HE)

**Issue:** The old `engineSection()` rendered `com.demo` via the `demoTag` (`"example data"` / `"נתוני דוגמה"`) string; this diff removed the only call site (`com.demo` no longer exists in the honest rewrite) but left `demoTag:"example data",` / `demoTag:"נתוני דוגמה",` in both `T.en`/`T.he` dicts. Harmless, but it's now unused i18n surface area that will silently rot.

**Fix:** Remove `demoTag:"example data",` (line 319) and `demoTag:"נתוני דוגמה",` (line 412), or repurpose it if a future "example data" tag is still planned elsewhere.

### LOW-03: `secret_salt()`'s degraded-mode empty-string fallback is now load-bearing for k-anonymity, not just cache-key hashing

> **[review-fix 2026-07-23] FIXED — `77752a0`.** Minimal, feed-scoped fail-closed: `community_trends` now withholds the whole feed (and logs a loud warning) when `security.secret_salt()` is empty, so an unsalted / guessable k-anon aggregate is never served — the endpoint reports the honest `not_enough_data` instead. Detection plane unaffected. Test simulates an empty salt.

**File:** `backend/security.py:91-109` (pre-existing, not modified by this diff), consumed by `backend/detection/review_capture.py:138`

**Issue:** `review_capture._salt()` was reconciled in this diff to derive from `security.secret_salt()` instead of a bare `os.environ.get("FRAUDSAFE_SECRET", "")` — a real improvement (closes the env-unset-but-key-file-present gap, per the docstring). But `secret_salt()` itself still has one residual fallback: `return ""` (`security.py:109`) when `cryptography` is unavailable **and** the key file can't be created/read. In that state, `salted(indicator)` degrades to `sha256(sha256("kanon:").digest() + indicator).hexdigest()[:16]` — deterministic and guessable, so a leaked review-queue/adaptive-model dump could be dictionary-attacked against low-entropy inputs like `"dev:" + device_id`. This is a narrow, pre-existing edge case (it requires the `cryptography` package to be entirely absent, which already downgrades the whole app to the documented "reduced" plaintext-at-rest mode reported at `/api/health`), but it's worth noting now that this salt is doing k-anonymity work, not just cache-key hashing.

**Fix:** No change required inside this diff's scope; consider having `salted()`/`_salt()` refuse to produce a pseudonym (or log loudly) when `security.secret_salt()` returns `""`, rather than silently degrading, since an unsalted pseudonym is a materially different privacy posture than a salted one.

---

_Reviewed: 2026-07-23T12:33:53Z_
_Reviewer: Claude (gsd-code-reviewer)_
_Depth: deep_
