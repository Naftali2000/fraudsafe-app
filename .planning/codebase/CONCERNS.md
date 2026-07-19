# Concerns

**Analysis date: 2026-07-19**

Technical debt, known issues, security posture, performance risks, and fragile areas of the FraudSafe codebase. No TODO/FIXME/HACK markers exist in the source — open items live instead in `.claude/skills/fraudsafe-dev/SKILL.md` ("Known open items") and `UPGRADE-PROMPT.md` (the four-phase upgrade plan), both summarized below.

## Uncommitted work in progress

The working tree has uncommitted changes (last commit `4a38915`):

- `backend/detection/fraud_taxonomy.py` (+139/-~10) and `backend/detection/engine.py` (+36) — new fraud families/patterns for the 2025-26 landscape (premium-rate smishing, virtual kidnapping, phantom-hacker "safe account" coaching, DMV/toll wave, accidental-transfer, VIP stock groups) plus damping tweaks.
- `tests/corpus.py` (+71) — matching corpus expansion; `virtual_kidnapping` added to `CRITICAL_FAMILIES`; one pig-butchering case removed.
- `backend/detection/url_intel.py` — `ezpass` added to `KNOWN_BRANDS`.
- `frontend/app.html` (+342/-119) — substantial UI changes.
- `frontend/sw.js` — cache bump `fraudsafe-v13` → `fraudsafe-v15`.

These should be validated with the three gates (`py tests/test_detection.py`, `py tests/eval_harness.py`, `py tests/test_verdict_quality.py`) and committed; the diff is large enough that losing it would be costly. Line-ending warnings (LF→CRLF) also appear on every git touch — no `.gitattributes` normalizes them.

## Known open items (from `.claude/skills/fraudsafe-dev/SKILL.md`)

- Old-style premium-rate / competition SMS smishing under-covered (~40% recall on a 2010s UK dataset) — the uncommitted corpus/taxonomy work appears to be addressing exactly this.
- Romance/`trust_build` signals can false-flag genuine affection ("my love") when there is no money/link hook.
- Corpus is below the 500-case target from `UPGRADE-PROMPT.md`; no on-device ML layer yet (blocked on a bigger corpus with train/holdout split).

## Open roadmap debt (from `UPGRADE-PROMPT.md`)

Large declared-but-unbuilt items; each is a real gap today, not just a wish:

- **LLM tier hardening incomplete** — `backend/detection/llm_intent.py` has prompt-injection defenses (tag envelope, closing-tag neutralization, injection-as-signal), but **no request timeout, no response cache, no per-device daily budget, and no circuit breaker**. `_raw_call()` uses the Anthropic SDK defaults; a slow/hung API call blocks the synchronous `/api/analyze` request thread. Failures degrade gracefully (`{"used": False}`) but every ambiguous message pays a fresh API call.
- **URL intelligence is heuristics-only** (`backend/detection/url_intel.py`) — no live feeds (OpenPhish/PhishTank/URLhaus/Safe Browsing), no domain-age/RDAP lookup. `KNOWN_BRANDS` is a small hardcoded list that must be manually extended (the uncommitted `ezpass` addition illustrates the treadmill).
- **`/api/community` serves hardcoded demo data** (`backend/main.py` ~line 295) — labeled `"demo": True`, but it is fabricated trend data ("+38% today") shown in a trust-critical app. The upgrade plan calls for deleting it in favor of real aggregates.
- **JSON-file persistence** — `backend/store.py` reads and rewrites entire encrypted JSON files (`devices.json`, `audit_log.json`, `families.json`, …) under a single process-wide `threading.RLock`. Fine for one household, but O(file) per operation, single-process only, and a crash between read and write can lose data. Postgres/SQLAlchemy swap is planned (Phase 3) but not started.
- **Fusion weights are hand-tuned**, not fitted against the harness (Phase 1.3); thresholds live in code (`backend/detection/orchestrator.py`).
- **Taxonomy duplication** — `UPGRADE-PROMPT.md` Phase 4 notes the taxonomy is duplicated between Python and a JS port (`phone-app/index.html` — the current equivalent lives in `frontend/app.html`); no single-source dataset exists, so drift is possible between the on-device and server engines.

## Security

Overall posture is thoughtful for the scale (device tokens hashed at rest, Fernet encryption, rate limiters, security headers, family join-code brute-force limiter). Remaining concerns:

- **Graceful crypto degradation to plaintext** — `backend/security.py`: if the `cryptography` package is missing, all data files are written plaintext (flagged "reduced" in `/api/health` but the app runs). A misbuilt deployment could silently store user scan logs unencrypted.
- **Key file colocated with data** — default key source is `backend/data/.fraudsafe.key` next to the encrypted files; the Windows ACL restriction is a best-effort `os.system("icacls ...")` call with swallowed exceptions. Env-var key (`FRAUDSAFE_SECRET`) is the recommended path but not enforced.
- **Token hashing is plain SHA-256** — fine for 256-bit random tokens (not brute-forceable), but worth noting it is not an HMAC/keyed hash; a leaked `devices.json` plus the Fernet key reveals verifiable hashes.
- **Linear scans for auth** — `store.verify_device()` decrypts and iterates the whole device file on every authenticated request; also a performance concern (below).
- **CSP allows `'unsafe-inline'`** for scripts/styles (`backend/security.py:SECURITY_HEADERS`) because the PWA is a single inline-scripted `frontend/app.html`. Acceptable trade-off, but it neuters XSS protection for the web-served variant.
- **In-memory rate limiters** (`security.py:RateLimiter`) reset on restart and don't work across multiple processes/instances — a known limitation ("one process, demo scale") that conflicts with the horizontal-scaling target.
- **Adaptive-model poisoning surface** — `backend/detection/adaptive.py` has a corroboration gate (generic indicators need 2 distinct reports) and observe-rate caps, but reports/feedback from any registered device feed one **global** model (`MODEL` singleton, `backend/data/adaptive_model.json`). One malicious device registering repeatedly (register limiter: 10/5 min per IP) can submit varied crafted reports; specific indicators (URLs, phones, handles) are promoted immediately with no corroboration. The Phase 2 human-in-the-loop review queue is not built.
- **`ingest_feedback` "was fine" dampening** is likewise unauthenticated beyond device registration — coordinated "mark safe" feedback could bleed weight from real scam indicators.
- **Prompt injection**: mitigated in the system prompt and envelope, but the UPGRADE plan's requirement for a regression *test* that injection cannot flip a verdict should be verified in `tests/red_team.py`.

## Performance risks

- **Full-file decrypt-parse-rewrite per request** in `backend/store.py` — every `/api/analyze` does `verify_device` (read devices file), `blocked_match` (read blocklist + family), and `add_log` (read + rewrite the whole 1000-entry encrypted audit log). Under a family of active devices this becomes the bottleneck long before the detection engine does.
- **Synchronous LLM call inside the request** (no timeout) — see above; on FastAPI's threadpool this ties up a worker for the duration of the API round-trip.
- **Adaptive model save churn** — `_save()` serializes the whole model (up to ~4000 weights + 8000-token vocab) on every report and every 10th observation.
- **`frontend/app.html` is a 1,213-line single file** (HTML+CSS+JS inline) — no build step; increasingly hard to modify safely (the uncommitted +342-line diff shows the growth trend).

## Fragile areas

- **`_damp_false_positives` in `backend/detection/engine.py`** — hand-tuned benign guards balanced against hand-tuned family weights; every taxonomy addition risks re-breaking either recall or the FPR ≤ 4% budget. The skill file explicitly warns not to string-match test text; the discipline is procedural, not enforced.
- **OneDrive-hosted repo** — the skill documents that OneDrive file locks break Android release builds (`AccessDeniedException` in `build/intermediates`); the workarounds (delete dirs, skip tasks, kill OneDrive) are fragile. Repo location itself is debt.
- **Service-worker cache versioning is manual** — forgetting to bump `CACHE` in `frontend/sw.js` after a frontend change ships stale UI to installed apps; nothing automates or checks it.
- **Binary artifacts in the working tree** — `frontend/FraudSafe.apk`, `FraudSafe-jul19.apk`, `FraudSafe-jul19b.apk` sit in `frontend/` (and would be served by the `/static` mount in `backend/main.py`). `.gitignore` covers `*.apk`, but they bloat the frontend dir and are publicly downloadable from a deployed server.
- **Live data files under `backend/data/`** in the source tree (gitignored, but `FRAUDSAFE_DATA_DIR` defaults there) — OneDrive sync of encrypted-at-rest user data files is an odd interaction; a sync conflict could corrupt a store file (corruption is silently treated as an empty list by `store._read`, i.e. **silent total data loss** on a corrupted file).
- **Legacy plaintext fallback in `store._read`** — any file that fails decryption is retried as plaintext JSON; a truncated encrypted file therefore degrades to `[]` without any log or alert.
- **Family head transfer** (`store.leave_family`) auto-promotes `members[0]` to head with no consent — a minor logic footgun for the guardian model.
- **No CI gates** — `.github/` exists but the documented quality gates (unit tests, eval harness, verdict-quality) are run manually per the skill file; the UPGRADE plan's "eval-harness as CI gate" is not yet real, so nothing stops a regression from being committed.
- **Duplicated URL/indicator regexes** — `_URL_RE` defined in both `backend/detection/adaptive.py` and `url_intel.py`; homoglyph maps and brand lists exist only in `url_intel.py` while `frontend/app.html` carries its own JS detection logic (drift risk, see taxonomy duplication above).

## Test/eval debt

- Corpus below the 500-case target; budgets (FPR ≤ 4%, danger-recall ≥ 95% on critical families, red-team ≥ 90%) are enforced only when someone remembers to run `py tests/eval_harness.py`.
- External-dataset evaluation (smishing vs. spam distinction) is a documented manual procedure, not a repeatable script.
- LLM tier fusion is unit-testable via the `_raw_call` mock seam, but there is no automated test of the injection-resistance requirement noted in `UPGRADE-PROMPT.md`.
