# FraudSafe — Handoff (2026-08-06)

**master `90371cc` = staging `90371cc` · v1.0 shipped (tag `v1.0`) · production ok/ok/ok · 0 open PRs**

You are picking up on the **`staging`** branch — that is where work happens now (two-branch model,
see Standing Rules). Everything below the queue is durable reference; read it when a task sends you
there, not before. This supersedes the v1.0-close handoff (that content is archived in
`.planning/milestones/v1.0-phases/` and git history).

---

## ▶ START HERE — the work queue, in order

### 1 · Rebuild the APK — the ONE thing blocking the founder's actual goal *(5 min build + a beta)*

The founder's goal is to **send this out for demo testing and gather real fraud data**. The whole
data-capture path now works end-to-end — a fresh device can register (proof-of-work and all),
consent, scan, and its corrections flow to the corpus (verified live against production this
session). **But the shipped `frontend/FraudSafe.apk` is stale (v38): it predates the consent toggle,
so a tester who installs it has no way to opt into sharing data.** Shipping it as-is half-defeats the
demo. It also predates R3/R8, though an *online* device gets current detection from the server
anyway; the stale bundle only affects the offline fallback.

Check, then rebuild:
```
py -c "import zipfile,pathlib; a=zipfile.ZipFile('frontend/FraudSafe.apk').read('assets/public/index.html'); s=pathlib.Path('frontend/app.html').read_bytes(); print('MATCH' if a==s else 'STALE — REBUILD')"
```
Rebuild: `cd android-app && npm run ship`. Traps: **`JAVA_HOME` unset** (JDK at
`C:\Program Files\Android\Android Studio\jbr`); Gradle chokes on a zero-byte `cordova.js` under
`android/app/src/main/assets/public` (a OneDrive artifact — delete that `public/` dir, let `cap sync`
regenerate it). The cert MUST stay `3c4a478df79a…` or every phone loses its registration. Commit the
APK on staging.

Then hand it to a **small, trusted cohort** (5–15 people — friends, family, the seniors this is for),
**not** the public store. Frame it as *"help us catch scams by trying this and telling us when it's
wrong,"* not *"trust this to protect you"* — at 16% false positives you don't want anyone
over-relying on it. Their corrections are the data that makes everything in item 2 measurable.

### 2 · Detection improvement — the honest numbers say this is beta-grade

Held-out corpus (never fitted against), measured this session:
**recall 61.9% · critical DANGER 52.9% · FPR 16.2% · 6/32 evasions open.** Good enough to gather
data; not good enough to tell a vulnerable person to rely on it. Full plan + failure taxonomy:
`.planning/research/DETECTION-IMPROVEMENT-RESEARCH.md` (10 ranked proposals, each with an
anti-fitting protocol).

Shipped so far: **R8** (three precision bugs that fabricated evidence — FPR 18.9%→16.2%) and **R3**
(critical-floor eligibility — 4 of 6 topic families demoted; stopped false push-alerts on HMO
reminders / restaurant QR / hotel confirmations). **Note R3 moved no FPR number** — it moves
DANGER→CAUTION, not →SAFE; the win is push-noise, and the research doc's original ~8% FPR prediction
for it was **wrong and is corrected in-doc**.

Next, in order:
- **R10 FIRST** — grow the held-out set from 100 cases toward 300, blind rotating authors, a hard CI
  FPR ceiling. At 37 benign cases today, "16.2%" is really "somewhere in 9–34%." Until this is done,
  every other proposal's "expected movement" is unverifiable. Highest-leverage item.
- **R3's two deferred pattern fixes** — `debt_collection` (exclude the fixed FDCPA mini-Miranda
  phrase, don't disarm the family) and `il_bituach_leumi` (require an in-pattern demand). Both stayed
  floor-eligible because demoting them cost a critical `gov_impersonation_tax` case (measured).
- **R1 + R2** — Hebrew family parity (27 of 50 families have no Hebrew) and OTP frames (the three
  critical OTP misses all evade the literal word "code"). Highest recall-per-effort.
- **R4 (LLM tier)** is BUILT and OFF (`FRAUDSAFE_CLOUD_AI` unset). Turn on only after a lab acceptance
  gate (band FPR ≤ 1%), and only after R3's pattern fixes — a topic-family hit currently marks a
  verdict "critical," which the LLM must never overturn.

### 3 · Business / fundraising track — in-flight, waiting on the founder *(not repo work)*

Produced this session, living in chat + artifacts (not committed to the repo): an investor pitch
email (to Guy @ Fusion VC), a full set of Fusion accelerator application answers, a competitor
analysis (Carefull, Aura, Norton/Bitdefender, Truecaller, Charlie), and a **10-slide Kawasaki-model
pitch deck** (published artifact + `scratchpad/fraudsafe-deck.html`, print→PDF to email). All three
are blocked on the same thing: **the founder's real personal/founder story, the $ ask, and verified
market figures.** Standing offer: an editable PowerPoint version of the deck.

---

## ▶ STANDING RULES — violating these is how this repo breaks

1. **Two-branch model.** `master` = production (protected, `enforce_admins`, PR-only, auto-deploys).
   `staging` = the single working branch — commit here directly, **no branch per change**. Ship via
   ONE `staging → master` PR. Full doc: `docs/branch-protection.md`. One branch is always required
   (enforce_admins), so `staging` is that branch permanently.
2. **Cost — the repo is PRIVATE, so Actions minutes + LFS bandwidth are metered.** CI runs on
   `pull_request` only (the `push` trigger was removed) plus a concurrency-cancel. Docs-only merges
   don't redeploy production (`render.yaml` `buildFilter.ignoredPaths`). The 118 MB e5 model is
   untracked (it was eating the whole 10 GB/mo LFS quota via clones). Budgets are $0 with stop-usage
   — exhausting the allowance is a **merge lockout, not a bill**. Fewer PRs = fewer runs; batch.
3. **`gh pr merge` is blocked by the auto-mode classifier** — a human presses the merge button, or
   add `"Bash(gh pr merge *)"` to `.claude/settings.local.json`. Stage everything green so the human
   just clicks. Tag releases on the post-merge squash commit, never the branch commit.
4. **Measure, do not reason.** `tests/eval_harness.py` is SACRED (invoke, never edit). Run both
   `eval_harness.py` and `test_holdout_eval.py`. **Never fit against the held-out corpus.**
5. **Detection data is compiled.** Edit `detection-data/*.yaml`, run `py tools/compile_detection.py`,
   never hand-edit `_generated/`. `node tools/parity_eval.mjs` must stay green (benign false alarms
   0). The engine has a **JS twin** — anything in the rules layer compiles to both; the
   `floor_eligible` flag (R3) lives in both, keyed on different prefixes (`taxonomy:` vs `family:`).
6. **PowerShell traps** (Windows side): no heredocs — pass commit messages/PR bodies **by file**
   (`git commit -F`, `gh pr create --body-file`), written with the Write tool not `Out-File -Encoding
   utf8` (which plants a BOM in the commit subject). **Never** round-trip a source file through
   `Get-Content`/`Set-Content` — it mojibakes UTF-8, and this codebase is bilingual.
7. **A gate is wired into a CI job in the same commit, or it is not a gate.** `check_ci_coverage.py`
   enforces it for suites; a gate that is a *tool* still has to be wired by hand.
8. **A checkbox and its traceability row must agree** — `py tools/check_requirements_coverage.py`
   (which is why `.planning/REQUIREMENTS.md` was archived but **not deleted** at v1.0 close: this
   required check hard-fails on a missing file).

---

## ▶ KNOWN-OPEN — recorded deliberately, not forgotten

| Item | Why it's open |
|---|---|
| **Held-out set is 100 cases** (37 benign) | 16.2% FPR has a ~[9%,34%] confidence interval. R10 is the fix and is item-2 priority one. |
| **Passive Android path has no offline engine** | The compiled engine ships in the APK, unused by the background service. Reports "unreachable" offline (FIX-11 made it visible) but gives no local verdict. |
| **Android 15+ redacts OTP notification text** | "Sensitive notification content hidden" — that scam class is invisible to the notification listener. Don't test the passive path with OTP samples. |
| **LLM tier off** | Privacy default + not yet lab-gated. R4. |
| **`WEBRISK_API_KEY` unset** | URL-01 amended to one feed by recorded decision (owner declined billing). `_update_webrisk` is complete — setting the key turns it on, no code change. |
| **Free Postgres expires ~2026-11-02** with data loss | A reminder is scheduled for 2026-10-26. |
| **Character-splitting evasions** (`gi ft ca rd`) | The global-join fix was measured at 14.3% HE FPR and rejected. R7 (bounded skeleton match) is the recorded replacement — do NOT re-litigate the global join. |
| **gsd-sdk state writes are flaky** | `phase.complete`/`milestone.complete` mangle the progress block in different directions. Hand-verify STATE.md after any state write. |

---

## ▶ GOTCHAS THAT STILL BITE — none guessable

- **`/api/health` `feeds.detail` names the actual blocker in words.** Read it before theorising about
  the feed. The URLhaus auth key travels in the URL **path**, not a header — so nothing may log a
  fetch URL.
- **`security.rate_limit` reports `local_only` on a cold start even when Redis is healthy** — the
  global only flips once a Redis window is used, and `/api/health` isn't rate-limited. Hit any
  rate-limited endpoint first, then re-check. This has caused a real misdiagnosis.
- **Registration is proof-of-work gated and that is working as intended.** `/api/register` needs a
  solved challenge from `GET /api/register-challenge` (16 leading zero bits over
  `sha256("{challenge}.{nonce}")`). The shipped app solves it; a bare `curl` to `/api/register` 400s
  with "proof required" — that's the gate, not a break. Verified end-to-end live this session.
- **The operator console is local-only by design** (`tools/console.py`, binds 127.0.0.1, refuses
  anything else). It needs a Postgres URL + a **matching** `FRAUDSAFE_SECRET` in `console.env.bat`
  (gitignored — holds a DB password). Launch: double-click `console.bat`. The Learning panel
  **refuses** to render when the DB has no adaptive state, rather than show this machine's local dev
  `adaptive_model.json` as if it were the fleet's — a deliberate anti-fabrication gate.
- **The APK cert must stay `3c4a478df79a…`.** Any cert change is a fresh install: uninstall required,
  the device re-registers, scan history and family membership do not follow.

---

## ▶ VERIFICATION

```bash
curl -s https://fraudsafe.onrender.com/api/health          # store/feeds/rate_limit
py tests/eval_harness.py                                    # sacred FPR gate — PASS
py tests/test_holdout_eval.py                               # honest recall/FPR, ratchets
node tools/parity_eval.mjs                                  # Python↔JS twin, 0 benign false alarms
py tools/check_ci_coverage.py                               # every suite wired into a job
```
