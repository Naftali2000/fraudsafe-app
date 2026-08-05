# FraudSafe — Handoff (last updated 2026-08-05)

## ▶ START HERE — the work queue, in order

**master `c30957f` · 47/47 requirements · 45 CI suites green · one PR open (#19)**

Everything below is executable. Sections after this one are reference — read them when a task
sends you there, not before.

---

### 1 · Close the milestone *(HUMAN — cannot be delegated)*

Phase 10 has **no `10-VERIFICATION.md`**. Six other phases have one; that absence is the only
thing between "47/47 ticked" and "v1.0 closed". Those are different claims and conflating them
is the exact drift this repo kept producing.

```
/gsd:verify-work 10
/gsd:complete-milestone
```

`verify-work` is a conversational UAT — it asks the human to confirm the phase delivered what it
promised. The on-device pass on 2026-08-05 is the evidence: offline verdict, call screening,
layout, TalkBack order, large text, light/dark — **five of six passed**; the sixth was the
missing theme toggle, recorded as a product gap, not a WCAG failure (no AA criterion requires a
theme switch; 1.4.3 requires contrast in whatever theme IS shown, and the gate checks both).

---

### 2 · PR #19 — Hebrew false positives *(~1 hr, BLOCKS DEMOING IN HEBREW)*

`gh pr checkout 19`. Five critical families gained Hebrew they never had — a real gain
(critical DANGER recall 44.1% → 50.0%, HE recall 64.7% → 70.6%). **Verified NOT fitted against
the held-out corpus**: an independent check wrote 16 fresh Hebrew scams (master catches 3/16,
this branch 15/16), and the branch *declined* a one-character spelling change to `רשות המיסים`
that would have bought another point on its own headline number. Fitting doesn't leave that
behind.

**The blocker:** two new Hebrew false-positive classes that neither corpus can see, because the
Hebrew benign set is only 45 messages. All three now score **danger**:

- "יש לי הקלטה של השיעור של אתמול"  *(I have a recording of yesterday's lesson)*
- "שירות לקוחות אפל: תור התיקון שלך ביום שלישי"  *(Apple: your repair appointment is Tuesday)*
- "הבן שלך נמצא איתנו בגן"  *(your son is with us at the daycare)*

Their **English twins stay safe** — the Hebrew is more permissive than the English it claims to
mirror, which is the same failure the commit says it already caught twice.

Fix: tighten those patterns, then **measure, do not reason**:
```
py tests/eval_harness.py          # EN and HE FPR must both stay <= 4%
py tests/test_holdout_eval.py     # ratchets — must not regress
```
Add the three messages above to the Hebrew benign corpus in the same commit, or the next person
reintroduces them.

---

### 3 · Light/dark toggle *(~2 hr — the one open finding from the device pass)*

There is no in-app toggle. `app.html` has only `@media (prefers-color-scheme:light)` — the OS
decides and the user cannot override it.

Move the theme onto a `data-theme` attribute on `:root` so BOTH the media query (default) and an
explicit override work, persist the choice in `localStorage`, add a three-state control
(auto / light / dark) in Settings with EN+HE strings.

`tests/test_accessibility.py` checks contrast in **both** themes across 14 checks — it will catch
a sloppy job. Bump `frontend/sw.js` CACHE (currently **v36**) or installed PWAs keep the old CSS.

---

### 4 · Rebuild the APK before any device work *(5 min — ALWAYS CHECK THIS FIRST)*

The shipped APK went stale once already and would have had someone audit a build that no longer
existed. Check before trusting it:

```
py -c "import zipfile,hashlib,pathlib; a=zipfile.ZipFile('frontend/FraudSafe.apk').read('assets/public/index.html'); s=pathlib.Path('frontend/app.html').read_bytes(); print('MATCH' if a==s else 'STALE — REBUILD')"
```

Rebuild: `cd android-app && npm run ship`. Two environment traps: **`JAVA_HOME` is unset** (JDK
lives at `C:\Program Files\Android\Android Studio\jbr`), and Gradle cannot snapshot a zero-byte
`cordova.js` under `android/app/src/main/assets/public` — a OneDrive artifact. Delete that
`public/` directory and let `cap sync` regenerate it. Commit the APK explicitly; the cert must
stay `3c4a478df79a…` or every phone loses its registration.

---

### 5 · Housekeeping *(whenever)*

- Worktree cleanup fails on permissions: `.git/worktrees/wt`, `wt13`
- `/gsd:cleanup` — 195 planning files against 21.7k lines of product code
- Delete the stale `../fraudsafe-qr.svg` (unknown target); keep `../fraudsafe-update-qr.png`

---

## ▶ KNOWN-OPEN — recorded deliberately, not forgotten

Do not "discover" these and fix them without reading why they are open.

| Item | Why it is open |
|---|---|
| **Character-splitting evasions** (`gi ft ca rd`, doubled letters, Hebrew split) | Fix was built and **measured at 14.3% Hebrew FPR** — 3.5× budget. Latin-only restriction did not recover it; the join over-merges (`Pl ay gi ft ca rd` → `Playgiftcard`) so it matches LESS, every pattern being `\b`-anchored |
| **Detection 58.7% real recall** vs ~100% reported | The harness measures a corpus written alongside the rules. Now measured honestly and **ratcheted** — improves only by real work |
| **Contamination wall cannot see pattern-fitting** | It compares text to text. Someone writing regexes while watching held-out failures passes it green. Real hole in FIX-5 |
| **Hebrew benign set is 45 messages** | Too small to catch a new FP class — exactly how #19's slipped through |
| **Android service has no offline engine** | Reports unreachable now (#23) but gives no local verdict. The compiled engine already ships in the APK, unused. The ~60s cold start that made this "worst finding" **did not reproduce** — 333 ms after 17 min idle, measured twice |
| **Phishing-URL coverage thinner** | Owner declined Web Risk billing 2026-08-05. URL-01 amended to one feed **with the decision recorded**. `_update_webrisk` is complete — setting `WEBRISK_API_KEY` turns it on with no code change |

---

## ▶ STANDING RULES — violating these is how this repo breaks

1. **`tests/eval_harness.py` is SACRED.** Invoke, never edit. A change that lifts recall while
   breaking the FPR budget **does not ship**.
2. **Measure, do not reason.** Four "obviously correct" fixes were built and rejected on
   measurement this week. Run both `eval_harness.py` and `test_holdout_eval.py`.
3. **Never fit against the held-out corpus.** Fit against it and it stops being held out.
4. **A gate is wired into a CI job in the same commit, or it is not a gate.** Then
   `py tools/check_ci_coverage.py`.
5. **A checkbox and its traceability row must agree** — `py tools/check_requirements_coverage.py`.
6. `master` is PR-only (`enforce_admins`). Commit messages and PR bodies **by file**; PowerShell
   has no heredocs, and `Out-File -Encoding utf8` plants a BOM in the commit subject.
7. Never round-trip a source file through `Get-Content`/`Set-Content` — it mojibakes UTF-8, and
   this codebase is bilingual.
8. Detection data is compiled: edit `detection-data/*.yaml`, run `py tools/compile_detection.py`,
   never hand-edit `_generated/`. `node tools/parity_eval.mjs` must stay green.

---

**Supersedes the morning handoff of the same date.**
**HISTORICAL FROM HERE DOWN — status claims below were true when written and are NOT now.**
**Current state lives in the queue at the top of this file. Everything below is REFERENCE:**
**the traps, the gotchas and the reasoning. Do not read a number below this line as current.**

> ### ▲ The headline changed after this file was first written
>
> A five-lens audit ran this evening (business, security, detection efficacy, UI, investor),
> plus QA verification and a meta-review. Six fixes shipped from it. **The single most
> important thing it found is that the quality signal this project steers by does not measure
> what it appears to measure**, so read §0 before trusting any number in the rest of this file.
>
> **Do not repeat this file's own earlier mistake.** It claimed "46 of 47 complete, the only
> one open is OFFLINE-05." Both halves were wrong: the tracker said 44, `STATE.md` said 64%,
> and the progress bar said ~100%. Four self-reports, four directions of drift.
> `tools/check_requirements_coverage.py` now fails the build on that class of drift.

---

## §0 — READ THIS BEFORE ANY DETECTION WORK

`tests/eval_harness.py` reports ~100% recall and 2% FPR, and every gate is green. Measured on
100 cases the rules were never fitted against:

| | harness says | actually |
|---|---|---|
| recall | ~100% | **58.7%** |
| critical-family DANGER recall | 100% | **44.1%** |
| false-positive rate | 2% | **18.9%** |

Both numbers are correct. The gap is *what the harness measures*: ~56% of its corpus was
written alongside the rules through an add-case-then-edit-the-taxonomy loop, and 41 of 99
ML-holdout cases had near-duplicates in that model's own training data.

`tests/test_holdout_eval.py` now runs an independently-authored corpus and **ratchets** against
`tests/holdout/baseline.json` — it fails only when a change makes things worse. The tuning
budget stays in `eval_harness.py`, which remains sacred and untouched.

**Never fit against the held-out set.** Do that and it stops being held out, and the project is
back where it started with a prettier number.

### Known-open evasions, recorded rather than papered over

Character-splitting (`gi ft ca rd`, 3-char groups, doubled letters, the Hebrew split) still
works. **The fix for it was built, measured, and rejected**: joining two-character fragments
takes Hebrew FPR from 2.9% to **14.3%**, 3.5× over budget, and over-merges so badly
(`Pl ay gi ft ca rd` → `Playgiftcard`) that it matches *less* than the original, because every
taxonomy pattern is `\b`-anchored. Restricting it to Latin script did not recover it. A 14.3%
Hebrew false-alarm rate in the launch market does more damage than the evasion it closes.

---

## §0b — What shipped from the audit (all merged, all deployed)

| PR | |
|---|---|
| #11 | **Data deletion + export.** There was no way to delete your data — 33 routes, none of them erasure, while the privacy policy promised it twice. Hard Play blocker. |
| #12 | **Adaptive suppression corroborated.** Promotion needed 5 distinct devices; suppression needed **one** — ~14 calls erased what five devices built, fleet-wide and CI-invisible. LEARN-03 was ticked while the code contradicted it. |
| #13 | **Guardian safeguards.** A guardian blocking the 6-char string `police` flagged *every* message mentioning it as `danger 0.95`, permanently, invisibly, with no unblock route. |
| #14 | **Action/channel coherence.** `deepfake_voice` (a phone call) was told "don't tap any link"; `fake_invoice_saas` (email) was told "hang up now". |
| #15 | **Held-out corpus + contamination wall + padding evasion.** |
| #16 | **Requirement tracker reconciled and gated.** |

---

---

## ▶ READ THIS FIRST — five things that will cost you time

### 1. `/api/health` now tells you what is wrong. Read it before theorising.

```bash
curl -s https://fraudsafe.onrender.com/api/health
```

`feeds.detail` names the actual blocker in words. It exists because three separate wrong theories
about the feed were chased this morning by reading source instead of asking the server:

| `feeds.detail` | cause |
|---|---|
| `ok — swapped bundle version N (M urlhaus entries)` | working |
| `FEED_SIGNING_KEY not set …` | the Render secret is missing |
| `URLHAUS_AUTH_KEY not set …` | the *other* required secret is missing |
| `urlhaus fetch failed or returned no usable rows` | key rejected (401), throttled (429), or the export URL is wrong |
| `bundle signed but REJECTED by the pinned public key …` | the secret and the committed pin are halves of **different** keypairs |

**`security.rate_limit` is the one field that lies.** It reports `local_only` on a cold start even
when Redis is perfectly healthy — the global initialises to `local_only` and only flips once a Redis
window is actually *used*, and `/api/health` is not rate-limited so it never flips itself. On free
tier, checking health as your first request always shows `local_only`. Hit any rate-limited endpoint
first, then re-check. This caused a real misdiagnosis today.

### 2. The URLhaus Auth-Key goes in the URL **path**, not a header

```
https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH-KEY>/recent.csv
```

This constant has been wrong **twice**. Before changing it, curl it with a **bogus** key:

- **404** → the path shape is wrong
- **401** → the path shape is right, only the key is rejected

That one check is the whole difference between a working feed and a silent no-op.

The key now travels inside the request URL, because abuse.ch offers no header form. So **nothing may
log a fetch URL** — `_get` swallows exceptions without echoing the request, and the health strings
are fixed phrases that never interpolate a URL. Both the module docstring and the constant say so.
Keep it that way.

### 3. `master` is PR-only, and PowerShell will fight you

`enforce_admins` is on; five required checks must pass; direct pushes are rejected.
**No approving review is required** — `required_pull_request_reviews` is null on master, so a PR with
green checks is waiting on nothing but the merge button. `strict: true`, so the branch must also be
current with master before it will go.

PowerShell has **no heredocs**. Use `git commit -F <file>` and `gh pr create --body-file <file>`,
never a multi-line inline `-m`/`--body`.

**Write those message files with the Write tool, not `Out-File -Encoding utf8`.** In PowerShell 5.1
that switch means UTF-8 **with BOM**, and `git commit -F` copies the BOM straight into the commit
subject — three invisible bytes that no `git log` or diff view will show you. This handoff's own
first commit carried one. Check with
`git log -1 --format=%s | Format-Hex | Select -First 1` and look for a leading `EF BB BF`.

**Never round-trip a source file through `Get-Content` → `Set-Content`.** `-Raw` decodes as cp1252,
so every em-dash and every Hebrew character returns mojibaked, and `-Encoding utf8` writes the damage
back *plus a BOM*. This silently corrupted `feed_client.js` today — 17 em-dashes destroyed, and the
tests still passed because the damage was confined to comments. Use Edit/Write, or Python. To repair:
strip the BOM, then `text.encode("cp1252").decode("utf-8")`.

(PowerShell's *console* also mojibakes UTF-8 output even when the file is fine. Verify with Python
before believing a file is broken.)

### 4. Moving to Play costs every phone its history, once

| build | certificate |
|---|---|
| `/static/FraudSafe.apk` (sideloaded) | `CN=Android Debug` — `3c4a478df79a…` |
| Play AAB | `CN=FraudSafe` — `957854d70f3f…` |

Android refuses to install across a certificate change. The first Play install is a **fresh** install:
uninstall required, the device re-registers with a new token, scan history and family membership do
not follow, and the 6-letter join code must be re-shared.

Unavoidable — that is what app signing is. **Do the OFFLINE-05 on-device pass on the sideloaded build
first**, or you lose the state you are trying to verify. Full note in `PUBLISH-PLAY-STORE.md`.

### 5. RDAP is the only outbound path carrying anything derived from a user's message

`rdap_intel._lookup()` sends the registrable domain of any link in a scanned message to that TLD's
public registry, to learn how recently it was registered. It is **on** in production.

Only the domain goes — never the message, the rest of the URL, or anything identifying — and it leaves
from **the server, not the phone**, so a registry cannot tie it to a person. That architecture is *why*
the Play data-safety answer is "No" (Google's "fully anonymized" exclusion). **Move this lookup
on-device and that answer flips.** Kill switch: `FRAUDSAFE_RDAP_DISABLED=1`.

---

## Where the project actually is

*(Historical. Now 47/47, zero open — URL-01 amended to one feed by recorded decision, OFFLINE-05 closed on the device pass. Run `py tools/check_requirements_coverage.py` for truth.)*

- **OFFLINE-05** — the on-device accessibility pass. Still needs a phone.
- **URL-01** — needs **two** live URL feeds. The Web Risk code is complete and real, but
  `WEBRISK_API_KEY` is unset, so it is inert and **production runs on ONE feed**. Two docs had
  quietly reclassified the missing half as "genuinely optional", which is how a real gap goes
  invisible. Close it by setting the key (the Update API is free) or by amending the
  requirement with a recorded decision — not in prose.

*(URL-02 was in fact complete for a fortnight and simply never ticked. Now closed, with its
commits cited.)*

| subsystem | state |
|---|---|
| Postgres store | `store_status: ok`, encrypted at rest, key from env |
| Redis / rate limits | `rate_limit: shared` |
| Threat feed | live — 14,767 URLhaus entries on the verdict path |
| Signed bundle | served from memory; signature verified independently against the committed pin |
| On-device sync | OFFLINE-03 done, verified against production |
| Privacy policy | served at `/privacy` from the deployed tree |
| Play artifacts | release AAB built, upload-key signed |

Merged today: **#5, #6, #7, #8, #9**. **#10 is this document** — docs-only, all five required checks
green, no approving review needed. If master is still at `09436ab` when you read this, #10 never got
merged and you are reading it from the branch.

This morning production had no working database path, no Redis, no stable encryption key, and a
threat feed that had **never once carried data** since Phase 5 shipped. All four now work.

---

## What is left

### 1. The phone — OFFLINE-05 — ✅ DONE 2026-08-05, five of six checks passed

*(Historical record of what was tested. NOTE: do NOT use `../fraudsafe-qr.svg` — target unknown, queue item 5 says delete it. The current QR is `../fraudsafe-update-qr.png`.)* The six checks were:

1. **Call screening** — ideally an Android 7–9 handset; the old build crashed outright there.
2. **Offline verdict** — go online once **first** so the device pulls the signed bundle, then
   airplane-mode a scan. That is the path OFFLINE-03 now covers.
3. **Layout** — the tab bar must not cover the "Check for scams" button on any screen.
4. **TalkBack** — buttons announce as "Block", not "prohibited sign, Block". Listen for whether the
   *verdict* reads in a sensible order; no automated gate can prove that.
5. **Large text** — the in-app switch plus Android's own font size at maximum. Nothing clips.
6. **Light/dark** — both readable, especially the risk colours.

If Android refuses with a **signature error**, stop. Do not uninstall to force it.

### 2. Play Console submission

Everything it needs exists. Privacy URL: `https://fraudsafe.onrender.com/privacy`. The data-safety
third-party-sharing answer is **No**, with the full derivation at the bottom of `PRIVACY-POLICY.md` —
read it before filing rather than re-deriving it.

### 3. Optional / deferred

- **`WEBRISK_API_KEY`** — genuinely optional; the bundle carries URLhaus only. Costs a Google Cloud
  project with billing on file.
- **`.planning/`** — ~200 files, 11 phase dirs, nothing archived. `/gsd:cleanup` exists.
- **The 118 MB `ml_signal.int8.onnx`** — CI no longer pulls it (that was ~353 MB per run against a
  1 GB/month quota), but it is still in LFS history. Purging it is a separate decision.
- **Free Postgres expires ~2026-11-02** with data loss. A reminder is scheduled for 2026-10-26.

---

## Today's gotchas — none of them guessable

- **`tools/` had no `__init__.py`, and that broke CI non-deterministically.** Three checks
  failed with `No module named 'tools.campaign_split'` — note it names the *submodule*, so
  `tools` resolved fine, just to something else. Without `__init__.py` a directory is only a
  namespace-package *portion*, and any regular package named `tools` elsewhere on `sys.path`
  outranks it **regardless of path order**. Identical source passed on master and failed on a
  branch minutes later, because the outcome depended on the environment rather than the repo.
  Fixed by adding `tools/__init__.py`. If an import of local code ever fails only in CI, check
  for a missing `__init__.py` before suspecting anything cleverer.
- **A 404ing feed URL survived an entire phase.** `_get` turns any 4xx into `None` — correct, that is
  the keep-last-good contract — so a dead endpoint and a quiet feed are the same observable. No test
  could catch it either: every case monkeypatches `_get`, so nothing ever dereferenced the constant.
  `feeds.detail` exists because of this.
- **The bundle version is a unix timestamp, not a counter.** It was `FEEDS.version + 1`, monotonic
  only within one process — and free tier has no disk and restarts constantly, so production
  republished **version 1 forever**. A downgrade-refusing OFFLINE-03 client would have accepted one
  bundle and then silently rejected every later one, each with fresher data than the last.
- **`/api/feed-bundle` served off a disk that does not exist.** `write_bundle` raised on `/var/data`
  every cycle into a bare `except: pass` while the in-memory swap succeeded — so health said `ok` with
  a full cache while the endpoints 404'd. It serves from memory now.
- **Python's `urlparse(...).hostname` unwraps IPv6 brackets**, so `url_intel._host`'s bracketed branch
  is unreachable dead code and the server hashes every IPv6 URL to `""`. The JS client mirrors that
  quirk **deliberately**. Parity with the server is the contract; "being more right" breaks every
  lookup. The parity gate caught this on its first run.
- **`new URL()` is not safe for canonicalisation.** It percent-encodes path characters and resolves
  dot segments where `urlparse` leaves them raw — the runtimes would disagree on exactly the evasive
  URLs that matter most. The 33-URL corpus in `test_feed_client_parity.py` covers those cases, so
  swapping the hand parser for `new URL` fails the build.
- **A gate that skips is not a gate.** The two feed-client suites need Node and skip without it, so
  they live in `detection-data-drift` — the one job with Node. Confirmed by reading the CI log that
  they *ran*, not merely that the job was green.
- **Docs here assert external state confidently and are often wrong.** Today alone: `DEPLOY.md` named
  a host that 404s (in the very paragraph warning that a wrong host is indistinguishable from an
  outage), the runbook described a GitHub **Rulesets** screen this repo does not have (protection is
  classic `enforce_admins`), and `PRIVACY-POLICY.md` claimed no third-party sharing while RDAP was
  live. All corrected. Treat every claim about a URL, a host, a dashboard screen or an API's shape as
  a hypothesis with a cheap probe attached.

---

## Standing invariants worth not breaking

- **A gate is wired into a CI job in the same commit, or it is not a gate.**
  `tools/check_ci_coverage.py` enforces this for suites (39/39 wired); a gate that is a *tool* still
  has to be wired by hand.
- **The device trusts the pin, not the server.** `feed_client.js` verifies over the exact served bytes,
  never a re-serialized parse, and re-verifies on restore — `localStorage` is not a trust boundary. A
  validly signed *older* bundle is refused: that is an attack, not stale data.
- **`.planning/phases/03.1-app-ux-detection-makeover/03.1-SECURITY.md` must never be pushed.** Now
  gitignored; until today it was protected by nothing but nobody typing `git add -A`.
- **Privacy promises in the docs and the code must match.** `/privacy` renders `PRIVACY-POLICY.md`
  from the deployed tree specifically so they cannot drift again.

---

## Verification

```bash
curl -s https://fraudsafe.onrender.com/api/health
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://fraudsafe.onrender.com/api/feed-bundle
```

Local sweep: **24 passed, 13 skipped** (no local Postgres — CI runs those), **0 failed**.
`eval_harness` PASS. `check_ci_coverage` 39/39.
