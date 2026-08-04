# FraudSafe — Handoff (2026-08-04)

**Milestone v1.0: phases 1–9 COMPLETE. Phase 10 is the last one.**
**Production went from broken to working today.** Four of the five human-only steps are done.
What remains is a phone.

---

## ▶ READ THIS FIRST — three things that will trip you up

### 1. The live host is `https://fraudsafe.onrender.com`

**Not** `fraudsafe-app.onrender.com` — that one is **suspended and returns 404**. Every doc
predating today says otherwise; they have been corrected, but a stale memory or an old APK may
not have been.

The old service was a hand-built **Docker** service sitting in a separate Render project called
**"Production"**, which is why it appeared in neither Blueprints nor the ungrouped-services list
and looked, for a confusing half-hour, like it did not exist. It never had a database — that was
the entire problem. `Dockerfile` and `.dockerignore` are now dead code: nothing deploys from them.

### 2. You cannot push to `master` any more

`enforce_admins` is **true** as of today. All five required checks must pass on a commit before
it can land, and since checks cannot run on a commit that has not been pushed, **direct pushes to
master are rejected**. Everything goes through a PR:

```bash
git checkout -b type/short-name
git add <explicit paths>            # never -A
git commit -F - <<'EOF' ... EOF
git push -u origin type/short-name
gh pr create --title "…" --body-file <file>    # inline --body gets mangled by PowerShell
gh pr checks <n> --watch --interval 20
gh pr merge <n> --squash --delete-branch
```

`gh` **is** authenticated now (scopes: gist, read:org, repo, workflow). Use it — CI was unread
for weeks before this.

A local `pre-push` hook also runs the gates before anything leaves the machine
(`git config core.hooksPath tools/hooks`; override `FRAUDSAFE_SKIP_PREPUSH=1`).

### 3. Two deadlines, neither is money

- **Free Postgres expires ~2026-11-02** (90 days from creation). Hard deadline, data loss at the
  end. Upgrade, or migrate — Supabase was costed and works; the gotchas are asyncpg vs pgBouncer
  transaction mode, and external-network latency.
- **Git LFS quota.** `backend/detection/_models/ml_signal.int8.onnx` is **117.75 MB in LFS**, and
  `detection-tests` checks out with `lfs: true` — so **every CI run pulls 118 MB** against a free
  tier of 1 GB/month. Roughly eight runs is the whole quota. **Nothing loads this file**:
  `ml_signal.py:93` points at `ml_signal_tfidf.onnx` (250 KB); the big one is documented at
  `ml_signal.py:9` as a *"sidelined alternative"*. Check Settings → Billing → Git LFS Data.
  Cheapest fix is probably dropping `lfs: true` if no test needs it, not deleting the file.

---

## Production state (verified 2026-08-04)

```
https://fraudsafe.onrender.com/api/health
  store_status : ok          ← real Postgres. was "unconfigured" since before phase 8
  key_source   : env         ← FRAUDSAFE_SECRET set. was "file", regenerating each deploy
  rate_limit   : shared      ← Key Value connected. was "local_only"
  feeds        : loading     ← pin accepted; was "unconfigured". WATCH THIS (see Open)
```

Blueprint-managed, everything `plan: free`. **The service sleeps after ~15 min idle**; the first
request then takes ~50 s. That is waking, not broken — the app falls back to the on-device engine
meanwhile, so a sleeping server yields a degraded offline-subset verdict rather than silence.

`alembic upgrade head` runs from `startCommand` at boot, **not** from a shell — Render's Shell tab
is a paid feature and does not exist on free tier. It is idempotent; every later boot is a no-op.
Chained with `&&` deliberately: a failed migration means the app does not start (BACKEND-06).

---

## What shipped today

| | |
|---|---|
| `db53348` | Legibility: type floor 0.8rem (labels had drifted to **9.6px**), uppercase/tracking dropped, **109 emoji → 36-symbol SVG sprite**, plain-language CTA, new font-size gate |
| `1094649` | Fixed a regression from the line above — px-sized icons stopped scaling with the large-text control |
| `f851ae0` | Smoothness: killed per-card `backdrop-filter` and the perpetual starfield rAF loop; GPU-only entrance motion |
| `16a5a6d` | **2026 skin**: gradient/glow/starfield gone, one accent, **real light theme**, OS decides |
| `342cfd9` | APK shipped with a signing-cert guard; `pre-push` hook |
| `c2f73b3` | **cryptography 49.0.0 → 50.0.0** (CVE-2026-69247, HIGH) |
| `a633253` | `.toggle` finally meets 48dp; Seraph competitor note written to `.planning/research/` |
| `e75b327`, `b232faf` | Blueprint fixes: missing `fromService.type`; boot-time migration |
| `#1`, `#2`, `#3` | Feed pubkey re-pinned · history shows only what needs attention · its regression test |

**a11y gate went 8 → 11 checks**, every one negative-tested.

**History behaviour changed** (`#2`): `get_log()` returns **caution + danger only**; `stats()`
still counts **every** scan so the "Scanned" figure stays honest. Safe verdicts store an **empty**
`content_preview`. Filtering is on READ, not write — dropping rows at write time would silently
turn "Scanned" into "threats found" under an unchanged label. Pinned by three assertions in
`test_store_postgres.py`, both failure modes negative-tested.

---

## Open

1. **On-device pass — the only thing blocking the milestone.** Install from
   `https://fraudsafe.onrender.com/static/FraudSafe.apk` (installs *over* the existing app; cert
   `3c4a478df79a…` verified identical each rebuild, so registration and history survive).
   Verify: **call screening on an Android 7–9 handset** (the old build crashed outright there),
   offline verdict in airplane mode, tab bar not covering the scan button, **TalkBack** reading
   order, **200% zoom**, light/dark flip.
2. **`feeds` was still `loading`, version 0.** The pin is accepted (it was `unconfigured`), but no
   signed bundle had landed. Re-check; if it stays at 0, look at the refresh daemon.
3. **The APK is stale** — `app.html` changed after the last build. `cd android-app && npm run ship`
   (that script verifies the signing cert and **refuses** on mismatch). Server-side behaviour is
   already live; only the on-device labels lag.
4. **LFS quota** (above). Highest-value cleanup, real cost attached.
5. **`/gsd:cleanup`** — `.planning/phases/` is 162 files with the milestone nearly closed.
6. Then `/gsd:verify-work 10` and close v1.0.

## Next product work, ranked

1. **Guardian email/SMS alerts** — the biggest real safety gap. Family alerts are in-app only, so
   a scare at 11pm reaches the guardian in the morning. Data model exists; needs a delivery
   channel and a provider key.
2. **Android screen-share / remote-access detection** — the one thing that would make FraudSafe
   *differentiated* rather than catching up. Unknown caller **+** active `MediaProjection` **+**
   banking app foregrounded = the remote-access scam in progress. You already run a
   `CallScreeningService`, so you hold call context nobody else does. See
   `.planning/research/competitors-seraph.md`.
3. **Large-text control tops out at ~119%**, where WCAG 1.4.4 wants 200%. At a true 200% the
   Hebrew tab bar overflows its container by 58px, so the tab bar must wrap or scroll first.
4. **Surface domain-age and typosquat as plain-language reasons** — the data already exists from
   phase 5, it just is not user-facing.

---

## Gotchas learned today (each cost real time)

- **`getComputedStyle` on a pseudo-element returns the PREVIOUS state during a CSS transition.**
  Three consecutive reads came back lagged by one and looked exactly like a broken toggle.
  Disable transitions before measuring `::before` / `::after`.
- **`requestAnimationFrame` never fires when the preview pane is hidden** — an `await` on it hangs
  forever. Same hazard `revealInPane()` exists to dodge.
- **`em` inside a `<button>` is not what you think.** Buttons do not inherit `font-size`; they keep
  the UA default (13.333px in Chrome). An em-sized icon there froze at 18.3px at every text
  setting. **Use rem** for anything that must follow `--fs`.
- **`color-mix()` is Chrome 111+.** On an Android 7–9 WebView an unsupported value invalidates the
  whole declaration, so the tint silently vanishes on the phones least able to afford it. Same
  reasoning rules out the View Transitions API. Explicit per-theme `rgba` tokens instead.
- **`rndr-id` is a per-REQUEST id**, not per-instance. It is not evidence of two services.
- **PowerShell `-match` is case-insensitive**, so `"not logged into"` matches `"Logged in"`. That
  produced a confident, wrong "gh is authenticated".
- **Node cannot `execFile` a `.bat`** since 18.20/20.12 (EINVAL). Needs `shell:true` **and** quoted
  paths — the repo path has a space in it.
- **`gh` + jq via PowerShell mangles quoting.** Pipe to `ConvertFrom-Json` and parse in PowerShell,
  or use bash.
- **`gh pr create --body` inline gets mangled too.** Use `--body-file`.

## Invariants (unchanged, still load-bearing)

- Repo root = **`fraudsafe-app/`** (a subdir of the cwd); Windows, `py` launcher (3.14).
- **`tests/eval_harness.py` stays byte-identical** and its output must not drift. Verify after
  every detection change: `py tests/eval_harness.py` (FPR ≤4%/lang, critical recall ≥95%).
- **Never `git add -A` or `git add <dir>`** — `.planning/phases/03.1-…/03.1-SECURITY.md` is
  intentionally untracked. **Explicit file paths only.**
- Detection dampers are DATA. Add to `indicators.yaml`, never as `re.compile` literals.
- **No detection knowledge in `app.html`.** Recompiling `frontend/detection/**` requires bumping
  `sw.js` `CACHE` in the same commit. Currently **v26**.
- **A new gate is wired into a CI job in the SAME commit**, or it is not a gate. New suites are
  enforced by `tools/check_ci_coverage.py`; a gate that is a *tool* is on you.
- **`.planning/` claims are not evidence.** Grep `.github/workflows/` before trusting a "DONE".
  This bit three times today alone: the font scale was defended by nothing, the light theme was
  defended by nothing, and a freshly-written APK cert guard silently degraded to "apksigner not
  found" — a guard reporting success by not running.
- Local dev DB: `FRAUDSAFE_DATABASE_URL=postgresql+asyncpg://postgres:fraudsafe_dev@localhost:5432/fraudsafe_test`
- `audit_deps.py` fails **locally only** on Python 3.14 (train-tier `onnxruntime-extensions` has no
  3.14 wheel). CI runs 3.12 and is green. Verify with `py -m pip_audit -r requirements.txt`.
