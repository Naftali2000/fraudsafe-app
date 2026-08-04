# Runbook — taking FraudSafe live

The five things only a human can do, in the order to do them. **Everything here is free**;
`render.yaml` puts the web service, Key Value and Postgres all on `plan: free`.

Do steps 1 and 2 first — together about fifteen minutes — and production stops being broken.

---

## Step 1 — `gh auth login` (30 seconds, do it first)

Unblocks reading CI, which has never been verified on any recent push.

```bash
gh auth login
```

Answer the prompts:

| Prompt | Answer |
|---|---|
| What account do you want to log into? | **GitHub.com** |
| Preferred protocol for Git operations? | **HTTPS** |
| Authenticate Git with your GitHub credentials? | **Yes** |
| How would you like to authenticate? | **Login with a web browser** |

It prints a one-time code like `A1B2-C3D4`. Press Enter, paste the code in the browser page it
opens, authorise. Confirm:

```bash
gh auth status          # expect: "Logged in to github.com as Naftali2000"
gh run list --limit 5   # you should now see CI runs
```

---

## Step 2 — Provision the backend (the one that matters)

Production has been running with **no database, no Redis and no encryption key** since before
phase 8. Render auto-deploys *code*, but a push never creates *resources*, so the phase-8
database has never existed in production. Every verdict your family gets today is the offline
rules-only subset.

### 2a. Create the blueprint

1. <https://dashboard.render.com> → **Blueprints** in the left sidebar.
2. **New Blueprint Instance**.
3. Connect the repo `Naftali2000/fraudsafe-app`, branch `master`. (Authorise Render on GitHub
   if it asks.)
4. Render reads `render.yaml` and lists what it will create:
   - `fraudsafe` — web service, free
   - `fraudsafe-kv` — Key Value (Redis), free
   - `fraudsafe-db` — Postgres, free
5. Give the blueprint any name → **Apply**.

> **The live host is `fraudsafe.onrender.com`.** History, because it caused real confusion:
> an older service called `fraudsafe-app` existed first, built by hand from the `Dockerfile`
> and living in a separate Render project called "Production" — which is why it never showed
> up under Blueprints or in the ungrouped-services list. It never had a database; that was the
> whole problem. It is now suspended, `fraudsafe-app.onrender.com` returns 404, and nothing
> depends on it. The `Dockerfile` it deployed from was deleted on 2026-08-04, along with
> `.dockerignore` — nothing referenced either.
>
> Use whatever URL Render shows you for the blueprint's web service, and make sure the phones
> point at the same one.

Wait for all three to go green. This creates `FRAUDSAFE_SECRET` and `FRAUDSAFE_METRICS_TOKEN`
(generated once) and injects `FRAUDSAFE_DATABASE_URL` and `REDIS_URL` from the new resources.

### 2b. The database schema — nothing to do

Earlier revisions of this runbook said to run `alembic upgrade head` from the service's
**Shell** tab. **That does not work on free tier — Render's Shell is a paid feature.**

The migration now runs automatically at boot (`startCommand` in `render.yaml`). It is
idempotent, so it applies once and is a no-op on every later start. There is no step here.

### 2c. Verify

```bash
curl -s https://fraudsafe.onrender.com/api/health
```

| Field | Before | Want |
|---|---|---|
| `store_status` | `unconfigured` | **`ok`** |
| `security.key_source` | `file` | **`env`** |
| `security.rate_limit` | `local_only` | **`shared`** — but read the warning first |

> ⚠ **`rate_limit` reports `local_only` on a cold start even when Redis is perfectly healthy.**
> `security._rate_limit_backend` initialises to `"local_only"` ("redis not contacted yet") and only
> flips to `"shared"` once a Redis window is *actually used*. `/api/health` is not rate-limited, so
> it never triggers that flip itself — on a freshly-woken free-tier instance, checking health as
> your first request will always show `local_only`. Hit a rate-limited endpoint first (any
> `/api/*` data route, or `/api/feed-bundle`), then re-check. This cost a real misdiagnosis on
> 2026-08-04.

If `store_status` is still `unconfigured`, the service didn't pick up `FRAUDSAFE_DATABASE_URL` —
check the service's **Environment** tab, then **Manual Deploy → Clear build cache & deploy**.

### Two things free tier costs you — neither is money

- **It sleeps after ~15 min idle**, and the next request takes ~1 min to wake. The app falls
  back to the on-device engine, so this degrades to an offline rules-only verdict rather than
  failing. Still degraded — this is the argument for `plan: starter` (~$7/mo) later. Switching
  is two lines in `render.yaml`, documented inline there.
- **Free Postgres expires 90 days after creation.** Hard deadline, data loss at the end. Put a
  calendar entry ~85 days out to upgrade or export.

---

## Step 3 — Stop pushes bypassing the required checks

## ✅ ALREADY DONE — verified 2026-08-04. Nothing to do here.

`master` enforces its checks against everyone, including you:

```bash
gh api repos/Naftali2000/fraudsafe-app/branches/master/protection
```

reports `enforce_admins.enabled: true`, five required status checks, and `allow_force_pushes:
false`. A direct push to `master` is rejected — which is why everything now lands via a PR.

> **The steps that used to be here described a screen this repo does not have.** They said to open
> **Settings → Rules → Rulesets** and clear the bypass list. `gh api repos/.../rulesets` returns
> `[]` — there are no rulesets. Protection here is *classic* branch protection, where the
> equivalent knob is `enforce_admins`, and it is already on. Following the old steps meant hunting
> for an empty screen and concluding something was broken.

> A local guard already exists (`tools/hooks/pre-push`) and runs the gates before a push leaves
> your machine. That is the belt; this step is the braces. Install per clone with
> `git config core.hooksPath tools/hooks`.

---

## Step 4 — Feed secrets (unblocks OFFLINE-03)

**This step needs TWO secrets, not one.** With only `FEED_SIGNING_KEY` set, `_fetch_urlhaus()`
returns `None` and `refresh_once()` still does nothing — `/api/health` sits at
`feeds: "loading"` forever and looks exactly like a signing problem. Do 4a–4c *and* 4d.

> **Already done on this deployment (2026-08-04):** both secrets are set and the pin is committed
> (`6ed48a5`). The feed was still dead afterwards for a third reason — `_URLHAUS_EXPORT_URL`
> pointed at a path that 404s — fixed in `ff3b70a`. If you are re-doing this on a fresh
> deployment, follow every sub-step below.

### 4a. Generate

**Skip this if a `FEED_SIGNING_KEY` already exists for this deployment.** Generating a new keypair
mints a *different* public half, so the committed `PINNED_PUBKEY_B64` stops matching and every
bundle is silently refused. To check an existing key against the committed pin, derive its public
half and compare — do not guess.

```bash
py tools/feed_keys.py gen
```

It prints two lines:

```
FEED_SIGNING_KEY=<base64 PRIVATE key>
PINNED_PUBKEY_B64=<base64 PUBLIC key>
```

**The private key is a secret.** Never commit it, never paste it in chat.

### 4b. Private half → Render

Render → `fraudsafe` service → **Environment** → **Add Environment Variable**:

- Key: `FEED_SIGNING_KEY`
- Value: the base64 **private** key

**Save Changes** (this redeploys).

### 4c. Public half → a source edit

Edit `backend/feeds/bundle.py`, line ~68. Change:

```python
PINNED_PUBKEY_B64 = PLACEHOLDER_PUBKEY_B64   # == placeholder until the 05-07 re-pin
```

to the literal public key:

```python
PINNED_PUBKEY_B64 = "<base64 PUBLIC key>"
```

Leave `PLACEHOLDER_PUBKEY_B64` on line 67 exactly as it is — it is the sentinel
`is_pin_configured()` compares against.

`master` is protected, so this lands as a PR, not a push:

```bash
git checkout -b feat/repin-feed-pubkey && git add backend/feeds/bundle.py && git commit -m "feat(feeds): re-pin the feed verifier public key [URL-01/02]" && git push -u origin feat/repin-feed-pubkey
```

Then `gh pr create --body-file <path>`. Use `--body-file`, never an inline `--body` — PowerShell
mangles multi-line inline bodies.

### 4d. `URLHAUS_AUTH_KEY` — the other required secret

Register a free account and create an Auth-Key: <https://urlhaus.abuse.ch/api/>

Render → the **`fraudsafe`** service → **Environment** → **Add Environment Variable**:

- Key: `URLHAUS_AUTH_KEY`
- Value: the Auth-Key

**Save Changes** (this redeploys). Without this the feed cannot work no matter how correct the
signing key is.

`WEBRISK_API_KEY` is genuinely optional — it degrades to an empty prefix set without blocking the
swap, and it costs a Google Cloud project with a billing account on file. Add it later if you want
the extra coverage.

### 4e. Verify

```bash
curl -s https://fraudsafe.onrender.com/api/health
```

Want `feeds.status: "ok"`, a `version` of 1 or more, and `feeds.detail` starting `ok —`.

`feeds.detail` names the actual blocker when it is not ok — read it rather than guessing:

| `detail` | meaning |
|---|---|
| `FEED_SIGNING_KEY not set …` | 4b was skipped |
| `URLHAUS_AUTH_KEY not set …` | 4d was skipped |
| `urlhaus fetch failed …` | key rejected (401), throttled (429), or the export URL is wrong |
| `bundle signed but REJECTED by the pinned public key …` | the secret and the committed pin are halves of **different** keypairs — regenerate and re-pin |

Full background: `docs/DEPLOY-FEEDS.md`.

---

## Step 5 — On-device pass (needs a phone)

Closes OFFLINE-04 and OFFLINE-05.

### 5a. Install

On the phone, open:

```
https://fraudsafe.onrender.com/static/FraudSafe.apk
```

Tap it. Android will ask to allow installs from your browser — allow it. **It installs over the
existing app**: the signing certificate is verified identical on every rebuild
(`3c4a478df79a…`), so device registration and scan history survive. No cable, no adb, no
developer mode.

> If Android *refuses* with a signature error, stop and tell me. That means the keystore
> changed, and reinstalling would wipe the registration and history.

### 5b. Check, in this order

1. **Call screening** — ideally on an **Android 7–9** handset. The old build crashed outright
   there (`getCallDirection()` is API 29+ and throws an `Error`, which `catch (Exception)` never
   caught). Have someone call from a blocked/unknown number.
2. **Offline verdict** — turn on airplane mode, paste a scam text, scan. You should still get a
   verdict, with an honest "quick offline check" banner.
3. **Layout** — the tab bar must not cover the "Check for scams" button on any screen.
4. **TalkBack** (Settings → Accessibility → TalkBack). Icons are SVG now, so buttons should be
   announced as "Block", not "prohibited sign, Block". Listen for whether the *verdict* is read
   in a sensible order — no automated gate can prove that.
5. **Large text** — Settings screen → the "Large text" switch. Check nothing clips. Also try
   Android's own font-size setting at maximum.
6. **Light/dark** — flip the system theme. The app follows it now; both themes should be
   readable, especially the risk colours.

Report anything that looks wrong and I'll fix it.

---

## Done state

```bash
curl -s https://fraudsafe.onrender.com/api/health
```

```json
"store_status": "ok",
"security": { "key_source": "env", "rate_limit": "…not local_only…" },
"feeds":    { "status": "…not unconfigured…" }
```

Plus: pushes rejected rather than bypassed, and the on-device checks passed. That closes phase
10 and the v1.0 milestone.
