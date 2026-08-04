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
> depends on it. The `Dockerfile` it deployed from is now unused by anything.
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
| `security.rate_limit` | `local_only` | anything else |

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

Every push currently prints `remote: Bypassed rule violations` and lands **before** the five
required checks run — so master updates, and Render deploys, unverified. Branch protection is
advisory for exactly the account that pushes most.

1. GitHub → repo → **Settings** → **Rules** → **Rulesets**.
2. Open the ruleset targeting `master`.
3. Find **Bypass list**.
4. Remove **Repository admin** (and **Organization admin** / any app or role listed).
5. **Save changes**.

Verify by pushing anything — the `Bypassed rule violations` line should be gone, and the push
should be *rejected* until the checks pass.

> A local guard already exists (`tools/hooks/pre-push`) and runs the gates before a push leaves
> your machine. That is the belt; this step is the braces. Install per clone with
> `git config core.hooksPath tools/hooks`.

---

## Step 4 — Feed signing keypair (unblocks OFFLINE-03)

`/api/health` reports `feeds: "unconfigured"` because the verifier still ships a deliberately
non-functional placeholder pin, which rejects every bundle.

### 4a. Generate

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

```bash
git add backend/feeds/bundle.py
git commit -m "feat(feeds): re-pin the feed verifier public key [URL-01/02]"
git push
```

### 4d. Verify

`/api/health` should stop reporting `feeds: "unconfigured"`.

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
