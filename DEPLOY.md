# FraudSafe — 24/7 server for family & friends

Goal: a server that's always on, reachable from anywhere (mobile data, other homes),
so you can hand out `FraudSafe.apk` and everyone just connects. The repo is already
prepared: `render.yaml` describes the whole deployment.

## One-time setup (~15 minutes)

### 1. Put the project on GitHub

1. Create a free account at https://github.com (if you don't have one).
2. Install **GitHub Desktop** — https://desktop.github.com (easiest on Windows).
3. In GitHub Desktop: **File → Add local repository** → choose the
   `fraudsafe-app` folder (the git repository is already initialized and committed).
4. Click **Publish repository** — keep "Private" ticked. Done.

### 2. Deploy on Render

1. Create a free account at https://render.com — sign up **with GitHub**.
2. Click **New + → Blueprint**, pick your `fraudsafe-app` repository.
3. Render reads `render.yaml` and provisions the **Key Value + Postgres** resources.
   Click **Apply**. (The blueprint no longer declares the web service — see the note at
   the top of `render.yaml`; production `fraudsafe-app` is a standalone Web Service.)
   - Everything runs on the **free** plan: **no persistent disk**, and the Postgres
     free tier **expires ~90 days after it is created** — upgrade the database plan
     before then for real use. Durable data lives in Postgres (encrypted at rest), so
     nothing depends on a disk; `FRAUDSAFE_SECRET` comes from the environment.
   - The web service itself is created separately (**New + → Web Service**, same repo,
     `uvicorn backend.main:app`); it is not managed by this blueprint.
4. Optional: in the service's **Environment** tab, add `ANTHROPIC_API_KEY` to turn
   on the AI deep-scan layer.
5. Wait for the first deploy (a few minutes). You get a stable address built from the
   service name in `render.yaml` — `https://<service-name>.onrender.com`.

   > **Copy the real address off the Render dashboard; do not assume it.** Service names
   > are global on Render, so if `fraudsafe` is already taken yours arrives with a suffix.
   > Pointing a phone at the wrong host looks identical to the server being down — the app
   > falls back to the on-device engine and every verdict is quietly the offline subset.
   >
   > The maintainer's own instance is **`https://fraudsafe.onrender.com`**. It was
   > `fraudsafe-app.onrender.com` until 2026-08-04; that older hand-built service is now
   > **suspended and returns 404**, and this file named it as the live host until the same
   > date. Which is the point of the paragraph above: verify with
   > `curl -s https://<host>/api/health` rather than trusting any host written down here.

Security is already handled: the deployment auto-generates `FRAUDSAFE_SECRET`
(the encryption key for all stored data), every device registers with its own
secret token, and traffic is HTTPS end to end.

### 2b. Apply the database schema (Phase 8 — required once)

The blueprint also provisions a managed Postgres (`fraudsafe-db`) and injects
`FRAUDSAFE_DATABASE_URL` into the service. The app does **not** create tables at
runtime — the schema ships as an Alembic migration, so apply it once after the
first deploy (and whenever a new migration lands):

```bash
alembic upgrade head
```

Run it from the service's **Shell** tab, or add it as the service's pre-deploy
command so every release migrates automatically. Roll one revision back with
`alembic downgrade -1`.

Until the schema is applied, data operations fail **loudly** rather than
pretending the store is empty — that is deliberate (BACKEND-06): a broken
deployment must never look like a user with no data.

#### Migrating existing JSON data (only if you ran a pre-Phase-8 server)

If you already have `devices.json` / `families.json` etc. on the persistent
disk, migrate them **once**, in this order:

```bash
python tools/migrate_json_to_postgres.py migrate
```

It backs the source files up immutably first, then verifies row counts and
per-record checksums and **fails loudly** (non-zero exit, nothing committed) on
any mismatch. The source JSON is never deleted, so
`python tools/migrate_json_to_postgres.py downgrade` restores the previous
state. Confirm `store_status` on `/api/health` afterwards. A brand-new
deployment has nothing to migrate and can skip this entirely.

### 3. Point the phones at it

The server hosts the app itself, so a phone needs no cable and no computer. Open this on
the phone's browser and tap the download:

```
https://<your-service>.onrender.com/static/FraudSafe.apk
```

Android will ask permission to install from that browser the first time ("Allow from this
source") — that is the normal unknown-sources prompt, granted once per browser. The file
is the committed `frontend/FraudSafe.apk`; `backend/main.py` mounts `frontend/` at
`/static`, so **pushing a new APK to that path is how you ship an update**. It replaces the
installed app in place (same signing key), keeping each device's registration and history.

> The link is public to anyone who has it — `/static` is unauthenticated. That is the price
> of one-tap install for non-technical family members. Do not put anything at that path you
> would not hand to a stranger.

Then enter **your** Render address from step 5 on the Connect screen (e.g.
`fraudsafe.onrender.com` — no port needed, `https://` is added for you). That's it:
each phone is its own device, families join with the 6-letter code, guardians get alerts.

If the phone shows the offline-verdict banner on every scan, the address is wrong or the
service is asleep — check it in a browser first: `/api/health` should return JSON.

## Pushing updates from afar

Two layers, two answers:

- **Backend & detection updates** (new scam rules, engine improvements, API):
  edit code → commit in GitHub Desktop → **Push**. Render redeploys automatically
  within minutes. **Every phone gets the new detection instantly** — no app update,
  because scanning happens on the server.
- **UI updates**: the APK bundles the UI, so today a UI change means rebuilding
  (`android-app\build-apk.bat`) and re-sending the APK. Once your Render URL
  exists, there's a better mode: set `"server": { "url": "https://YOUR-URL" }` in
  `android-app/capacitor.config.json` and rebuild ONE last APK — from then on the
  app loads its UI live from the server, so **UI updates also deploy from afar**
  with a simple git push, no reinstalls ever. (Trade-off: the app then needs
  internet to open.) Ask Claude to flip this once your URL exists.
