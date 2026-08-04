# Deploy Checklist — URL Threat-Intelligence Feeds (Phase 5)

The Phase-5 feed layer (URLhaus + Google Web Risk + RDAP domain-age) is **opt-in via three Render
environment secrets**. Until they are set, the app runs normally and `/api/health` honestly reports
`feeds: { status: "unconfigured" }` — no silent failure, no crash. Set all three together when you
deploy the feed layer.

> **RDAP (young-domain, URL-04) needs no key** — it queries public RDAP servers and is live once the
> code is deployed. Only the two feeds + the bundle signature need the secrets below.

---

## The three secrets (all free)

Set these in the Render dashboard → the **`fraudsafe`** service → **Environment** (same place as
`FRAUDSAFE_SECRET`).

> This said `fraudsafe-app` until 2026-08-04. That service is **suspended** and its host 404s —
> the live one is `fraudsafe`. Confirm with `curl -s https://fraudsafe.onrender.com/api/health`.

### 1. `FEED_SIGNING_KEY` — the bundle signing key (self-generated, free)

1. Generate a keypair on your **Windows** machine, in the repo root:
   ```bash
   py tools/feed_keys.py gen
   ```
   It prints two labeled base64 values — `FEED_SIGNING_KEY=…` (private) and `PINNED_PUBKEY_B64=…`
   (public). **Use both halves from the SAME run — they are a matched pair.**
2. Set the Render secret `FEED_SIGNING_KEY` to the **private** base64 (the `FEED_SIGNING_KEY=` value).
   Keep it secret — never commit it, never share it. (The server's refresh job signs the feed bundle
   with it.)
3. Re-pin the **public** half in source — see **"The re-pin"** below.

### 2. `URLHAUS_AUTH_KEY` — abuse.ch URLhaus (free to register)

- Register a free account at abuse.ch and create an Auth-Key: <https://urlhaus.abuse.ch/api/>
- Set the Render secret `URLHAUS_AUTH_KEY` to it.
- **For-profit note:** abuse.ch asks *commercial* users to confirm free-tier eligibility — worth a quick
  check for FraudSafe's fetch volume. The Auth-Key itself is free; the URLhaus *data* is CC0
  (redistribution already permitted, per `NOTICE`).

### 3. `WEBRISK_API_KEY` — Google Web Risk (Update API is free / unlimited)

- Create a Google Cloud project, enable the **Web Risk API**, create an API key:
  <https://cloud.google.com/web-risk/docs/update-api>
- Set the Render secret `WEBRISK_API_KEY` to it.
- The **Update API** (local hash-prefix DB) that FraudSafe uses is free/unlimited. Google Cloud may
  require a billing account on file, but this usage does not incur charges.

---

## The re-pin (one-line source edit — pairs with `FEED_SIGNING_KEY`)

`backend/feeds/bundle.py` ships with `PINNED_PUBKEY_B64` set to a **non-functional placeholder**, so in
production `verify_and_load()` rejects every signed bundle and keeps an empty cache — and `/api/health`
reports `feeds:"unconfigured"` — **until you re-pin**. (This loud-degraded state is by design: a
forgotten re-pin is visible, never a silent empty-cache-forever.)

1. Edit `backend/feeds/bundle.py`: set `PINNED_PUBKEY_B64` to the **public** base64 from the *same*
   `feed_keys.py gen` run whose private half is in the `FEED_SIGNING_KEY` Render secret. Leave
   `PLACEHOLDER_PUBKEY_B64` unchanged.
   ```python
   PINNED_PUBKEY_B64 = "<your PINNED_PUBKEY_B64= value>"
   ```
2. Confirm the pin is configured:
   ```bash
   py -c "from backend.feeds import bundle; assert bundle.is_pin_configured(); print('pin configured')"
   ```
3. Commit the pin (public keys are safe to commit):
   ```bash
   git add backend/feeds/bundle.py && git commit -m "feat(05-07): re-pin Ed25519 public key for signed feed bundle"
   ```
4. Deploy. After the first refresh runs with the real keys, `/api/health` `feeds.status` leaves
   `"unconfigured"` (→ `loading` → `ok`).

Full acceptance steps (incl. the sign→verify round-trip):
`.planning/phases/05-url-threat-intelligence/05-07-PLAN.md` → Task 3.

---

## Verify it's live

- `GET /api/health` → `feeds.status` is `ok` (not `unconfigured`), with a recent `built_at`.
- `GET /api/feed-bundle` returns the signed bundle (200); `GET /api/feed-bundle.sig` its detached signature.
- A message containing a URL present in the bundle yields a `feed:urlhaus` signal (weight 0.33,
  sub-critical — never DANGER alone).

---

*Deploy checklist for Phase 5 (URL Threat Intelligence). The feed layer is additive and gated: with
none of these secrets set, verdict accuracy and the FPR budget are byte-identical to pre-Phase-5.*
