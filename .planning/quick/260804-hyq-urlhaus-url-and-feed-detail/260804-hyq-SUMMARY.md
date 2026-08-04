---
quick_id: 260804-hyq
slug: urlhaus-url-and-feed-detail
date: 2026-08-04
status: complete
commit: ff3b70a
requirements: [URL-01, URL-02]
---

# Summary — 260804-hyq

## What changed

**`backend/feeds/refresh.py`**
- `_URLHAUS_EXPORT_URL`: `/v2/files/exports/recent.csv` → `/downloads/csv_recent/`. Same host, so
  `ALLOWED_FETCH_HOSTS` and the SSRF boundary are untouched.
- Added `_last_status` / `_set_status()` / `last_refresh_status()`, set at every exit of
  `refresh_once()`.

**`backend/main.py`**
- `/api/health` `feeds` block gained `detail`.

**`tests/test_feed_refresh.py`**
- `test_last_refresh_status_distinguishes_failure_modes` — four branches: no signing key, no
  URLhaus key, success, and a valid signature against a mismatched pin.
- `test_last_refresh_status_leaks_no_secrets` — the unauthenticated payload never echoes a key value.

## Verification

| suite | result |
|---|---|
| `test_feed_refresh.py` | 13/13 (was 11/11) |
| `test_feed_bundle.py` | 6/6 |
| `test_feed_intel.py` | 5/5 |
| `test_feed_licenses.py` | pass |
| `test_detection.py` | 91/91 (5 skipped — no local Postgres) |
| `test_observability.py` | 8 checks |
| `test_schema_contracts.py` | pass |
| `test_security_hardening.py` | skipped locally (needs Postgres); CI runs it |

Endpoint verified live before the change, without credentials — a wrong path 404s, a correct path
401s:

```
404  urlhaus-api.abuse.ch/v2/files/exports/recent.csv
401  urlhaus-api.abuse.ch/downloads/csv_recent/
200  urlhaus.abuse.ch/downloads/csv_recent/     (public mirror, host not allow-listed)
```

The live CSV header matches `_parse_urlhaus_csv` exactly, so the parser is unchanged:
`id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter`, 2.9 MB, ~15k rows —
far inside `MAX_DOWNLOAD_BYTES` (64 MiB) and `MAX_ENTRIES` (500k).

## Not verified here

The fix cannot be confirmed in production until the branch merges and Render redeploys. After that,
`/api/health` should report `feeds.status: "ok"` with `version: 1` and a `detail` beginning `ok —`.
If it instead reports `detail: "bundle signed but REJECTED by the pinned public key"`, the
`FEED_SIGNING_KEY` secret and the committed `PINNED_PUBKEY_B64` are halves of different keypairs and
the keypair must be regenerated and re-pinned.

## Deferred

- **Bundle version resets to 0 on restart.** No disk on free tier and nothing reloads `bundle.json`
  at boot, so `_build_bundle` publishes version 1 forever. Inert today (nothing consumes
  `/api/feed-bundle`) but directly contradicts OFFLINE-03, which specifies a downgrade-refusing
  client. Decide where the watermark persists before Phase 10 builds against it.
- **`REFRESH_SECONDS = 6h` never fires on free tier** — the process dies after ~15 min idle, so the
  boot refresh is the only one. Fetch volume tracks cold starts, relevant to the abuse.ch commercial
  fair-use question in `NOTICE:102`.
- **`docs/RUNBOOK-GO-LIVE.md`**: step 3 describes a Rulesets UI this repo does not use (protection is
  classic `enforce_admins`, already correct); step 4 omits `URLHAUS_AUTH_KEY`, without which the feed
  cannot work even with a perfect signing key.
