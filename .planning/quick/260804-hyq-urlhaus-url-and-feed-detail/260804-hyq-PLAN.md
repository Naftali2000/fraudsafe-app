---
quick_id: 260804-hyq
slug: urlhaus-url-and-feed-detail
date: 2026-08-04
status: complete
requirements: [URL-01, URL-02]
---

# Quick Task 260804-hyq: Fix the URLhaus export URL and surface the feed refresh blocker

## Problem

Production reported `feeds: {status: "loading", version: 0}` indefinitely, with both
`FEED_SIGNING_KEY` and `URLHAUS_AUTH_KEY` correctly set in Render and `PINNED_PUBKEY_B64`
correctly re-pinned (commit `6ed48a5`).

Root cause: `backend/feeds/refresh.py` fetched
`https://urlhaus-api.abuse.ch/v2/files/exports/recent.csv`, which **404s**. On URLhaus
`/files/` refers to malware payloads, not URLs — the path was plausible but never real.

The failure was invisible by construction:

- `_get` catches every exception and returns `None` (correct — the keep-last-good contract).
- `_fetch_urlhaus` turns `None` into a skip.
- `refresh_once` returns `False` before anything is built, signed or written.
- `/api/health` reports `"loading"`, which is indistinguishable from five other causes.

No test caught it: `tests/test_feed_refresh.py` monkeypatches `_get` in every case, so no test
ever dereferences the URL constant.

Verified externally before changing anything (a wrong path 404s without a key, a right path 401s):

| status | url |
|---|---|
| 404 | `urlhaus-api.abuse.ch/v2/files/exports/recent.csv` (what the code fetched) |
| 401 | `urlhaus-api.abuse.ch/downloads/csv_recent/` (correct, auth-gated) |
| 200 | `urlhaus.abuse.ch/downloads/csv_recent/` (public mirror, host NOT allow-listed) |

The live CSV was checked against `_parse_urlhaus_csv`: columns
`id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter` match `row[1]`/`row[2]`,
`#` comments are skipped, 2.9 MB / ~15k rows sit far inside `MAX_DOWNLOAD_BYTES` and `MAX_ENTRIES`.
**The parser needed no change.**

## Tasks

### Task 1 — Point the export at the real endpoint

- **files:** `backend/feeds/refresh.py`
- **action:** Set `_URLHAUS_EXPORT_URL` to `https://urlhaus-api.abuse.ch/downloads/csv_recent/`
  (same host, already in `ALLOWED_FETCH_HOSTS`, so the SSRF allow-list is unchanged). Record in the
  comment why the old value was wrong and the curl check that distinguishes a wrong path from a
  missing key.
- **verify:** `py tests/test_feed_refresh.py`
- **done:** The constant resolves to a path that returns 401 (not 404) unauthenticated.

### Task 2 — Make the blocker legible in `/api/health`

- **files:** `backend/feeds/refresh.py`, `backend/main.py`, `tests/test_feed_refresh.py`
- **action:** Add a module-level `_last_status` + `last_refresh_status()` to `refresh.py` (mirrors
  `security.rate_limit_detail()`), set at every exit of `refresh_once()`. Surface it as
  `feeds.detail` in `/api/health`. Distinguish: no signing key / no URLhaus key / live fetch failure
  / malformed signing key / **signature rejected by the pinned key** / success with entry count.
- **verify:** `py tests/test_feed_refresh.py`
- **done:** Each failure branch names its own blocker; no secret ever reaches the status string.

## must_haves

**truths**
- A wrong feed URL can no longer present as "loading" — it reports `urlhaus fetch failed`.
- A `FEED_SIGNING_KEY` that does not match `PINNED_PUBKEY_B64` is named explicitly. This is the one
  failure an operator cannot diagnose from outside the process.
- `/api/health` is unauthenticated, so `feeds.detail` carries no key material. Asserted by test.

**artifacts**
- `backend/feeds/refresh.py` — corrected URL, `last_refresh_status()`
- `backend/main.py` — `feeds.detail` in the health payload
- `tests/test_feed_refresh.py` — 2 new tests (13 total, was 11)

**key_links**
- `backend/feeds/refresh.py` `_URLHAUS_EXPORT_URL`, `refresh_once`
- `backend/main.py` `health`
- `docs/DEPLOY-FEEDS.md` (unchanged — its instructions were correct; only the code was wrong)

## Out of scope

- `FEEDS.version` resets to 0 on every restart (no disk on free tier, nothing reloads `bundle.json`
  at boot), so the published bundle version never advances past 1. Harmless today — nothing consumes
  `/api/feed-bundle` — but it directly contradicts OFFLINE-03's downgrade-refusing client. Needs a
  design decision (persist the watermark in Postgres) before Phase 10 builds against it.
- `REFRESH_SECONDS = 6h` never fires on free tier: the process is killed after ~15 min idle, so the
  boot refresh is the only refresh. Fetch volume is therefore driven by cold-start frequency, which
  matters for abuse.ch's commercial fair-use question flagged in `NOTICE:102`.
- `docs/RUNBOOK-GO-LIVE.md` step 3 points at a Rulesets UI this repo does not use (protection is
  classic `enforce_admins`), and step 4 never mentions `URLHAUS_AUTH_KEY`.
