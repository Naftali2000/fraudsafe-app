# Phase 5 — Deferred / Out-of-Scope Items

Items discovered during Phase 5 execution that were deliberately NOT fixed (out of scope per the
executor scope boundary), logged here for later triage.

| Category | Item | Status | Deferred At |
|----------|------|--------|-------------|
| Dependency audit (local env) | `py tests/audit_deps.py` fails LOCALLY (fail-closed UNKNOWN) because pip-audit's resolver cannot find `onnxruntime-extensions==0.15.2` for local Python 3.14 on Windows ("No matching distribution found"). This is the Phase-4 build/train tier (`requirements-train.txt`, audited `--no-deps`), NOT the runtime tier. The **runtime tier is clean** (`pip-audit -r requirements.txt` → EXIT 0, `whodap 0.1.16 → vulns []`, 0 blocking). Same documented platform limit as STATE 04-01; CI Linux 3.12 runs the gate for real and green. Unrelated to the 05-06 whodap pin (whodap is not in `requirements-train.txt`). | open (env-only; not a real CVE) | 05-06 |

## Notes

- The 05-06 acceptance for `whodap` — "in requirements.txt, no HIGH/CRITICAL/UNKNOWN" — is satisfied
  by the CLEAN runtime-tier audit; the non-zero exit is solely the pre-existing train-tier local-env
  limitation above. No action taken on the train tier (out of scope, not caused by this plan).

## 05-07 — Ed25519 pubkey re-pin + feed API keys (deploy-config)

**Deferred:** 2026-07-22, user-approved at the 05-07 Task-3 blocking-human checkpoint.
**What:** Activating the signed feed bundle is a deploy-time step — set three free Render secrets
(`FEED_SIGNING_KEY`, `URLHAUS_AUTH_KEY`, `WEBRISK_API_KEY`) and re-pin `bundle.PINNED_PUBKEY_B64` to the
public half of the `FEED_SIGNING_KEY` keypair. Until then `/api/health` reports `feeds:"unconfigured"`
(loud, not silent) and the FPR budget is byte-identical.
**Why deferred:** the re-pin in isolation activates nothing (the feeds also need the two API keys), so it
batches with the deploy-config. All three keys are free.
**How to close:** follow `docs/DEPLOY-FEEDS.md`. Closes URL-01 (feed integration live) + URL-02
(verify-before-swap live).
