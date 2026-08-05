---
phase: 08-postgres-backend-multi-user-isolation
plan: 04
status: complete
requirements: [BACKEND-06]
date: 2026-07-26
commits: [a1386cf]
---

# 08-04 Summary — fail-closed crypto + loud corrupt reads [BACKEND-06]

Closes the last two store-layer P0s from the action-prompt backlog.

## P0-3 — production no longer degrades to plaintext

`security.require_encryption()` defaults **ON** when `FRAUDSAFE_ENV=production` or Render's `RENDER`
is set, **OFF** on a laptop / loopback demo; `FRAUDSAFE_REQUIRE_ENCRYPTION` overrides it **both**
ways (a documented, deliberate escape hatch).

`security.enforce_encryption_or_die()` runs **at import** in `backend/main.py` — before the `app`
object exists — so a production process that cannot encrypt at rest never binds a port: uvicorn
fails fast and the deploy is *visibly* broken instead of quietly writing family data in the clear.
`start.bat` and the demo are unaffected. This generalizes the discipline `store.enqueue_review` has
always had to the whole store.

## P0-1 — a corrupt record is loud

`RecordCorruptionError` → `StoreCorruptionError` (alias kept). An undecryptable or NULL payload
**raises** instead of reading back as "no data" — the exact behavior that let the old JSON store
return `[]` and have the next write destroy the file.

## Honest health

`/api/health` gains `store_status` (`ok` | `degraded` | `unconfigured`), computed from a **real
read**, not from configuration, plus `security.encryption_required`. An unreachable database or an
undecryptable row reports `degraded` with a critical log line rather than letting a broken
deployment look healthy — the same honest degradation as `feeds:"unconfigured"`.

## Docs reconciled

The README promised encryption at rest **unconditionally** while the code silently tolerated
plaintext. It now states what is enforced (production refuses to start; the demo can opt out) and
documents the loud-corruption behavior. `render.yaml` sets `FRAUDSAFE_ENV=production`;
`.env.example` documents both flags.

## Verification

`tests/test_fail_closed_crypto.py` — 9 checks, each meaningful case paired with a non-vacuity
counterpart:

| Check | Proves |
|---|---|
| default on in prod, off locally | the gate's default is context-correct |
| explicit flag overrides both ways | `1` forces on locally; `0/false/no/off` forces off in prod |
| boot refuses on reduced_plaintext | **and** the same state still boots with the gate off |
| boot allowed when encrypted | the normal production path isn't broken |
| missing secret refuses boot | an empty key basis is not acceptable |
| corrupt payload raises, not empty | **and** a valid payload still round-trips |
| corrupt row → degraded health | **and** a healthy store reports `ok` first |
| no database → unconfigured | health is honest, not optimistic |
| review queue still fails closed | the pre-existing discipline survives |

Live check: the app imports, `/api/health` returns 200 with `store_status: ok`, and a simulated
production-without-crypto boot is refused with an actionable message.
