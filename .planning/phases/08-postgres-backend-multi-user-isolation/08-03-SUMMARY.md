---
phase: 08-postgres-backend-multi-user-isolation
plan: 03
status: complete
requirements: [BACKEND-03]
date: 2026-07-26
commits: [b48f69d]
---

# 08-03 Summary — tenant-isolation choke point [BACKEND-03]

## What shipped

Tenancy now lives in **one place**: `repository.Scope` + the `_scoped()` choke point that every
scoped read and ownership-checked write funnels through.

- `Scope.device(id)` — the caller's own rows.
- `Scope.family(member_ids)` — the guardian's legitimate cross-member read.
- `Scope.operator()` — the deliberate, **greppable** escape hatch for offline tooling (human-review
  export, the migrator). Never constructed from a request path.
- **Fail-closed by construction:** a `Scope` with no device ids raises `TenantScopeError` rather than
  widening to "every row", so a future coding mistake surfaces loudly instead of leaking.

`store._scope()` builds it from the **server-issued** `dev["id"]` that `main.py::_auth()` verified —
never from a request body.

## The real fix (not just plumbing)

`store.family_view()` called `list_log()` with **no filter** — loading *every* family's audit log
into memory and discarding non-members in Python. The output was correct, but other tenants' rows
were read to get there. It is now scoped to the family's members **in SQL**. `stats()` had the same
shape and is now device-scoped.

## Verification

`tests/test_tenant_isolation.py` — 10 checks, negative-first, each paired with a non-vacuity
counterpart so the suite can't pass by the feature simply being broken for everyone:

- B cannot read A's log / blocklist / stats (while A can)
- an outsider gets no family view; one family's view never contains another's members
- the guardian's threats **and tally** exclude non-members (tally asserted at exactly 1 — a 2 would
  mean a stranger's scan leaked into the family aggregate)
- B cannot act on A's verdict, nor read its `fraud_family` (H-02 provenance)
- a non-head cannot family-block
- consent revocation purges only that device's captures
- an empty `Scope` fails closed, while `Scope.operator()` still works
- a **source check** that no data route takes its scope from a request body

All 10 pass against PostgreSQL 16.14; the suite runs in CI's required job.

## Note

Every `/api/*` route already derived its scope from `_auth`, so no route changes were needed — the
gap was internal (the two unscoped queries above), which is exactly what a choke point prevents from
recurring.
