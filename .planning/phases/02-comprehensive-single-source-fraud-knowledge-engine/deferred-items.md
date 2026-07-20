# Phase 2 — Deferred / Out-of-Scope Items

Discoveries made during execution that are **not** caused by the current plan's
changes and are out of scope per the executor SCOPE BOUNDARY. Logged here for a
dedicated follow-up task; **not** fixed inside the plan that found them.

---

## D-ITEM-1 — Pre-existing `cryptography==45.0.7` CVEs block the pip-audit gate

> **STATUS: RESOLVED (2026-07-20)** — bumped `cryptography` 45.0.7 → **48.0.1** in
> `requirements.txt`. 48.0.1 is the earliest release clearing both blocking advisories:
> `PYSEC-2026-36` (CRITICAL) is fixed in 46.0.7, but `GHSA-537c-gmf6-5ccf` (HIGH) is not
> fixed until 48.0.1, which sets the floor. The two MODERATE notes (`PYSEC-2026-35`,
> `PYSEC-2026-2141`) clear at the same time. `py tests/audit_deps.py` now reports
> **0 known vulnerabilities** and exits 0. No API changes were needed — `backend/security.py`
> uses only `Fernet` / `InvalidToken` / `generate_key` / `encrypt` / `decrypt`, all stable
> across 45.x→48.x. Gates re-run green: `test_detection.py` 35/35 (including
> `test_store_files_are_encrypted_on_disk`, `test_token_hashing`,
> `test_token_expiry_and_refresh`, `test_encryption_roundtrip`), `eval_harness.py` PASS,
> `test_verdict_quality.py` PASS. See the CLAUDE.md dependency table (now 48.0.1).
>
> The original report follows, unchanged, for the record.

- **Found during:** Plan 02-01, Task 2 (declaring PyYAML + jsonschema; running `py tests/audit_deps.py`).
- **What:** With `pip-audit` installed so the gate can actually run, `py tests/audit_deps.py`
  reports blocking advisories against **`cryptography==45.0.7`** (a pre-existing runtime
  dependency this plan did not touch):
  - `PYSEC-2026-36` — **CRITICAL** [BLOCK]
  - `GHSA-537c-gmf6-5ccf` — **HIGH** [BLOCK]
  - `PYSEC-2026-35`, `PYSEC-2026-2141` — MODERATE (non-blocking)
- **Not caused by this plan:** `cryptography==45.0.7` was pinned before Phase 2; the PYSEC-2026-*
  advisories were disclosed in 2026, after the pin. The plan's own additions —
  **PyYAML 6.0.3** and **jsonschema 4.26.0** — were audited in isolation and returned
  **"No known vulnerabilities found"** (T-02-SC mitigation satisfied for the new deps).
- **Why deferred:** `cryptography` is a load-bearing security dependency (CLAUDE.md: Fernet
  encryption of data at rest, `backend/security.py`). Bumping it is a Rule 4 dependency change
  that needs its own testing (Fernet API compatibility, `tests/test_detection.py` security cases,
  store round-trip) and a CLAUDE.md dependency-table update — outside the "SSOT data contract"
  scope of plan 02-01.
- **Recommended follow-up:** A dedicated dependency-hygiene task to bump `cryptography` to the
  patched release that resolves `PYSEC-2026-36` / `GHSA-537c-gmf6-5ccf`, then re-run all gates.
- **Local note:** the `pip-audit` executable installs to
  `…\pythoncore-3.14-64\Scripts` which is not on this machine's PATH; add it to PATH (or run in
  CI, where it is on PATH) for `py tests/audit_deps.py` to invoke `pip-audit`.
