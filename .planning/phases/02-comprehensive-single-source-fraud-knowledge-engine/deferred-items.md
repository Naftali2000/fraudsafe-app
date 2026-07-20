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

---

## D-ITEM-2 — `secrecy` fires on an ordinary "don't tell X" between friends

- **Found during:** Plan 02-05, Task 3 (drafting hard negatives for the new `isolation` lever).
- **What:** `"Don't tell Sarah about the surprise party on Saturday, it's meant to be a secret!"`
  → **CAUTION @ 0.30**, on `tactic:secrecy` alone (0.30 is exactly `CAUTION_T`).
- **Not caused by this plan:** verified directly against the compiled artifact at `cbd210c`
  (02-04 HEAD) — the same message tripped `secrecy` at the same 0.30 before plan 02-05 existed.
  The new `isolation` lever does **not** match it: isolation requires a warning-capable party
  (family / friends / spouse / bank / adviser) and "Sarah" is a bare name. This is `secrecy`'s
  breadth, untouched here.
- **Why deferred:** the fix is a weight change or a pattern narrowing, which is precisely the
  calibration Phase 3 owns. Narrowing `secrecy` unilaterally would also alter three shipping
  `family_emergency` detections that rely on its `don't tell` branch.
- **Deliberately NOT added to `tests/corpus.py`:** a benign case that fails for a pre-existing
  reason would have turned this plan's harness red for something it did not cause. It should be
  added *together with* the fix.
- **Recommended follow-up:** in Phase 3, either narrow `secrecy` to require a warning-capable
  party (mirroring how `isolation` is written), or decide during calibration whether a single
  0.30 lever should reach CAUTION unaided. Add the surprise-party message as a benign case then.

## D-ITEM-3 — `_ASK_HOOK` misses "send me the money for X" with no sum or rail word

- **Found during:** Plan 02-05, Task 3 — the `love_bombing` scam case would not flag until an
  explicit amount was written into it.
- **What:** `"…Send me the money for my flight and we'll finally meet."` → `engine._has_hook`
  returns **False**, so `_damp_false_positives` caps the romance family to 0.22 and the message
  stays **SAFE**. Writing `Send $900 for my flight` instead makes it DANGER.
- **Not caused by this plan:** `_ASK_HOOK` has `move (your )?(money|funds|balance|savings)` but no
  `send/wire me the money` branch; the predicate is unchanged by 02-05.
- **Why deferred:** `_ASK_HOOK` gates the benign damper for **every** family, so widening it is a
  global false-positive change that needs the larger corpus to measure honestly.
- **Recommended follow-up:** Phase 3 — consider a `(send|wire|transfer)( me)? the money` branch and
  re-run the full harness; the romance / pig-butchering dampers are this predicate's most
  sensitive consumers.

## D-ITEM-4 — Hebrew investment-isolation wording classifies as `family_emergency`

- **Found during:** Plan 02-05, Task 3 (labelling the HE `isolation` corpus case).
- **What:** `"אל תספר למשפחה על ההשקעה הזאת, הם לא יבינו את ההזדמנות. תעביר את הכסף ונתחיל."`
  → **DANGER** (correct), but `family` resolves to `family_emergency` instead of an investment family.
- **Impact on the gates:** none. The case is labelled `investment_ponzi`, which is not a critical
  family, so the harness requires only that it be flagged — and it is, at danger. What is wrong is
  the family *label* and therefore the recommended action, not the risk call.
- **Why deferred:** the fix is Hebrew family-pattern work, best done with the `il_*` family
  additions and the Phase 3 corpus, where the Hebrew slice is finally large enough to gate
  (35 / 50 cases after this plan, still report-only).
