---
phase: 02-comprehensive-single-source-fraud-knowledge-engine
plan: 01
subsystem: detection
tags: [json-schema, draft-2020-12, pydantic, pyyaml, jsonschema, ssot, detection-data, contract]

# Dependency graph
requires:
  - phase: 01
    provides: "test gates that must stay green (test_detection, test_verdict_quality, audit_deps) + corpus lang field"
provides:
  - "JSON-Schema Draft 2020-12 contracts for the detection-data SSOT (taxonomy/tactics/indicators/normalize)"
  - "schema.Channel extended additively with dm/web/physical (D-04)"
  - "optional/nullable Verdict.fraud_variant mirroring fraud_family (D-05)"
  - "PyYAML + jsonschema declared as pinned build/CI-time dependencies"
  - "tests/test_schema_contracts.py keeping the schema enums honest against code + data"
  - "detection-data/README.md authoring guide (SSOT vs do-not-edit _generated/)"
affects: [02-02-compiler, 02-family-migration, 02-new-families, phase-3-calibration]

# Tech tracking
tech-stack:
  added: [PyYAML==6.0.3, jsonschema==4.26.0 (build/CI-time only), pip-audit (dev tool, not pinned)]
  patterns:
    - "Interface-first: the data contract (JSON-Schema) ships before any data is authored"
    - "Enums derived from shipping data (category=fraud_taxonomy.CATEGORIES, channels=schema.Channel), never invented"
    - "Bilingual-completeness expressed structurally in-schema (non-empty he) + compile-time backstop"
    - "Indicator regex-XOR-heuristic enforced via JSON-Schema oneOf"

key-files:
  created:
    - detection-data/schema/taxonomy.schema.json
    - detection-data/schema/tactics.schema.json
    - detection-data/schema/indicators.schema.json
    - detection-data/schema/normalize.schema.json
    - detection-data/README.md
    - tests/test_schema_contracts.py
    - .planning/phases/02-comprehensive-single-source-fraud-knowledge-engine/deferred-items.md
  modified:
    - backend/schema.py
    - requirements.txt

key-decisions:
  - "Schemas use additionalProperties:false + non-empty he to make the contract reject malformed families, not silently accept them (T-02-01a)"
  - "pip-audit installed locally (canonical PyPA tool, named in CLAUDE.md CI) to run the T-02-SC gate; NOT added to requirements.txt (audit_deps.py is stdlib-only by design)"
  - "Pre-existing cryptography==45.0.7 CVEs are out of scope for this data-contract plan; logged to deferred-items.md rather than bumped inside 02-01"

patterns-established:
  - "detection-data/*.yaml is the sole hand-edited source; backend|frontend/detection/_generated/ are do-not-edit compiler output"
  - "Contract tests assert schema enums == the code/data they must accept (channels ⊇ Channel, category == CATEGORIES)"

requirements-completed: [DATA-01]

# Metrics
duration: ~25min
completed: 2026-07-20
---

# Phase 2 Plan 01: SSOT Data Contract Summary

**Four Draft 2020-12 JSON-Schema validators for the `detection-data/` SSOT, an additive `Channel` (+dm/web/physical) and optional `Verdict.fraud_variant`, and PyYAML + jsonschema declared as audited build-time deps — the interface-first foundation every downstream Phase-2 plan validates against.**

## Performance

- **Duration:** ~25 min
- **Started:** 2026-07-20T09:46:00Z
- **Completed:** 2026-07-20T10:11:39Z
- **Tasks:** 3 (Task 1 pre-approved checkpoint; Tasks 2 & 3 executed)
- **Files modified/created:** 8 committed across two task commits (+ deferred-items.md, this SUMMARY)

## Accomplishments
- **The SSOT data contract exists** as four Draft 2020-12 schemas a validator can load and enforce: `taxonomy`, `tactics`, `indicators`, `normalize`. Enums are derived from the shipping engine (11 `category` values = `fraud_taxonomy.CATEGORIES`; 9 `channels` = the extended `schema.Channel`), so the schema stays honest against the code and data it must accept.
- **`schema.Channel` extended additively** to `text/email/url/call/social/image/dm/web/physical` (D-04). All six original values intact; frontend (`CH[ch]||CH.text` fallback) and Android (opaque channel string) already tolerate the new values, so no client edit was needed.
- **`Verdict.fraud_variant`** added as an optional/nullable field mirroring `fraud_family` (D-05) — no breaking change to the verdict contract.
- **Build/CI-time deps declared and audited**: `PyYAML==6.0.3` + `jsonschema==4.26.0`, pinned with a justification comment that they run only in the SSOT compiler + schema validation and never touch the `/api/analyze` runtime path. Both audit **clean** (no known vulnerabilities).
- **Contract test + functional proof**: `tests/test_schema_contracts.py` proves the four schemas are legal Draft 2020-12 documents and asserts the channels/category enums match code+data. An additional 13/13 accept-reject spot-check confirmed the taxonomy schema accepts a realistic family and rejects empty `he`, bad category, unknown channel, missing match, out-of-range weight, bad id, extra fields, and bad provenance — and that the indicators `oneOf` enforces regex-XOR-heuristic.

## Task Commits

1. **Task 1: Package legitimacy gate (PyYAML + jsonschema)** — pre-approved by the user (canonical PyPI projects, build/CI-time only); recorded and proceeded, no separate commit.
2. **Task 2: Declare build deps + extend schema.py contract (D-04, D-05)** — `32bb96a` (feat)
3. **Task 3: Author the JSON-Schema contract files + contract test** — `cd1a54f` (feat)

_(STATE.md / ROADMAP.md deliberately not touched — orchestrator owns those.)_

## Files Created/Modified
- `detection-data/schema/taxonomy.schema.json` — family contract: required fields, `category`/`channels`/`risk_tier`/`regions` enums, id-ref shapes, match/examples/variants/aliases, non-empty bilingual fields.
- `detection-data/schema/tactics.schema.json` — tactic levers: id, bilingual names, weight, arc_level, match, supersedes, evidence.
- `detection-data/schema/indicators.schema.json` — rails/url/linguistic/struct indicators: kind enum, weight, regex XOR heuristic+params, evidence.
- `detection-data/schema/normalize.schema.json` — homoglyph/invisible/leet/hebrew_final_form/translit tables (string→string, empty allowed for zero-width deletion).
- `detection-data/README.md` — SSOT authoring guide; names the do-not-edit `_generated/` dirs and the compile-time gates JSON-Schema can't express.
- `tests/test_schema_contracts.py` — offline plain-assert contract test.
- `backend/schema.py` — `Channel` +dm/web/physical; `Verdict.fraud_variant` optional.
- `requirements.txt` — PyYAML + jsonschema pinned with build/CI-time-only comment.
- `.planning/.../deferred-items.md` — logs the out-of-scope cryptography CVE finding.

## Decisions Made
- **Strict contract, not permissive:** `additionalProperties:false` + non-empty `he` on bilingual fields make the schema *reject* malformed families structurally (the T-02-01a mitigation), rather than relying solely on the compile-time gates.
- **Referential integrity / regex-portability stay compile-time:** they span documents or need logic pure JSON-Schema can't express; the README documents that `tools/compile_detection.py` (02-02) owns them.

## Deviations from Plan

### Auto-fixed / handled issues

**1. [Rule 3 - Blocking] Installed `pip-audit` so the T-02-SC audit gate could actually run**
- **Found during:** Task 2 (running `py tests/audit_deps.py`).
- **Issue:** The `pip-audit` executable was not installed on this machine, so `audit_deps.py` failed closed with `UNKNOWN` — it could not audit the newly-declared deps at all. (This was already the state at baseline, before any change.)
- **Fix:** Installed `pip-audit` (2.10.1) — the canonical PyPA supply-chain tool the test invokes by name and which CLAUDE.md documents as part of CI. **Not** added to `requirements.txt` (audit_deps.py is deliberately stdlib-only so it audits itself with zero deps). Not a plan-referenced dependency, so the slopsquat install-exclusion does not apply.
- **Verification:** With pip-audit present, auditing only the two new deps returns "No known vulnerabilities found".
- **Committed in:** n/a (local tooling; no repo change).

**2. [Out of scope — SCOPE BOUNDARY] Pre-existing `cryptography==45.0.7` CVEs block the overall audit gate**
- **Found during:** Task 2, once pip-audit could run.
- **Issue:** `py tests/audit_deps.py` reports **blocking** advisories against `cryptography==45.0.7` — `PYSEC-2026-36` (CRITICAL) and `GHSA-537c-gmf6-5ccf` (HIGH), plus two MODERATE. This is a pre-existing runtime dependency this plan did not touch; the PYSEC-2026-* advisories were disclosed after the pin was set.
- **Action:** **Not fixed here.** Bumping a load-bearing security library (Fernet at-rest, `backend/security.py`) is a Rule 4 dependency change needing its own testing — out of scope for an SSOT data-contract plan. Logged to `deferred-items.md` (D-ITEM-1) for a dedicated dependency-hygiene follow-up.
- **Verification:** The plan's *own* additions (PyYAML 6.0.3, jsonschema 4.26.0) were audited in isolation and are clean, so the T-02-SC mitigation goal (new deps audited & clean) is satisfied.

---

**Total deviations:** 1 handled (tooling install), 1 logged out-of-scope. **No scope creep** — the data contract itself shipped exactly as specified (D-03/D-04/D-05/D-08).

## Issues Encountered
- **`audit_deps.py` cannot fully pass locally** until `cryptography` is bumped (see Deviation 2). The literal acceptance line "`py tests/audit_deps.py` passes" is therefore **not** green — but the gate is correctly *doing its job* by blocking on a real CRITICAL CVE, and the two deps this plan added are provably clean. This is a pre-existing supply-chain issue surfaced (not introduced) by the plan.
- LF→CRLF Git warnings on Windows are cosmetic (line-ending normalization), no content impact.

## Known Stubs
None. This plan ships **only the contract** by design — no `detection-data/*.yaml` data, compiler, or families yet (those are plan 02-02+). The absence of data files is the planned interface-first boundary, not a stub.

## Threat Flags
None. No new network endpoint, auth path, or external input surface was introduced. `Verdict.fraud_variant` is optional/nullable and echoed only into logs (threat register T-02-01b: accept). The schema files are static build-time contracts.

## Next Phase Readiness
- **Ready for 02-02 (compiler):** the four schemas are self-valid and functionally enforce the field set; `tools/compile_detection.py` can now author `detection-data/*.yaml` and validate against them, then implement the compile-time gates (referential integrity, full bilingual, provenance, regex portability) the README enumerates.
- **Blocker to schedule (not blocking this plan):** `cryptography==45.0.7` CRITICAL/HIGH CVEs — resolve in a dependency-hygiene task before the phase's CI audit job can go green (`deferred-items.md` D-ITEM-1).

## Self-Check: PASSED

- All 8 committed files + `02-01-SUMMARY.md` + `deferred-items.md` verified present on disk.
- Task commits `32bb96a` and `cd1a54f` verified in git history.
- Offline gates green: `test_schema_contracts` (exit 0), `test_detection` (35/35), `test_verdict_quality` (62/62). `audit_deps` blocks only on the pre-existing cryptography CVEs documented above; the two deps this plan added audit clean.

---
*Phase: 02-comprehensive-single-source-fraud-knowledge-engine*
*Completed: 2026-07-20*
