# `detection-data/` — the single source of truth for FraudSafe detection

Everything the engine knows about scams is authored **here, once**, as
schema-validated YAML. A deterministic compiler turns it into the Python **and**
JavaScript detection modules both runtimes import, so the two engines can never
drift apart (the failure this directory exists to kill).

## What you edit vs. what is generated

**Hand-edit ONLY these files** — they are the authoritative source:

| File | Holds |
|------|-------|
| `detection-data/taxonomy.yaml` | the unified fraud families (`id`, bilingual names, category, channels, weight, match regexes, examples, variants, action, evidence) |
| `detection-data/tactics.yaml` | social-engineering levers (urgency, secrecy, sunk_cost, …) referenced by families via id |
| `detection-data/indicators.yaml` | payment rails + url/linguistic/struct indicators referenced by families via id |
| `detection-data/normalize.yaml` | anti-evasion tables (homoglyph / invisible / leet / Hebrew final-form / translit), shared by both runtimes |
| `detection-data/calibration.yaml` | fitted fusion weights + thresholds (scaffolded now; activated in Phase 3) |

Each YAML is validated against its contract in `detection-data/schema/*.schema.json`
(JSON-Schema **Draft 2020-12**).

**Never hand-edit the generated output — it is overwritten on every compile:**

- `backend/detection/_generated/` — **do-not-edit** compiler output (Python).
- `frontend/detection/_generated/` — **do-not-edit** compiler output (JavaScript).

Both carry a do-not-edit banner pointing back here. A `git diff --exit-code` CI
gate regenerates them and fails the build if they are stale or were hand-edited.

## How to regenerate

`tools/compile_detection.py` (built in plan 02-02) reads `detection-data/*.yaml`,
enforces the compile-time gates below, and emits the two `_generated/` modules
with stable key ordering so the diff gate is meaningful. If it is not present yet,
the compiler is the next plan in this phase.

## Validation happens in two places

**1. In-schema (JSON-Schema Draft 2020-12, `detection-data/schema/`).** Field
presence, enum membership (`category`, `channels`, `risk_tier`, `regions`,
indicator `kind`, example `provenance`), numeric ranges, id shapes, and the
regex-XOR-heuristic indicator rule are all enforced here.

**2. At compile time (`tools/compile_detection.py`).** These gates span documents
or require logic that pure JSON-Schema cannot express, so the compiler owns them:

- **Referential integrity** — every `tactics[]`, `indicators.*[]`, `supersedes[]`
  and `action` reference must resolve, and every `id` must be unique, or the build fails.
- **Bilingual completeness** — reject any family/tactic/indicator with an `en`
  string but an empty `he` (the schema enforces non-empty `he` per field; the
  compiler is the cross-file backstop that protects the bilingual promise).
- **Provenance** — every `examples[].provenance` is `verbatim` or `reconstructed`;
  only `verbatim` items may be treated as ground-truth captures, and a
  `reconstructed` sample is never shown to a user as a real captured message.
- **Regex portability (Python `re` vs JS `RegExp`)** — reject `\b` adjacent to
  Hebrew (JS `\b` is ASCII-only; use explicit `(?<![א-ת])…(?![א-ת])`), translate
  `(?P<name>)` → `(?<name>)`, and emit identical numeric weights so both engines
  score identically.

Run `py tests/test_schema_contracts.py` to confirm the schemas load, are valid
Draft 2020-12 documents, and stay honest against the code+data (the `channels`
and `category` enums are asserted against `backend.schema.Channel` and
`backend/detection/fraud_taxonomy.py`).
