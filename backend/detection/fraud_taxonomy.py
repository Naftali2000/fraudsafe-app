"""FraudSafe fraud taxonomy — compatibility shim over the compiled SSOT.

This module used to BE the knowledge base: a few hundred lines of hand-written
Python literals describing every scam family. It is not any more. The data now
lives in the single source of truth:

    detection-data/taxonomy.yaml     the fraud families
    detection-data/indicators.yaml   the payment rails + brand lists
    detection-data/tactics.yaml      the social-engineering levers

compiled by `py tools/compile_detection.py` into two artifacts that must always
agree — `backend/detection/_generated/taxonomy.py` (this runtime) and
`frontend/detection/_generated/taxonomy.js` (the on-device engine). A CI drift
gate fails the build the moment either stops matching its source.

HOW TO ADD OR CHANGE A FAMILY — it is no longer by editing this file:

    1. edit detection-data/*.yaml  (the schema in detection-data/schema/
       documents every field; the compiler enforces it)
    2. py tools/compile_detection.py
    3. commit the regenerated artifacts alongside the YAML

Anything typed into this file is dead weight: it cannot reach the JS engine, so
it would silently make the two detection stacks disagree — which is exactly the
drift the SSOT exists to prevent.

This shim survives because it is the import path the rest of the codebase was
written against (engine.py, tests/test_verdict_quality.py,
tests/test_schema_contracts.py). Re-exporting keeps those callers correct and
unchanged; new code may import from `._generated.taxonomy` directly.
"""
from __future__ import annotations

from ._generated.taxonomy import (  # noqa: F401  (re-export, not a cycle)
    CATEGORIES,
    FAMILIES,
    FAMILY_BY_ID,
    PAYMENT_RAILS,
    TACTIC_SIGNALS,
    eras_span,
)

__all__ = [
    "FAMILIES",
    "PAYMENT_RAILS",
    "TACTIC_SIGNALS",
    "FAMILY_BY_ID",
    "CATEGORIES",
    "eras_span",
]
