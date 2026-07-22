"""GENERATED FILE — DO NOT EDIT.

Compiled from detection-data/calibration.yaml (the fitted fusion operating point)
by tools/compile_detection.py. Hand-edit the source and re-run the compiler:

    py tools/compile_detection.py

Any change made here directly is destroyed by the next compile, and the CI
drift gate fails the build the moment this file stops matching the source it was
generated from.

Pure Python with no third-party imports: orchestrator.py imports CALIBRATION,
RULESET_VERSION and MODEL_VERSION from here, so the live request path never loads
PyYAML or hashes anything (CALIB-01 / CALIB-02).
"""

from __future__ import annotations

# Fitted fusion operating point (keys sorted for determinism). Imported by
# orchestrator.py at runtime — no hand-maintained shadow constant (Phase 2 D-03b).
CALIBRATION = {
    'alert_floor': 0.62,
    'caution_t': 0.29,
    'critical_weight': 0.37,
    'danger_t': 0.62,
    'fusion_scale': 1.0,
    'ml_cap': 0.365,
    'ml_weight': 2.4333
}

# Content-hash version stamps (D-09). RULESET_VERSION tracks detection-data via
# parity.json's bytes; MODEL_VERSION tracks the fitted values + the version int.
RULESET_VERSION = 'rs_cfa43515b170'
MODEL_VERSION = 'cal_v5_878c3511'
