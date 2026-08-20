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
    'bare_host_cap': 0.7,
    'caution_t': 0.29,
    'critical_weight': 0.37,
    'danger_t': 0.62,
    'feed_half_life_days': 10.0,
    'feed_max_age_days': 60.0,
    'feed_sharedhost_cap': 0.5,
    'feed_weight': 0.33,
    'fusion_scale': 1.0,
    'ml_cap': 0.33,
    'ml_weight': 8.0,
    'rdap_weight': 0.25,
    'rdap_young_days': 30.0
}

# Content-hash version stamps (D-09). RULESET_VERSION tracks detection-data via
# parity.json's bytes; MODEL_VERSION tracks the fitted values + the version int.
RULESET_VERSION = 'rs_c8e391dbca15'
MODEL_VERSION = 'cal_v6_60bfeaae'
