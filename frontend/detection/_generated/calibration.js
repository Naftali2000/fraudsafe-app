/* GENERATED FILE - DO NOT EDIT.
 *
 * Compiled from the detection-data/ single source of truth by
 * tools/compile_detection.py. Hand-edit detection-data/*.yaml and re-run:
 *
 *     py tools/compile_detection.py
 *
 * Any change made here directly is destroyed by the next compile, and the CI
 * drift gate ("Detection-data drift gate") fails the build the moment this file
 * stops matching the source it was generated from.
 *
 * This is the on-device (Capacitor WebView) half of the detection knowledge
 * base. Every pattern here was linted for Python-re vs JS-RegExp portability at
 * compile time - notably, an ASCII \b is never allowed next to a Hebrew letter,
 * because JS word boundaries are ASCII-only and would fire mid-word. Weights are
 * emitted as the identical numbers the Python engine uses, so the two engines
 * score a message the same way.
 *
 * Loads with no build step: CommonJS `require` under Node, or a plain
 * <script src> that publishes globalThis.FRAUDSAFE_TAXONOMY in the browser.
 * File encoding is UTF-8.
 */

"use strict";

const FRAUDSAFE_CALIBRATION = {
  "alert_floor": 0.62,
  "bare_host_cap": 0.7,
  "caution_t": 0.29,
  "critical_weight": 0.37,
  "danger_t": 0.62,
  "feed_half_life_days": 10.0,
  "feed_max_age_days": 60.0,
  "feed_sharedhost_cap": 0.5,
  "feed_weight": 0.33,
  "fusion_scale": 1.0,
  "ml_cap": 0.33,
  "ml_weight": 8.0,
  "rdap_weight": 0.25,
  "rdap_young_days": 30.0
};

const FRAUDSAFE_RULESET_VERSION = "rs_7875c160df18";
const FRAUDSAFE_MODEL_VERSION = "cal_v6_60bfeaae";

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    CALIBRATION: FRAUDSAFE_CALIBRATION,
    RULESET_VERSION: FRAUDSAFE_RULESET_VERSION,
    MODEL_VERSION: FRAUDSAFE_MODEL_VERSION,
  };
} else if (typeof globalThis !== "undefined") {
  globalThis.FRAUDSAFE_CALIBRATION = FRAUDSAFE_CALIBRATION;
  globalThis.FRAUDSAFE_RULESET_VERSION = FRAUDSAFE_RULESET_VERSION;
  globalThis.FRAUDSAFE_MODEL_VERSION = FRAUDSAFE_MODEL_VERSION;
}
