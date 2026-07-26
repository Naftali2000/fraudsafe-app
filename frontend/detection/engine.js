/* FraudSafe on-device detection engine (Phase 10, OFFLINE-01).
 *
 * This is the offline half of the detection system. It scores a message using the SAME compiled
 * single source of truth the server uses — `_generated/taxonomy.js` (families, payment rails,
 * tactics, URL brands) and `_generated/calibration.js` (the fitted thresholds) — so a phone with no
 * network reaches the same operating point as the server rather than a hand-maintained guess.
 *
 * WHY THIS FILE EXISTS
 * The previous offline path (`localScan` in app.html) carried ~15 hand-written regexes and its own
 * hardcoded thresholds. Every taxonomy change had to be mirrored into it by hand, and a calibration
 * re-fit moved the server while the device stayed put — the exact Python-vs-JS drift the SSOT
 * compiler was built to eliminate. Nothing here is hand-authored knowledge: patterns and weights
 * come from the generated artifacts, and the fusion math mirrors backend/detection/orchestrator.py.
 *
 * SCORING CONTRACT (mirrors orchestrator.score / _risk_level exactly)
 *   fused      = 1 - Π(1 - w)            noisy-OR over signal weights, rounded to 3dp
 *   critical   = any single w >= critical_weight   -> floors the verdict at "danger"
 *   risk       = fused >= danger_t ? danger : fused >= caution_t ? caution : safe
 *
 * HONEST SCOPE: this is the rules layer only. The server additionally fuses a compact ML signal,
 * live URL/feed intelligence, RDAP domain age, and multi-message conversation arcs. So the device
 * is a faithful SUBSET, not a clone — it is expected to be equal-or-less confident, never more. The
 * parity harness (tools/parity_eval.mjs) measures exactly that and is what keeps this claim honest.
 *
 * Loads with no build step: CommonJS `require` under Node, or plain <script src> in the WebView
 * (publishes globalThis.FRAUDSAFE_ENGINE).
 */
"use strict";

(function (root, factory) {
  const tax = (typeof require !== "undefined")
    ? require("./_generated/taxonomy.js")
    : root.FRAUDSAFE_TAXONOMY;
  const cal = (typeof require !== "undefined")
    ? require("./_generated/calibration.js")
    : { CALIBRATION: root.FRAUDSAFE_CALIBRATION };
  const engine = factory(tax, cal.CALIBRATION || cal);
  if (typeof module !== "undefined" && module.exports) module.exports = engine;
  else root.FRAUDSAFE_ENGINE = engine;
})(typeof globalThis !== "undefined" ? globalThis : this, function (TAX, CAL) {

  // ---- pattern matching ------------------------------------------------------
  // The generated artifact ships REAL RegExp objects (compiled at emit time and already linted for
  // Python-re vs JS-RegExp portability), so nothing is compiled here. A pattern must never take the
  // engine down on a phone, so a bad match is counted and skipped rather than thrown.
  let _badPatterns = 0;

  function matches(re, text) {
    if (!re || typeof re.test !== "function") return false;
    try {
      re.lastIndex = 0;                       // defensive: a /g/ pattern would otherwise be stateful
      return re.test(text);
    } catch (e) {
      _badPatterns += 1;
      return false;
    }
  }

  // ---- normalization (anti-evasion) -----------------------------------------
  // Mirrors backend/detection/normalize.py's intent: match on the original AND a de-obfuscated
  // form, so homoglyphs and zero-width padding do not hide a known pattern. The substitution table
  // is generated (TAX.NORMALIZE), not hand-written.
  function normalized(text) {
    let out = String(text || "");
    const table = (TAX.NORMALIZE && (TAX.NORMALIZE.homoglyphs || TAX.NORMALIZE.map)) || null;
    if (table) {
      for (const [from, to] of Object.entries(table)) {
        if (from) out = out.split(from).join(to);
      }
    }
    out = out.replace(/[​-‏‪-‮﻿]/g, "");   // zero-width / bidi controls
    return out.toLowerCase();
  }

  // ---- signal collection -----------------------------------------------------
  function familySignals(hay, channel, signals) {
    let best = null;
    for (const fam of TAX.FAMILIES || []) {
      if (fam.channels && fam.channels.length && channel &&
          fam.channels.indexOf(channel) === -1) continue;
      let hits = 0;
      for (const re of fam.patterns || []) if (matches(re, hay)) hits += 1;
      if (!hits) continue;
      const weight = Math.min(0.99, Number(fam.baseWeight) || 0);
      if (weight <= 0) continue;
      const sig = { detector: "family:" + fam.id, weight: weight, family: fam.id,
                    name: fam.name, nameHe: fam.nameHe, cls: fam.cls,
                    en: fam.explainEn, he: fam.explainHe, action: fam.action };
      signals.push(sig);
      if (!best || weight > best.weight) best = sig;
    }
    return best;
  }

  // INDICATORS is the generated signal table the server scores from: rail (payment method asked
  // for), url (link-shape heuristics), and struct (structural cues). Each entry carries its own
  // fitted weight and bilingual explanation, so nothing is hand-weighted here.
  function indicatorSignals(hay, signals) {
    for (const [id, ind] of Object.entries(TAX.INDICATORS || {})) {
      if (!ind || !ind.re) continue;              // struct/heuristic entries with no regex are server-only
      if (!matches(ind.re, hay)) continue;
      const w = Math.min(0.99, Number(ind.weight) || 0);
      if (w <= 0) continue;
      signals.push({ detector: (ind.kind || "indicator") + ":" + id, weight: w,
                     en: ind.en, he: ind.he });
    }
  }

  function tacticSignals(hay, signals) {
    for (const [name, spec] of Object.entries(TAX.TACTIC_SIGNALS || {})) {
      if (!spec || !matches(spec.re, hay)) continue;
      const w = Math.min(0.99, Number(spec.weight) || 0);
      if (w > 0) signals.push({ detector: "tactic:" + name, weight: w, tactic: name,
                                en: spec.en, he: spec.he });
    }
  }

  const URL_RE = /(?:https?:\/\/|www\.)[^\s<>"')]+/gi;

  function urlHost(u) {
    // Strip the scheme FIRST, then take the host — the inverted order is what produced the
    // `u:https:` class of bug on the server side.
    return String(u).replace(/^https?:\/\//i, "").split("/")[0].split("?")[0].toLowerCase();
  }

  function urlSignals(text, signals) {
    const found = String(text || "").match(URL_RE) || [];
    for (const u of found) {
      const host = urlHost(u);
      if (!host) continue;
      if ((TAX.HIGH_TRUST_ALLOWLIST || []).some((d) => host === d || host.endsWith("." + d))) continue;
      for (const brand of TAX.URL_BRANDS || []) {
        const domains = brand.domains || [];
        const name = (brand.name || brand.id || "").toLowerCase();
        if (!name) continue;
        const legit = domains.some((d) => host === d || host.endsWith("." + d));
        if (legit) continue;
        // The brand's name appears in a host that is NOT one of its real domains — impersonation.
        if (host.indexOf(name) !== -1) {
          signals.push({ detector: "url:brand_impersonation", weight: 0.55, host: host });
          break;
        }
      }
    }
  }

  // ---- fusion (mirrors orchestrator.score) ------------------------------------
  function fuse(signals) {
    let product = 1.0;
    for (const s of signals) {
      const w = Math.max(0, Math.min(0.99, Number(s.weight) || 0));
      product *= (1 - w);
    }
    return Math.round((1 - product) * 1000) / 1000;
  }

  function criticalPresent(signals) {
    const floor = Number(CAL.critical_weight);
    return signals.some((s) => Number(s.weight) >= floor);
  }

  function riskLevel(conf) {
    if (conf >= Number(CAL.danger_t)) return "danger";
    if (conf >= Number(CAL.caution_t)) return "caution";
    return "safe";
  }

  /**
   * Score a message entirely on-device.
   * @returns {{risk_level, confidence, signals, critical, fraud_family, fraud_family_name, decision_locus}}
   */
  function analyze(content, opts) {
    const o = opts || {};
    const raw = String(content || "");
    // Match against the original AND the de-obfuscated form (anti-evasion), like the server.
    const hay = raw.toLowerCase() + "\n" + normalized(raw);
    const signals = [];
    const topFamily = familySignals(hay, o.channel || null, signals);
    indicatorSignals(hay, signals);
    tacticSignals(hay, signals);
    urlSignals(raw, signals);

    const fused = fuse(signals);
    const critical = criticalPresent(signals);
    let level = riskLevel(fused);
    if (critical && level !== "danger") level = "danger";
    const confidence = (critical && fused < Number(CAL.danger_t))
      ? Number(CAL.danger_t) : fused;

    return {
      risk_level: level,
      confidence: Math.round(confidence * 1000) / 1000,
      critical: critical,
      signals: signals,
      fraud_family: topFamily ? topFamily.family : null,
      fraud_family_name: topFamily ? topFamily.name : null,
      fraud_family_name_he: topFamily ? topFamily.nameHe : null,
      decision_locus: "on_device_offline",
      ruleset_version: (typeof FRAUDSAFE_RULESET_VERSION !== "undefined")
        ? FRAUDSAFE_RULESET_VERSION : null,
    };
  }

  return {
    analyze: analyze,
    fuse: fuse,
    riskLevel: riskLevel,
    criticalPresent: criticalPresent,
    calibration: CAL,
    stats: function () {
      return { families: (TAX.FAMILIES || []).length,
               rails: Object.keys(TAX.PAYMENT_RAILS || {}).length,
               tactics: Object.keys(TAX.TACTIC_SIGNALS || {}).length,
               badPatterns: _badPatterns };
    },
  };
});
