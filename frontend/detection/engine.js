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
  // `damper` entries are weight-0.0 guards handled separately below — never scored.
  function indicatorSignals(hay, signals) {
    for (const [id, ind] of Object.entries(TAX.INDICATORS || {})) {
      if (!ind || !ind.re) continue;              // struct/heuristic entries with no regex are server-only
      if (ind.kind === "damper") continue;        // suppressors, not signals
      if (!matches(ind.re, hay)) continue;
      const w = Math.min(0.99, Number(ind.weight) || 0);
      if (w <= 0) continue;
      signals.push({ detector: (ind.kind || "indicator") + ":" + id, weight: w,
                     en: ind.en, he: ind.he });
    }
  }

  // ---- benign dampers --------------------------------------------------------
  // Mirrors backend/detection/engine.py's damper pass. The PATTERNS come from the shared SSOT
  // (kind: damper); only this suppression LOGIC is per-engine, because it is structural rather
  // than tuned data.
  //
  // The principle, in the server's words: a message can only defraud you if it has an actionable
  // HOOK. Without one, topic words and payment-rail mentions must not raise an alarm. Skipping
  // this pass is what made an SSOT-built engine call a real bank's one-time-code text DANGER.
  function damper(id) {
    const ind = (TAX.INDICATORS || {})[id];
    return ind && ind.re ? ind.re : null;
  }

  function hasHook(hay) {
    const ask = damper("damper_ask_hook");
    return matches(ask, hay);
  }

  function applyDampers(hay, signals, topFamily, hasUrl) {
    const hook = hasUrl || hasHook(hay);

    // (a) A genuine inbound OTP delivery, or a "we will never ask for your code" line — but NOT a
    //     real "read me the code" theft ask. Drop the OTP-theft signals a legitimate code text trips.
    const delivery = matches(damper("damper_otp_delivery"), hay) ||
                     matches(damper("damper_never_share_code"), hay);
    const theftAsk = matches(damper("damper_otp_theft_ask"), hay);
    if (delivery && !theftAsk) {
      const drop = new Set(["rail:otp", "rail:credential_harvest", "tactic:urgency",
                            "tactic:secrecy", "tactic:isolation"]);
      signals = signals.filter((s) =>
        !drop.has(s.detector) &&
        !/^family:(otp|credential|account_verify_2fa)/.test(s.detector));
    }

    // (b) A transactional/service confirmation with NO actionable hook: a receipt, not a scam.
    if (matches(damper("damper_confirm_notice"), hay) && !hook) {
      const drop = new Set(["tactic:authority", "tactic:fear", "tactic:urgency", "tactic:reward"]);
      signals = signals.filter((s) =>
        !s.detector.startsWith("family:") && !s.detector.startsWith("rail:") &&
        !drop.has(s.detector));
    }

    // (f) PRIZE MARKETING vs ADVANCE-FEE FRAUD. A prize/raffle/promo ANNOUNCEMENT with no claim
    //     demand — no advance-fee/bank/OTP ask, no call-to-claim number, no hook — is marketing,
    //     not fraud ("you won a coffee in our loyalty raffle", "thanks for entering our draw").
    //     The broad lottery_prize family plus a bare gift-card MENTION would otherwise floor these
    //     to DANGER. A real advance-fee prize is untouched: its demand makes one of the guards
    //     true, so this damper does not fire. Demand-vs-mention again — the DEMAND is the evidence.
    if (topFamily && topFamily.family === "lottery_prize" && !hook &&
        !matches(damper("damper_prize_fee_demand"), hay) &&
        !matches(damper("damper_claim_number"), hay)) {
      const drop = new Set(["family:lottery_prize", "rail:gift_card", "rail:prepaid"]);
      signals = signals.filter((s) => !drop.has(s.detector));
    }

    // (e) A BARE topic mention of a payment rail, uncorroborated, must not floor the verdict.
    //     "crypto" is the one rail whose lone appearance is a false alarm rather than a scam: it
    //     shows up constantly in ordinary text (a crypto-firm job post, a company name, market
    //     news) yet its 0.38 weight sits above the 0.37 critical floor, so on its own it would
    //     call a recruiter's email DANGER. otp / remote_access / credential_harvest are
    //     deliberately NOT in this set — their patterns already require a solicitation verb
    //     ("read me the code", "install AnyDesk"), so they carry real intent and keep their floor.
    const BARE_MENTION_RAILS = new Set(["rail:crypto"]);
    const critW = Number(CAL.critical_weight);
    const corroborated = signals.some((s) =>
      s.weight >= critW && /^(family:|url:|sender:)/.test(s.detector));
    if (!corroborated) {
      signals = signals.filter((s) => !BARE_MENTION_RAILS.has(s.detector));
    }

    // (c) A romance / pig-butchering opener with no hook and no money rail is indistinguishable
    //     from an innocent message or a real partner's text. Cap it below the critical floor and
    //     drop the affection levers, so it reads as at most a gentle caution.
    const HOOK_REQUIRED = new Set(["romance", "pig_butchering"]);
    const rails = signals.some((s) => s.detector.startsWith("rail:"));
    if (topFamily && HOOK_REQUIRED.has(topFamily.family) && !hook && !rails) {
      const affection = new Set(["tactic:love_bombing", "tactic:trust_build"]);
      signals = signals.reduce((acc, s) => {
        if (s.detector === "family:" + topFamily.family && s.weight >= 0.40) {
          acc.push(Object.assign({}, s, { weight: 0.22 }));
        } else if (!affection.has(s.detector)) {
          acc.push(s);
        }
        return acc;
      }, []);
    }
    return signals;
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

  // Schemeless ("bare") hosts — the JS half of FIX-7, mirroring url_intel.py so the phone
  // reads `pay at leumi-verify.click/il` as a link exactly as the server does. Same three
  // guards, same order, same data (TAX.BARE_HOST_TLDS is compiled from the SSOT): a real
  // TLD, a LOWERCASE one, and a plausible label shape. Getting this wrong in the permissive
  // direction is a device-side false alarm with no network to check against, which the
  // parity gate treats as a hard failure — hence the guards, not a looser regex.
  const BARE_HOST_RE =
    /(?:^|[^\w@.\-/])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(\/[^\s<>"')]*)?/gi;
  const BARE_TLDS = new Set(TAX.BARE_HOST_TLDS || []);
  const BARE_CAP = Number(CAL.bare_host_cap);

  function bareHostOk(host) {
    const labels = host.split(".");
    if (labels.length < 2) return false;
    const tld = labels[labels.length - 1];
    if (tld !== tld.toLowerCase() || !BARE_TLDS.has(tld)) return false;
    if (/^\d+$/.test(labels[labels.length - 2])) return false;
    return labels.every((l) => l.length > 0 && l.length <= 63 &&
                               !l.startsWith("-") && !l.endsWith("-"));
  }

  /** Every link in `text` as [url, isBare]; explicit spans block bare re-reporting. */
  function findUrlsTagged(text) {
    const t = String(text || "");
    const out = [];
    const taken = [];
    URL_RE.lastIndex = 0;
    let m;
    while ((m = URL_RE.exec(t)) !== null) {
      out.push([m[0], false]);
      taken.push([m.index, m.index + m[0].length]);
    }
    BARE_HOST_RE.lastIndex = 0;
    while ((m = BARE_HOST_RE.exec(t)) !== null) {
      const host = m[1];
      const s = m.index + m[0].indexOf(host);
      const e = s + host.length + (m[2] ? m[2].length : 0);
      if (taken.some(([ts, te]) => s < te && ts < e)) continue;
      if (!bareHostOk(host)) continue;
      out.push([host + (m[2] || ""), true]);
    }
    return out;
  }

  function urlHost(u) {
    // Strip the scheme FIRST, then take the host — the inverted order is what produced the
    // `u:https:` class of bug on the server side.
    return String(u).replace(/^https?:\/\//i, "").split("/")[0].split("?")[0].toLowerCase();
  }

  function urlSignals(text, signals) {
    for (const [u, bare] of findUrlsTagged(text)) {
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
          // A schemeless host is discounted by bare_host_cap, same as the server (FIX-7).
          const w = bare ? Math.round(0.55 * BARE_CAP * 1000) / 1000 : 0.55;
          signals.push({ detector: "url:brand_impersonation", weight: w, host: host });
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
    let signals = [];
    const topFamily = familySignals(hay, o.channel || null, signals);
    indicatorSignals(hay, signals);
    tacticSignals(hay, signals);
    urlSignals(raw, signals);

    signals = applyDampers(hay, signals, topFamily, /https?:\/\//i.test(raw) || /www\./i.test(raw));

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
