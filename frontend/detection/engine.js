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

  // (g) A reported-scam NARRATION — a message ABOUT a scam (third-person retelling,
  //     news/PSA, warning, "is this a scam?", past recount) rather than a live attack.
  //     Mirrors backend/detection/engine.py's _reported_narration_benign: a distancing
  //     frame, AND no reader-directed demand, AND no url/sender corroboration. A scam-
  //     action verb that is PROHIBITED ("never send gift cards") or QUOTED does not
  //     count as a demand, but a hard reader directive (incl. Hebrew future/classical
  //     imperatives) or a live URL always does — so laundered demands stay hot. (No ml
  //     gate here: the compact-ML signal is server-only.)
  function reportedNarrationBenign(hay, signals, hasUrl) {
    if (!matches(damper("damper_report_narration"), hay)) return false;
    const strong = matches(damper("damper_strong_distance"), hay);
    const readerDemand = hasUrl ||
      matches(damper("damper_reader_directive"), hay) ||
      (matches(damper("damper_ask_hook"), hay) && !strong);
    if (readerDemand) return false;
    const critW = Number(CAL.critical_weight);
    if (signals.some((s) => s.weight >= critW && /^(url:|sender:)/.test(s.detector))) {
      return false;
    }
    return true;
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

    // (g) Reported-scam narration: drop the mention-level signals it trips (payment
    //     rails, taxonomy families, and the bare authority/fear/reward/urgency tactics)
    //     so a retelling / warning / "is this a scam?" reads SAFE rather than DANGER.
    //     url:/sender: survive, so a quoted specimen with a flagged link stays CAUTION.
    if (reportedNarrationBenign(hay, signals, hasUrl)) {
      const dropTactics = new Set(["tactic:authority", "tactic:fear",
                                   "tactic:reward", "tactic:urgency"]);
      signals = signals.filter((s) =>
        !s.detector.startsWith("rail:") &&
        !s.detector.startsWith("family:") &&
        !dropTactics.has(s.detector));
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

  // Mirrors url_intel._host, and the strictness is the point. The old version stripped the
  // scheme and cut at "/" and "?" — but left USERINFO and the PORT attached, so
  // `https://user@paypal.com/` yielded the "host" `user@paypal.com`, whose name-bearing label
  // is `user@paypal` rather than `paypal`. Python's urlparse drops both parts and then
  // REJECTS anything that is not hostname-shaped, so a string that isn't a plausible host
  // never reaches the brand checks at all. Anything less here is a device-side false alarm
  // on text the server reads as no host whatsoever.
  const HOST_SHAPE = /^[a-z0-9._-]+$/;

  function urlHost(u) {
    // Strip the scheme FIRST, then take the authority — the inverted order is what produced
    // the `u:https:` class of bug on the server side.
    let h = String(u || "").replace(/^https?:\/\//i, "");
    h = h.split("/")[0].split("?")[0].split("#")[0];
    const at = h.lastIndexOf("@");
    if (at !== -1) h = h.slice(at + 1);        // userinfo is not the host
    h = h.replace(/:\d*$/, "").toLowerCase();  // neither is the port
    return HOST_SHAPE.test(h) ? h : "";
  }

  // ---- brand impersonation & typosquat (mirrors url_intel.analyze_url §5 and §6) ----
  //
  // TAX.URL_BRANDS is a list of PLAIN STRINGS — ["paypal", "leumi", "israelpost", …] —
  // compiled from detection-data/indicators.yaml `brands.url`, the same list url_intel.py
  // reads. This loop used to treat each entry as an OBJECT (`brand.name`, `brand.domains`),
  // so the name computed as "" and the loop `continue`d on every brand: the phone's offline
  // brand-impersonation layer had never once fired, on any message, silently — including on
  // a bare `leumi-verify.click/il`, which the server calls DANGER.
  //
  // ORDER IS BEHAVIOR in both runtimes: each loop below breaks on the first hit, so a
  // brand's position decides which one is reported and, in the typosquat loop, whether the
  // signal weighs 0.6 or 0.5. check_js_artifact.mjs compares the two lists element-by-element
  // for exactly this reason.
  //
  // HONEST SCOPE: the weights and the evidence sentences here are hand-authored in
  // url_intel.py too — neither runtime reads them from the SSOT — so this is a MIRROR of a
  // single hand-written rule, not a second source of truth. tests/test_js_url_brand_parity.py
  // drives both engines over one corpus of hosts and fails on any drift, including the
  // constant tables below.

  const FUZZY_MIN_BRAND_LEN = 5;   // url_intel._FUZZY_MIN_BRAND_LEN

  // url_intel._CCSLD — second-level labels that belong to the PUBLIC SUFFIX rather than to
  // the name, under a two-letter country TLD. Without it the registrable domain of
  // israelpost.co.il computes as "co.il", its name as "co", and every legitimate Israeli
  // (or British, or Australian) brand domain reports itself as impersonating ITSELF.
  const CCSLD = new Set(["co", "com", "net", "org", "ac", "gov", "edu", "mil",
                         "muni", "idf", "k12", "sch", "ne", "or", "gr", "ltd", "plc"]);

  // url_intel.HOMOGLYPHS, as ORDERED pairs. Python applies them in dict-insertion order and
  // the replacements are not independent ("1"->"l" runs before "rn"->"m"), so an object would
  // be the wrong shape here even though it reads more naturally. Each Cyrillic source is
  // named in a trailing comment because a literal Cyrillic а beside a Latin a is
  // unreviewable in a diff — which is the exact confusion this table exists to undo.
  const HOMOGLYPHS = [
    ["а", "a"],   // CYRILLIC SMALL LETTER A
    ["е", "e"],   // CYRILLIC SMALL LETTER IE
    ["о", "o"],   // CYRILLIC SMALL LETTER O
    ["р", "p"],   // CYRILLIC SMALL LETTER ER
    ["с", "c"],   // CYRILLIC SMALL LETTER ES
    ["ѕ", "s"],   // CYRILLIC SMALL LETTER DZE
    ["і", "i"],   // CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
    ["ӏ", "l"],   // CYRILLIC SMALL LETTER PALOCHKA
    ["0", "o"], ["1", "l"], ["rn", "m"], ["vv", "w"],
  ];

  /** The name-bearing part of a host: 'israelpost.co.il', not 'co.il'. */
  function registrableOf(labels) {
    const n = labels.length;
    if (n >= 3 && labels[n - 1].length === 2 && CCSLD.has(labels[n - 2])) {
      return labels.slice(n - 3).join(".");
    }
    return n >= 2 ? labels.slice(n - 2).join(".") : labels.join(".");
  }

  function deglyph(name) {
    let out = name;
    for (const [src, dst] of HOMOGLYPHS) out = out.split(src).join(dst);
    return out;
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    let prev = [];
    for (let j = 0; j <= b.length; j++) prev.push(j);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      for (let j = 1; j <= b.length; j++) {
        cur.push(Math.min(prev[j] + 1, cur[j - 1] + 1,
                          prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)));
      }
      prev = cur;
    }
    return prev[b.length];
  }

  function urlSignals(text, signals) {
    for (const [u, bare] of findUrlsTagged(text)) {
      const host = urlHost(u);
      if (!host) continue;
      // Device-only suppression, kept from the original: a major trusted domain raises
      // nothing here. url_intel.py has no such exemption, so this can only make the phone
      // QUIETER than the server — the direction the parity contract allows.
      if ((TAX.HIGH_TRUST_ALLOWLIST || []).some((d) => host === d || host.endsWith("." + d))) continue;

      const labels = host.split(".");
      const registrable = labels.length >= 2 ? registrableOf(labels) : host;
      const name = registrable.split(".")[0];
      // A schemeless host is discounted by bare_host_cap, same as the server (FIX-7): an
      // inferred, untappable link is real evidence but never as strong as a written-out one.
      const weigh = (w) => (bare ? Math.round(w * BARE_CAP * 1000) / 1000 : w);

      // §5. Brand impersonation: a known brand appears, but not as the real domain. Long
      // brands may match as a substring of the flattened host ("secure-paypal-login.top");
      // short ones must be an exact SUBDOMAIN LABEL ("ups.deliveries.top"), because a
      // three-letter substring lands inside ordinary words constantly.
      const flat = host.replace(/[^a-z0-9]/g, "");
      for (const brand of TAX.URL_BRANDS || []) {
        if (name === brand) continue;            // the registrable domain IS the brand — legitimate
        const present = brand.length >= FUZZY_MIN_BRAND_LEN
          ? flat.indexOf(brand) !== -1
          : labels.slice(0, -1).indexOf(brand) !== -1;
        if (present) {
          signals.push({ detector: "url:brand_impersonation", weight: weigh(0.55), host: host,
            en: 'Address contains "' + brand + '" but is not the official ' + brand + ' domain.',
            he: 'הכתובת מכילה "' + brand + '" אך אינה הדומיין הרשמי של ' + brand + '.' });
          break;
        }
      }

      // §6. Homoglyph / typosquat: a registrable domain that normalizes or edits into a known
      // brand. Short brands are excluded from fuzzy matching entirely — at four characters an
      // edit distance of 1 covers most of the dictionary.
      const deglyphed = deglyph(name);
      for (const brand of TAX.URL_BRANDS || []) {
        if (!name || name === brand) continue;
        if (deglyphed === brand) {
          signals.push({ detector: "url:homoglyph_domain", weight: weigh(0.6), host: host,
            en: 'Domain "' + name + '" uses look-alike characters to imitate "' + brand + '".',
            he: 'הדומיין "' + name + '" משתמש בתווים דומים כדי לחקות את "' + brand + '".' });
          break;
        }
        if (brand.length < FUZZY_MIN_BRAND_LEN) continue;
        const maxDist = brand.length <= 6 ? 1 : 2;
        const dist = levenshtein(deglyphed, brand);
        if (dist > 0 && dist <= maxDist && Math.abs(name.length - brand.length) <= 2) {
          signals.push({ detector: "url:typosquat", weight: weigh(0.5), host: host,
            en: 'Domain "' + name + '" is a misspelling of "' + brand + '" (a common impersonation trick).',
            he: 'הדומיין "' + name + '" הוא שיבוש של "' + brand + '" (טריק התחזות נפוץ).' });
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

  // Family ids whose lone hit must NOT floor the verdict (R3) — the twin of
  // orchestrator._NO_FLOOR, built from the same compiled `floorEligible` flag so the
  // rule lives in the data, not in two hand-kept lists. A family matching a SUBJECT
  // (a debt collector's mandated disclosure, an HMO's own name, a delivery fee) keeps
  // its weight and still reaches danger once something corroborates it; it just stops
  // convicting on the topic alone. Note the prefix differs from Python's `taxonomy:` —
  // this engine emits `family:` — so the twin must be built here, not copied.
  const NO_FLOOR = new Set(
    (TAX.FAMILIES || []).filter((f) => f.floorEligible === false).map((f) => "family:" + f.id));

  function criticalPresent(signals) {
    const floor = Number(CAL.critical_weight);
    return signals.some((s) => Number(s.weight) >= floor && !NO_FLOOR.has(s.detector));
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
    // Testing seam (the sanctioned pattern — see url_intel's _host / llm_intent._raw_call).
    // tests/test_js_url_brand_parity.py drives this against url_intel.analyze_url directly,
    // so a divergence names the URL layer instead of surfacing as a whole-corpus tier shift.
    _urlSignals: function (text) { const out = []; urlSignals(text, out); return out; },
    _urlHost: urlHost,
    // The tables that are hand-copied from url_intel.py rather than compiled from the SSOT.
    // Exposed so the drift gate can compare them to the Python originals instead of parsing
    // this file's source.
    _brandConstants: function () {
      return { fuzzyMinBrandLen: FUZZY_MIN_BRAND_LEN, ccsld: Array.from(CCSLD),
               homoglyphs: HOMOGLYPHS.map((kv) => kv.slice()) };
    },
    stats: function () {
      return { families: (TAX.FAMILIES || []).length,
               rails: Object.keys(TAX.PAYMENT_RAILS || {}).length,
               tactics: Object.keys(TAX.TACTIC_SIGNALS || {}).length,
               badPatterns: _badPatterns };
    },
  };
});
