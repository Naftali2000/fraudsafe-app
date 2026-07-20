/* FraudSafe generated-JS artifact check — the runtime half of the portability proof.
 *
 *     node tools/check_js_artifact.mjs      (after: py tools/compile_detection.py)
 *
 * tools/compile_detection.py lints every pattern for Python-re vs JS-RegExp
 * portability BEFORE emitting. This script is the independent second opinion,
 * run in a real JS engine rather than in the compiler's model of one: it loads
 * the emitted artifact, constructs every regex, and asserts the ids, weights and
 * pattern sources are exactly what the compiler recorded in parity.json.
 *
 * Why a separate manifest instead of comparing the two artifacts directly: the
 * compiler writes taxonomy.py, taxonomy.js and parity.json from ONE in-memory
 * model. tests/test_compiler.py proves taxonomy.py == parity.json here, this
 * script proves taxonomy.js == parity.json, and the two together are a genuine
 * Python-vs-JS parity proof rather than two artifacts agreeing with themselves.
 *
 * Scope (per D-07): this is structural + numeric parity. Running the full eval
 * corpus through a JS engine is deferred to Phase 10 (offline-first), where the
 * on-device engine that consumes this artifact actually exists.
 */
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const require = createRequire(import.meta.url);
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const JS_PATH = join(ROOT, "frontend", "detection", "_generated", "taxonomy.js");
const PARITY_PATH = join(ROOT, "backend", "detection", "_generated", "parity.json");

const failures = [];
const fail = (msg) => failures.push(msg);
const eq = (got, want, what) => {
  if (got !== want) fail(`${what}: got ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`);
};

let T, parity, source;
try {
  T = require(JS_PATH);
  parity = JSON.parse(readFileSync(PARITY_PATH, "utf8"));
  source = readFileSync(JS_PATH, "utf8");
} catch (err) {
  console.error("could not load the generated artifacts — run `py tools/compile_detection.py` first");
  console.error(err.message);
  process.exit(1);
}

/* ---- 1. every emitted pattern is a real, constructible RegExp -------------
 * The artifact already calls `new RegExp(...)` at load time, so a syntactically
 * unportable pattern would have thrown on require() above. Reconstructing each
 * one here proves the source string itself round-trips, not just the object. */
let regexCount = 0;
const checkRegex = (re, where) => {
  regexCount += 1;
  if (!(re instanceof RegExp)) {
    fail(`${where}: expected a RegExp, got ${typeof re}`);
    return null;
  }
  try {
    return new RegExp(re.source, re.flags);
  } catch (err) {
    fail(`${where}: source does not reconstruct — ${err.message}`);
    return null;
  }
};

/* Compare an emitted regex against the manifest by constructing the manifest's
 * pattern too and comparing the ENGINE's normalized forms.
 *
 * A raw string comparison is the wrong test: RegExp.prototype.source rewrites
 * `/` as `\/` so the source can legally sit between /.../ delimiters, so
 * `new RegExp("https?://").source` is "https?:\\/\\/". That is a display detail
 * with no effect on what the pattern matches. Round-tripping both sides through
 * the engine compares meaning instead of spelling — and constructing the
 * manifest pattern is itself part of the portability proof, since a pattern
 * that only Python accepts throws right here. */
const sameRegex = (got, wantSrc, wantFlags, where) => {
  if (!got) return;
  let want;
  try {
    want = new RegExp(wantSrc, wantFlags);
  } catch (err) {
    fail(`${where}: manifest pattern is not constructible in JS — ${err.message}`);
    return;
  }
  eq(got.source, want.source, `${where}: source`);
  eq(got.flags, want.flags, `${where}: flags`);
};

/* ---- 2. families: ids, weights and pattern sources match the manifest ---- */
eq(T.FAMILIES.length, parity.families.length, "family count");
parity.families.forEach((want, i) => {
  const got = T.FAMILIES[i];
  if (!got) {
    fail(`family[${i}] ${want.id}: missing from taxonomy.js`);
    return;
  }
  eq(got.id, want.id, `family[${i}].id (ordering must match the Python emit)`);
  // Epsilon 0: the two engines must score identically, so a weight that merely
  // rounds the same is not good enough.
  eq(got.baseWeight, want.base_weight, `family ${want.id}: baseWeight`);
  eq(got.action, want.action, `family ${want.id}: action`);
  eq(got.patterns.length, want.patterns_js.length, `family ${want.id}: pattern count`);
  want.patterns_js.forEach((wantSrc, n) => {
    const where = `family ${want.id} pattern[${n}]`;
    sameRegex(checkRegex(got.patterns[n], where), wantSrc, want.flags_js[n], where);
  });

  /* Variants (D-05). `patterns` above is the FOLDED list, so a variant already
   * contributes to the family hit count in both runtimes. This checks the
   * separable copy the engine uses to report WHICH sub-campaign matched: the
   * ids, their order (first-listed wins a tie, so order is behavior), and each
   * pattern source. A family with no variants must expose no variantPatterns —
   * an empty object there would mean the emit is writing dead keys. */
  const wantVariants = want.variants || [];
  const gotVariants = got.variantPatterns || null;
  if (!wantVariants.length) {
    if (gotVariants) fail(`family ${want.id}: has variantPatterns but the manifest lists none`);
    return;
  }
  if (!gotVariants) {
    fail(`family ${want.id}: missing variantPatterns (manifest lists ${wantVariants.length})`);
    return;
  }
  const gotIds = Object.keys(gotVariants);
  eq(gotIds.length, wantVariants.length, `family ${want.id}: variant count`);
  wantVariants.forEach((wv, vi) => {
    eq(gotIds[vi], wv.id, `family ${want.id}: variant[${vi}] id (order breaks ties)`);
    const gotPats = gotVariants[wv.id];
    if (!gotPats) {
      fail(`family ${want.id}: variant ${wv.id} missing from taxonomy.js`);
      return;
    }
    eq(gotPats.length, wv.patterns_js.length, `family ${want.id} variant ${wv.id}: pattern count`);
    wv.patterns_js.forEach((wantSrc, n) => {
      const where = `family ${want.id} variant ${wv.id} pattern[${n}]`;
      sameRegex(checkRegex(gotPats[n], where), wantSrc, wv.flags_js[n], where);
    });
  });
});

/* ---- 3. payment rails ----------------------------------------------------- */
eq(Object.keys(T.PAYMENT_RAILS).length, parity.rails.length, "rail count");
for (const want of parity.rails) {
  const where = `rail ${want.id}`;
  sameRegex(checkRegex(T.PAYMENT_RAILS[want.id], where), want.pattern_js, want.flags_js, where);
  eq(T.RAIL_WEIGHT[want.id], want.weight, `rail ${want.id}: weight`);
}

/* ---- 3b. the full indicator registry, non-rail half included --------------
 * A url/struct indicator carries a named `heuristic` and its `params` instead of
 * a regex. `params` is not metadata: it holds the brand-token lexicons and the
 * trusted `.il` suffix list — the actual detection data — so it is compared
 * byte-for-byte, key order included. If the on-device engine and the server
 * disagree about which Hebrew tokens name Israel Post, that is a scam one of
 * them catches and the other does not (DATA-05). */
eq(Object.keys(T.INDICATORS || {}).length, parity.indicators.length, "indicator count");
for (const want of parity.indicators) {
  const got = (T.INDICATORS || {})[want.id];
  if (!got) {
    fail(`indicator ${want.id}: missing from taxonomy.js`);
    continue;
  }
  const where = `indicator ${want.id}`;
  eq(got.kind, want.kind, `${where}: kind`);
  eq(got.weight, want.weight, `${where}: weight`);
  eq(got.heuristic ?? null, want.heuristic ?? null, `${where}: heuristic`);
  eq(JSON.stringify(got.params ?? null), JSON.stringify(want.params ?? null),
     `${where}: params (this is detection data, not metadata)`);
  if (want.pattern_js === null) {
    eq(got.re, null, `${where}: re (a heuristic indicator carries no regex)`);
  } else {
    sameRegex(checkRegex(got.re, where), want.pattern_js, want.flags_js, where);
  }
}

/* ---- 4. tactic levers ----------------------------------------------------- */
eq(Object.keys(T.TACTIC_SIGNALS).length, parity.tactics.length, "tactic count");
for (const want of parity.tactics) {
  const got = T.TACTIC_SIGNALS[want.id];
  if (!got) {
    fail(`tactic ${want.id}: missing from taxonomy.js`);
    continue;
  }
  const where = `tactic ${want.id}`;
  sameRegex(checkRegex(got.re, where), want.pattern_js, want.flags_js, where);
  eq(got.weight, want.weight, `tactic ${want.id}: weight`);

  /* Lever metadata. `supersedes` decides whether a lever contributes to the score
   * at all — a finer lever drops the coarser one it absorbs — so the two runtimes
   * disagreeing here is a scoring divergence, exactly what parity.json exists to
   * catch. Compared element-by-element because the compiler emits it sorted. */
  const meta = (T.TACTIC_META || {})[want.id];
  if (!meta) {
    fail(`tactic ${want.id}: missing from TACTIC_META in taxonomy.js`);
    continue;
  }
  eq(meta.arcLevel, want.arc_level, `tactic ${want.id}: arcLevel`);
  eq(meta.supersedes.length, want.supersedes.length, `tactic ${want.id}: supersedes count`);
  want.supersedes.forEach((victim, i) =>
    eq(meta.supersedes[i], victim, `tactic ${want.id}: supersedes[${i}]`));
  if (meta.supersedes.includes(want.id)) {
    fail(`tactic ${want.id}: supersedes itself — it would delete itself when it fires`);
  }
  for (const victim of meta.supersedes) {
    if (!(victim in T.TACTIC_SIGNALS)) {
      fail(`tactic ${want.id}: supersedes unknown lever ${victim}`);
    }
  }
}
eq(Object.keys(T.TACTIC_META || {}).length, parity.tactics.length, "TACTIC_META count");

/* ---- 4b. brand lists, IN ORDER (D-03b) ------------------------------------
 * Compared element-by-element rather than as sets, on purpose: engine.py and
 * url_intel.py iterate these and `break` on the first hit, so a re-ordering is a
 * behavior change (in the typosquat loop it flips a signal from 0.6 to 0.5)
 * that a set comparison would wave through. */
for (const surface of ["sender", "url"]) {
  const key = surface === "sender" ? "SENDER_BRANDS" : "URL_BRANDS";
  const want = (parity.brands && parity.brands[surface]) || [];
  const got = T[key] || [];
  eq(got.length, want.length, `${key}: length`);
  want.forEach((brand, i) => eq(got[i], brand, `${key}[${i}] (order is behavior)`));
}

/* ---- 5. normalization tables are the SAME tables (DATA-05) ----------------
 * Not "the same size" — the same entries. Both runtimes de-obfuscate from one
 * detection-data/normalize.yaml, and this is where that claim is checked. */
const jsTable = { homoglyph: "homoglyph", invisible: "invisible", leet: "leet",
                  hebrew_final_form: "hebrewFinalForm", translit: "translit" };
for (const [srcName, jsName] of Object.entries(jsTable)) {
  const want = parity.normalize[srcName] || {};
  const got = T.NORMALIZE[jsName] || {};
  eq(Object.keys(got).length, Object.keys(want).length, `normalize.${jsName}: entry count`);
  for (const [k, v] of Object.entries(want)) {
    if (!(k in got)) {
      fail(`normalize.${jsName}: missing key U+${k.codePointAt(0).toString(16).toUpperCase()}`);
    } else {
      eq(got[k], v, `normalize.${jsName}[U+${k.codePointAt(0).toString(16).toUpperCase()}]`);
    }
  }
}

/* ---- 6. textual guarantees over the emitted file --------------------------
 * A Python-style named group is valid-looking but throws in JS; an ASCII \b
 * next to Hebrew does NOT throw, it silently matches different text, so the
 * file-level scan is the only thing standing between that bug and production. */
if (source.includes("(?P<") || source.includes("(?P=")) {
  fail("taxonomy.js contains untranslated Python named-group syntax (?P<...>)");
}
if (/\\\\b[֐-׿]|[֐-׿]\\\\b/.test(source)) {
  fail("taxonomy.js contains an ASCII \\b adjacent to Hebrew (JS \\b is ASCII-only)");
}
if (!source.includes("DO NOT EDIT")) {
  fail("taxonomy.js is missing its do-not-edit banner");
}

/* ---- verdict -------------------------------------------------------------- */
if (failures.length) {
  console.error(`JS artifact check FAILED (${failures.length} problem(s)):\n`);
  for (const f of failures) console.error("  - " + f);
  console.error("\nIf detection-data/ changed, re-run: py tools/compile_detection.py");
  process.exit(1);
}
console.log(
  `JS artifact OK: ${T.FAMILIES.length} families, ${parity.rails.length} rails, ` +
  `${parity.tactics.length} tactics, ${regexCount} regexes constructed, ` +
  `normalize tables match parity.json`
);
