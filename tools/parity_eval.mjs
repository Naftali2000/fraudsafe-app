/* Python <-> JS risk-tier parity over the shared corpus (Phase 10, OFFLINE-02).
 *
 * The on-device engine and the server engine are compiled from ONE source of truth, so a message
 * must not be scored differently just because it was scored offline. This harness measures that
 * directly: `tools/export_parity_cases.py` writes every corpus case with the tier the PYTHON engine
 * produced, this script re-scores the same text with the JS engine, and the two tiers are compared.
 *
 * WHAT "PARITY" HONESTLY MEANS HERE
 * The device runs the RULES layer only. The server additionally fuses a compact ML signal, live URL
 * and feed intelligence, RDAP domain age, and multi-message conversation arcs — none of which exist
 * offline. So exact equality is the wrong bar and claiming it would be false. The real contract is:
 *
 *   1. the device must never be MORE alarmed than the server (no offline-only false alarms), and
 *   2. the device must not silently drop a DANGER the rules alone can see.
 *
 * Violations of (1) are hard failures — a false alarm on a phone with no network erodes trust with
 * no way for the user to check. Cases where the server is more confident are reported as
 * "server-stronger" and are expected: that is the extra intelligence doing its job.
 *
 *   node tools/parity_eval.mjs [--cases <path>] [--max-overcall N] [--json]
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ENGINE = require(path.join(ROOT, "frontend", "detection", "engine.js"));

const TIERS = { safe: 0, caution: 1, danger: 2 };

function parseArgs(argv) {
  const out = { cases: path.join(ROOT, "tests", "_parity_cases.json"), maxOvercall: 0, json: false };
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === "--cases") out.cases = argv[++i];
    else if (argv[i] === "--max-overcall") out.maxOvercall = Number(argv[++i]);
    else if (argv[i] === "--json") out.json = true;
  }
  return out;
}

function main() {
  const args = parseArgs(process.argv);
  if (!fs.existsSync(args.cases)) {
    console.error(`parity cases not found: ${args.cases}\n` +
      `Generate them first:  py tools/export_parity_cases.py`);
    process.exit(2);
  }
  const cases = JSON.parse(fs.readFileSync(args.cases, "utf8"));
  if (!Array.isArray(cases) || cases.length === 0) {
    console.error("parity case file is empty — refusing to report a vacuous pass");
    process.exit(2);
  }

  let agree = 0;
  const overcall = [];        // device MORE alarmed than the server — the failure mode that matters
  const serverStronger = [];  // server MORE alarmed — expected (ML/feeds/RDAP/arcs are server-only)

  for (const c of cases) {
    const v = ENGINE.analyze(c.text, { channel: c.channel || "text" });
    const js = TIERS[v.risk_level], py = TIERS[c.python_tier];
    if (js === py) agree += 1;
    else if (js > py) overcall.push({ text: c.text.slice(0, 90), python: c.python_tier,
                                      js: v.risk_level, conf: v.confidence });
    else serverStronger.push({ python: c.python_tier, js: v.risk_level });
  }

  const pct = (n) => ((100 * n) / cases.length).toFixed(1) + "%";
  const report = {
    cases: cases.length,
    exact_agreement: agree,
    exact_agreement_pct: pct(agree),
    device_overcalls: overcall.length,
    server_stronger: serverStronger.length,
    ruleset: ENGINE.stats(),
  };

  if (args.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log("Python <-> JS risk-tier parity");
    console.log("-".repeat(60));
    console.log(`  cases                : ${report.cases}`);
    console.log(`  exact tier agreement : ${agree} (${report.exact_agreement_pct})`);
    console.log(`  server stronger      : ${serverStronger.length} (${pct(serverStronger.length)})  <- expected: ML/feeds/RDAP/arcs are server-only`);
    console.log(`  DEVICE OVERCALLS     : ${overcall.length} (${pct(overcall.length)})  <- must stay <= ${args.maxOvercall}`);
    if (overcall.length) {
      console.log("\n  device was MORE alarmed than the server:");
      for (const o of overcall.slice(0, 10)) {
        console.log(`    [py:${o.python} -> js:${o.js} @${o.conf}] ${o.text}`);
      }
      if (overcall.length > 10) console.log(`    … and ${overcall.length - 10} more`);
    }
  }

  if (overcall.length > args.maxOvercall) {
    console.error(`\nFAIL: ${overcall.length} device overcall(s) exceed the budget of ${args.maxOvercall}.`);
    console.error("An offline false alarm is unreviewable by the user — fix the rules or raise the");
    console.error("budget deliberately, never silently.");
    process.exit(1);
  }
  console.log("\nPARITY OK");
  return 0;
}

main();
