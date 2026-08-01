#!/usr/bin/env node
/* Copy the freshly built debug APK to frontend/FraudSafe.apk — the path that backend/main.py
 * serves at /static/FraudSafe.apk, which IS the update channel for the family's phones.
 *
 * Why this is a script and not something that happens automatically on every push: the APK is
 * ~5 MB of permanent git history each time it changes. Shipping one is a deliberate act.
 *
 * The signing-certificate check is the load-bearing part. The debug keystore's certificate is
 * what lets a new build install OVER the one already on a phone; if it ever changes, Android
 * refuses the update and the only way forward is uninstall + reinstall, which throws away the
 * device registration and the scan history. So this refuses to ship on a certificate mismatch
 * rather than let someone discover it on a relative's phone.
 *
 *   cd android-app && npm run ship
 */
const { execSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const BUILT = path.join(__dirname, "android", "app", "build", "outputs", "apk", "debug", "app-debug.apk");
const DEST = path.join(__dirname, "..", "frontend", "FraudSafe.apk");

if (!fs.existsSync(BUILT)) {
  console.error(`ship-apk: no build at ${BUILT}\n           run \`npm run apk\` first.`);
  process.exit(1);
}

function certOf(apk) {
  const sdk = process.env.ANDROID_HOME || path.join(process.env.LOCALAPPDATA || "", "Android", "Sdk");
  const bt = path.join(sdk, "build-tools");
  if (!fs.existsSync(bt)) return null;
  // Numeric sort: a plain string sort puts "9.0.0" above "36.0.0".
  const ver = fs.readdirSync(bt)
    .filter((d) => fs.statSync(path.join(bt, d)).isDirectory())
    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
    .pop();
  if (!ver) return null;
  const signer = path.join(bt, ver, process.platform === "win32" ? "apksigner.bat" : "apksigner");
  if (!fs.existsSync(signer)) return null;
  try {
    // shell:true is required: since Node 18.20/20.12 a .bat cannot be spawned via execFile
    // (EINVAL, the argument-injection hardening). Quote everything — the repo path contains
    // a space, and an unquoted path is how this check would silently start returning null
    // again on someone else's machine.
    const out = execSync(`"${signer}" verify --print-certs "${apk}"`,
                         { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    const m = out.match(/certificate SHA-256 digest:\s*([0-9a-f]{64})/i);
    return m ? m[1] : null;
  } catch { return null; }
}

const fresh = certOf(BUILT);
const shipped = fs.existsSync(DEST) ? certOf(DEST) : null;

if (fresh && shipped && fresh !== shipped) {
  console.error("ship-apk: REFUSING — signing certificate changed.\n" +
    `           installed: ${shipped}\n` +
    `           new build: ${fresh}\n` +
    "           Android will not install this over the existing app. Every phone would need an\n" +
    "           uninstall + reinstall, losing its device registration and scan history.\n" +
    "           Resolve the keystore before shipping.");
  process.exit(1);
}
if (!fresh) console.warn("ship-apk: WARNING — could not read the signing certificate (apksigner not found).\n" +
                         "          Shipping unverified; confirm by hand before telling anyone to update.");

fs.copyFileSync(BUILT, DEST);
const kb = (fs.statSync(DEST).size / 1024 / 1024).toFixed(2);
console.log(`ship-apk: frontend/FraudSafe.apk updated (${kb} MB)` + (fresh ? `, cert ${fresh.slice(0, 12)}… unchanged` : ""));
console.log("          commit it explicitly:  git add frontend/FraudSafe.apk");
console.log("          phones install from:   https://fraudsafe-app.onrender.com/static/FraudSafe.apk");
