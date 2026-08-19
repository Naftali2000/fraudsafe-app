/* Builds the Android web bundle from the single source of truth in ../frontend.
   app.html -> www/index.html, icons -> www/static/. Run before every cap sync. */
const fs = require("fs");
const path = require("path");

const FRONTEND = path.join(__dirname, "..", "frontend");
const WWW = path.join(__dirname, "www");
const STATIC = path.join(WWW, "static");

fs.rmSync(WWW, { recursive: true, force: true });
fs.mkdirSync(STATIC, { recursive: true });

fs.copyFileSync(path.join(FRONTEND, "app.html"), path.join(WWW, "index.html"));
for (const f of ["icon-192.png", "icon-512.png", "icon-maskable-512.png", "icon-mono.png", "icon.svg"]) {
  const src = path.join(FRONTEND, f);
  if (fs.existsSync(src)) fs.copyFileSync(src, path.join(STATIC, f));
}
// The on-device detection engine + its compiled SSOT artifacts, mirrored to the same
// /static/detection/... paths app.html loads on the web. Without this the native shell
// has no offline verdict at all, which is the one thing an installed app must keep.
const detection = path.join(FRONTEND, "detection");
if (fs.existsSync(detection)) {
  fs.cpSync(detection, path.join(STATIC, "detection"), { recursive: true });
} else {
  console.error("MISSING frontend/detection — run: py tools/compile_detection.py");
  process.exit(1);
}
// The manifest link in app.html 404s harmlessly inside the native shell; the
// PWA manifest is only meaningful for the browser version.
console.log("www/ bundle built from ../frontend");
