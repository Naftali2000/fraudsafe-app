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
for (const f of ["icon-192.png", "icon-512.png", "icon-maskable-512.png", "icon.svg"]) {
  const src = path.join(FRONTEND, f);
  if (fs.existsSync(src)) fs.copyFileSync(src, path.join(STATIC, f));
}
// The manifest link in app.html 404s harmlessly inside the native shell; the
// PWA manifest is only meaningful for the browser version.
console.log("www/ bundle built from ../frontend");
