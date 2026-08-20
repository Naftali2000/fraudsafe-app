/* FraudSafe service worker — makes the app installable and usable offline.
   Navigations (the app HTML) are network-first so deployed updates reach
   users immediately; static assets are cache-first; API calls always go to
   the network so verdicts are never stale. */
// The compiled taxonomy/calibration artifacts are precached, so a taxonomy change that
// does not bump this string leaves an installed PWA scoring offline with the OLD rules.
const CACHE = "fraudsafe-v45";   // v45: reported-scam NARRATION false-positive fix — a message ABOUT a scam (a retelling, news/PSA, warning, "is this a scam?", past recount) no longer reads as a live attack; plus the anti-interference tactic ("the bank will try to stop you"). Recompiled taxonomy + on-device engine.js, so this bump re-fetches the precached engine. v44: send a stable device fingerprint at register so a reinstall reuses the same device row (no more duplicate phones). v43: setServer keeps the device credential when the server is unchanged — stops re-registration duplicates on repeated "Connect". v42: new blue "shield-as-message" app icon (was the off-brand green shield-check); regenerated 192/512/maskable + monochrome. v41: audit wave A — Block undo/unblock, tap-target/rolechip fixes, honest cloud-AI copy, OTP-redaction caution, manifest splash color. v40: responsive/landscape — manifest orientation "any" (precached; needs this bump to re-fetch), landscape + wide media queries. v39: training-capture consent toggle in Settings (LEARN-01 ingress). v38: user theme override — data-theme mirrors + Settings Appearance control. v37: Hebrew coverage for five critical families + FP-class tightening, recompiled taxonomy (FIX-9). v36: recovery moved off the tab bar onto the verdict + a Settings row (4 tabs, not 5). v35: a11y contrast + tap targets (FIX-12).
const SHELL = [
  "/",
  "/manifest.webmanifest",
  "/static/icon-192.png",
  "/static/icon-512.png",
  "/static/icon-maskable-512.png",
  // The on-device detection engine and its compiled SSOT artifacts. These are
  // precached deliberately: they are exactly what the app needs when the network
  // is gone, so fetching them lazily would leave the offline verdict unavailable
  // in the one situation it exists for. Bump CACHE whenever they are recompiled.
  "/static/detection/_generated/taxonomy.js",
  "/static/detection/_generated/calibration.js",
  "/static/detection/engine.js",
  // OFFLINE-03. Precached for the same reason as the engine: the signed threat bundle is read from
  // localStorage with no network, so the code that verifies and reads it has to be here too.
  "/static/detection/feed_client.js",
];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET") return;

  // API: network-first, no caching of results.
  if (url.pathname.startsWith("/api/")) {
    e.respondWith(fetch(e.request).catch(() => new Response("{}", { headers: { "Content-Type": "application/json" } })));
    return;
  }

  // App HTML: network-first so a new deploy is picked up on next load;
  // fall back to the cached copy when offline.
  if (e.request.mode === "navigate") {
    e.respondWith(
      fetch(e.request).then((res) => {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(e.request, copy)).catch(() => {});
        return res;
      }).catch(() => caches.match(e.request).then((hit) => hit || caches.match("/")))
    );
    return;
  }

  // Static assets: cache-first, fall back to network, then cache the copy.
  e.respondWith(
    caches.match(e.request).then(
      (hit) =>
        hit ||
        fetch(e.request).then((res) => {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(e.request, copy)).catch(() => {});
          return res;
        }).catch(() => caches.match("/"))
    )
  );
});
