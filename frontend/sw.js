/* FraudSafe service worker — makes the app installable and usable offline.
   Navigations (the app HTML) are network-first so deployed updates reach
   users immediately; static assets are cache-first; API calls always go to
   the network so verdicts are never stale. */
// "/" (app.html) is precached, so an installed PWA keeps serving the old verdict markup
// until this string changes. v30/v31/v32 are claimed by the FIX-7 / FIX-12 / FIX-9
// branches; these are independent PRs off master, so each takes its own version and
// whichever lands last still bumps.
const CACHE = "fraudsafe-v33";   // v33: verdict screen no longer prints a raw score (FIX-13). v32: Hebrew critical-family coverage (FIX-9). v31: light-theme contrast + tap target (FIX-12). v30: recompiled detection artifacts (FIX-7). v29: "Your information" card - export + erasure (FIX-1). v28: + feed_client.js (OFFLINE-03)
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
