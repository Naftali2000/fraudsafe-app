/* FraudSafe service worker — makes the app installable and usable offline.
   Navigations (the app HTML) are network-first so deployed updates reach
   users immediately; static assets are cache-first; API calls always go to
   the network so verdicts are never stale. */
const CACHE = "fraudsafe-v27";   // v27: corrected livePrivacy disclosure (EN+HE) — must not serve stale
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
