/* logparsing.com — service worker
   Strategy:
   - Precache the app shell (offline fallback, CSS, JS, logos, manifest).
   - Stale-while-revalidate for navigations and same-origin GET (HTML, CSS, JS).
   - Cache-first for images/fonts.
*/
const VERSION = "v1.0.1";
const SHELL_CACHE = `lpc-shell-${VERSION}`;
const RUNTIME_CACHE = `lpc-runtime-${VERSION}`;

const SHELL_ASSETS = [
  "/",
  "/assets/css/styles.css",
  "/assets/js/site.js",
  "/assets/img/logo.svg",
  "/assets/img/logo-mark.svg",
  "/favicon.svg",
  "/manifest.webmanifest",
  "/offline.html",
];

self.addEventListener("install", (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(SHELL_CACHE).then((cache) => cache.addAll(SHELL_ASSETS))
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((k) => k !== SHELL_CACHE && k !== RUNTIME_CACHE)
          .map((k) => caches.delete(k))
      );
      await self.clients.claim();
    })()
  );
});

function isImage(req) {
  return req.destination === "image" || /\.(?:png|jpe?g|gif|webp|svg|ico)$/i.test(new URL(req.url).pathname);
}
function isFont(req) {
  return req.destination === "font" || /\.(?:woff2?|ttf|otf)$/i.test(new URL(req.url).pathname);
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);

  if (req.mode === "navigate") {
    event.respondWith(
      (async () => {
        try {
          const fresh = await fetch(req);
          const cache = await caches.open(RUNTIME_CACHE);
          cache.put(req, fresh.clone());
          return fresh;
        } catch (e) {
          const cached = await caches.match(req);
          return cached || caches.match("/offline.html");
        }
      })()
    );
    return;
  }

  if (url.origin !== self.location.origin) return;

  if (isImage(req) || isFont(req)) {
    event.respondWith(
      caches.match(req).then(
        (cached) =>
          cached ||
          fetch(req).then((resp) => {
            const copy = resp.clone();
            caches.open(RUNTIME_CACHE).then((c) => c.put(req, copy));
            return resp;
          })
      )
    );
    return;
  }

  // Stale-while-revalidate for CSS/JS/etc.
  event.respondWith(
    caches.match(req).then((cached) => {
      const fetchPromise = fetch(req)
        .then((resp) => {
          const copy = resp.clone();
          caches.open(RUNTIME_CACHE).then((c) => c.put(req, copy));
          return resp;
        })
        .catch(() => cached);
      return cached || fetchPromise;
    })
  );
});
