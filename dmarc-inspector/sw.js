const CACHE_PREFIX = `dmarc-inspector:${self.registration.scope}:`;
const CACHE_NAME = `${CACHE_PREFIX}db57769207654eb62ac3930ad704ad07f12ceeec68240f4afda28948f6f38278`;
const ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./app.mjs",
  "./manifest.webmanifest",
  "./icons/icon-192.png",
  "./icons/icon-512.png",
  "./engines/index.mjs",
  "./engines/archive-reader.mjs",
  "./engines/dmarc-xml-parser.mjs",
  "./engines/dmarc-aggregator.mjs",
  "./engines/exporters.mjs",
  "./engines/license-verifier.mjs",
  "./engines/sample-data.mjs",
  "./engines/zip-writer.mjs"
];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS)));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k.startsWith(CACHE_PREFIX) && k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  event.respondWith(
    caches.match(event.request, { cacheName: CACHE_NAME }).then((cached) => cached || fetch(event.request))
  );
});
