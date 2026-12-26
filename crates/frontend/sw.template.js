// The release build injects a content hash and a fixed list of public assets.
const prefix = "dns-controller-shell-";
const version = prefix + "__VERSION__";
const assets = new Set(__ASSETS__);

self.addEventListener("install", event => {
  event.waitUntil((async () => {
    const cache = await caches.open(version);
    await cache.addAll([...assets].map(path => new Request(path, {
      credentials: "omit", cache: "reload", redirect: "error"
    })));
  })());
});

// Let open tabs finish with their original worker. Never reload unsaved drafts.
self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter(k => k.startsWith(prefix) && k !== version)
      .map(k => caches.delete(k)));
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin) return;
  if (url.pathname === "/" && request.mode === "navigate") {
    event.respondWith(fetch(request, {cache:"no-store"}).catch(async () => {
      const cache = await caches.open(version);
      return await cache.match("/pwa/offline.html") || Response.error();
    }));
    return;
  }
  if (url.search || !assets.has(url.pathname)) return;
  event.respondWith((async () => {
    const cache = await caches.open(version);
    return await cache.match(request) || fetch(request);
  })());
});
