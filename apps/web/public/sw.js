/* Intermind v1.30.0 service worker: network-first navigation + bounded versioned shell cache */
const CACHE_NAME = 'intermind-shell-v1.30.0';
const MAX_CACHE_ENTRIES = 50;
const SHELL_ASSETS = [
  '/',
  '/index.html',
  '/manifest.webmanifest',
  '/intermind-icon.svg',
];
const BYPASS_PATHS = ['/sw.js', '/healthz', '/metrics', '/cp-livez', '/cp-healthz'];
const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'id_token',
  'code',
  'auth',
  'key',
  'api_key',
  'secret',
  'sig',
  'signature',
]);

function hasSensitiveQueryParam(url) {
  if (!url.search) return false;
  for (const key of url.searchParams.keys()) {
    if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) return true;
  }
  return false;
}

function isCacheableResponse(response) {
  if (!response.ok || response.type !== 'basic') return false;
  const cacheControl = response.headers.get('cache-control') || '';
  return !/no-store|private/i.test(cacheControl);
}

async function trimCache(cacheName, maxEntries) {
  const cache = await caches.open(cacheName);
  const keys = await cache.keys();
  if (keys.length <= maxEntries) return;
  const excess = keys.length - maxEntries;
  await Promise.all(keys.slice(0, excess).map((req) => cache.delete(req)));
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;
  if (request.headers.has('authorization')) return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/')) return;
  if (BYPASS_PATHS.some((path) => url.pathname === path || url.pathname.startsWith(`${path}/`))) {
    return;
  }
  if ((request.headers.get('accept') || '').includes('text/event-stream')) return;
  if (hasSensitiveQueryParam(url)) return;

  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (isCacheableResponse(response)) {
            const copy = response.clone();
            void caches
              .open(CACHE_NAME)
              .then((cache) => cache.put('/index.html', copy))
              .then(() => trimCache(CACHE_NAME, MAX_CACHE_ENTRIES))
              .catch(() => {});
          }
          return response;
        })
        .catch(() => caches.match('/index.html').then((cached) => cached || Response.error())),
    );
    return;
  }

  const isStaticAsset =
    SHELL_ASSETS.includes(url.pathname) ||
    url.pathname.startsWith('/assets/') ||
    ['script', 'style', 'image', 'font', 'manifest'].includes(request.destination);

  if (!isStaticAsset) return;

  event.respondWith(
    caches.match(request).then((cached) => {
      if (cached) return cached;
      return fetch(request)
        .then((response) => {
          if (isCacheableResponse(response)) {
            const copy = response.clone();
            void caches
              .open(CACHE_NAME)
              .then((cache) => cache.put(request, copy))
              .then(() => trimCache(CACHE_NAME, MAX_CACHE_ENTRIES))
              .catch(() => {});
          }
          return response;
        })
        .catch(() => Response.error());
    }),
  );
});
