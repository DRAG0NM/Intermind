/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';

const SW_SOURCE = readFileSync(resolve(process.cwd(), 'public/sw.js'), 'utf-8');
const ORIGIN = 'https://app.intermind.local';

interface MockCache {
  put: ReturnType<typeof vi.fn>;
  match: ReturnType<typeof vi.fn>;
  keys: ReturnType<typeof vi.fn>;
  delete: ReturnType<typeof vi.fn>;
  addAll: ReturnType<typeof vi.fn>;
  store: Map<string, Response>;
}

interface SwExports {
  CACHE_NAME: string;
  MAX_CACHE_ENTRIES: number;
  SHELL_ASSETS: string[];
  BYPASS_PATHS: string[];
  trimCache: (cacheName: string, maxEntries: number) => Promise<void>;
  isCacheableResponse: (response: Response) => boolean;
}

interface MockRequest {
  url: string;
  method: string;
  headers: Headers;
  mode: string;
  destination: string;
}

type EventListenerFn = (event: unknown) => void;

function requestKey(req: string | MockRequest | Request): string {
  return typeof req === 'string' ? req : req.url;
}

function makeResponse(
  body: string,
  options: {
    status?: number;
    headers?: Record<string, string>;
    type?: ResponseType;
  } = {},
): Response {
  const response = new Response(body, {
    status: options.status ?? 200,
    headers: options.headers,
  });
  Object.defineProperty(response, 'type', {
    value: options.type ?? 'basic',
    configurable: true,
  });
  return response;
}

function makeRequest(
  pathOrUrl: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    mode?: string;
    destination?: string;
  } = {},
): MockRequest {
  const url = pathOrUrl.startsWith('http') ? pathOrUrl : `${ORIGIN}${pathOrUrl}`;
  return {
    url,
    method: options.method ?? 'GET',
    headers: new Headers(options.headers),
    mode: options.mode ?? 'cors',
    destination: options.destination ?? '',
  };
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
  await new Promise((r) => setTimeout(r, 0));
}

function createSwSandbox(options?: { failCacheOpen?: boolean }) {
  const cacheStores = new Map<string, MockCache>();
  const listeners = new Map<string, EventListenerFn>();
  let failOpen = options?.failCacheOpen ?? false;

  const getOrCreateCache = (name: string): MockCache => {
    let existing = cacheStores.get(name);
    if (existing) return existing;

    const store = new Map<string, Response>();
    const cache: MockCache = {
      store,
      put: vi.fn(async (req: string | MockRequest | Request, res: Response) => {
        store.set(requestKey(req), res);
      }),
      match: vi.fn(async (req: string | MockRequest | Request) => {
        return store.get(requestKey(req));
      }),
      keys: vi.fn(async () => Array.from(store.keys())),
      delete: vi.fn(async (req: string | MockRequest | Request) => {
        return store.delete(requestKey(req));
      }),
      addAll: vi.fn(async (assets: string[]) => {
        for (const asset of assets) {
          store.set(asset, makeResponse(`cached:${asset}`));
        }
      }),
    };
    cacheStores.set(name, cache);
    return cache;
  };

  const cachesMock = {
    open: vi.fn(async (name: string) => {
      if (failOpen) {
        throw new Error('QuotaExceededError');
      }
      return getOrCreateCache(name);
    }),
    keys: vi.fn(async () => Array.from(cacheStores.keys())),
    delete: vi.fn(async (name: string) => cacheStores.delete(name)),
    match: vi.fn(async (req: string | MockRequest | Request) => {
      const key = requestKey(req);
      for (const cache of cacheStores.values()) {
        if (cache.store.has(key)) return cache.store.get(key);
        // Match relative path keys stored by addAll / cache.put('/index.html', ...)
        if (key.startsWith(ORIGIN)) {
          const pathOnly = key.slice(ORIGIN.length);
          if (cache.store.has(pathOnly)) return cache.store.get(pathOnly);
        }
      }
      return undefined;
    }),
  };

  const fetchMock = vi.fn<(...args: unknown[]) => Promise<Response>>();
  const skipWaiting = vi.fn(async () => undefined);
  const claim = vi.fn(async () => undefined);

  const selfMock = {
    location: { origin: ORIGIN },
    skipWaiting,
    clients: { claim },
    addEventListener: vi.fn((type: string, cb: EventListenerFn) => {
      listeners.set(type, cb);
    }),
  };

  const factory = new Function(
    'self',
    'caches',
    'fetch',
    'Response',
    'URL',
    `${SW_SOURCE}\nreturn { CACHE_NAME, MAX_CACHE_ENTRIES, SHELL_ASSETS, BYPASS_PATHS, trimCache, isCacheableResponse };`,
  ) as (
    selfArg: typeof selfMock,
    cachesArg: typeof cachesMock,
    fetchArg: typeof fetchMock,
    ResponseArg: typeof Response,
    URLArg: typeof URL,
  ) => SwExports;

  const exports = factory(selfMock, cachesMock, fetchMock, Response, URL);

  const dispatchFetch = (request: MockRequest) => {
    const handler = listeners.get('fetch');
    if (!handler) throw new Error('fetch listener not registered');
    let respondedWith: Promise<Response> | undefined;
    handler({
      request,
      respondWith: (promise: Promise<Response>) => {
        respondedWith = promise;
      },
    });
    return respondedWith;
  };

  const dispatchLifecycle = async (type: 'install' | 'activate') => {
    const handler = listeners.get(type);
    if (!handler) throw new Error(`${type} listener not registered`);
    let waited: Promise<unknown> | undefined;
    handler({
      waitUntil: (promise: Promise<unknown>) => {
        waited = promise;
      },
    });
    await waited;
  };

  return {
    exports,
    cachesMock,
    cacheStores,
    getOrCreateCache,
    fetchMock,
    skipWaiting,
    claim,
    dispatchFetch,
    dispatchLifecycle,
    setFailCacheOpen: (value: boolean) => {
      failOpen = value;
    },
  };
}

describe('Intermind service worker (public/sw.js)', () => {
  it('uses versioned CACHE_NAME intermind-shell-v1.31.0', () => {
    const { exports } = createSwSandbox();
    expect(exports.CACHE_NAME).toBe('intermind-shell-v1.31.0');
  });

  it('precaches shell assets on install and deletes old caches on activate', async () => {
    const { exports, getOrCreateCache, cacheStores, skipWaiting, claim, dispatchLifecycle } =
      createSwSandbox();

    await dispatchLifecycle('install');
    const shellCache = cacheStores.get(exports.CACHE_NAME);
    expect(shellCache).toBeDefined();
    expect(shellCache?.addAll).toHaveBeenCalledWith(exports.SHELL_ASSETS);
    expect(skipWaiting).toHaveBeenCalledTimes(1);

    getOrCreateCache('intermind-shell-v1.23.0');
    expect(cacheStores.has('intermind-shell-v1.23.0')).toBe(true);

    await dispatchLifecycle('activate');
    expect(cacheStores.has('intermind-shell-v1.23.0')).toBe(false);
    expect(cacheStores.has(exports.CACHE_NAME)).toBe(true);
    expect(claim).toHaveBeenCalledTimes(1);
  });

  it('bypasses cache for Authorization header, /api/, BYPASS_PATHS, SSE, and non-GET/cross-origin', () => {
    const { exports, fetchMock, cachesMock, dispatchFetch } = createSwSandbox();

    const bypassed: MockRequest[] = [
      makeRequest('/assets/app.js', { headers: { Authorization: 'Bearer secret' } }),
      makeRequest('/api/v1/incidents'),
      makeRequest('/api/events', { mode: 'navigate' }),
      ...exports.BYPASS_PATHS.flatMap((path) => [
        makeRequest(path),
        makeRequest(`${path}/subpath`),
      ]),
      makeRequest('/assets/stream.js', { headers: { Accept: 'text/event-stream' } }),
      makeRequest('/assets/app.js', { method: 'POST' }),
      makeRequest('https://cdn.example.com/assets/app.js'),
    ];

    for (const req of bypassed) {
      expect(dispatchFetch(req)).toBeUndefined();
    }
    expect(fetchMock).not.toHaveBeenCalled();
    expect(cachesMock.match).not.toHaveBeenCalled();
  });

  it('bypasses cache for sensitive query parameters (case-insensitive)', () => {
    const { fetchMock, cachesMock, dispatchFetch } = createSwSandbox();

    const sensitiveUrls = [
      '/assets/app.js?token=abc',
      '/assets/app.js?api_key=xyz',
      '/callback?access_token=t1',
      '/?id_token=id1',
      '/oauth/callback?code=123',
      '/?auth=basic',
      '/assets/bundle.js?key=k1',
      '/assets/bundle.js?secret=s1',
      '/assets/bundle.js?sig=abc',
      '/assets/bundle.js?signature=def',
      '/assets/app.js?TOKEN=upper',
      '/assets/app.js?Api_Key=mixed',
      '/?SIGNATURE=UPPER',
    ];

    for (const url of sensitiveUrls) {
      const mode = url.startsWith('/assets/') ? 'cors' : 'navigate';
      expect(dispatchFetch(makeRequest(url, { mode }))).toBeUndefined();
    }
    expect(fetchMock).not.toHaveBeenCalled();
    expect(cachesMock.match).not.toHaveBeenCalled();
  });

  it('never caches responses with Cache-Control: no-store or private', async () => {
    const { exports, cacheStores, fetchMock, dispatchFetch } = createSwSandbox();

    const uncacheableHeaders = [
      { 'cache-control': 'no-store' },
      { 'cache-control': 'private, max-age=60' },
      { 'cache-control': 'NO-STORE, must-revalidate' },
      { 'cache-control': 'PRIVATE' },
    ];

    for (let i = 0; i < uncacheableHeaders.length; i++) {
      fetchMock.mockResolvedValueOnce(
        makeResponse(`secret-${i}`, { headers: uncacheableHeaders[i] }),
      );
      const resPromise = dispatchFetch(makeRequest(`/assets/chunk-${i}.js`));
      expect(resPromise).toBeDefined();
      const res = await resPromise;
      expect(await res?.text()).toBe(`secret-${i}`);
    }

    fetchMock.mockResolvedValueOnce(
      makeResponse('<html>private</html>', { headers: { 'cache-control': 'private' } }),
    );
    const navRes = await dispatchFetch(makeRequest('/dashboard', { mode: 'navigate' }));
    expect(await navRes?.text()).toBe('<html>private</html>');

    await flushMicrotasks();
    const cache = cacheStores.get(exports.CACHE_NAME);
    expect(cache?.store.size ?? 0).toBe(0);
  });

  it('caches normal /assets/*.js 200 basic responses and trims cache to MAX_CACHE_ENTRIES', async () => {
    const { exports, cacheStores, fetchMock, dispatchFetch } = createSwSandbox();

    const firstUrl = '/assets/index-0.js';
    fetchMock.mockResolvedValueOnce(makeResponse('console.log(0);'));
    const firstRes = await dispatchFetch(makeRequest(firstUrl, { destination: 'script' }));
    expect(await firstRes?.text()).toBe('console.log(0);');
    await flushMicrotasks();

    const cache = cacheStores.get(exports.CACHE_NAME);
    expect(cache?.store.has(`${ORIGIN}${firstUrl}`)).toBe(true);

    // Subsequent request returns cached response without calling fetch
    const cachedRes = await dispatchFetch(makeRequest(firstUrl, { destination: 'script' }));
    expect(await cachedRes?.text()).toBe('console.log(0);');
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Exceed MAX_CACHE_ENTRIES and verify trimCache bounds cache size
    const totalToInsert = exports.MAX_CACHE_ENTRIES + 12;
    for (let i = 1; i < totalToInsert; i++) {
      fetchMock.mockResolvedValueOnce(makeResponse(`console.log(${i});`));
      await dispatchFetch(makeRequest(`/assets/index-${i}.js`, { destination: 'script' }));
      await flushMicrotasks();
    }

    expect(cache?.store.size).toBe(exports.MAX_CACHE_ENTRIES);
    expect(cache?.store.has(`${ORIGIN}/assets/index-0.js`)).toBe(false);
    expect(cache?.store.has(`${ORIGIN}/assets/index-${totalToInsert - 1}.js`)).toBe(true);
  });

  it('falls back to cached /index.html on offline navigate and Response.error() if uncached', async () => {
    const { exports, getOrCreateCache, fetchMock, dispatchFetch } = createSwSandbox();

    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    const uncachedNav = await dispatchFetch(makeRequest('/incidents', { mode: 'navigate' }));
    expect(uncachedNav?.type).toBe('error');

    const shellCache = getOrCreateCache(exports.CACHE_NAME);
    shellCache.store.set('/index.html', makeResponse('<html>shell</html>'));

    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    const offlineNav = await dispatchFetch(makeRequest('/incidents', { mode: 'navigate' }));
    expect(await offlineNav?.text()).toBe('<html>shell</html>');
  });

  it('returns Response.error() cleanly on offline static asset cache miss', async () => {
    const { fetchMock, dispatchFetch } = createSwSandbox();

    fetchMock.mockRejectedValueOnce(new TypeError('Network offline'));
    const res = await dispatchFetch(makeRequest('/assets/missing.js', { destination: 'script' }));
    expect(res?.type).toBe('error');
  });

  it('swallows CacheStorage quota errors during background cache writes without rejecting', async () => {
    const { fetchMock, dispatchFetch } = createSwSandbox({ failCacheOpen: true });

    fetchMock.mockResolvedValueOnce(makeResponse('console.log("ok");'));
    const assetRes = await dispatchFetch(makeRequest('/assets/ok.js', { destination: 'script' }));
    expect(await assetRes?.text()).toBe('console.log("ok");');

    fetchMock.mockResolvedValueOnce(makeResponse('<html>nav ok</html>'));
    const navRes = await dispatchFetch(makeRequest('/settings', { mode: 'navigate' }));
    expect(await navRes?.text()).toBe('<html>nav ok</html>');

    await flushMicrotasks();
  });
});
