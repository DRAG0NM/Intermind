import { afterEach, describe, expect, it, vi } from 'vitest';
import type { IncidentSummary } from './types';
import {
  clearAuthSession,
  getAuthHeaders,
  getAuthSession,
  isAuthenticated,
  setAuthSession,
} from './auth';
import {
  MAX_REQUEST_ID_LENGTH,
  fetchIncidents,
  postInvestigationTnr,
  postSleepConsolidation,
  sanitizeRequestId,
  triggerRegionFailover,
} from './api';

const FALLBACK_INCIDENTS: IncidentSummary[] = [
  {
    id: 'INC-RES-01',
    severity: 'P1',
    title: 'Resilience Fallback Incident',
    service: 'checkout-api',
    alertCount: 3,
    age: '1m',
    status: 'investigating',
  },
];

describe('shared/api resilience suite (v1.34.0)', () => {
  afterEach(() => {
    clearAuthSession();
    window.sessionStorage.clear();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('clears in-memory auth token on HTTP 401 without leaking token into error message', async () => {
    const secretToken = 'im_tok_super_secret_401_nonleak_987654321';
    setAuthSession({ token: secretToken, actorRole: 'operator' });
    expect(isAuthenticated()).toBe(true);
    expect(getAuthHeaders().Authorization).toBe(`Bearer ${secretToken}`);

    // Server error body echoes back the bearer token; client MUST redact it.
    const fetchSpy = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({ message: `Rejected expired bearer ${secretToken}` }),
        { status: 401, headers: { 'content-type': 'application/json' } },
      ),
    );

    const readRes = await fetchIncidents(FALLBACK_INCIDENTS, {
      fetchFn: fetchSpy as unknown as typeof fetch,
    });

    expect(readRes.source).toBe('demo');
    expect(readRes.simulated).toBe(true);
    expect(readRes.error).toContain('HTTP 401');
    expect(readRes.error).toContain('[REDACTED]');
    expect(readRes.error).not.toContain(secretToken);
    expect(isAuthenticated()).toBe(false);
    expect(getAuthSession().token).toBeNull();
    expect(getAuthHeaders()).toEqual({});

    // Write path also clears session and redacts echoed token.
    setAuthSession({ token: secretToken, actorRole: 'admin' });
    const writeRes = await postSleepConsolidation({
      fetchFn: vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({ detail: `Unauthorized token=${secretToken}` }),
          { status: 401, headers: { 'content-type': 'application/json' } },
        ),
      ) as unknown as typeof fetch,
    });

    expect(writeRes.ok).toBe(false);
    expect(writeRes.status).toBe(401);
    expect(writeRes.error).toContain('[REDACTED]');
    expect(writeRes.error).not.toContain(secretToken);
    expect(isAuthenticated()).toBe(false);
  });

  it('handles HTTP 429 and 503 with structured errors on writes and clean fallback on reads', async () => {
    for (const status of [429, 503] as const) {
      const label = status === 429 ? 'rate limit exceeded' : 'service temporarily unavailable';
      const fetchSpy = vi.fn().mockImplementation(async () =>
        new Response(JSON.stringify({ detail: { message: label } }), {
          status,
          headers: { 'content-type': 'application/json', 'retry-after': '5' },
        }),
      );

      const readRes = await fetchIncidents(FALLBACK_INCIDENTS, {
        fetchFn: fetchSpy as unknown as typeof fetch,
      });
      expect(readRes.source).toBe('demo');
      expect(readRes.simulated).toBe(true);
      expect(readRes.data).toEqual(FALLBACK_INCIDENTS);
      expect(readRes.error).toContain(`HTTP ${status}`);
      expect(readRes.error).toContain(label);

      const writeRes = await triggerRegionFailover(
        {
          sourceRegion: 'us-east-1',
          targetRegion: 'eu-west-1',
          dryRun: false,
        },
        undefined,
        { fetchFn: fetchSpy as unknown as typeof fetch },
      );
      expect(writeRes.ok).toBe(false);
      expect(writeRes.data).toBeNull();
      expect(writeRes.simulated).toBe(false);
      expect(writeRes.status).toBe(status);
      expect(writeRes.error).toContain(`HTTP ${status}`);
      expect(writeRes.error).toContain(label);
    }
  });

  it('aborts in-flight fetch cleanly on external AbortSignal and timeout cancellation', async () => {
    // 1. External AbortSignal
    const controller = new AbortController();
    let capturedSignal: AbortSignal | undefined;
    const hangingFetch = vi.fn((_url: string, init?: RequestInit) => {
      capturedSignal = init?.signal ?? undefined;
      return new Promise<Response>((_resolve, reject) => {
        capturedSignal?.addEventListener(
          'abort',
          () => reject(Object.assign(new Error('Aborted by caller'), { name: 'AbortError' })),
          { once: true },
        );
      });
    });

    const pendingExternal = postInvestigationTnr(
      'INC-RES-ABORT',
      { action: 'k8s.rollout_rollback', target: 'api:v2', mode: 'dry_run' },
      { signal: controller.signal, timeoutMs: 30_000, fetchFn: hangingFetch as unknown as typeof fetch },
    );

    expect(capturedSignal?.aborted).toBe(false);
    controller.abort();
    expect(capturedSignal?.aborted).toBe(true);

    const externalRes = await pendingExternal;
    expect(externalRes.ok).toBe(false);
    expect(externalRes.simulated).toBe(false);
    expect(externalRes.error).toContain('Aborted by caller');

    // 2. Timeout cancellation
    vi.useFakeTimers();
    let timeoutSignal: AbortSignal | undefined;
    const slowFetch = vi.fn((_url: string, init?: RequestInit) => {
      timeoutSignal = init?.signal ?? undefined;
      return new Promise<Response>((_resolve, reject) => {
        timeoutSignal?.addEventListener(
          'abort',
          () => reject(Object.assign(new Error('Request timed out'), { name: 'AbortError' })),
          { once: true },
        );
      });
    });

    const pendingTimeout = fetchIncidents(FALLBACK_INCIDENTS, {
      timeoutMs: 250,
      fetchFn: slowFetch as unknown as typeof fetch,
    });

    expect(timeoutSignal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(250);
    expect(timeoutSignal?.aborted).toBe(true);

    const timeoutRes = await pendingTimeout;
    expect(timeoutRes.source).toBe('demo');
    expect(timeoutRes.data).toEqual(FALLBACK_INCIDENTS);
    expect(timeoutRes.error).toContain('timed out');
  });

  it('propagates valid X-Request-ID and drops CRLF, control-char, whitespace, and oversized IDs', async () => {
    expect(sanitizeRequestId('req-abc_123.xyz')).toBe('req-abc_123.xyz');
    expect(sanitizeRequestId('a'.repeat(MAX_REQUEST_ID_LENGTH))).toHaveLength(MAX_REQUEST_ID_LENGTH);

    const badIds = [
      '',
      '   ',
      'req-1\r\nX-Injected: evil',
      'req-2\nevil',
      'req-3\x00evil',
      'req-4\x7fevil',
      'req with spaces',
      'req-非ascii',
      'r'.repeat(MAX_REQUEST_ID_LENGTH + 1),
    ];
    for (const bad of badIds) {
      expect(sanitizeRequestId(bad)).toBeUndefined();
    }

    const fetchSpy = vi.fn().mockImplementation(async () =>
      new Response(JSON.stringify({ incidents: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );

    await fetchIncidents(FALLBACK_INCIDENTS, {
      requestId: 'req-trace-42',
      fetchFn: fetchSpy as unknown as typeof fetch,
    });
    const validHeaders = fetchSpy.mock.calls[0][1]?.headers as Record<string, string>;
    expect(validHeaders['X-Request-ID']).toBe('req-trace-42');

    // CRLF injection attempt MUST be omitted from outbound headers.
    await fetchIncidents(FALLBACK_INCIDENTS, {
      requestId: 'req-evil\r\nX-Admin: true',
      fetchFn: fetchSpy as unknown as typeof fetch,
    });
    const sanitizedHeaders = fetchSpy.mock.calls[1][1]?.headers as Record<string, string>;
    expect(sanitizedHeaders['X-Request-ID']).toBeUndefined();
    expect(sanitizedHeaders['X-Admin']).toBeUndefined();
  });

  it('handles malformed JSON bodies on 200 OK gracefully without unhandled rejections', async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);

    try {
      const corruptBodies = ['{not valid json', '<html>502 proxy</html>', ''];
      for (const body of corruptBodies) {
        const fetchSpy = vi.fn().mockImplementation(
          async () =>
            new Response(body, {
              status: 200,
              headers: { 'content-type': 'application/json' },
            }),
        );

        const readRes = await fetchIncidents(FALLBACK_INCIDENTS, {
          fetchFn: fetchSpy as unknown as typeof fetch,
        });
        expect(readRes.source).toBe('demo');
        expect(readRes.simulated).toBe(true);
        expect(readRes.data).toEqual(FALLBACK_INCIDENTS);
        expect(readRes.error).toBeTruthy();

        const writeRes = await postSleepConsolidation({
          fetchFn: fetchSpy as unknown as typeof fetch,
        });
        expect(writeRes.ok).toBe(false);
        expect(writeRes.data).toBeNull();
        expect(writeRes.simulated).toBe(false);
        expect(writeRes.error).toBeTruthy();
      }

      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(unhandled).toEqual([]);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });
});
